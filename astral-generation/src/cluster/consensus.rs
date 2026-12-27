//! Three independent runtime processes and WALs. Shared directory markers
//! orchestrate fault injection only. All control evidence travels via AMQP.
use crate::{Change, Cluster, Command, EntryStatus, Error, Id, Object, Proposal, Roster, Scope};
use ed25519_dalek::SigningKey;
use futures_util::future::try_join_all;
use lapin::{uri::AMQPUri, Connection, ConnectionProperties};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, env, fs, path::Path, time::Duration};
use tokio::{
    process::Command as Process,
    time::{sleep, timeout},
};
use uuid::Uuid;
const BUDGET: Duration = Duration::from_secs(45);

async fn verify_archive(cluster: &Cluster, broker: &str, op: Id) {
    use crate::archive::{channel, consumer, queue, VerifiedFact};
    use futures_util::StreamExt;
    let conn = Connection::connect(broker, ConnectionProperties::default())
        .await
        .unwrap();
    let t = std::time::Instant::now();
    let roster = cluster.archive_roster();
    let ch = channel(&conn, roster.cluster).await.unwrap();
    let target = queue(roster.cluster);
    let ticket = cluster.store.content.next_archive().await.unwrap().unwrap();
    let missing = format!("{target}.unbound");
    ch.confirm_select(Default::default()).await.unwrap();
    assert_eq!(
        super::archive::send(&ch, &missing, "undeliverable".into(), vec![1]).await,
        Err(Error::Transport)
    );
    assert_eq!(
        cluster.store.content.next_archive().await.unwrap(),
        Some(ticket)
    );
    let (witness_channel, mut proofs) = consumer(&conn, roster, true).await.unwrap();
    let (reader, mut incoming) = consumer(&conn, roster, false).await.unwrap();
    let publisher = cluster.relay_archive(&conn);
    let receiving = async {
        let mut facts = BTreeMap::new();
        // Withhold all consumer ACKs until the complete sender handoff. No
        // SQL connection or consumer progress is available to this producer.
        while facts.len() < 6 {
            let d = incoming.next().await.unwrap().unwrap();
            let id = d.properties.message_id().as_ref().unwrap().as_str();
            let fact = VerifiedFact::verify(roster, id, &d.data).unwrap();
            assert_eq!(fact.operation, op);
            assert!(facts.insert(fact.phase, fact).is_none());
        }
        for phase in [
            "CONTENT_PART",
            "INTENT_RECORDED",
            "OPENED",
            "BLOCKED",
            "DECIDED",
            "ACTIVATED",
        ] {
            assert!(facts.contains_key(phase));
        }
        let part = &facts["CONTENT_PART"];
        for manifest in [&facts["INTENT_RECORDED"], &facts["OPENED"]] {
            manifest.verify_body(roster, [part]).unwrap();
            assert_eq!(manifest.verify_body(roster, []), Err(Error::Conflict));
            assert_eq!(
                manifest.verify_body(roster, [part, part]),
                Err(Error::Conflict)
            );
        }
        while cluster
            .store
            .content
            .next_archive()
            .await
            .unwrap()
            .is_some()
        {
            sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(cluster.relay_archive(&conn).await, Err(Error::Conflict));
        assert_eq!(
            cluster.store.content.confirm_archive(ticket).await,
            Err(Error::Conflict)
        );
        facts
    };
    let facts =
        tokio::select! {r=publisher=>panic!("unexpected archive stop {r:?}"),f=receiving=>f};
    if let Ok(database) = env::var("ASTRAL_GENERATION_ARCHIVE_TEST_DB") {
        verify_cold_commit(&database, roster, &facts).await;
    }
    eprintln!("archive primary verified {:?}", t.elapsed());
    let mut seen = std::collections::BTreeSet::new();
    let mut evidence = Vec::new();
    for _ in 0..facts.len() {
        let d = proofs.next().await.unwrap().unwrap();
        let a = crate::archive::VerifiedAttestation::verify(
            roster,
            d.properties.message_id().as_ref().unwrap().as_str(),
            &d.data,
        )
        .unwrap();
        assert_eq!(a.operation, op);
        assert!(facts
            .values()
            .any(|f| f.message == a.message && f.digest == a.digest));
        assert!(seen.insert(a.message));
        evidence.push((a, d));
    }
    if let Ok(url) = env::var("ASTRAL_ARCHIVE_WITNESS_DB") {
        verify_witness(&url, &evidence).await;
    }
    for (_, d) in evidence {
        d.ack(Default::default()).await.unwrap();
    }
    eprintln!("archive witness verified {:?}", t.elapsed());
    witness_channel
        .basic_cancel(proofs.tag(), Default::default())
        .await
        .unwrap();
    drop(proofs);
    // Force redelivery after commit and before ACK.
    reader.close(200, "lost ack".into()).await.unwrap();
    drop(incoming);
    let (second, mut follow) = consumer(&conn, roster, false).await.unwrap();
    witness_channel
        .queue_delete(
            crate::archive::witness_queue(roster.cluster).into(),
            Default::default(),
        )
        .await
        .unwrap();
    eprintln!("archive reconnected {:?}", t.elapsed());
    let mut deliveries = Vec::new();
    let mut again = BTreeMap::new();
    while again.len() < facts.len() {
        let d = follow.next().await.unwrap().unwrap();
        assert!(d.redelivered);
        eprintln!("recovered delivery {:?}", t.elapsed());
        let id = d.properties.message_id().as_ref().unwrap().as_str();
        let f = VerifiedFact::verify(roster, id, &d.data).unwrap();
        assert_eq!(facts[&f.phase].digest, f.digest);
        assert!(again.insert(f.phase, f).is_none());
        deliveries.push(d);
    }
    if let Ok(database) = env::var("ASTRAL_GENERATION_ARCHIVE_TEST_DB") {
        verify_cold_commit(&database, roster, &again).await;
    }
    for d in deliveries {
        d.ack(Default::default()).await.unwrap();
    }
    second
        .basic_cancel(follow.tag(), Default::default())
        .await
        .unwrap();
    assert_eq!(
        second
            .queue_delete(format!("{target}.quarantine").into(), Default::default())
            .await
            .unwrap(),
        0
    );
    second
        .queue_delete(target.into(), Default::default())
        .await
        .unwrap();
    conn.close(200, "test complete".into()).await.unwrap();
}

async fn verify_witness(
    url: &str,
    evidence: &[(
        crate::archive::VerifiedAttestation,
        lapin::message::Delivery,
    )],
) {
    use astral_db::{
        generation_archive::{ArchiveError, WitnessRow},
        UnifiedDatabaseAuthority,
    };
    let options = url.parse::<sqlx::mysql::MySqlConnectOptions>().unwrap();
    assert!(options
        .get_host()
        .parse::<std::net::IpAddr>()
        .unwrap()
        .is_loopback());
    let name = options.get_database().unwrap().to_string();
    assert!(name.starts_with("astral_rehearsal_") && name.ends_with("_witness"));
    let db = sqlx::MySqlPool::connect_with(options).await.unwrap();
    let server: String = sqlx::query_scalar("SELECT CAST(@@server_uuid AS CHAR)")
        .fetch_one(&db)
        .await
        .unwrap();
    let authority = UnifiedDatabaseAuthority::new(
        Id::from_bytes(*Uuid::parse_str(&server).unwrap().as_bytes()),
        name,
    )
    .unwrap();
    let present:i64=sqlx::query_scalar("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name='unified_auth_generation_witness'").fetch_one(&db).await.unwrap();
    if present == 0 {
        sqlx::raw_sql(include_str!(
            "../../../astral-db/fresh-schema/unified_authorization_witness.sql"
        ))
        .execute(&db)
        .await
        .unwrap();
    }
    let (pool, pin) = (&db, &authority);
    futures_util::future::join_all(evidence.iter().map(|(a, _)| async move {
        let mut row = WitnessRow {
            cluster: &a.cluster,
            message: &a.message,
            operation: a.operation.as_bytes(),
            digest: &a.digest,
        };
        row.commit(pool, pin).await.unwrap();
        row.commit(pool, pin).await.unwrap();
        row.digest = &[1; 32];
        assert!(matches!(
            row.commit(pool, pin).await,
            Err(ArchiveError::Conflict)
        ));
    }))
    .await;
    db.close().await;
}
async fn verify_cold_commit(
    url: &str,
    roster: &Roster,
    facts: &BTreeMap<&str, crate::archive::VerifiedFact>,
) {
    use astral_db::{
        generation_archive::{ArchiveError, ArchiveRow},
        UnifiedDatabaseAuthority,
    };
    let opts = url.parse::<sqlx::mysql::MySqlConnectOptions>().unwrap();
    assert!(opts
        .get_host()
        .parse::<std::net::IpAddr>()
        .unwrap()
        .is_loopback());
    let name = opts.get_database().unwrap().to_owned();
    assert!(name.starts_with("astral_rehearsal_"));
    let pool = sqlx::MySqlPool::connect_with(opts).await.unwrap();
    let server: String = sqlx::query_scalar("SELECT CAST(@@server_uuid AS CHAR)")
        .fetch_one(&pool)
        .await
        .unwrap();
    let db = UnifiedDatabaseAuthority::new(
        Id::from_bytes(*Uuid::parse_str(&server).unwrap().as_bytes()),
        name,
    )
    .unwrap();
    let present:i64=sqlx::query_scalar("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name='unified_auth_generation_archive'").fetch_one(&pool).await.unwrap();
    if present == 0 {
        sqlx::raw_sql(include_str!(
            "../../../astral-db/fresh-schema/unified_authorization.sql"
        ))
        .execute(&pool)
        .await
        .unwrap();
    }
    let (writer, authority) = (&pool, &db);
    let check = facts.values().map(|f| async move {
        let mut row = ArchiveRow {
            cluster: &f.cluster,
            message: &f.message,
            operation: f.operation.as_bytes(),
            proposal: &f.proposal,
            phase: f.phase,
            position: f.position,
            part: f.part,
            digest: &f.digest,
            frame: &f.wire,
            read_audit: f.read_audit.as_deref(),
        };
        row.commit(writer, authority, |wire| {
            crate::archive::VerifiedFact::verify(roster, &hex::encode(f.message), wire)
                .is_ok_and(|old| old.digest == f.digest)
        })
        .await
        .unwrap();
        row.digest = &[0; 32];
        assert!(matches!(
            row.commit(writer, authority, |_| false).await,
            Err(ArchiveError::Conflict)
        ));
    });
    futures_util::future::join_all(check).await;
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_generation_archive WHERE cluster_id=?",
    )
    .bind(roster.cluster.as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(n, facts.len() as i64);
    pool.close().await;
}

fn signal(root: &Path, name: &str) {
    fs::write(root.join(name), []).unwrap()
}
async fn pending(root: &Path, name: &str) {
    timeout(BUDGET, async {
        while !root.join(name).exists() {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("missing {name}"))
}
fn id(n: u8) -> Id {
    Id::from_bytes([n; 16])
}
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires a task-exclusive loopback RabbitMQ and MySQL database"]
async fn archive_replay() {
    let broker = env::var("ASTRAL_UNIFIED_TEST_AMQP_URL").unwrap();
    assert!(env::var("ASTRAL_GENERATION_ARCHIVE_TEST_DB").is_ok());
    assert!(env::var("ASTRAL_ARCHIVE_WITNESS_DB").is_ok());
    let uri: AMQPUri = broker.parse().unwrap();
    assert!(uri
        .authority
        .host
        .parse::<std::net::IpAddr>()
        .unwrap()
        .is_loopback());
    let root = tempfile::tempdir().unwrap();
    timeout(
        Duration::from_secs(110),
        member(root.path(), 0, &Uuid::new_v4().to_string(), &broker),
    )
    .await
    .unwrap();
}
async fn member(root: &Path, node: u64, run: &str, broker: &str) {
    let key = |n: u64| {
        SigningKey::from_bytes(&Sha256::digest(format!("ephemeral-test/{run}/{n}")).into())
    };
    if env::var_os("ASTRAL_GENERATION_TEST_TRACE").is_some() {
        let _ = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_env_filter("astral::generation_transport=debug")
            .try_init();
    }
    let single = node == 0;
    let node = node.max(1);
    let roster = Roster {
        cluster: Sha256::digest(run).into(),
        members: (1..=if single { 1 } else { 3 })
            .map(|id| (id, key(id).verifying_key().to_bytes()))
            .collect(),
    };
    let file = root.join(format!("node-{node}.redb"));
    let conn = Connection::connect(broker, ConnectionProperties::default())
        .await
        .unwrap();
    let priority = std::sync::Arc::new(
        Connection::connect(broker, ConnectionProperties::default())
            .await
            .unwrap(),
    );
    let cluster = Cluster::connect(
        roster.clone(),
        crate::Instance::fresh(node),
        key(node),
        &file,
        true,
        crate::Transport {
            decisions: &conn,
            restrictions: priority.clone(),
            contents: std::sync::Arc::new(
                Connection::connect(broker, ConnectionProperties::default())
                    .await
                    .unwrap(),
            ),
        },
    )
    .await
    .unwrap();
    if let Err(error) = cluster.acquire_recovery().await {
        let m = cluster.raft.metrics();
        let m = m.borrow();
        panic!(
            "recovery node={node} error={error:?} term={} leader={:?} applied={:?}",
            m.current_term, m.current_leader, m.last_applied
        );
    }
    let b = cluster.join([5; 32]).await.unwrap();
    assert!(b.admitted(cluster.instance()));
    let scope = Scope::GlobalRuleSet { rule_set: id(7) };
    let k = Object::scope(scope);
    let op = id(9);
    if node == 1 {
        let p = Proposal {
            id: op,
            digest: [2; 32],
            actor: id(8),
            origin: cluster.instance(),
            kind: Change::Governance,
            scopes: vec![scope],
            qualification: vec![],
            writes: BTreeMap::from([(k, (b.stamp(k), b.writer(k).unwrap()))]),
            reads: BTreeMap::new(),
            material: b"canonical-test-candidate".to_vec(),
            restriction: true,
            edit: None,
            expires_ms: 60_000,
        };
        cluster.register(p).await.unwrap();
    }
    let book = cluster
        .wait(BUDGET, |b| b.receipt(op).is_some())
        .await
        .unwrap();
    let proposal = book.receipt(op).unwrap().proposal;
    if node == 3 {
        pending(root, "drain").await;
    }
    cluster
        .acknowledge_drain(op, proposal, crate::empty_drain())
        .await
        .unwrap();
    if node == 2 {
        signal(root, "second");
    }
    if node == 1 {
        if !single {
            pending(root, "second").await;
        }
        let try_command = Command::Try {
            op,
            proposal,
            observation: [4; 32],
            lower_ms: 2,
        };
        if !single {
            assert_eq!(
                cluster.propose(try_command.clone()).await,
                Err(Error::Pending)
            );
            assert_eq!(
                cluster
                    .barrier()
                    .await
                    .unwrap()
                    .receipt(op)
                    .unwrap()
                    .blocked_position(),
                None
            );
            signal(root, "drain");
        }
        cluster
            .wait(BUDGET, |b| {
                b.receipt(op)
                    .is_some_and(|r| r.status == EntryStatus::Drained)
            })
            .await
            .unwrap();
        let pos = cluster.propose(try_command).await.unwrap();
        cluster
            .propose(Command::Finalize {
                op,
                position: pos,
                observation: [4; 32],
                upper_ms: 3,
            })
            .await
            .unwrap();
    }
    cluster
        .wait(BUDGET, |b| {
            b.receipt(op).is_some_and(|r| {
                r.decided.is_some() && (cluster.instance().node == 1 || r.installation.is_some())
            })
        })
        .await
        .unwrap();
    if node == 3 {
        pending(root, "install").await;
    }
    cluster
        .propose(Command::Applied {
            edit_outcome: None,
            op,
            proof: [7; 32],
            result: [8; 32],
        })
        .await
        .unwrap();
    if node == 2 {
        signal(root, "installed");
    }
    if node == 1 && !single {
        pending(root, "installed").await;
        assert_eq!(cluster.barrier().await.unwrap().root(), Some([5; 32]));
        signal(root, "install");
    }
    let installed = cluster
        .wait(BUDGET, |b| b.root() == Some([8; 32]))
        .await
        .unwrap();
    assert_eq!(installed.stamp(k).generation, 1);
    assert!(matches!(
        installed.receipt(op).unwrap().status,
        EntryStatus::Activated(_)
    ));
    assert!(installed.active().next().is_none());
    if node == 1 {
        timeout(
            if single {
                Duration::from_secs(90)
            } else {
                BUDGET
            },
            verify_archive(&cluster, broker, op),
        )
        .await
        .unwrap();
    }
    if single {
        cluster.shutdown().await.unwrap();
        return;
    }
    signal(root, &format!("activated-{node}"));
    for i in 1..=3 {
        pending(root, &format!("activated-{i}")).await;
    }
    if node == 3 {
        cluster.depart().await.unwrap();
        let first = cluster.instance();
        cluster.shutdown().await.unwrap();
        priority.close(200, "stop priority".into()).await.unwrap();
        conn.close(200, "end".into()).await.unwrap();
        drop(cluster);
        drop(conn);
        sleep(Duration::from_millis(400)).await;
        let conn = Connection::connect(broker, ConnectionProperties::default())
            .await
            .unwrap();
        let priority = std::sync::Arc::new(
            Connection::connect(broker, ConnectionProperties::default())
                .await
                .unwrap(),
        );
        let recovered = Cluster::connect(
            roster,
            crate::Instance::fresh(node),
            key(node),
            &file,
            false,
            crate::Transport {
                decisions: &conn,
                restrictions: priority.clone(),
                contents: std::sync::Arc::new(
                    Connection::connect(broker, ConnectionProperties::default())
                        .await
                        .unwrap(),
                ),
            },
        )
        .await
        .unwrap();
        assert_ne!(first, recovered.instance());
        recovered.acquire_recovery().await.unwrap();
        assert!(matches!(
            recovered.join([5; 32]).await,
            Err(Error::Conflict)
        ));
        let current = recovered.join([8; 32]).await.unwrap();
        assert!(!current.admitted(first));
        assert_eq!(current.activation(), installed.activation());
        assert_eq!(current.stamp(k), installed.stamp(k));
        assert_eq!(current.receipt(op), installed.receipt(op));
        signal(root, "restarted");
        recovered.shutdown().await.unwrap();
    } else {
        pending(root, "restarted").await;
        cluster.shutdown().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires a task-exclusive, loopback RabbitMQ"]
async fn independent_members() {
    let broker = env::var("ASTRAL_UNIFIED_TEST_AMQP_URL").unwrap();
    let uri: AMQPUri = broker.parse().unwrap();
    assert!(uri
        .authority
        .host
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback()));
    if let Ok(node) = env::var("ASTRAL_GENERATION_TEST_MEMBER") {
        let file = env::var("ASTRAL_GENERATION_TEST_ROOT").unwrap();
        let run = env::var("ASTRAL_GENERATION_TEST_ID").unwrap();
        return timeout(
            Duration::from_secs(145),
            member(Path::new(&file), node.parse().unwrap(), &run, &broker),
        )
        .await
        .unwrap();
    }
    let root = tempfile::tempdir().unwrap();
    let run = Uuid::new_v4().to_string();
    let mut children = Vec::new();
    for node in 1..=3 {
        children.push(
            Process::new(env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    "cluster::consensus::independent_members",
                    "--nocapture",
                ])
                .env("ASTRAL_GENERATION_TEST_ROOT", root.path())
                .env("ASTRAL_GENERATION_TEST_ID", &run)
                .env("ASTRAL_GENERATION_TEST_MEMBER", node.to_string())
                .kill_on_drop(true)
                .spawn()
                .unwrap(),
        );
    }
    try_join_all(children.into_iter().map(|mut c| async move {
        let result = c.wait().await.unwrap();
        result.success().then_some(()).ok_or(result)
    }))
    .await
    .unwrap();
}
