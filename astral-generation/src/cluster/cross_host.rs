//! Run once on each side of the SSH relay. Only the deployment test id
//! and the broker are shared. Each member owns a different private WAL.
//! The remote voter disappears without Depart and returns with a new boot.
use crate::{Change, Cluster, Command, EntryStatus, Error, Id, Object, Proposal, Roster, Scope};
use ed25519_dalek::SigningKey;
use lapin::{uri::AMQPUri, Connection, ConnectionProperties};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    env,
    time::{Duration, Instant},
};
use tokio::{
    process::Command as Process,
    time::{sleep, timeout},
};
use uuid::Uuid;

const WAIT: Duration = Duration::from_secs(50);

// Voters 1 and 2 share a host in a three-voter run. Withholding the
// second copy from voter 2 forces the custody proof to cross the relay.
// Withholding it from 3 instead forces the subsequent repair across it.
struct BodyCase {
    bytes: usize,
    missing: Option<u64>,
    raw: bool,
    slow_repair: bool,
}

impl BodyCase {
    fn configure(voters: u64) -> Self {
        let bytes = env::var_os("ASTRAL_FAULT_BODY_BYTES")
            .map_or(425 * 1024, |s| s.to_str().unwrap().parse().unwrap());
        assert!((2 * crate::book::PART + 1..=crate::book::MAX_CONTENT).contains(&bytes));
        let missing = match (voters, env::var_os("ASTRAL_FAULT_REPAIR_MEMBER")) {
            (2, None) => None,
            (3, None) => Some(3),
            (3, Some(n)) if n == "2" => Some(2),
            (3, Some(n)) if n == "3" => Some(3),
            _ => panic!("unexpected repair target"),
        };
        let raw = match env::var_os("ASTRAL_FAULT_BODY_FORMAT") {
            None => false,
            Some(value) if value == "raw" => true,
            _ => panic!("unknown body format"),
        };
        let slow_repair = env::var_os("ASTRAL_FAULT_SLOW_REPAIR").is_some_and(|v| v == "1");
        if slow_repair {
            assert!(raw && voters == 2 && (17..=25).contains(&bytes.div_ceil(crate::book::PART)));
        }
        Self {
            bytes,
            missing,
            raw,
            slow_repair,
        }
    }

    fn payload(&self) -> impl Iterator<Item = u8> + '_ {
        crate::data::uncompressed_fixture(self.bytes).map(|byte| if self.raw { byte } else { 9 })
    }
}

fn id(byte: u8) -> Id {
    Id::from_bytes([byte; 16])
}
fn plan(cluster: &Cluster, num: u8) -> Proposal {
    let scope = Scope::GlobalRuleSet { rule_set: id(num) };
    let k = Object::scope(scope);
    let b = cluster.book();
    Proposal {
        id: id(num),
        actor: id(19),
        origin: cluster.instance(),
        kind: Change::Governance,
        digest: [num; 32],
        scopes: vec![scope],
        qualification: vec![(scope, 1)],
        writes: BTreeMap::from([(k, (b.stamp(k), b.writer(k).unwrap()))]),
        reads: BTreeMap::new(),
        material: vec![num],
        restriction: true,
        edit: None,
        expires_ms: 60_000,
    }
}
async fn vote(cluster: &Cluster, case: &BodyCase) {
    let op = id(40);
    let started = Instant::now();
    if cluster.instance().node == 1 {
        let mut p = plan(cluster, 40);
        p.material = case.payload().collect();
        let seal = p.seal();
        let began = Instant::now();
        if case.slow_repair {
            cluster.data.hold_repair_past_first_io_timeout(op);
        }
        cluster.register(p).await.unwrap();
        if case.slow_repair {
            assert!(began.elapsed() > Duration::from_secs(12));
        }
        let current = cluster.book();
        let stamp = current.receipt(op).unwrap();
        assert_eq!(stamp.proposal, seal.proposal);
        let copies = current.custody(op).unwrap();
        assert_eq!(copies.copies.len(), 2);
        let record = Command::Open {
            header: Box::new(current.plan(op).unwrap().clone()),
            custody: copies.clone(),
        };
        let log_bytes = serde_json::to_vec(&record).unwrap().len();
        assert!(log_bytes < 4096);
        eprintln!(
            "FANOUT bytes={} control_bytes={} copies={} elapsed_ns={}",
            seal.size,
            log_bytes,
            copies.copies.len(),
            began.elapsed().as_nanos()
        );
    }
    let staged = cluster
        .wait(WAIT, |b| b.receipt(op).is_some())
        .await
        .unwrap();
    let proposal = staged.receipt(op).unwrap().proposal;
    let custody = staged.custody(op).unwrap();
    let member = cluster.instance().node;
    let omitted = case.missing == Some(member);
    let second = if case.missing == Some(2) { 3 } else { 2 };
    assert_eq!(
        custody
            .copies
            .iter()
            .map(|c| c.holder.node)
            .collect::<Vec<_>>(),
        [1, second],
        "the missing replica must not sign a storage receipt"
    );
    if member == 1 {
        eprintln!(
            "CUSTODY members=1,{second} bytes={} raw={}",
            case.bytes, case.raw
        );
    }
    if omitted {
        assert!(cluster
            .store
            .content
            .load_body(custody.key)
            .await
            .unwrap()
            .is_none());
    }
    let fetch = Instant::now();
    cluster.ensure_content(&staged, op).await.unwrap();
    let fetch_ns = fetch.elapsed().as_nanos();
    let draft = staged.plan(op).unwrap();
    let content = staged.material(op).unwrap();
    assert_eq!(content.len(), case.bytes);
    assert!(content.iter().copied().eq(case.payload()));
    cluster.data.verify_selective_repair(op, content.len());
    if omitted {
        // A gap in the first push earns neither custody nor a drain.
        // Re-read a complete local replica before confirming delivery.
        let restored = cluster
            .store
            .content
            .load_body(custody.key)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(restored.bytes(), content);
        assert!(!staged.drained_by(op, cluster.instance()));
        eprintln!(
            "REPAIRED member={member} verified_bytes={} elapsed_ns={fetch_ns}",
            content.len()
        );
    }
    assert_eq!(
        draft.commitment(content.len(), Sha256::digest(content).into()),
        proposal
    );
    cluster
        .acknowledge_drain(op, proposal, crate::empty_drain())
        .await
        .unwrap();
    if cluster.instance().node == 1 {
        cluster
            .wait(WAIT, |b| {
                b.receipt(op)
                    .is_some_and(|r| r.blocked_position().is_some())
            })
            .await
            .unwrap();
        let position = cluster
            .propose(Command::Try {
                op,
                proposal,
                observation: [41; 32],
                lower_ms: 10,
            })
            .await
            .unwrap();
        cluster
            .propose(Command::Finalize {
                op,
                position,
                observation: [41; 32],
                upper_ms: 12,
            })
            .await
            .unwrap();
    }
    cluster
        .wait(WAIT, |b| {
            b.receipt(op).is_some_and(|r| {
                r.decided.is_some() && (cluster.instance().node == 1 || r.installation.is_some())
            })
        })
        .await
        .unwrap();
    cluster
        .propose(Command::Applied {
            edit_outcome: None,
            op,
            proof: [45; 32],
            result: [46; 32],
        })
        .await
        .unwrap();
    let b = cluster
        .wait(WAIT, |b| b.root() == Some([46; 32]))
        .await
        .unwrap();
    assert_eq!(
        b.receipt(op).unwrap().status,
        EntryStatus::Activated(b.activation())
    );
    let (&object, &(_, writer)) = draft.writes.first_key_value().unwrap();
    let base = b.stamp(object);
    let destination = if writer.instance.node == 1 { 2 } else { 1 };
    let to = b.holders().find(|i| i.node == destination).unwrap();
    if cluster.instance() == writer.instance {
        let sealed = cluster.seal_writer(object, base, writer).await.unwrap();
        assert!(sealed.sealed);
        assert_eq!(
            cluster.transfer_writer(object, base, writer, to).await,
            Err(Error::Conflict)
        );
        let proof = cluster
            .transfer_writer(object, base, sealed, to)
            .await
            .unwrap();
        assert_eq!(proof.previous, sealed);
        assert!(proof.assigned.epoch > sealed.epoch);
    } else {
        assert_eq!(
            cluster.seal_writer(object, base, writer).await,
            Err(Error::Conflict)
        );
    }
    let handed = cluster
        .wait(WAIT, |s| s.assignment(object).is_some())
        .await
        .unwrap();
    let proof = handed.assignment(object).unwrap();
    assert_eq!(proof.assigned.instance, to);
    assert_eq!(handed.writer(object).unwrap(), proof.assigned);
    assert_eq!(handed.stamp(object), base);
    let mut delayed = plan(cluster, 40);
    delayed.writes.insert(object, (base, writer));
    assert_eq!(handed.validate_base(&delayed), Err(Error::Conflict));
    eprintln!(
        "node={} writer={} assigned={} epoch={} previous={}",
        cluster.instance().node,
        writer.instance.node,
        to.node,
        proof.assigned.epoch,
        writer.epoch
    );
    eprintln!(
        "node={} active={} fragment_bytes={} elapsed_ns={}",
        cluster.instance().node,
        b.activation(),
        content.len(),
        started.elapsed().as_nanos()
    );
}

async fn member(voters: u64, node: u64, run: Uuid) {
    let case = BodyCase::configure(voters);
    let url = env::var("ASTRAL_UNIFIED_TEST_AMQP_URL").unwrap();
    let endpoint: AMQPUri = url.parse().unwrap();
    assert!(endpoint
        .authority
        .host
        .parse::<std::net::IpAddr>()
        .unwrap()
        .is_loopback());
    // An SSH test relay can otherwise put all three independent AMQP
    // connections on one TCP stream. Only substitute a loopback port. The
    // host, virtual host and test identity come from the verified fixture.
    let mut body_endpoint = endpoint.clone();
    if let Ok(ports) = env::var("ASTRAL_FAULT_BODY_PORTS") {
        let ports = ports
            .split(',')
            .map(|p| p.parse::<u16>().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(ports.len(), voters as usize);
        assert!(ports.iter().all(|p| *p > 1024));
        body_endpoint.authority.port = ports[(node - 1) as usize];
    }
    let key =
        |n| SigningKey::from_bytes(&Sha256::digest(format!("test-{run}-{voters}-{n}")).into());
    let roster = Roster {
        cluster: Sha256::digest(format!("{run}/{voters}/domain")).into(),
        members: (1..=voters)
            .map(|i| (i, key(i).verifying_key().to_bytes()))
            .collect(),
    };
    let dir = tempfile::tempdir().unwrap();
    let wal = dir.path().join("test.redb");
    let conn = Connection::connect(&url, ConnectionProperties::default())
        .await
        .unwrap();
    let priority = std::sync::Arc::new(
        Connection::connect(&url, ConnectionProperties::default())
            .await
            .unwrap(),
    );
    let cluster = Cluster::connect(
        roster.clone(),
        crate::Instance::fresh(node),
        key(node),
        &wal,
        true,
        crate::Transport {
            decisions: &conn,
            restrictions: priority.clone(),
            contents: std::sync::Arc::new(
                Connection::connect_uri(body_endpoint.clone(), ConnectionProperties::default())
                    .await
                    .unwrap(),
            ),
        },
    )
    .await
    .unwrap();
    if case.missing == Some(node) {
        cluster.data.omit_offer_fragment(id(40));
    }
    if voters == 2 && node == 2 {
        cluster.data.lose_part_and_receipt(id(40));
    }
    let start = Instant::now();
    cluster.acquire_recovery().await.unwrap();
    let recovery_ns = start.elapsed().as_nanos();
    let serving = cluster.join([5; 32]).await.unwrap();
    eprintln!(
        "JOIN member={node} recovery_ns={recovery_ns} joined_ns={} position={}",
        start.elapsed().as_nanos(),
        serving.position()
    );
    vote(&cluster, &case).await;
    // Only the disappearing holder initiates this restriction. Withdrawing
    // it from the majority never authorizes anybody to drain on its behalf.
    let op = id(60);
    if node == voters {
        cluster.register(plan(&cluster, 60)).await.unwrap();
        let old = cluster.instance();
        let activation = cluster.book().activation();
        priority.close(200, "stop priority".into()).await.unwrap();
        conn.close(200, "disconnect fault domain".into())
            .await
            .unwrap();
        cluster.shutdown().await.unwrap();
        drop(cluster);
        drop(conn);
        // No service departure. Do not influence the quorum checks.
        sleep(Duration::from_secs(12)).await;
        let conn = Connection::connect(&url, ConnectionProperties::default())
            .await
            .unwrap();
        let priority = std::sync::Arc::new(
            Connection::connect(&url, ConnectionProperties::default())
                .await
                .unwrap(),
        );
        let replica = Cluster::connect(
            roster,
            crate::Instance::fresh(node),
            key(node),
            &wal,
            false,
            crate::Transport {
                decisions: &conn,
                restrictions: priority.clone(),
                contents: std::sync::Arc::new(
                    Connection::connect_uri(body_endpoint.clone(), ConnectionProperties::default())
                        .await
                        .unwrap(),
                ),
            },
        )
        .await
        .unwrap();
        assert_ne!(old, replica.instance());
        let proof = timeout(WAIT, async {
            loop {
                if let Ok(view) = replica.barrier().await {
                    break view;
                }
                sleep(Duration::from_millis(150)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(proof.activation(), activation);
        assert_eq!(proof.receipt(op).unwrap().blocked_position(), None);
        assert!(proof.admitted(old));
        assert!(!proof.admitted(replica.instance()));
        assert_eq!(
            replica.acquire_recovery().await.unwrap_err(),
            Error::Isolated
        );
        assert_eq!(
            replica
                .propose(Command::Drained {
                    effects: crate::empty_drain(),
                    op,
                    proposal: proof.receipt(op).unwrap().proposal
                })
                .await
                .unwrap_err(),
            Error::Isolated
        );
        eprintln!("voters={voters} new_boot_isolated=true old_holder_retained=true");
        replica.shutdown().await.unwrap();
        return;
    }
    let state = cluster
        .wait(WAIT, |b| b.receipt(op).is_some())
        .await
        .unwrap();
    let proposal = state.receipt(op).unwrap().proposal;
    // Past both the election and leader-lease horizons. Check loss of
    // quorum on a two-voter cluster with a bounded read, never a write retry.
    sleep(Duration::from_secs(4)).await;
    if voters == 2 {
        let isolated = timeout(Duration::from_secs(4), cluster.barrier()).await;
        assert!(!matches!(isolated, Ok(Ok(_))));
        assert!(cluster
            .book()
            .receipt(op)
            .unwrap()
            .blocked_position()
            .is_none());
        eprintln!("voters=2 quorum_lost=true blocked=false");
    } else {
        let state = timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(b) = cluster.barrier().await {
                    break b;
                }
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(state.holder_count(), 3);
        cluster
            .acknowledge_drain(op, proposal, crate::empty_drain())
            .await
            .unwrap();
        if node == 2 {
            cluster.register(plan(&cluster, 61)).await.unwrap();
        }
        let majority = cluster
            .wait(Duration::from_secs(5), |b| b.receipt(id(61)).is_some())
            .await
            .unwrap();
        assert!(majority.drained_by(op, cluster.instance()));
        assert_eq!(majority.receipt(op).unwrap().blocked_position(), None);
        assert_eq!(majority.receipt(op).unwrap().decided, None);
        eprintln!("voters=3 member={node} majority_advanced=true blocked=false");
    }
    // Remain a voting peer while the old domain attempts readmission.
    sleep(Duration::from_secs(15)).await;
    let final_state = cluster.book();
    assert_eq!(final_state.root(), Some([46; 32]));
    assert!(final_state
        .receipt(op)
        .unwrap()
        .blocked_position()
        .is_none());
    cluster.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires isolated loopback AMQP on both hosts and the same test run ID"]
async fn split_domains() {
    if env::var_os("ASTRAL_GENERATION_PROBE").is_some() {
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_env_filter("astral::generation_transport=debug,astral::generation_phase=debug")
            .with_writer(std::io::stderr)
            .try_init()
            .unwrap();
    }
    let voters = env::var("ASTRAL_FAULT_VOTERS")
        .unwrap()
        .parse::<u64>()
        .unwrap();
    assert!((2..=3).contains(&voters));
    let run = env::var("ASTRAL_GENERATION_TEST_ID")
        .unwrap()
        .parse::<Uuid>()
        .unwrap();
    let node = env::var("ASTRAL_FAULT_NODE")
        .unwrap()
        .parse::<u64>()
        .unwrap();
    assert!((1..=voters).contains(&node));
    let child = if node == 1 && voters == 3 {
        Some(
            Process::new(env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    "cluster::cross_host::split_domains",
                    "--nocapture",
                ])
                .env("ASTRAL_FAULT_NODE", "2")
                .kill_on_drop(true)
                .spawn()
                .unwrap(),
        )
    } else {
        None
    };
    timeout(Duration::from_secs(135), member(voters, node, run))
        .await
        .unwrap();
    if let Some(mut other) = child {
        assert!(other.wait().await.unwrap().success())
    }
}
