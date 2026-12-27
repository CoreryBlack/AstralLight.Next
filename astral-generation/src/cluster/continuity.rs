//! Real AMQP, independent WALs and clocks. Drive the actual local
//! supervisor across a skipped election interval and a long quorum loss.
use super::{Cluster, Roster};
use crate::{Control, Id, Scope};
use ed25519_dalek::SigningKey;
use futures_util::future::join_all;
use lapin::{uri::AMQPUri, Connection, ConnectionProperties};
use policy_engine::unified_request_fence::LocalRequestFence;
use sha2::{Digest, Sha256};
use std::{
    env,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::time::{sleep, timeout};
use uuid::Uuid;

struct Voter {
    c: Arc<Control>,
    transport: Connection,
    priority: Arc<Connection>,
}

fn key(run: &[u8; 32], node: u64) -> SigningKey {
    SigningKey::from_bytes(
        &Sha256::new()
            .chain_update(run)
            .chain_update(node.to_be_bytes())
            .finalize()
            .into(),
    )
}

async fn voter(dir: &Path, broker: &str, roster: &Roster, node: u64, genesis: bool) -> Voter {
    let transport = Connection::connect(broker, ConnectionProperties::default())
        .await
        .unwrap();
    let priority = Arc::new(
        Connection::connect(broker, ConnectionProperties::default())
            .await
            .unwrap(),
    );
    let cluster = Cluster::connect(
        roster.clone(),
        crate::Instance::fresh(node),
        key(&roster.cluster, node),
        &dir.join(format!("voter-{node}.redb")),
        genesis,
        crate::Transport {
            decisions: &transport,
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
    let fence = Arc::new(LocalRequestFence::new_generation_bound(32, 32).unwrap());
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence
        .install_recovery_window(&checkpoint, Instant::now(), Duration::from_secs(3))
        .unwrap();
    fence
        .record_recovery_completed(
            &checkpoint,
            checkpoint.next_local_generation().unwrap(),
            &[10; 32],
        )
        .unwrap();
    let c = Control::attach(cluster, &fence).unwrap();
    assert!(!c.is_ready());
    c.cluster().acquire_recovery().await.unwrap();
    c.join([5; 32]).await.unwrap();
    assert!(c.is_ready());
    Voter {
        c,
        transport,
        priority,
    }
}
impl Voter {
    async fn stop(self) {
        self.c.cluster().shutdown().await.unwrap();
        self.priority
            .close(200, "stop priority".into())
            .await
            .unwrap();
        self.transport
            .close(200, "stop voter".into())
            .await
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "isolated loopback RabbitMQ and qualified kernel time"]
async fn real_leader_loss_and_quorum_return_require_a_new_delivery_epoch() {
    timeout(Duration::from_secs(85), exercise()).await.unwrap();
}
async fn exercise() {
    let broker = env::var("ASTRAL_UNIFIED_TEST_AMQP_URL").unwrap();
    let uri: AMQPUri = broker.parse().unwrap();
    assert!(uri
        .authority
        .host
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback()));
    let tmp = tempfile::tempdir().unwrap();
    let cluster: [u8; 32] = Sha256::digest(Uuid::new_v4().as_bytes()).into();
    let roster = Roster {
        cluster,
        members: (1..=3)
            .map(|node| (node, key(&cluster, node).verifying_key().to_bytes()))
            .collect(),
    };
    let mut voters = join_all((1..=3).map(|n| voter(tmp.path(), &broker, &roster, n, true))).await;
    let leader = voters[0].c.cluster().leader().await.unwrap();
    let old = voters.remove(usize::try_from(leader - 1).unwrap());
    let dead = old.c.cluster().instance();
    let first = old.c.cluster().coordinator_term().unwrap();
    let scopes = [Scope::GlobalRuleSet {
        rule_set: Id::from_bytes([8; 16]),
    }];
    let frozen = [Scope::GlobalRuleSet {
        rule_set: Id::from_bytes([9; 16]),
    }];
    let requests = voters
        .iter()
        .map(|v| {
            v.c.owner()
                .hold(Id::from_bytes([11; 16]), [12; 32], &frozen)
                .unwrap();
            v.c.owner().fence().observe(&scopes).unwrap()
        })
        .collect::<Vec<_>>();
    assert!(matches!(old.c.depart().await, Err(crate::Error::Pending)));
    assert!(old.c.admitted().unwrap().holds(dead));
    old.c.owner().fence().isolate().unwrap();
    old.c.depart().await.unwrap();
    old.stop().await;
    // Do not poll the control supervisor during the transition: both
    // samples appear "connected", but the term must invalidate old output.
    for (v, old_request) in voters.iter().zip(&requests) {
        let c = &v.c;
        let raft = c.cluster();
        raft.raft
            .wait(Some(Duration::from_secs(15)))
            .metrics(
                |m| m.current_term > first && m.current_leader.is_some_and(|id| id != leader),
                "new leader",
            )
            .await
            .unwrap();
        assert!(!c.is_ready());
        c.ensure_continuity().await.unwrap();
        assert!(c.is_ready());
        let prefix = c.admitted().unwrap();
        assert!(prefix.retired(dead));
        assert_eq!(prefix.root(), Some([5; 32]));
        assert!(c.owner().fence().recheck(old_request).is_err());
        assert!(c.owner().fence().observe(&scopes).is_ok());
        assert!(c.owner().fence().observe(&frozen).is_err());
    }
    let second = voters[0].c.cluster().coordinator_term().unwrap();
    eprintln!(
        "CONTINUITY former={leader} first_term={first} next_term={second} invalidated=2 holds=2"
    );
    // Lose a second voter without a clean departure. No majority, no
    // automatic exclusion and no shutdown of the remaining healthy voter.
    let abrupt = voters.pop().unwrap();
    let missing = abrupt.c.cluster().instance();
    abrupt.stop().await;
    let survivor = voters.pop().unwrap();
    let c = survivor.c.clone();
    let request = c.owner().fence().observe(&scopes).unwrap();
    while c.is_ready() {
        sleep(Duration::from_millis(50)).await;
    }
    let continuity = c.ensure_continuity();
    tokio::pin!(continuity);
    assert!(timeout(Duration::from_secs(11), &mut continuity)
        .await
        .is_err());
    assert!(c.cluster().streaming());
    assert!(!c.owner().delivery_open());
    assert!(c.owner().fence().observe(&scopes).is_err());
    assert!(c.cluster().book().holds(missing));
    let (proof, restored) = tokio::join!(
        continuity,
        voter(tmp.path(), &broker, &roster, leader, false)
    );
    proof.unwrap();
    assert_ne!(restored.c.cluster().instance(), dead);
    assert!(c.admitted().unwrap().holds(missing));
    assert!(c.owner().fence().recheck(&request).is_err());
    assert!(c.owner().fence().observe(&scopes).is_ok());
    assert!(c.owner().fence().observe(&frozen).is_err());
    eprintln!(
        "CONTINUITY outage_ms>=11000 unretired_holder={} old_output=blocked fresh=ready",
        missing.node
    );
    restored.stop().await;
    survivor.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "isolated loopback RabbitMQ and qualified kernel time"]
async fn simultaneous_departure_reconciles_across_leader_loss() {
    let broker = env::var("ASTRAL_UNIFIED_TEST_AMQP_URL").unwrap();
    let uri: AMQPUri = broker.parse().unwrap();
    assert!(uri
        .authority
        .host
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback()));
    let tmp = tempfile::tempdir().unwrap();
    let cluster: [u8; 32] = Sha256::digest(Uuid::new_v4().as_bytes()).into();
    let roster = Roster {
        cluster,
        members: (1..=3)
            .map(|node| (node, key(&cluster, node).verifying_key().to_bytes()))
            .collect(),
    };
    timeout(Duration::from_secs(65), async {
        let mut voters =
            join_all((1..=3).map(|n| voter(tmp.path(), &broker, &roster, n, true))).await;
        let leader = voters[0].c.cluster().leader().await.unwrap();
        let old = voters.remove(usize::try_from(leader - 1).unwrap());
        let first = old.c.cluster().instance();
        old.c.owner().fence().isolate().unwrap();
        old.c.depart().await.unwrap();
        old.stop().await;
        // Start while both followers can still report the departed leader.
        // Each voter really closes its own transport as soon as it returns.
        let members = [
            first,
            voters[0].c.cluster().instance(),
            voters[1].c.cluster().instance(),
        ];
        let states = join_all(voters.into_iter().map(|v| async move {
            v.c.owner().fence().isolate().unwrap();
            v.c.depart().await.unwrap();
            let book = v.c.cluster().book();
            assert!(book.retired(v.c.cluster().instance()));
            v.stop().await;
            book
        }))
        .await;
        for book in states {
            assert_eq!(book.holder_count(), 0);
            assert!(members.iter().all(|i| book.retired(*i)));
        }
        eprintln!("CONTINUITY old_leader={leader} concurrent_exit=2 retired=3 verified_voters=2");
    })
    .await
    .unwrap();
}
