//! Synthetic organizational reports on a real replicated dispatch receipt.
//! The reports are never installed as application mandates. Their logical
//! times are fixture ticks, not a clock used by admission or revocation.
use super::publish;
use astral_generation::{
    accountability::{Entry, Event, Loss, Snapshot},
    recovery::Settlement,
    Control, Error, Id,
};
use astral_types::unified_authorization::CandidateIdentity as Actor;
use serde_json::json;
use std::time::Duration;
use tokio::time::sleep;

struct Journal<'a> {
    control: &'a Control,
    record: &'a Settlement,
    snapshots: Vec<Snapshot>,
}
impl Journal<'_> {
    fn entry(&self, actor: Actor, event: Event) -> Entry {
        let s = self.snapshots.last();
        let cutoff = s.map_or(100, |s| s.last.decided + 2);
        Entry {
            actor,
            event,
            dispatch: self.record.key,
            previous: s.map_or([0; 32], |s| s.head),
            cutoff,
            decided: cutoff + 1,
        }
    }
    async fn add(&mut self, actor: Actor, e: Event) {
        let next = self
            .control
            .append_incident(self.entry(actor, e))
            .await
            .unwrap();
        assert_eq!(next.due, 105);
        self.snapshots.push(next)
    }
    async fn reject(&self, actor: Actor, e: Event) {
        let result = self.control.append_incident(self.entry(actor, e)).await;
        assert_eq!(result, Err(Error::Conflict));
        let b = self.control.cluster().barrier().await.unwrap();
        assert_eq!(b.incident(&self.record.key), self.snapshots.last());
    }
}
pub(super) async fn run(control: &Control, record: &Settlement, node: &str) {
    let actor = |n: u8| Actor {
        tenant_id: record.executor.tenant_id,
        user_id: Id::from_bytes([n; 16]),
        identity_card_id: Id::from_bytes([n + 10; 16]),
        user_card_id: Id::from_bytes([n + 20; 16]),
    };
    let primary = actor(1);
    let backups = [actor(2), actor(3)];
    let leader = node == "composite-b";
    let mut j = Journal {
        control,
        record,
        snapshots: vec![],
    };
    if leader {
        j.add(
            primary,
            Event::Designate {
                reviewer: primary,
                due: 105,
                backups: Box::new(backups),
                risk: actor(4),
                closer: actor(5),
            },
        )
        .await;
        let reason = if !std::path::Path::new("offline-reviewer").exists() {
            Loss::MandateWithdrawn
        } else {
            Loss::Offline
        };
        j.add(actor(2), Event::Unavailable(reason)).await;
        j.reject(primary, Event::Verify).await;
        j.reject(actor(3), Event::Accept).await;
        j.add(actor(3), Event::Escalate).await;
        let overdue = j.snapshots.last().unwrap();
        assert!(overdue.escalated && overdue.overdue && overdue.owner.is_none());
        j.reject(actor(4), Event::CloseReview).await;
        j.add(actor(2), Event::Offer).await;
        j.reject(primary, Event::Accept).await;
    }
    let book = control
        .cluster()
        .wait(Duration::from_secs(20), |b| {
            b.incident(&record.key).is_some_and(|s| s.offered)
        })
        .await
        .unwrap();
    let offered = book.incident(&record.key).unwrap();
    if !leader {
        j.snapshots.push(offered.clone());
    }
    let proposal = j.entry(if leader { actor(2) } else { actor(3) }, Event::Accept);
    publish(&format!("competing-{node}"), b"ready");
    while !["composite-b", "composite-c"]
        .iter()
        .all(|n| std::path::Path::new(&format!("competing-{n}")).exists())
    {
        sleep(Duration::from_millis(5)).await;
    }
    let accepted = match control.append_incident(proposal.clone()).await {
        Ok(s) => {
            assert_eq!(s.owner, Some(proposal.actor));
            true
        }
        Err(Error::Conflict) => false,
        e => panic!("ambiguous acceptance {e:?}"),
    };
    let current = control.cluster().barrier().await.unwrap();
    let won = current.incident(&record.key).unwrap().clone();
    assert_eq!(won.revision, 5);
    assert!(backups.contains(&won.owner.unwrap()));
    assert_eq!(won.last.previous, offered.head);
    publish(
        &format!("accepted-{node}"),
        &serde_json::to_vec(&json!({"accepted":accepted,"head":won.head})).unwrap(),
    );
    if leader {
        while !std::path::Path::new("accepted-composite-c").exists() {
            sleep(Duration::from_millis(5)).await;
        }
        j.snapshots.push(won.clone());
        let verifier = won.owner.unwrap();
        j.reject(primary, Event::Verify).await;
        j.reject(
            Actor {
                tenant_id: Id::from_bytes([99; 16]),
                ..verifier
            },
            Event::Verify,
        )
        .await;
        j.reject(
            Actor {
                user_card_id: actor(9).user_card_id,
                ..record.executor
            },
            Event::Verify,
        )
        .await;
        j.add(verifier, Event::Verify).await;
        use sha2::{Digest, Sha256};
        let residual = || Event::AcceptResidual {
            review_due: 160,
            rationale: Sha256::digest(
                b"Unsearched downstream copies; retain HOLD and require separate authorization",
            )
            .into(),
        };
        j.reject(actor(6), residual()).await;
        j.reject(
            Actor {
                user_card_id: actor(8).user_card_id,
                ..verifier
            },
            residual(),
        )
        .await;
        j.reject(actor(5), Event::CloseReview).await;
        j.add(actor(4), residual()).await;
        j.reject(
            Actor {
                user_card_id: actor(7).user_card_id,
                ..actor(4)
            },
            Event::CloseReview,
        )
        .await;
        j.add(actor(5), Event::CloseReview).await;
        let frozen = serde_json::to_vec(j.snapshots.last().unwrap()).unwrap();
        j.reject(
            verifier,
            Event::LateEvidence {
                occurred: 999,
                discovered: 123,
                digest: [1; 32],
            },
        )
        .await;
        j.add(
            verifier,
            Event::LateEvidence {
                occurred: 98,
                discovered: 123,
                digest: Sha256::new()
                    .chain_update(b"synthetic later independent reconciliation")
                    .chain_update(record.message)
                    .chain_update(record.position.to_be_bytes())
                    .finalize()
                    .into(),
            },
        )
        .await;
        assert!(j.snapshots.last().unwrap().closed_by.is_none());
        j.reject(actor(5), Event::CloseReview).await;
        j.add(verifier, Event::Verify).await;
        j.add(actor(4), residual()).await;
        j.add(actor(5), Event::CloseReview).await;
        assert_eq!(frozen, serde_json::to_vec(&j.snapshots[7]).unwrap());
        assert_eq!(j.snapshots[11].reviews, 2);
        publish("journal", &serde_json::to_vec(&j.snapshots).unwrap());
    } else {
        let b = control
            .cluster()
            .wait(Duration::from_secs(18), |b| {
                b.incident(&record.key).is_some_and(|s| s.revision == 12)
            })
            .await
            .unwrap();
        publish(
            "journal-final",
            &serde_json::to_vec(b.incident(&record.key).unwrap()).unwrap(),
        );
    }
}
