use super::*;
use crate::{Change, Command, Id, Object, Scope};
use policy_engine::unified_request_fence::{GenerationOwner, LocalRequestFence};
use std::{collections::BTreeMap, time::Instant};

fn id(n: u8) -> Id {
    Id::from_bytes([n; 16])
}
fn node(n: u8) -> Instance {
    Instance {
        node: n.into(),
        boot: id(n),
    }
}
fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}
fn fixture() -> (Roster, Book, Proposal, Delivery, GenerationOwner) {
    let roster = Roster {
        cluster: [17; 32],
        members: (1..=3)
            .map(|n| (n as u64, key(n).verifying_key().to_bytes()))
            .collect(),
    };
    let mut b = Book::new(roster.cluster, roster.members.keys().copied().collect()).unwrap();
    for n in 1..=3 {
        b.apply(b.position() + 1, node(n), Command::Recover)
            .unwrap();
        b.apply(
            b.position() + 1,
            node(n),
            Command::Join {
                root: [1; 32],
                at: 0,
            },
        )
        .unwrap()
    }
    let fence = Arc::new(LocalRequestFence::new_generation_bound(8, 8).unwrap());
    let checkpoint = fence.recovery_checkpoint().unwrap();
    let start = Instant::now();
    fence
        .install_recovery_window(&checkpoint, start, Duration::from_secs(4))
        .unwrap();
    fence
        .record_recovery_completed(
            &checkpoint,
            checkpoint.next_local_generation().unwrap(),
            &[15; 32],
        )
        .unwrap();
    let owner = fence
        .bind_generation(Arc::new(move || Some(start + Duration::from_secs(10))))
        .unwrap();
    let delivery = Delivery::default();
    delivery.bind(node(2), owner.clone()).unwrap();
    let target = Scope::GlobalRuleSet { rule_set: id(90) };
    let auth = Scope::GlobalRuleSet { rule_set: id(91) };
    let k = Object::scope(target);
    let r = Object::scope(auth);
    let p = Proposal {
        id: id(10),
        origin: node(1),
        actor: id(4),
        digest: [10; 32],
        kind: Change::Governance,
        scopes: vec![target],
        qualification: vec![(auth, 0)],
        writes: BTreeMap::from([(k, (b.stamp(k), b.writer(k).unwrap()))]),
        reads: BTreeMap::from([(r, b.stamp(r))]),
        material: vec![7; 425 * 1024],
        restriction: true,
        edit: None,
        expires_ms: (unix_ms().unwrap() + 60_000) as i64,
    };
    (roster, b, p, delivery, owner)
}
#[tokio::test]
async fn cut_without_payload_blocks_only_covered_delivery_and_cannot_advance_a_prefix() {
    let (roster, mut b, mut plan, delivery, owner) = fixture();
    let position = b.position();
    let old = owner.fence().observe(&plan.scopes).unwrap();
    let other = owner.fence().observe(&[plan.qualification[0].0]).unwrap();
    let seal = plan.seal();
    let encoded = Notice::new(&b, &mut plan, seal)
        .unwrap()
        .encode(&key(1))
        .unwrap();
    assert!(encoded.len() < 4096);
    assert_eq!(plan.material.len(), 425 * 1024);
    let msg = Notice::decode(&encoded, &roster, unix_ms().unwrap()).unwrap();
    for _ in 0..2 {
        msg.accept(node(2), &b, &delivery).unwrap()
    }
    assert!(owner.fence().recheck(&old).is_err());
    assert!(owner.fence().observe(&plan.scopes).is_err());
    owner.fence().recheck(&other).unwrap();
    assert_eq!(b.position(), position);
    assert!(b.receipt(plan.id).is_none());
    assert_eq!(owner.hold_count(), 1);
    drop((old, other));
    let op = plan.id;
    let scopes = plan.scopes.clone();
    let digest = plan.digest;
    let proposal = seal.proposal;
    let open = crate::book::signed_open(
        plan.clone(),
        b.cluster,
        &[(node(1), key(1)), (node(2), key(2))],
    );
    b.apply(b.position() + 1, node(1), open).unwrap();
    assert!(b.material(op).is_none());
    let address = b.custody(op).unwrap().key;
    b.load_once(address, async {
        crate::store::StoredBody::fixture(address, plan.material)
    })
    .await
    .unwrap();
    let drain = Command::Drained {
        effects: crate::empty_drain(),
        op,
        proposal,
    };
    for n in 1..=3 {
        b.apply(b.position() + 1, node(n), drain.clone()).unwrap()
    }
    let observation = [3; 32];
    b.apply(
        b.position() + 1,
        node(1),
        Command::Try {
            op,
            proposal,
            observation,
            lower_ms: msg.header.expires_ms - 59_999,
        },
    )
    .unwrap();
    b.apply(
        b.position() + 1,
        node(1),
        Command::Finalize {
            op,
            observation,
            position: b.position(),
            upper_ms: msg.header.expires_ms - 59_998,
        },
    )
    .unwrap();
    let proof = [42; 32];
    for n in 1..=3 {
        b.apply(
            b.position() + 1,
            node(n),
            Command::Applied {
                edit_outcome: None,
                op,
                proof,
                result: [1; 32],
            },
        )
        .unwrap()
    }
    owner.conclude(op, digest, true).unwrap();
    msg.accept(node(2), &b, &delivery).unwrap();
    assert_eq!(owner.hold_count(), 0);
    owner.fence().observe(&scopes).unwrap();
}
#[test]
fn unsigned_delayed_rebooted_stale_or_expanding_notices_do_not_freeze() {
    let (roster, b, mut plan, delivery, owner) = fixture();
    let seal = plan.seal();
    let mut msg = Notice::new(&b, &mut plan, seal).unwrap();
    let valid = msg.encode(&key(1)).unwrap();
    assert!(Notice::decode(&valid, &roster, msg.issued_ms + 60_000).is_err());
    let mut wrong = roster.clone();
    wrong.cluster = [88; 32];
    assert!(Notice::decode(&valid, &wrong, msg.issued_ms).is_err());
    assert!(Notice::decode(&msg.encode(&key(2)).unwrap(), &roster, msg.issued_ms).is_err());
    let mut bad = valid;
    *bad.last_mut().unwrap() ^= 1;
    assert!(Notice::decode(&bad, &roster, msg.issued_ms).is_err());
    assert!(msg
        .accept(
            Instance {
                node: 2,
                boot: id(98)
            },
            &b,
            &delivery
        )
        .is_err());
    msg.holders[2].boot = id(11);
    assert!(msg.accept(node(2), &b, &delivery).is_err());
    msg.holders[2] = node(3);
    msg.at += 1;
    assert!(msg.accept(node(2), &b, &delivery).is_err());
    msg.at -= 1;
    msg.header.reads.values_mut().next().unwrap().generation += 1;
    assert_eq!(msg.accept(node(2), &b, &delivery), Err(Error::Conflict));
    msg.header.restriction = false;
    assert!(Notice::decode(&msg.encode(&key(1)).unwrap(), &roster, msg.issued_ms).is_err());
    assert_eq!(owner.hold_count(), 0);
    owner.fence().observe(&plan.scopes).unwrap();
}
#[test]
fn committed_payload_must_match_the_signed_early_header() {
    let (_, b, mut plan, delivery, owner) = fixture();
    let seal = plan.seal();
    let msg = Notice::new(&b, &mut plan, seal).unwrap();
    msg.accept(node(2), &b, &delivery).unwrap();
    plan.actor = id(21);
    assert!(owner
        .hold_proposal(plan.id, plan.digest, &plan.scopes, plan.fingerprint())
        .is_err());
    assert!(owner.fence().observe(&plan.scopes).is_err());
    assert_eq!(owner.hold_count(), 1);
}
