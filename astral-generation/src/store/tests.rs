use super::*;
use crate::{signed::Record, Command, Id, Instance};
use ed25519_dalek::SigningKey;
use openraft::{CommittedLeaderId, Membership};
use std::collections::{BTreeMap, BTreeSet};

fn key() -> SigningKey {
    SigningKey::from_bytes(&[83; 32])
}
fn pins() -> Roster {
    Roster {
        cluster: [73; 32],
        members: BTreeMap::from([(1, key().verifying_key().to_bytes())]),
    }
}
fn entry(index: u64) -> Entry<Config> {
    let payload = match index {
        0 => EntryPayload::Membership(Membership::new(
            vec![BTreeSet::from([1])],
            BTreeMap::from([(1, BasicNode::new("1"))]),
        )),
        1 | 2 => EntryPayload::Normal(
            Record::sign(
                &pins(),
                Instance {
                    node: 1,
                    boot: Id::from_bytes([31; 16]),
                },
                &key(),
                if index == 1 {
                    Command::Recover
                } else {
                    Command::Join {
                        root: [77; 32],
                        at: 0,
                    }
                },
            )
            .unwrap(),
        ),
        _ => EntryPayload::Blank,
    };
    Entry {
        log_id: Log::new(CommittedLeaderId::new(1, 1), index),
        payload,
    }
}
#[tokio::test]
async fn truncate_never_erases_a_committed_position_or_invents_an_uncovered_purge() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rules.redb");
    let mut log = LogStore::open(&path, &pins(), 1, true).unwrap();
    assert!(log.append_rows(vec![entry(1)]).await.is_err());
    log.append_rows(vec![entry(0), entry(1), entry(2)])
        .await
        .unwrap();
    log.save_committed(Some(entry(1).log_id)).await.unwrap();
    assert!(log.purge(entry(1).log_id).await.is_err());
    assert!(log.truncate(entry(1).log_id).await.is_err());
    let mut conflict = entry(1);
    conflict.payload = EntryPayload::Blank;
    assert!(log.append_rows(vec![conflict]).await.is_err());
    log.truncate(entry(2).log_id).await.unwrap();
    drop(log);
    let mut recovered = LogStore::open(&path, &pins(), 1, false).unwrap();
    assert_eq!(
        recovered.get_log_state().await.unwrap().last_log_id,
        Some(entry(1).log_id)
    );
    assert_eq!(recovered.try_get_log_entries(0..3).await.unwrap().len(), 2);
}
#[tokio::test]
async fn verified_checkpoint_and_suffix_restore_but_an_equivocation_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("admission.redb");
    let roster = Arc::new(pins());
    let mut log = LogStore::open(&path, &roster, 1, true).unwrap();
    log.append_rows(vec![entry(0), entry(1), entry(2), entry(3)])
        .await
        .unwrap();
    let (mut machine, rx) = Machine::load(log.clone(), roster.clone()).await.unwrap();
    let results = machine
        .apply(vec![entry(0), entry(1), entry(2)])
        .await
        .unwrap();
    assert_eq!(results, vec![Ok(()), Ok(()), Ok(())]);
    let mut writer = machine.get_snapshot_builder().await;
    let snapshot = writer.build_snapshot().await.unwrap();
    drop(writer);
    let mut incompatible: Image = serde_json::from_slice(snapshot.snapshot.get_ref()).unwrap();
    let mut different = Book::new(roster.cluster, BTreeSet::from([1])).unwrap();
    different
        .apply(
            1,
            Instance {
                node: 1,
                boot: Id::from_bytes([31; 16]),
            },
            Command::Recover,
        )
        .unwrap();
    different
        .apply(
            2,
            Instance {
                node: 1,
                boot: Id::from_bytes([31; 16]),
            },
            Command::Join {
                root: [78; 32],
                at: 0,
            },
        )
        .unwrap();
    incompatible.book = Some(different);
    let changed = serde_json::to_vec(&incompatible).unwrap();
    let mut meta = snapshot.meta.clone();
    assert!(decode(&meta, &changed, &roster).is_err());
    meta.snapshot_id = hex::encode(Sha256::digest(&changed));
    assert!(machine
        .install_snapshot(&meta, Box::new(Cursor::new(changed)))
        .await
        .is_err());
    assert_eq!(rx.borrow().root(), Some([77; 32]));
    log.purge(entry(2).log_id).await.unwrap();
    log.save_committed(Some(entry(3).log_id)).await.unwrap();
    drop(machine);
    drop(log);
    let mut restored = LogStore::open(&path, &roster, 1, false).unwrap();
    let (mut recovered, view) = Machine::load(restored.clone(), roster.clone())
        .await
        .unwrap();
    assert_eq!(view.borrow().root(), Some([77; 32]));
    assert_eq!(view.borrow().position(), 2);
    let suffix = restored.try_get_log_entries(3..).await.unwrap();
    assert_eq!(recovered.apply(suffix).await.unwrap(), vec![Ok(())]);
    assert_eq!(view.borrow().position(), 3);
    assert_eq!(view.borrow().root(), Some([77; 32]));
    drop(recovered);
    let tx = restored.db.begin_write().unwrap();
    tx.open_table(LOG).unwrap().remove(3).unwrap();
    tx.commit().unwrap();
    drop(restored);
    assert!(LogStore::open(&path, &roster, 1, false).is_err());
}
#[tokio::test]
async fn missing_checkpoint_or_corrupt_signature_cannot_be_covered_by_a_high_index() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("damaged.redb");
    let log = LogStore::open(&path, &pins(), 1, true).unwrap();
    let mut damaged = entry(1);
    let EntryPayload::Normal(record) = &mut damaged.payload else {
        panic!()
    };
    record.command = Command::Depart;
    log.append_rows(vec![entry(0), damaged, entry(2)])
        .await
        .unwrap();
    drop(log);
    assert!(LogStore::open(&path, &pins(), 1, false).is_err());
}

fn live_owner() -> policy_engine::unified_request_fence::GenerationOwner {
    use policy_engine::unified_request_fence::LocalRequestFence;
    use std::time::{Duration, Instant};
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
    let end = Instant::now() + Duration::from_secs(10);
    fence.bind_generation(Arc::new(move || Some(end))).unwrap()
}

#[tokio::test]
async fn apply_and_snapshot_cut_delivery_even_without_a_single_watch_poll() {
    use crate::{Change, Object, Proposal, Scope};
    let dir = tempfile::tempdir().unwrap();
    let roster = Arc::new(pins());
    let store = LogStore::open(&dir.path().join("apply.redb"), &roster, 1, true).unwrap();
    let (mut machine, events) = Machine::load(store, roster.clone()).await.unwrap();
    let owner = live_owner();
    let local = Instance {
        node: 1,
        boot: Id::from_bytes([31; 16]),
    };
    machine.delivery.bind(local, owner.clone()).unwrap();
    machine
        .apply([entry(0), entry(1), entry(2)])
        .await
        .unwrap()
        .into_iter()
        .for_each(|r| r.unwrap());
    let scope = Scope::GlobalRuleSet {
        rule_set: Id::from_bytes([34; 16]),
    };
    let other = Scope::GlobalRuleSet {
        rule_set: Id::from_bytes([35; 16]),
    };
    let target = Object::scope(scope);
    let book = events.borrow().clone();
    let plan = Proposal {
        id: Id::from_bytes([38; 16]),
        digest: [13; 32],
        actor: Id::from_bytes([36; 16]),
        kind: Change::Governance,
        origin: local,
        scopes: vec![scope],
        qualification: vec![(other, 0)],
        writes: BTreeMap::from([(target, (book.stamp(target), book.writer(target).unwrap()))]),
        reads: BTreeMap::from([(Object::scope(other), book.stamp(Object::scope(other)))]),
        material: vec![12],
        restriction: true,
        edit: None,
        expires_ms: 1000,
    };
    let prior = owner.fence().observe(&[scope]).unwrap();
    let independent = owner.fence().observe(&[other]).unwrap();
    let mut open = entry(3);
    open.payload = EntryPayload::Normal(
        Record::sign(
            &roster,
            local,
            &key(),
            crate::book::signed_open(plan.clone(), roster.cluster, &[(local, key())]),
        )
        .unwrap(),
    );
    let mut duplicate = open.clone();
    duplicate.log_id = entry(4).log_id;
    machine
        .store
        .append_rows(vec![
            entry(0),
            entry(1),
            entry(2),
            open.clone(),
            duplicate.clone(),
        ])
        .await
        .unwrap();
    let signed = machine.store.manifest(3).await.unwrap().unwrap();
    signed.verify(&roster).unwrap();
    assert_eq!(
        machine.apply([open, duplicate]).await.unwrap(),
        vec![Ok(()), Ok(())]
    );
    assert!(owner.fence().recheck(&prior).is_err());
    assert!(owner.fence().observe(&[scope]).is_err());
    assert_eq!(owner.hold_count(), 1);
    assert!(owner.cut_time(plan.id, plan.digest).is_ok());
    owner.fence().recheck(&independent).unwrap();

    // A signed claim alone cannot justify compacting away the only WAL
    // prefix without this node's promised copy.
    let mut pending_snapshot = machine.get_snapshot_builder().await;
    assert!(pending_snapshot.build_snapshot().await.is_err());
    assert!(machine.get_current_snapshot().await.unwrap().is_none());
    machine
        .store
        .content
        .hold_body(plan.seal(), Arc::new(plan.material.clone()))
        .await
        .unwrap();
    let snap = machine
        .get_snapshot_builder()
        .await
        .build_snapshot()
        .await
        .unwrap();
    // Log compaction and queue handoff have separate watermarks. Preserve
    // the signed OPEN until the delivery prefix actually covers its index.
    machine.store.compact(entry(4).log_id, true).await.unwrap();
    assert_eq!(machine.store.manifest(3).await.unwrap(), Some(signed));
    machine.store.archive_advance(2).await.unwrap();
    assert!(machine.store.manifest(3).await.unwrap().is_some());
    machine.store.archive_advance(4).await.unwrap();
    assert!(machine.store.manifest(3).await.unwrap().is_none());
    assert!(machine.store.archive_advance(3).await.is_err());
    assert!(machine
        .store
        .content
        .next_archive()
        .await
        .unwrap()
        .is_some());
    let replica = LogStore::open(&dir.path().join("install.redb"), &roster, 1, true).unwrap();
    let (mut receiver, _unused) = Machine::load(replica, roster).await.unwrap();
    let remote = live_owner();
    receiver.delivery.bind(local, remote.clone()).unwrap();
    let old = remote.fence().observe(&[scope]).unwrap();
    assert!(receiver
        .install_snapshot(&snap.meta, snap.snapshot.clone())
        .await
        .is_err());
    assert!(receiver.get_current_snapshot().await.unwrap().is_none());
    assert!(remote.fence().recheck(&old).is_err());
    assert_eq!(remote.hold_count(), 1);
    receiver
        .store
        .content
        .hold_body(plan.seal(), Arc::new(plan.material.clone()))
        .await
        .unwrap();
    receiver
        .install_snapshot(&snap.meta, snap.snapshot)
        .await
        .unwrap();
    assert!(remote.fence().recheck(&old).is_err());
    assert_eq!(remote.hold_count(), 1);
    assert!(remote.cut_time(plan.id, plan.digest).is_ok());
}

#[test]
fn a14_partial_or_exchanged_content_volume_never_bootstraps() {
    let dir = tempfile::tempdir().unwrap();
    let one = dir.path().join("one.redb");
    let two = dir.path().join("two.redb");
    let first = LogStore::content_path(&one);
    let other = LogStore::content_path(&two);
    drop(LogStore::open(&one, &pins(), 1, true).unwrap());
    drop(LogStore::open(&two, &pins(), 1, true).unwrap());
    let backup = dir.path().join("backup");
    std::fs::rename(&first, &backup).unwrap();
    for create in [false, true] {
        assert!(LogStore::open(&one, &pins(), 1, create).is_err());
    }
    std::fs::rename(&other, &first).unwrap();
    assert!(LogStore::open(&one, &pins(), 1, false).is_err());
    std::fs::rename(&first, &other).unwrap();
    std::fs::rename(&backup, &first).unwrap();
    drop(LogStore::open(&one, &pins(), 1, false).unwrap());
    std::fs::rename(&one, &backup).unwrap();
    assert!(LogStore::open(&one, &pins(), 1, true).is_err());
}

#[tokio::test]
async fn a18_content_transaction_does_not_block_a_control_flush() {
    let dir = tempfile::tempdir().unwrap();
    let log = LogStore::open(&dir.path().join("writer"), &pins(), 1, true).unwrap();
    let held = log.content.0.begin_write().unwrap();
    let wrote = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        log.put("control_during_sync", &7u64),
    )
    .await;
    held.abort().unwrap();
    wrote.unwrap().unwrap();
    assert_eq!(
        log.get::<u64>("control_during_sync").await.unwrap(),
        Some(7)
    );
}

#[test]
fn a14_missing_or_foreign_marker_cannot_reopen_or_recreate_a_pair() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("voter.redb");
    let marker = path.with_extension("initialized");
    let content = LogStore::content_path(&path);
    drop(LogStore::open(&path, &pins(), 1, true).unwrap());
    let expected = std::fs::read(&marker).unwrap();
    std::fs::remove_file(&marker).unwrap();
    assert!(LogStore::open(&path, &pins(), 1, true).is_err());
    std::fs::write(&marker, uuid::Uuid::new_v4().as_bytes()).unwrap();
    assert!(LogStore::open(&path, &pins(), 1, false).is_err());
    std::fs::write(&marker, &expected).unwrap();
    drop(LogStore::open(&path, &pins(), 1, false).unwrap());
    std::fs::remove_file(&path).unwrap();
    std::fs::remove_file(content).unwrap();
    assert!(LogStore::open(&path, &pins(), 1, true).is_err());
    assert!(!path.exists());
    assert_eq!(std::fs::read(&marker).unwrap(), expected);
}

fn read_attempt(n: u8) -> astral_types::unified_authorization::SensitiveReadAuditIntent {
    use astral_types::unified_authorization::{
        CandidateIdentity, SensitiveReadAuditInput, SensitiveReadAuditIntent,
    };
    let id = |k| Id::from_bytes([k; 16]);
    SensitiveReadAuditIntent {
        input: SensitiveReadAuditInput {
            audit_id: id(n),
            actor: CandidateIdentity {
                user_id: id(1),
                identity_card_id: id(2),
                user_card_id: id(3),
                tenant_id: id(4),
            },
            session_id: id(5),
            target_id: id(6),
            resource: "user_card".to_owned(),
            action: "read".to_owned(),
            request_digest: [9; 32],
            output_digest: [10; 32],
        },
        created_at: 1710000000,
    }
}

#[tokio::test]
async fn read_attempt_survives_reopen_and_stale_ack_cannot_consume_another_attempt() {
    use crate::archive::{Fact, VerifiedFact};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.redb");
    let cluster = pins().cluster;
    let store = LogStore::open(&path, &pins(), 1, true).unwrap();
    for n in [20, 21] {
        store
            .content
            .append_attempt(Fact::read_audit(cluster, 14, read_attempt(n)).unwrap())
            .await
            .unwrap();
    }
    assert!(store.content.next_archive().await.unwrap().is_none());
    let stale = store.content.next_attempt().await.unwrap().unwrap();
    let signed = stale.fact(cluster).unwrap().sign(1, &key()).unwrap();
    assert!(stale.fact([8; 32]).is_err());
    drop(store);
    let store = LogStore::open(&path, &pins(), 1, false).unwrap();
    let head = store.content.next_attempt().await.unwrap().unwrap();
    let (id, wire) = head.fact(cluster).unwrap().sign(1, &key()).unwrap();
    assert_eq!(signed, (id.clone(), wire.clone()));
    let fact = VerifiedFact::verify(&pins(), &id, &wire).unwrap();
    assert_eq!(fact.phase, "READ_ATTEMPT");
    assert_eq!(fact.read_audit.as_deref(), Some(&read_attempt(20)));
    let mut different = read_attempt(20);
    different.input.actor.tenant_id = Id::from_bytes([8; 16]);
    let (_, other) = Fact::read_audit(cluster, 14, different)
        .unwrap()
        .sign(1, &key())
        .unwrap();
    assert!(VerifiedFact::verify(&pins(), &id, &other).is_err());
    store.content.confirm_attempt(head).await.unwrap();
    assert_eq!(
        store.content.confirm_attempt(stale).await,
        Err(Error::Conflict)
    );
    let next = store.content.next_attempt().await.unwrap().unwrap();
    assert_ne!(next.fact(cluster).unwrap().sign(1, &key()).unwrap().0, id);
    store.content.confirm_attempt(next).await.unwrap();
    drop(store);
    let store = LogStore::open(&path, &pins(), 1, false).unwrap();
    assert!(store.content.next_attempt().await.unwrap().is_none());
}

#[test]
fn read_audit_rejects_missing_control_prefix_and_non_read_effects() {
    use crate::archive::Fact;
    assert!(Fact::read_audit(pins().cluster, 0, read_attempt(20)).is_err());
    assert!(Fact::read_audit(pins().cluster, 1, read_attempt(0)).is_err());
    let mut a = read_attempt(20);
    a.input.action = "replace".to_owned();
    assert!(Fact::read_audit(pins().cluster, 1, a).is_err());
}
