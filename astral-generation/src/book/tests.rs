use super::*;

fn id(v: u8) -> Id {
    Id::from_bytes([v; 16])
}
fn node(n: u64) -> Instance {
    Instance {
        node: n,
        boot: id(n as u8),
    }
}
fn put(b: &mut Book, n: u64, c: Command) -> Result<(), Error> {
    b.apply(b.position() + 1, node(n), c)
}
fn join(b: &mut Book, n: u64) {
    put(b, n, Command::Recover).unwrap();
    put(
        b,
        n,
        Command::Join {
            root: [7; 32],
            at: 0,
        },
    )
    .unwrap();
}
fn book() -> Book {
    let mut b = Book::new([1; 32], BTreeSet::from([1, 2, 3])).unwrap();
    for n in 1..=3 {
        join(&mut b, n)
    }
    b
}
fn plan(b: &Book, op: u8, set: u8) -> Proposal {
    let scope = Scope::GlobalRuleSet { rule_set: id(set) };
    let key = Object::scope(scope);
    Proposal {
        id: id(op),
        origin: node(1),
        actor: id(7),
        digest: [op; 32],
        kind: Change::Governance,
        scopes: vec![scope],
        qualification: vec![],
        writes: BTreeMap::from([(key, (b.stamp(key), b.writer(key).unwrap()))]),
        reads: BTreeMap::new(),
        material: vec![op],
        restriction: false,
        edit: None,
        expires_ms: 60_000,
    }
}
fn opening(p: Proposal) -> Command {
    signed_open(
        p,
        [1; 32],
        &[
            (node(1), ed25519_dalek::SigningKey::from_bytes(&[1; 32])),
            (node(2), ed25519_dalek::SigningKey::from_bytes(&[2; 32])),
        ],
    )
}
fn prepare(b: &mut Book, p: &Proposal) {
    put(b, 1, opening(p.clone())).unwrap();
    for i in 1..=3 {
        drain(b, p, i).unwrap();
    }
}
fn drain(b: &mut Book, p: &Proposal, i: u64) -> Result<(), Error> {
    put(
        b,
        i,
        Command::Drained {
            effects: crate::empty_drain(),
            op: p.id,
            proposal: p.fingerprint(),
        },
    )
}
fn attempt(p: &Proposal) -> Command {
    Command::Try {
        op: p.id,
        proposal: p.fingerprint(),
        observation: [9; 32],
        lower_ms: 100,
    }
}
fn finish(p: &Proposal, position: u64) -> Command {
    Command::Finalize {
        op: p.id,
        position,
        observation: [9; 32],
        upper_ms: 102,
    }
}
fn decide(b: &mut Book, p: &Proposal) {
    put(b, 1, attempt(p)).unwrap();
    put(b, 1, finish(p, b.position())).unwrap();
}
#[test]
fn all_initial_holders_and_each_exact_boot_are_required() {
    let mut b = Book::new([7; 32], BTreeSet::from([1, 2, 3])).unwrap();
    assert_eq!(
        put(
            &mut b,
            1,
            Command::Join {
                root: [7; 32],
                at: 0
            }
        ),
        Err(Error::Pending)
    );
    assert!(!b.holds(node(1)));
    join(&mut b, 1);
    join(&mut b, 2);
    assert!(!b.admitted(node(1)));
    join(&mut b, 3);
    let p = plan(&b, 4, 5);
    put(&mut b, 1, opening(p.clone())).unwrap();
    drain(&mut b, &p, 1).unwrap();
    drain(&mut b, &p, 2).unwrap();
    assert_eq!(put(&mut b, 1, attempt(&p)), Err(Error::Pending));
    assert_eq!(put(&mut b, 3, Command::Depart), Err(Error::Pending));
    assert_eq!(
        b.apply(
            100,
            Instance {
                node: 3,
                boot: id(56)
            },
            Command::Drained {
                effects: crate::empty_drain(),
                op: p.id,
                proposal: p.fingerprint()
            }
        ),
        Err(Error::Isolated)
    );
    assert!(b.receipt(p.id).unwrap().barrier_position().is_none());
    drain(&mut b, &p, 3).unwrap();
    let receipt = b.receipt(p.id).unwrap();
    assert_eq!(receipt.status, EntryStatus::Drained);
    assert_eq!(receipt.barrier_position(), Some(b.position()));
    assert_eq!(
        receipt.blocked_position(),
        None,
        "pure publication has no T2"
    );
}
#[test]
fn writer_seal_excludes_old_proposals_across_transfer() {
    let mut b = book();
    let p = plan(&b, 4, 5);
    let (&key, &(base, writer)) = p.writes.first_key_value().unwrap();
    let stale = Stamp {
        generation: base.generation + 1,
        ..base
    };
    assert_eq!(
        put(
            &mut b,
            writer.instance.node,
            Command::Seal {
                key,
                base: stale,
                writer
            }
        ),
        Err(Error::Conflict)
    );
    assert!(!b.writer(key).unwrap().sealed);
    put(
        &mut b,
        writer.instance.node,
        Command::Seal { key, base, writer },
    )
    .unwrap();
    let next = if writer.instance == node(1) {
        node(2)
    } else {
        node(1)
    };
    let sealed = b.writer(key).unwrap();
    for (predecessor, to) in [
        (stale, next),
        (base, writer.instance),
        (base, Instance::fresh(next.node)),
    ] {
        assert_eq!(
            put(
                &mut b,
                writer.instance.node,
                Command::Transfer {
                    key,
                    base: predecessor,
                    writer: sealed,
                    to
                }
            ),
            Err(Error::Conflict)
        );
        assert!(b.writer(key).unwrap().sealed);
    }
    put(
        &mut b,
        writer.instance.node,
        Command::Transfer {
            key,
            base,
            writer: Writer {
                sealed: true,
                ..writer
            },
            to: next,
        },
    )
    .unwrap();
    assert_eq!(put(&mut b, 1, opening(p)), Err(Error::Conflict));
    assert_eq!(b.writer(key).unwrap().instance, next);
    let restored: Book = serde_json::from_slice(&serde_json::to_vec(&b).unwrap()).unwrap();
    assert_eq!(
        restored.assignment(key),
        Some(Assignment {
            base,
            previous: sealed,
            assigned: b.writer(key).unwrap()
        })
    );
}
#[test]
fn two_candidates_conflict_and_supersession_cannot_lift_a_restriction() {
    let mut b = book();
    let mut p = plan(&b, 4, 5);
    p.restriction = true;
    prepare(&mut b, &p);
    let mut next = plan(&b, 6, 5);
    next.restriction = true;
    next.edit = Some(Edit {
        supersedes: Some(p.id),
        ..edit(&next, 1)
    });
    assert_eq!(put(&mut b, 1, opening(next.clone())), Err(Error::Conflict));
    next.edit = None;
    prepare(&mut b, &next);
    assert_eq!(put(&mut b, 1, attempt(&p)), Err(Error::Conflict));
    assert_eq!(
        put(
            &mut b,
            1,
            Command::Abort {
                op: p.id,
                proposal: p.fingerprint()
            }
        ),
        Err(Error::Conflict)
    );
    assert!(b.receipt(p.id).unwrap().blocked_position().is_some());
}
#[test]
fn late_confirmation_and_failure_to_prove_the_time_window_are_closed() {
    let mut b = book();
    let p = plan(&b, 7, 5);
    prepare(&mut b, &p);
    put(&mut b, 1, attempt(&p)).unwrap();
    let pos = b.position();
    assert_eq!(
        put(
            &mut b,
            1,
            Command::Finalize {
                op: p.id,
                position: pos,
                observation: [9; 32],
                upper_ms: 60_000
            }
        ),
        Err(Error::Conflict)
    );
    put(
        &mut b,
        1,
        Command::Abort {
            op: p.id,
            proposal: p.fingerprint(),
        },
    )
    .unwrap();
    assert!(put(&mut b, 1, finish(&p, pos)).is_err());
    assert!(b.active().next().is_none());
}
#[test]
fn overlapping_predicate_and_disjoint_sets_are_ordered_independently() {
    let mut b = book();
    let x = plan(&b, 9, 1);
    let y = plan(&b, 10, 2);
    let mut z = plan(&b, 11, 3);
    let key = *x.writes.keys().next().unwrap();
    z.reads.insert(key, b.stamp(key));
    for p in [&x, &y, &z] {
        prepare(&mut b, p)
    }
    decide(&mut b, &x);
    decide(&mut b, &y);
    assert_eq!(put(&mut b, 1, attempt(&z)), Err(Error::Conflict));
    assert_eq!(
        put(
            &mut b,
            1,
            Command::Abort {
                op: x.id,
                proposal: x.fingerprint()
            }
        ),
        Err(Error::Conflict)
    );
}
#[test]
fn applied_requires_identical_persisted_result_and_no_duplicate_effect() {
    let mut b = book();
    let p = plan(&b, 9, 2);
    prepare(&mut b, &p);
    decide(&mut b, &p);
    let apply = |v| Command::Applied {
        edit_outcome: None,
        op: p.id,
        proof: [17; 32],
        result: [v; 32],
    };
    assert!(put(&mut b, 2, apply(10)).is_err());
    for n in [1, 2, 2] {
        put(&mut b, n, apply(10)).unwrap();
    }
    let mut divergent = b.clone();
    assert_eq!(put(&mut divergent, 3, apply(20)), Err(Error::Conflict));
    assert_eq!(put(&mut divergent, 3, apply(10)), Err(Error::Isolated));
    assert_eq!(divergent.activation(), 0);
    assert_eq!(b.activation(), 0);
    put(&mut b, 3, apply(10)).unwrap();
    let activated = b.activation();
    assert_eq!(
        b.receipt(p.id).unwrap().status,
        EntryStatus::Activated(activated)
    );
    assert!(put(&mut b, 3, apply(10)).is_err());
    put(&mut b, 1, opening(p.clone())).unwrap();
    assert_eq!(b.activation(), activated);
    let mut other = p;
    other.material.push(7);
    assert_eq!(put(&mut b, 1, opening(other)), Err(Error::Conflict));
}

#[tokio::test]
async fn only_a_small_quorum_record_enters_the_log_and_checkpoints_do_not_embed_content() {
    let mut b = book();
    let mut p = plan(&b, 12, 8);
    p.material = vec![11; PART * 2 + 1];
    p.restriction = true;
    let encoded = serde_json::to_vec(&p).unwrap();
    let header: Proposal = serde_json::from_slice(&encoded).unwrap();
    assert!(header.material.is_empty());
    assert!(encoded.len() < 4096);
    let command = opening(p.clone());
    assert!(serde_json::to_vec(&command).unwrap().len() < 4096);
    put(&mut b, 1, command).unwrap();
    assert_eq!(b.active().next().unwrap().0.scopes, p.scopes);
    assert!(b.plan(p.id).unwrap().material.is_empty());
    assert!(b.material(p.id).is_none());
    let key = b.custody(p.id).unwrap().key;
    assert_eq!(key.proposal, p.fingerprint());
    let before = serde_json::to_vec(&b).unwrap();
    let mut invalid = p.material.clone();
    invalid[PART + 1] ^= 1;
    assert_eq!(
        crate::store::StoredBody::fixture(key, invalid),
        Err(Error::Conflict)
    );
    let mut wrong = key;
    wrong.proposal[0] ^= 1;
    assert_eq!(
        b.load_once(key, async {
            crate::store::StoredBody::fixture(wrong, p.material.clone())
        })
        .await,
        Err(Error::Conflict)
    );
    assert!(b.material(p.id).is_none());
    let reads = std::cell::Cell::new(0);
    let other = b.clone();
    let load = || async {
        reads.set(reads.get() + 1);
        tokio::task::yield_now().await;
        crate::store::StoredBody::fixture(key, p.material.clone())
    };
    let (one, two) = tokio::join!(b.load_once(key, load()), other.load_once(key, load()));
    one.unwrap();
    two.unwrap();
    assert_eq!(reads.get(), 1);
    assert_eq!(b.load_once(wrong, load()).await, Err(Error::Conflict));
    assert_eq!(reads.get(), 1);
    assert_eq!(b.material(p.id), Some(p.material.as_slice()));
    assert_eq!(before, serde_json::to_vec(&b).unwrap());
    let copy: Book = serde_json::from_slice(&before).unwrap();
    assert!(copy.material(p.id).is_none());
    assert_eq!(copy.custody(p.id).unwrap().key, key);
    for n in 1..=3 {
        drain(&mut b, &p, n).unwrap()
    }
    decide(&mut b, &p);
}

#[tokio::test]
async fn power_loss_cannot_silently_drop_local_intents_or_replay_ambiguous_sends() {
    use crate::{store::LogStore, Roster};
    let mut b = book();
    let p = plan(&b, 9, 2);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control");
    let pins = Roster {
        cluster: [1; 32],
        members: BTreeMap::from([(1, [2; 32])]),
    };
    assert!(LogStore::open(&path, &pins, 1, false).is_err());
    let store = LogStore::open(&path, &pins, 1, true).unwrap().content;
    store.persist_intent(p.clone()).await.unwrap();
    drop(store);
    let store = LogStore::open(&path, &pins, 1, false).unwrap().content;
    assert_eq!(
        store.verify_ingress(Arc::new(b.clone())).await,
        Err(Error::Isolated)
    );
    assert_eq!(store.persist_intent(p.clone()).await, Err(Error::Conflict));
    assert_eq!(store.replicated(p.id, [9; 32]).await, Err(Error::Conflict));
    drop(store);
    let store = LogStore::open(&path, &pins, 1, false).unwrap().content;
    let first = store.next_archive().await.unwrap().unwrap();
    let mut wrong = first;
    wrong.sequence += 1;
    assert_eq!(store.confirm_archive(wrong).await, Err(Error::Conflict));
    assert_eq!(store.next_archive().await.unwrap(), Some(first));
    prepare(&mut b, &p);
    assert_eq!(
        store.verify_ingress(Arc::new(b.clone())).await,
        Err(Error::Isolated)
    );
    put(
        &mut b,
        1,
        Command::Abort {
            op: p.id,
            proposal: p.fingerprint(),
        },
    )
    .unwrap();
    store
        .release_bodies(Arc::new(b.clone()), None)
        .await
        .unwrap();
    assert!(store.load_body(p.seal()).await.unwrap().is_some());
    store.verify_ingress(Arc::new(b.clone())).await.unwrap();
    assert!(store.load_body(p.seal()).await.unwrap().is_some());
    assert_eq!(store.next_archive().await.unwrap(), Some(first));
    store.confirm_archive(first).await.unwrap();
    assert_eq!(store.confirm_archive(first).await, Err(Error::Conflict));
    store
        .release_bodies(Arc::new(b.clone()), Some(vec![p.id]))
        .await
        .unwrap();
    assert!(store.load_body(p.seal()).await.unwrap().is_none());
    drop(store);
    let store = LogStore::open(&path, &pins, 1, false).unwrap().content;
    store.verify_ingress(Arc::new(b)).await.unwrap();
    assert!(store.load_body(p.seal()).await.unwrap().is_none());
}

#[test]
fn recovery_and_member_exit_require_the_same_boot_and_exclude_a_second_owner() {
    let mut b = book();
    let next = Instance {
        node: 1,
        boot: id(70),
    };
    assert_eq!(
        b.apply(b.position() + 1, next, Command::Recover),
        Err(Error::Isolated)
    );
    put(&mut b, 1, Command::Depart).unwrap();
    b.apply(b.position() + 1, next, Command::Recover).unwrap();
    let rival = Instance {
        node: 1,
        boot: id(71),
    };
    assert_eq!(
        b.apply(b.position() + 1, rival, Command::Recover),
        Err(Error::Pending)
    );
    assert_eq!(
        b.apply(
            b.position() + 1,
            rival,
            Command::Join {
                root: [7; 32],
                at: 0
            }
        ),
        Err(Error::Pending)
    );
    b.apply(
        b.position() + 1,
        next,
        Command::Join {
            root: [7; 32],
            at: 0,
        },
    )
    .unwrap();
    assert_eq!(put(&mut b, 1, Command::Depart), Err(Error::Isolated));
    assert!(b.admitted(next));
}

fn edit(p: &Proposal, value: u8) -> Edit {
    Edit {
        object: *p.writes.keys().next().unwrap(),
        tenant: id(12),
        source_hash: [10; 32],
        base: [5; 32],
        scope: [6; 32],
        chosen: [value; 32],
        supersedes: None,
        resolution: None,
        request: p.digest,
        action_at: 1,
        unchanged_editor_rules: None,
    }
}
fn candidate(b: &Book, op: u8, actor: u8, content: u8) -> Proposal {
    let mut p = plan(b, op, 5);
    p.actor = id(actor);
    p.restriction = true;
    p.edit = Some(edit(&p, content));
    p
}
fn edit_receipt() -> EditOutcome {
    EditOutcome {
        committed_at: 12,
        operation_count: 1,
        admission_digest: [13; 32],
        scope_digest: [14; 32],
    }
}
fn finalize_edit(b: &mut Book, p: &Proposal) {
    decide(b, p);
    for n in 1..=3 {
        put(
            b,
            n,
            Command::Applied {
                edit_outcome: Some(edit_receipt()),
                op: p.id,
                proof: [61; 32],
                result: [62; 32],
            },
        )
        .unwrap();
    }
}

#[test]
fn same_semantics_different_actors_get_one_publication_and_independent_receipts() {
    let mut b = book();
    let first = candidate(&b, 11, 1, 2);
    let second = candidate(&b, 12, 2, 2);
    prepare(&mut b, &first);
    prepare(&mut b, &second);
    put(&mut b, 1, attempt(&first)).unwrap();
    let at = b.position();
    assert_eq!(put(&mut b, 1, attempt(&second)), Err(Error::Conflict));
    put(&mut b, 1, finish(&first, at)).unwrap();
    let late = candidate(&b, 13, 4, 5);
    assert_eq!(put(&mut b, 1, opening(late)), Err(Error::Conflict));
    for n in 1..=3 {
        assert!(b.plan(second.id).is_some());
        put(
            &mut b,
            n,
            Command::Applied {
                edit_outcome: Some(edit_receipt()),
                op: first.id,
                proof: [61; 32],
                result: [62; 32],
            },
        )
        .unwrap();
    }
    assert_eq!(b.stamp(first.edit.unwrap().object).generation, 1);
    let paired = b.receipt(second.id).unwrap();
    assert_eq!(paired.status, EntryStatus::Satisfied(b.activation()));
    assert_eq!(paired.publication, Some(first.id));
    assert_eq!(paired.submission.unwrap().actor, id(2));
    assert_eq!(paired.digest, second.digest);
    assert_eq!(paired.decided, None);
    assert!(b.active().next().is_none());
}
fn resolve(b: &Book, op: u8, view: Review) -> Proposal {
    let mut choice = candidate(b, op, 3, 7);
    choice.edit.as_mut().unwrap().resolution = Some(Resolution {
        epoch: view.epoch,
        candidates: view.candidates,
        release: view.ids,
    });
    choice
}
#[test]
fn explicit_replacement_never_releases_a_different_restriction_or_beats_a_sibling() {
    let mut b = book();
    let initial = candidate(&b, 41, 7, 1);
    let key = initial.edit.as_ref().unwrap().object;
    prepare(&mut b, &initial);
    put(&mut b, 1, attempt(&initial)).unwrap();
    let pos = b.position();
    let mut tab = candidate(&b, 42, 7, 2);
    tab.edit.as_mut().unwrap().supersedes = Some(initial.id);
    let mut wrong_actor = tab.clone();
    wrong_actor.actor = id(8);
    assert_eq!(put(&mut b, 1, opening(wrong_actor)), Err(Error::Conflict));
    prepare(&mut b, &tab);
    assert_eq!(put(&mut b, 1, finish(&initial, pos)), Err(Error::Conflict));
    assert_eq!(put(&mut b, 1, attempt(&tab)), Err(Error::Conflict));
    let mut other = candidate(&b, 43, 7, 3);
    other.edit.as_mut().unwrap().supersedes = Some(initial.id);
    prepare(&mut b, &other);
    for p in [&initial, &tab, &other] {
        assert!(b.plan(p.id).is_some());
        assert_eq!(put(&mut b, 1, attempt(p)), Err(Error::Conflict));
    }
    let review = b.review(key).unwrap();
    let chosen = resolve(&b, 44, review.clone());
    prepare(&mut b, &chosen);
    put(&mut b, 1, attempt(&chosen)).unwrap();
    let pos = b.position();
    let extra = candidate(&b, 45, 9, 4);
    prepare(&mut b, &extra);
    assert!(b.review(key).unwrap().epoch > review.epoch);
    assert_eq!(put(&mut b, 1, finish(&chosen, pos)), Err(Error::Conflict));
    assert_eq!(put(&mut b, 1, attempt(&chosen)), Err(Error::Conflict));
    let last = resolve(&b, 46, b.review(key).unwrap());
    prepare(&mut b, &last);
    finalize_edit(&mut b, &last);
    for p in [&initial, &tab, &other, &extra] {
        let r = b.receipt(p.id).unwrap();
        assert_eq!(r.publication, Some(last.id));
        assert_eq!(r.status, EntryStatus::Superseded(b.activation()));
        assert_eq!(r.decided, None);
    }
    assert!(b.active().next().is_none());
}
#[test]
fn stale_release_set_wrong_scope_or_self_restricted_editor_cannot_decide() {
    let mut b = book();
    let a = candidate(&b, 40, 1, 2);
    let key = a.edit.as_ref().unwrap().object;
    let mut unsafe_actor = a.clone();
    unsafe_actor.qualification.push((a.scopes[0], 1));
    let mut self_cut = book();
    prepare(&mut self_cut, &unsafe_actor);
    assert_eq!(
        put(&mut self_cut, 1, attempt(&unsafe_actor)),
        Err(Error::Conflict)
    );
    assert!(self_cut
        .receipt(unsafe_actor.id)
        .unwrap()
        .blocked_position()
        .is_some());
    prepare(&mut b, &a);
    let old = b.review(key).unwrap();
    let second = candidate(&b, 41, 2, 3);
    prepare(&mut b, &second);
    let stale = resolve(&b, 42, old);
    prepare(&mut b, &stale);
    assert_eq!(put(&mut b, 1, attempt(&stale)), Err(Error::Conflict));
    let mut outside = resolve(&b, 43, b.review(key).unwrap());
    outside.edit.as_mut().unwrap().scope = [29; 32];
    prepare(&mut b, &outside);
    assert_eq!(put(&mut b, 1, attempt(&outside)), Err(Error::Conflict));
    assert!(b.active().all(|(_, r)| r.decided.is_none()));
}

fn apply_decision(b: &mut Book, p: &Proposal) {
    for n in 1..=3 {
        put(
            b,
            n,
            Command::Applied {
                edit_outcome: None,
                op: p.id,
                proof: [17; 32],
                result: p.digest,
            },
        )
        .unwrap();
    }
}

#[test]
fn a04_revoking_a_predicate_closes_its_slot_but_not_its_independent_restriction() {
    let mut b = book();
    let mut change = plan(&b, 30, 5);
    let mut revoke = plan(&b, 31, 6);
    change.restriction = true;
    revoke.restriction = true;
    let dependency = Object::scope(revoke.scopes[0]);
    change.reads.insert(dependency, b.stamp(dependency));
    change.qualification.push((revoke.scopes[0], 13));
    prepare(&mut b, &change);
    put(&mut b, 1, attempt(&change)).unwrap();
    let p = b.position();
    let mut after = b.clone();
    put(&mut after, 1, finish(&change, p)).unwrap();
    prepare(&mut after, &revoke);
    assert_eq!(after.receipt(change.id).unwrap().stopped, None);
    apply_decision(&mut after, &change);
    assert_eq!(
        after.custody(revoke.id).unwrap().key.proposal,
        revoke.fingerprint()
    );
    assert!(after
        .receipt(revoke.id)
        .unwrap()
        .blocked_position()
        .is_some());
    decide(&mut after, &revoke);
    apply_decision(&mut after, &revoke);

    prepare(&mut b, &revoke);
    let closed = b.receipt(change.id).unwrap();
    assert_eq!(closed.conditional, Some(p));
    assert!(closed.stopped.unwrap() > p);
    assert_eq!(closed.status, EntryStatus::Drained);
    assert_eq!(put(&mut b, 1, finish(&change, p)), Err(Error::Conflict));
    decide(&mut b, &revoke);
    apply_decision(&mut b, &revoke);
    assert_eq!(b.receipt(change.id), Some(closed));
    assert!(put(&mut b, 1, attempt(&change)).is_err());
    assert_eq!(
        b.custody(change.id).unwrap().key.proposal,
        change.fingerprint()
    );
    assert!(b.check_effect(&[(change.scopes[0], 0)]).is_err());
}

#[test]
fn a04_close_is_position_and_origin_bound_and_cannot_be_undone() {
    let mut b = book();
    let mut p = plan(&b, 44, 45);
    p.restriction = true;
    prepare(&mut b, &p);
    put(&mut b, 1, attempt(&p)).unwrap();
    let pos = b.position();
    let close = |position| Command::CloseAttempt {
        op: p.id,
        proposal: p.fingerprint(),
        position,
    };
    assert_eq!(put(&mut b, 2, close(pos)), Err(Error::Conflict));
    assert_eq!(put(&mut b, 1, close(pos + 1)), Err(Error::Conflict));
    put(&mut b, 1, close(pos)).unwrap();
    let stop = b.position();
    put(&mut b, 1, close(pos)).unwrap();
    assert_eq!(b.receipt(p.id).unwrap().stopped, Some(stop));
    assert_eq!(put(&mut b, 1, attempt(&p)), Err(Error::Conflict));
    assert_eq!(put(&mut b, 1, finish(&p, pos)), Err(Error::Conflict));
    assert_eq!(
        put(
            &mut b,
            1,
            Command::Abort {
                op: p.id,
                proposal: p.fingerprint()
            }
        ),
        Err(Error::Conflict)
    );
    assert!(b.plan(p.id).is_some());
}

#[test]
fn a06_decisions_are_independent_but_witnessed_installation_uses_a_contiguous_prefix() {
    let mut b = book();
    let r = plan(&b, 36, 40);
    let s = plan(&b, 37, 41);
    prepare(&mut b, &r);
    prepare(&mut b, &s);
    decide(&mut b, &s);
    decide(&mut b, &r);
    assert_eq!(
        put(
            &mut b,
            1,
            Command::Applied {
                edit_outcome: None,
                op: r.id,
                result: r.digest,
                proof: [17; 32]
            }
        ),
        Err(Error::Pending)
    );
    let previous = b.clone();
    apply_decision(&mut b, &s);
    assert_eq!(
        b.changes_since(&previous).unwrap(),
        BTreeSet::from([s.id, r.id])
    );
    assert_eq!(previous.changes_since(&b), Err(Error::Isolated));
    assert!(b.turn(r.id));
    apply_decision(&mut b, &r);
    for item in [s, r] {
        assert_eq!(b.stamp(Object::scope(item.scopes[0])).generation, 1);
        assert!(b.receipt(item.id).unwrap().status.terminal());
    }
    assert!(b.relation_queue.is_empty());
}
#[test]
fn a06_unrelated_effects_finish_out_of_order_without_overwriting_the_relation_root() {
    let mut b = book();
    let relation = plan(&b, 25, 40);
    let mut session = plan(&b, 26, 41);
    let mut mapping = plan(&b, 27, 42);
    session.kind = Change::Session;
    mapping.kind = Change::Mapping;
    for p in [&relation, &session, &mapping] {
        prepare(&mut b, p);
        decide(&mut b, p)
    }
    for p in [&relation, &session, &mapping] {
        assert!(b.turn(p.id))
    }
    let root = b.root();
    for p in [&mapping, &session] {
        let proof = b.receipt(p.id).unwrap().persistence_proof([8; 32]).unwrap();
        assert_eq!(
            put(
                &mut b,
                1,
                Command::Applied {
                    edit_outcome: None,
                    op: p.id,
                    proof,
                    result: [10; 32]
                }
            ),
            Err(Error::Conflict)
        );
        for n in 1..=3 {
            put(
                &mut b,
                n,
                Command::Applied {
                    edit_outcome: None,
                    op: p.id,
                    proof,
                    result: proof,
                },
            )
            .unwrap()
        }
        assert_eq!(b.root(), root);
        assert!(b.turn(relation.id));
        assert!(!b.turn(p.id));
        assert_eq!(b.receipt(p.id).unwrap().result, Some(proof));
    }
    apply_decision(&mut b, &relation);
    assert_ne!(root, b.root());
    assert!(b.relation_queue.is_empty());
}

#[test]
fn clean_departure_replay_is_bound_to_the_old_boot_only() {
    let mut b = book();
    put(&mut b, 2, Command::Depart).unwrap();
    assert!(b.retired(node(2)));
    let replacement = Instance {
        node: 2,
        boot: id(33),
    };
    b.apply(b.position() + 1, replacement, Command::Recover)
        .unwrap();
    b.apply(
        b.position() + 1,
        replacement,
        Command::Join {
            root: [7; 32],
            at: 0,
        },
    )
    .unwrap();
    assert_eq!(put(&mut b, 2, Command::Depart), Err(Error::Isolated));
    assert!(b.admitted(replacement));
    assert!(!b.retired(replacement));
    assert_ne!(b.retired.get(&id(2)), Some(&3));
}
#[test]
fn durable_receipts_cannot_be_substituted_across_attempts_or_content() {
    let mut b = book();
    let p = plan(&b, 4, 5);
    prepare(&mut b, &p);
    assert_eq!(
        b.receipt(p.id).unwrap().persistence_proof([4; 32]),
        Err(Error::Pending)
    );
    decide(&mut b, &p);
    let mut r = b.receipt(p.id).unwrap();
    let proof = r.persistence_proof([4; 32]).unwrap();
    assert_eq!(r.verify_persistence([4; 32]), Err(Error::Conflict));
    r.installation = Some(proof);
    r.verify_persistence([4; 32]).unwrap();
    assert_eq!(r.verify_persistence([1; 32]), Err(Error::Conflict));
    r.conditional = Some(17);
    assert_eq!(r.verify_persistence([4; 32]), Err(Error::Conflict));
}

#[test]
fn a13_expiry_and_finalize_choose_one_outcome_without_discarding_a_restriction() {
    for restriction in [true, false] {
        for decide_first in [true, false] {
            let mut b = book();
            let mut p = plan(&b, 60, 62);
            p.restriction = restriction;
            prepare(&mut b, &p);
            put(&mut b, 1, attempt(&p)).unwrap();
            let slot = b.position();
            let cancel = if restriction {
                Command::CloseAttempt {
                    op: p.id,
                    proposal: p.fingerprint(),
                    position: slot,
                }
            } else {
                Command::Abort {
                    op: p.id,
                    proposal: p.fingerprint(),
                }
            };
            assert!(b.receipt(p.id).unwrap().awaiting_disposition(&p));
            assert_eq!(put(&mut b, 2, cancel.clone()), Err(Error::Conflict));
            if decide_first {
                put(&mut b, 1, finish(&p, slot)).unwrap();
                assert_eq!(put(&mut b, 1, cancel), Err(Error::Conflict));
                let r = b.receipt(p.id).unwrap();
                assert!(r.status.decided());
                assert!(r.stopped.is_none());
                assert!(b.turn(p.id));
            } else {
                put(&mut b, 1, cancel).unwrap();
                let stop = b.position();
                assert!(put(&mut b, 1, finish(&p, slot)).is_err());
                let r = b.receipt(p.id).unwrap();
                assert_eq!(r.stopped, Some(stop));
                assert_eq!(r.conditional, Some(slot));
                assert_eq!(b.plan(p.id).is_some(), restriction);
                assert_eq!(
                    r.status,
                    if restriction {
                        EntryStatus::Drained
                    } else {
                        EntryStatus::Aborted(stop)
                    }
                );
                assert!(r.decided.is_none());
                assert!(!b.turn(p.id));
            }
            assert!(!b.receipt(p.id).unwrap().awaiting_disposition(&p));
        }
    }
}

#[test]
fn consecutive_clean_restarts_advance_even_unmodified_writer_epochs_and_reject_old_receipts() {
    let mut b = book();
    let p = plan(&b, 17, 41);
    let key = *p.writes.keys().next().unwrap();
    let mut before = b.writer(key).unwrap();
    let node_id = before.instance.node;
    let mut earlier = Vec::new();
    // Pin one object to an existing explicit assignment too.
    let sealed = (1..=255)
        .map(|v| Object::scope(Scope::GlobalRuleSet { rule_set: id(v) }))
        .find(|k| *k != key && b.writer(*k).unwrap().instance == before.instance)
        .unwrap();
    let sealed_base = b.stamp(sealed);
    put(
        &mut b,
        node_id,
        Command::Seal {
            key: sealed,
            base: sealed_base,
            writer: before,
        },
    )
    .unwrap();
    for incarnation in [55, 56, 57] {
        earlier.push(before);
        b.apply(b.position() + 1, before.instance, Command::Depart)
            .unwrap();
        assert!(b.writer(key).is_err());
        let current = Instance {
            node: node_id,
            boot: id(incarnation),
        };
        b.apply(b.position() + 1, current, Command::Recover)
            .unwrap();
        b.apply(
            b.position() + 1,
            current,
            Command::Join {
                root: [7; 32],
                at: 0,
            },
        )
        .unwrap();
        let w = b.writer(key).unwrap();
        assert_eq!(w.instance, current);
        assert!(w.epoch > before.epoch);
        let frozen = b.writer(sealed).unwrap();
        assert!(frozen.sealed);
        assert_eq!(frozen.epoch, w.epoch);
        for old in &earlier {
            assert!(b
                .apply(
                    b.position() + 1,
                    old.instance,
                    Command::Seal {
                        key,
                        base: b.stamp(key),
                        writer: *old
                    }
                )
                .is_err());
            assert_eq!(
                b.apply(
                    b.position() + 1,
                    current,
                    Command::Seal {
                        key,
                        base: b.stamp(key),
                        writer: *old
                    }
                ),
                Err(Error::Conflict)
            );
        }
        before = w;
    }
    assert!(b.validate_base(&p).is_err());
}

#[test]
fn a18_saturation_preserves_all_prior_restrictions_and_the_emergency_reserve() {
    let mut b = book();
    let proposal = |index: usize, restriction: bool, base: &Book| {
        let mut p = plan(base, 11, 13);
        p.id = Id::from_bytes((index as u128 + 1).to_be_bytes());
        p.restriction = restriction;
        p
    };
    for i in 0..MAX_ACTIVE {
        let regular = proposal(i, false, &b);
        let r = put(&mut b, 1, opening(regular.clone()));
        if i < MAX_ACTIVE - 128 {
            r.unwrap();
        } else {
            assert_eq!(r, Err(Error::Capacity));
            assert!(b.receipt(regular.id).is_none());
            let reserved = proposal(i, true, &b);
            put(&mut b, 1, opening(reserved)).unwrap();
        }
    }
    let another = proposal(MAX_ACTIVE, true, &b);
    assert_eq!(
        put(&mut b, 1, opening(another.clone())),
        Err(Error::Capacity)
    );
    assert!(b.receipt(another.id).is_none());
    assert_eq!(b.active().count(), MAX_ACTIVE);
    assert_eq!(b.active().filter(|(p, _)| p.restriction).count(), 128);
    let oldest = proposal(0, false, &b);
    let full = b.clone();
    put(
        &mut b,
        1,
        Command::Abort {
            op: oldest.id,
            proposal: oldest.fingerprint(),
        },
    )
    .unwrap();
    assert_eq!(b.changes_since(&full).unwrap(), BTreeSet::from([oldest.id]));
    let new_id = another.id;
    put(&mut b, 1, opening(another)).unwrap();
    assert_eq!(
        b.changes_since(&full).unwrap(),
        BTreeSet::from([oldest.id, new_id])
    );
    assert_eq!(b.active().filter(|(p, _)| p.restriction).count(), 129);
    assert_eq!(b.pending_bytes, MAX_ACTIVE);
}

#[test]
fn issuer_and_actual_decision_remain_bound_after_activation_and_snapshot() {
    let mut b = book();
    let mut p = plan(&b, 9, 2);
    p.kind = Change::Rotation;
    p.restriction = true;
    prepare(&mut b, &p);
    let receipt = b.receipt(p.id).unwrap();
    assert_eq!(
        receipt.check_issuer(p.origin, p.actor, p.kind),
        Err(Error::Pending)
    );
    decide(&mut b, &p);
    let evidence = [17; 32];
    let proof = b
        .receipt(p.id)
        .unwrap()
        .persistence_proof(evidence)
        .unwrap();
    for n in 1..=3 {
        put(
            &mut b,
            n,
            Command::Applied {
                edit_outcome: None,
                op: p.id,
                proof,
                result: proof,
            },
        )
        .unwrap();
    }
    let restored: Book = serde_json::from_slice(&serde_json::to_vec(&b).unwrap()).unwrap();
    assert!(restored.plan(p.id).is_none());
    let r = restored.receipt(p.id).unwrap();
    r.verify_persistence(evidence).unwrap();
    r.check_issuer(p.origin, p.actor, p.kind).unwrap();
    assert!(r.check_issuer(Instance::fresh(1), p.actor, p.kind).is_err());
    assert!(r.check_issuer(p.origin, id(78), p.kind).is_err());
    assert!(r.check_issuer(p.origin, p.actor, Change::Session).is_err());
    assert!(r.verify_persistence([18; 32]).is_err());
}

#[test]
fn a07_custody_is_for_the_current_holders_and_one_header_only() {
    let b = book();
    let p = plan(&b, 24, 11);
    let Command::Open { header, custody } = opening(p.clone()) else {
        unreachable!()
    };
    for edge in 0..5 {
        let mut proof = custody.clone();
        match edge {
            0 => {
                proof.copies.pop();
            }
            1 => proof.copies[1] = proof.copies[0].clone(),
            2 => proof.copies[0].holder = Instance::fresh(1),
            3 => proof.key.digest[0] ^= 1,
            _ => proof.key.restriction = !proof.key.restriction,
        }
        let mut fork = b.clone();
        let step = Command::Open {
            header: header.clone(),
            custody: proof,
        };
        assert!(put(&mut fork, 1, step).is_err());
        assert!(fork.receipt(p.id).is_none());
    }
    let mut fork = b.clone();
    put(&mut fork, 1, opening(p.clone())).unwrap();
    let at = fork.receipt(p.id).unwrap();
    put(&mut fork, 1, opening(p.clone())).unwrap();
    assert_eq!(fork.receipt(p.id), Some(at));
}

#[test]
fn admission_is_ordered_with_open_does_not_remove_holders_or_move_writers() {
    let mut b = book();
    let target = node(3);
    let p = plan(&b, 14, 17);
    let key = *p.writes.keys().next().unwrap();
    let writer = b.writer(key).unwrap();
    let token = |b: &Book| Command::Readmit {
        previous: b.admission(target).unwrap(),
        through: b.position(),
        activation: b.activation(),
        root: b.root().unwrap(),
    };
    let first = token(&b);
    put(&mut b, 3, first.clone()).unwrap();
    let fresh = b.admission(target).unwrap();
    assert_eq!(put(&mut b, 3, first), Err(Error::Conflict));
    let early = token(&b);
    put(&mut b, 1, opening(p.clone())).unwrap();
    assert_eq!(put(&mut b, 3, early), Err(Error::Conflict));
    assert_eq!(b.admission(target), Some(fresh));
    let current = token(&b);
    put(&mut b, 3, current).unwrap();
    assert!(b.admission(target).unwrap() > fresh);
    assert_eq!(b.writer(key).unwrap(), writer);
    assert_eq!(b.holder_count(), 3);
    for n in [1, 2] {
        drain(&mut b, &p, n).unwrap();
    }
    assert_eq!(put(&mut b, 1, attempt(&p)), Err(Error::Pending));
    drain(&mut b, &p, 3).unwrap();
    put(&mut b, 1, attempt(&p)).unwrap();
}

#[test]
fn incomplete_effects_and_changed_drains_are_rejected() {
    let mut b = book();
    let p = plan(&b, 27, 42);
    put(&mut b, 1, opening(p.clone())).unwrap();
    let cmd = |effects| Command::Drained {
        op: p.id,
        proposal: p.fingerprint(),
        effects,
    };
    let mut proof = crate::empty_drain();
    proof.admitted = 1;
    proof.through = 1;
    assert_eq!(put(&mut b, 1, cmd(proof)), Err(Error::Invalid));
    proof.committed = 1;
    put(&mut b, 1, cmd(proof)).unwrap();
    assert_eq!(
        put(&mut b, 1, cmd(crate::empty_drain())),
        Err(Error::Conflict)
    );
    assert_eq!(b.receipt(p.id).unwrap().drain_commitment, None);
    drain(&mut b, &p, 2).unwrap();
    drain(&mut b, &p, 3).unwrap();
    let receipt = b.receipt(p.id).unwrap();
    let digest = receipt.drain_commitment.unwrap();
    use crate::archive::{Fact, Payload, VerifiedFact};
    use ed25519_dalek::SigningKey;
    let key = |n: u64| SigningKey::from_bytes(&[n as u8; 32]);
    let roster = crate::Roster {
        cluster: b.cluster,
        members: (1..=3)
            .map(|n| (n, key(n).verifying_key().to_bytes()))
            .collect(),
    };
    let verify = |n: u64, pos, proposal, payload| {
        let (msg, wire) = Fact::new(b.cluster, p.id, proposal, pos, payload)
            .sign(n, &key(n))
            .unwrap();
        VerifiedFact::verify(&roster, &msg, &wire)
    };
    let frame = |n: u64, instance, effects| {
        verify(
            n,
            receipt.opened,
            receipt.proposal,
            Payload::Drain { instance, effects },
        )
    };
    let blocked = verify(
        1,
        b.position(),
        receipt.proposal,
        Payload::Blocked { drain: digest },
    )
    .unwrap();
    let frames = [
        frame(1, node(1), proof).unwrap(),
        frame(2, node(2), crate::empty_drain()).unwrap(),
        frame(3, node(3), crate::empty_drain()).unwrap(),
    ];
    assert_eq!(blocked.verify_drain(&roster, &frames).unwrap().len(), 3);
    assert!(blocked.verify_drain(&roster, &frames[..2]).is_err());
    assert!(blocked
        .verify_drain(&roster, [&frames[0], &frames[0], &frames[2]])
        .is_err());
    assert!(frame(2, node(1), proof).is_err());
    let restarted = frame(1, Instance::fresh(1), proof).unwrap();
    assert!(blocked
        .verify_drain(&roster, [&restarted, &frames[1], &frames[2]])
        .is_err());
}

#[test]
fn archive_recovery_requires_the_exact_ordered_body_and_authentic_origin() {
    use crate::archive::{Fact, Payload, VerifiedFact, CHUNK};
    use ed25519_dalek::SigningKey;
    let key = |node: u8| SigningKey::from_bytes(&[node; 32]);
    let roster = crate::Roster {
        cluster: [1; 32],
        members: (1..=3u8)
            .map(|n| (u64::from(n), key(n).verifying_key().to_bytes()))
            .collect(),
    };
    let mut p = plan(&book(), 19, 20);
    p.material = vec![35; CHUNK + 7];
    let address = p.seal();
    let open = crate::signed::Record::sign(&roster, p.origin, &key(1), opening(p.clone())).unwrap();
    let make = |pos, payload| Fact::new(roster.cluster, p.id, address.proposal, pos, payload);
    let verify = |fact: Fact, n: u8| {
        let (id, wire) = fact.sign(n as u64, &key(n)).unwrap();
        VerifiedFact::verify(&roster, &id, &wire)
    };
    let manifest = verify(make(9, Payload::Opened(Box::new(open))), 2).unwrap();
    let bytes = std::mem::take(&mut p.material);
    let intent = || {
        make(
            0,
            Payload::Intent {
                plan: Box::new(p.clone()),
                address,
            },
        )
    };
    assert!(matches!(verify(intent(), 2), Err(Error::Invalid)));
    let primary = verify(intent(), 1).unwrap();
    let part = |index, bytes: Vec<u8>| {
        verify(
            make(
                0,
                Payload::Part {
                    address,
                    index,
                    bytes,
                },
            ),
            3,
        )
        .unwrap()
    };
    let first = part(0, bytes[..CHUNK].to_vec());
    let second = part(1, bytes[CHUNK..].to_vec());
    let wrong = part(1, vec![36; 7]);
    assert_eq!(second.message, wrong.message);
    assert_ne!(second.digest, wrong.digest);
    for m in [manifest, primary] {
        m.verify_body(&roster, [&first, &second]).unwrap();
        assert!(m.verify_body(&roster, [&first, &wrong]).is_err());
        assert!(m.verify_body(&roster, [&second, &first]).is_err());
        assert!(m.verify_body(&roster, [&first]).is_err());
    }
    let mut damaged = first.wire.clone();
    damaged[3] ^= 1;
    assert!(VerifiedFact::verify(&roster, &hex::encode(first.message), &damaged).is_err());
}

#[test]
fn edit_activation_requires_identical_admission_even_for_the_same_root() {
    let mut b = book();
    let p = candidate(&b, 33, 1, 2);
    prepare(&mut b, &p);
    decide(&mut b, &p);
    let apply = |edit_outcome| Command::Applied {
        op: p.id,
        proof: [61; 32],
        result: [62; 32],
        edit_outcome,
    };
    assert_eq!(put(&mut b, 1, apply(None)), Err(Error::Conflict));
    let agreed = edit_receipt();
    put(&mut b, 1, apply(Some(agreed))).unwrap();
    let mut mismatch = b.clone();
    let other = EditOutcome {
        scope_digest: [55; 32],
        ..agreed
    };
    assert_eq!(
        put(&mut mismatch, 2, apply(Some(other))),
        Err(Error::Conflict)
    );
    assert!(mismatch.receipt(p.id).unwrap().divergence.is_some());
    assert_eq!(
        put(&mut mismatch, 2, apply(Some(agreed))),
        Err(Error::Isolated)
    );
    for n in 2..=3 {
        put(&mut b, n, apply(Some(agreed))).unwrap();
    }
    let done = b.receipt(p.id).unwrap();
    assert!(matches!(done.status, EntryStatus::Activated(_)));
    assert_eq!(done.edit_outcome, Some(agreed));
}

#[test]
fn recovered_slot_is_single_use_and_cannot_drain_the_missing_holder() {
    use crate::recovery::{Dispatch, Settlement};
    use astral_types::unified_authorization::CandidateIdentity;
    let mut b = book();
    let op = plan(&b, 88, 12);
    put(&mut b, 1, opening(op.clone())).unwrap();
    let operation_slot = Dispatch::slot(&[12; 32], "ab", "c");
    let mut result = Settlement {
        owner: node(1),
        by: node(2),
        message: [4; 32],
        sequence: 1,
        position: 0,
        executor: CandidateIdentity {
            user_id: id(1),
            identity_card_id: id(2),
            user_card_id: id(3),
            tenant_id: id(4),
        },
        operation_slot,
        key: [5; 32],
        committed: false,
    };
    let before = b.clone();
    b.settle_dispatch(node(2), result.clone()).unwrap();
    assert!(before.check_unreconciled(operation_slot).is_ok());
    assert_eq!(b.check_unreconciled(operation_slot), Err(Error::Conflict));
    for other in [
        Dispatch::slot(&[12; 32], "a", "bc"),
        Dispatch::slot(&[13; 32], "ab", "c"),
    ] {
        assert!(b.check_unreconciled(other).is_ok());
    }
    result.by = node(3);
    result.key = [7; 32];
    result.committed = true;
    assert_eq!(b.settle_dispatch(node(3), result), Err(Error::Conflict));
    assert!(!b.settlement(&[5; 32]).unwrap().committed);
    assert!(b.settlement(&[7; 32]).is_none());
    assert!(!b.drained_by(op.id, node(1)));
    assert!(b.receipt(op.id).unwrap().blocked_position().is_none());
    assert_eq!(b.root(), before.root());
}
