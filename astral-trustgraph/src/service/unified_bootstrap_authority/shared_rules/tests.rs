use super::*;
use astral_types::unified_authorization::RuleEffect;

fn head(n: u8) -> Head {
    Head {
        revision: n.into(),
        generation: n.into(),
        artifact: [n; 32],
        commitment: [n; 32],
    }
}

fn update(tenant: u8, set: u8, n: u8) -> Update {
    let id = |v| AuthorizationId::from_bytes([v; 16]);
    Update {
        key: (id(tenant), id(set)),
        before: head(n - 1),
        after: head(n),
        removed: None,
        rules: vec![Rule {
            rule_id: "r".into(),
            resource: "invoice".into(),
            action: "read".into(),
            effect: if n == 2 {
                RuleEffect::Allow
            } else {
                RuleEffect::Deny
            },
            validity: None,
            owner_scope: Default::default(),
            tenant_scope: Default::default(),
        }],
    }
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(2)
}

async fn publish(store: &SharedRules, items: Vec<Update>) -> Result<Vec<Installed>, Error> {
    store
        .apply(items, InstallMode::Publish, deadline(), || true)
        .await
}

#[tokio::test]
async fn blocked_id_does_not_block_another_set_or_another_tenant() {
    let store = SharedRules::default();
    let first = publish(&store, vec![update(1, 2, 2)]).await.unwrap();
    let guard = first[0].slot.read().await;
    let waiting = publish(&store, vec![update(1, 2, 3)]);
    tokio::pin!(waiting);
    tokio::select! {
        biased;
        _ = &mut waiting => panic!("writer crossed a held read lock"),
        other = publish(&store, vec![update(1,3,2), update(2,2,2)]) => {
            assert!(other.unwrap().iter().all(Installed::current));
        }
    }
    assert_eq!(guard.head, Some(head(2)));
    drop(guard);
    let second = waiting.await.unwrap();
    assert!(Arc::ptr_eq(&first[0].slot, &second[0].slot));
    assert!(!first[0].current());
    assert!(second[0].current());
    assert_ne!(first[0].root, second[0].root);
}

#[tokio::test]
async fn replay_fork_gap_recovery_and_reverse_delivery() {
    let store = SharedRules::default();
    let old = publish(&store, vec![update(1, 2, 2)]).await.unwrap();
    let replay = publish(&store, vec![update(1, 2, 2)]).await.unwrap();
    assert_eq!(old[0].root, replay[0].root);
    let mut fork = update(1, 2, 2);
    fork.after.commitment[0] ^= 1;
    assert!(publish(&store, vec![fork]).await.is_err());
    assert!(publish(&store, vec![update(1, 2, 4)]).await.is_err());
    assert!(old[0].current());
    let recovered = store
        .apply(
            vec![update(1, 2, 4)],
            InstallMode::IsolatedRecovery,
            deadline(),
            || true,
        )
        .await
        .unwrap();
    assert!(recovered[0].current());
    assert!(publish(&store, vec![update(1, 2, 3)]).await.is_err());
    assert!(recovered[0].current());
}

#[tokio::test]
async fn failed_preconditions_do_not_partially_edit_a_batch() {
    let store = SharedRules::default();
    let old = publish(&store, vec![update(1, 2, 2), update(1, 3, 2)])
        .await
        .unwrap();
    let mut bad = update(1, 3, 3);
    bad.before.artifact[0] ^= 1;
    assert!(publish(&store, vec![bad, update(1, 2, 3)]).await.is_err());
    assert!(store
        .apply(
            vec![update(1, 2, 3)],
            InstallMode::Publish,
            deadline(),
            || false
        )
        .await
        .is_err());
    assert!(store
        .apply(
            vec![update(1, 2, 3)],
            InstallMode::Publish,
            Instant::now(),
            || true
        )
        .await
        .is_err());
    assert!(old.iter().all(Installed::current));
}

#[tokio::test]
async fn concurrent_same_version_forks_have_exactly_one_winner() {
    let store = SharedRules::default();
    publish(&store, vec![update(1, 2, 2)]).await.unwrap();
    let mut fork = update(1, 2, 3);
    fork.after.commitment[1] ^= 1;
    let (a, b) = tokio::join!(
        publish(&store, vec![fork]),
        publish(&store, vec![update(1, 2, 3)])
    );
    assert_ne!(a.is_ok(), b.is_ok());
    assert!(a.or(b).unwrap()[0].current());
}

#[tokio::test]
async fn pressure_only_reclaims_idle_unpinned_slots() {
    let store = SharedRules::default();
    let live = publish(&store, vec![update(1, 2, 2)]).await.unwrap();
    let idle = Instant::now().checked_sub(IDLE).unwrap();
    live[0].slot.write().await.touched = Some(idle);
    let tenant = AuthorizationId::from_bytes([3; 16]);
    {
        let mut slots = store.slots.lock().unwrap();
        for n in 1..MAX_SETS {
            let id = AuthorizationId::from_bytes((n as u128).to_be_bytes());
            let entry = Entry {
                touched: Some(Instant::now()),
                ..Entry::default()
            };
            slots.insert((tenant, id), Arc::new(RwLock::new(entry)));
        }
    }
    assert!(publish(&store, vec![update(1, 3, 2)]).await.is_err());
    assert!(live[0].current());
    drop(live);
    let next = publish(&store, vec![update(1, 3, 2)]).await.unwrap();
    assert!(next[0].current());
    assert_eq!(store.slots.lock().unwrap().len(), MAX_SETS);
}

#[tokio::test]
async fn fence_loss_after_install_never_yields_a_receipt_and_replay_is_safe() {
    let store = SharedRules::default();
    let calls = std::cell::Cell::new(0);
    let result = store
        .apply(
            vec![update(1, 2, 2)],
            InstallMode::Publish,
            deadline(),
            || {
                calls.set(calls.get() + 1);
                calls.get() == 1
            },
        )
        .await;
    assert!(result.is_err());
    let replay = publish(&store, vec![update(1, 2, 2)]).await.unwrap();
    assert!(replay[0].current());
    assert_eq!(replay[0].head, head(2));
}

#[tokio::test]
async fn two_replicas_converge_after_redelivery_and_isolated_restart() {
    use astral_types::unified_authorization::RuleSetContent;
    let replicas = [SharedRules::default(), SharedRules::default()];
    let snapshot = |n| {
        let mut item = update(1, 2, n);
        for name in ["unchanged", if n == 2 { "removed" } else { "added" }] {
            let mut rule = item.rules[0].clone();
            rule.rule_id = name.into();
            rule.effect = RuleEffect::Allow;
            item.rules.push(rule);
        }
        item
    };
    let before = RuleSetContent::from_rules(snapshot(2).rules).unwrap();
    let after = RuleSetContent::from_rules(snapshot(3).rules).unwrap();
    let delta = || {
        let mut item = update(1, 2, 3);
        let (rules, removed) = RuleDelta::difference(&before, &after);
        assert_eq!(
            rules.iter().map(|r| r.rule_id.as_str()).collect::<Vec<_>>(),
            ["added", "r"]
        );
        assert_eq!(removed, ["removed"]);
        item.rules = rules;
        item.removed = Some(removed);
        item
    };
    let mut reference = index::Index::default();
    reference.apply(snapshot(3).rules);
    for replica in &replicas {
        assert!(publish(replica, vec![delta()]).await.is_err());
        publish(replica, vec![snapshot(2)]).await.unwrap();
        let installed = publish(replica, vec![delta()]).await.unwrap();
        assert_eq!(installed[0].root, reference.root());
        assert_eq!(installed[0].head, head(3));
        let replay = publish(replica, vec![delta()]).await.unwrap();
        assert!(installed[0].current());
        assert_eq!(installed[0].root, replay[0].root);
        let mut gap = update(1, 2, 5);
        gap.rules.clear();
        gap.removed = Some(Vec::new());
        assert!(publish(replica, vec![gap]).await.is_err());
        assert!(installed[0].current());
    }
    let mut metadata = update(1, 2, 4);
    metadata.rules.clear();
    metadata.removed = Some(vec![]);
    let next = publish(&replicas[0], vec![metadata]).await.unwrap();
    assert_eq!(next[0].root, reference.root());
    assert_eq!(next[0].head, head(4));
    let live = publish(&replicas[0], vec![snapshot(5)]).await.unwrap();
    let recovered = replicas[1]
        .apply(
            vec![snapshot(5)],
            InstallMode::IsolatedRecovery,
            deadline(),
            || true,
        )
        .await
        .unwrap();
    assert_eq!(live[0].head, recovered[0].head);
    assert_eq!(live[0].root, recovered[0].root);
    assert!(publish(&replicas[1], vec![delta()]).await.is_err());
    assert!(recovered[0].current());
}

#[tokio::test]
async fn invalid_removal_cannot_partially_apply_a_batch() {
    let store = SharedRules::default();
    let prior = publish(&store, vec![update(1, 2, 2), update(1, 3, 2)])
        .await
        .unwrap();
    let mut first = update(1, 2, 3);
    first.removed = Some(vec![]);
    let mut second = update(1, 3, 3);
    second.removed = Some(vec!["absent".into()]);
    assert!(publish(&store, vec![first, second]).await.is_err());
    assert!(prior.iter().all(Installed::current));
}
