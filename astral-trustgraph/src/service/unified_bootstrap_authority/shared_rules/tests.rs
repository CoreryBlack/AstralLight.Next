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
async fn pinned_reader_never_blocks_same_set_or_another_tenant() {
    let store = SharedRules::default();
    let first = publish(&store, vec![update(1, 2, 2)]).await.unwrap();
    let guard = first[0].entry();
    let second = publish(&store, vec![update(1, 2, 3)]).await.unwrap();
    let other = publish(&store, vec![update(1, 3, 2), update(2, 2, 2)])
        .await
        .unwrap();
    assert!(other.iter().all(Installed::current));
    assert_eq!(guard.head, Some(head(2)));
    assert!(Arc::ptr_eq(&first[0].pin, &second[0].pin));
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

    let tenant = AuthorizationId::from_bytes([3; 16]);
    {
        let mut slots = (**store.slots.entries.load()).clone();
        Arc::make_mut(slots.get_mut(&live[0].key).unwrap()).touched = Some(idle);
        for n in 1..MAX_SETS {
            let id = AuthorizationId::from_bytes((n as u128).to_be_bytes());
            let entry = Entry {
                touched: Some(Instant::now()),
                ..Entry::default()
            };
            slots.insert((tenant, id), Arc::new(entry));
        }
        store.slots.entries.store(Arc::new(slots));
    }
    assert!(publish(&store, vec![update(1, 3, 2)]).await.is_err());
    assert!(live[0].current());
    drop(live);
    let next = publish(&store, vec![update(1, 3, 2)]).await.unwrap();
    assert!(next[0].current());
    assert_eq!(store.slots.entries.load().len(), MAX_SETS);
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
                calls.get() <= 2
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

fn boundary(tenant: u8, set: u8, revision: u8) -> PublicationBoundary {
    let h = head(revision);
    PublicationBoundary {
        scope: PublicationScope {
            tenant_id: AuthorizationId::from_bytes([tenant; 16]),
            aggregate_id: AuthorizationId::from_bytes([set; 16]),
            kind: PublicationScopeKind::SharedRuleSet,
        },
        source_generation: h.generation.try_into().unwrap(),
        publication_revision: h.revision.try_into().unwrap(),
        artifact_hash: h.artifact,
        commitment_hash: h.commitment,
    }
}

#[tokio::test]
async fn publication_shares_verified_objects_and_detaches_only_deltas() {
    let store = SharedRules::default();
    let mut initial = update(1, 2, 2);
    for name in ["keep", "remove"] {
        let mut rule = initial.rules[0].clone();
        rule.rule_id = name.into();
        initial.rules.push(rule);
    }
    let mut reversed = initial.rules.clone();
    reversed.reverse();
    let content = RuleSetContent::from_rules(reversed).unwrap();
    let first = publish(&store, vec![initial]).await.unwrap();
    let before = first[0].root;
    store
        .slots
        .share_verified(&boundary(1, 2, 2), &content)
        .unwrap();
    {
        let entry = first[0].entry();
        assert_eq!(entry.index.root(), before);
        for rule in content.matching("invoice", "read") {
            assert!(std::ptr::eq(rule, entry.index.rule(&rule.rule_id)));
        }
    }
    let mut delta = update(1, 2, 3);
    delta.removed = Some(vec!["remove".into()]);
    let next = publish(&store, vec![delta]).await.unwrap();
    let entry = next[0].entry();
    assert_ne!(entry.index.root(), before);
    assert!(std::ptr::eq(
        entry.index.rule("keep"),
        content.rules()[1].as_ref()
    ));
    assert_eq!(entry.index.rule("r").effect, RuleEffect::Deny);
    assert!(content
        .rules()
        .iter()
        .all(|r| r.effect == RuleEffect::Allow));
    assert_eq!(content.rules().len(), 3);
    drop(entry);
    let mut current = update(1, 2, 3).rules;
    current.push(content.rules()[1].as_ref().clone());
    let next_content = RuleSetContent::from_rules(current).unwrap();
    store
        .slots
        .share_verified(&boundary(1, 2, 3), &next_content)
        .unwrap();
    let entry = next[0].entry();
    for rule in next_content.rules() {
        assert!(std::ptr::eq(rule.as_ref(), entry.index.rule(&rule.rule_id)));
    }
    assert_eq!(entry.index.root(), next[0].root);
}

#[tokio::test]
async fn object_sharing_never_changes_another_tenant_or_accepts_a_fork() {
    let store = SharedRules::default();
    let installed = publish(&store, vec![update(1, 2, 2), update(3, 2, 2)])
        .await
        .unwrap();
    let rules = RuleSetContent::from_rules(update(1, 2, 2).rules).unwrap();
    let other = RuleSetContent::from_rules(update(1, 2, 3).rules).unwrap();
    let mut fork = boundary(1, 2, 2);
    fork.artifact_hash[0] ^= 1;
    assert!(store.slots.share_verified(&fork, &rules).is_err());
    assert!(store
        .slots
        .share_verified(&boundary(1, 2, 2), &other)
        .is_err());
    store
        .slots
        .share_verified(&boundary(1, 2, 2), &rules)
        .unwrap();
    assert!(std::ptr::eq(
        rules.rules()[0].as_ref(),
        installed[0].entry().index.rule("r")
    ));
    assert!(!std::ptr::eq(
        rules.rules()[0].as_ref(),
        installed[1].entry().index.rule("r")
    ));
    assert!(installed.iter().all(Installed::current));
}

#[tokio::test]
async fn disjoint_publication_during_preparation_survives_rebase() {
    let store = SharedRules::default();
    let key = update(2, 3, 2).key;
    let other = Arc::new(Entry {
        head: Some(head(2)),
        touched: Some(Instant::now()),
        ..Default::default()
    });
    let injected = std::cell::Cell::new(false);
    let receipt = store
        .apply(
            vec![update(1, 2, 2)],
            InstallMode::Publish,
            deadline(),
            || {
                if !injected.replace(true) {
                    let mut entries = (*store.slots.entries.load_full()).clone();
                    entries.insert(key, other.clone());
                    store.slots.entries.store(Arc::new(entries));
                }
                true
            },
        )
        .await
        .unwrap();
    assert!(receipt[0].current());
    assert!(Arc::ptr_eq(&store.slots.entries.load()[&key], &other));
}
