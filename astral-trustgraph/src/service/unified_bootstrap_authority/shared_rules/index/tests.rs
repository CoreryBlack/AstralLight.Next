use super::*;
use astral_types::unified_authorization::RuleEffect;

fn rules(n: usize) -> Vec<Rule> {
    (0..n)
        .map(|i| Rule {
            rule_id: format!("rule-{i}"),
            resource: "invoice".into(),
            action: "read".into(),
            effect: RuleEffect::Allow,
            validity: None,
            owner_scope: Default::default(),
            tenant_scope: Default::default(),
        })
        .collect()
}

#[test]
fn one_change_at_capacity_hashes_one_rule_and_twelve_branches() {
    let mut index = Index::default();
    assert_eq!(index.apply(rules(4096)), 4096);
    let old = index.root();
    let untouched = std::ptr::from_ref(index.rules["rule-1"].as_ref());
    let modified = std::ptr::from_ref(index.rules["rule-42"].as_ref());
    let mut changed = index.rules["rule-42"].as_ref().clone();
    changed.effect = RuleEffect::Deny;
    let next = vec![changed];
    assert!(index.can_patch(&next, &[]));
    let leaves = LEAVES.get();
    let branches = BRANCHES.get();
    assert_eq!(index.patch(next, vec![]), 1);
    assert_eq!(LEAVES.get() - leaves, 1);
    assert_eq!(BRANCHES.get() - branches, 12);
    assert_eq!(
        untouched,
        std::ptr::from_ref(index.rules["rule-1"].as_ref())
    );
    assert_eq!(
        modified,
        std::ptr::from_ref(index.rules["rule-42"].as_ref())
    );
    assert_ne!(old, index.root());
    let mut rebuilt = Index::default();
    let mut next = rules(4096);
    next[42].effect = RuleEffect::Deny;
    next.reverse();
    rebuilt.apply(next);
    assert_eq!(index.root(), rebuilt.root());
}

#[test]
fn deletion_retarget_and_noop_preserve_exact_index_and_root() {
    let mut index = Index::default();
    index.apply(rules(120));
    let mut next = rules(119);
    next[1].action = "write".into();
    assert_eq!(index.apply(next.clone()), 2);
    let read = ("invoice".to_string(), "read".to_string());
    let write = ("invoice".to_string(), "write".to_string());
    assert!(!index.actions[&read].contains("rule-1"));
    assert!(!index.actions[&read].contains("rule-119"));
    assert!(index.actions[&write].contains("rule-1"));
    let leaves = LEAVES.get();
    assert_eq!(index.apply(next.clone()), 0);
    assert_eq!(LEAVES.get(), leaves);
    let mut rebuilt = Index::default();
    rebuilt.apply(next);
    assert_eq!(index.root(), rebuilt.root());
    index.apply(vec![]);
    assert_eq!(index.root(), EMPTY);
    assert!(index.nodes.is_empty() && index.buckets.is_empty() && index.actions.is_empty());
}

#[test]
fn shared_capacity_patch_keeps_other_objects_and_rehashes_one_path() {
    let mut index = Index::default();
    index.apply(rules(4096));
    let verified = RuleSetContent::from_rules(rules(4096)).unwrap();
    let leaves = LEAVES.get();
    let branches = BRANCHES.get();
    assert!(index.share(&verified));
    let mut changed = verified.rules()[42].as_ref().clone();
    changed.effect = RuleEffect::Deny;
    assert!(index.can_patch(std::slice::from_ref(&changed), &[]));
    assert_eq!(index.patch(vec![changed], vec![]), 1);
    assert_eq!(LEAVES.get() - leaves, 1);
    assert_eq!(BRANCHES.get() - branches, 12);
    for rule in verified.rules() {
        let published = index.rule(&rule.rule_id);
        if rule.rule_id == "rule-42" {
            assert_eq!(published.effect, RuleEffect::Deny);
            assert_eq!(rule.effect, RuleEffect::Allow);
            assert!(!std::ptr::eq(published, rule.as_ref()));
        } else {
            assert!(std::ptr::eq(published, rule.as_ref()));
        }
    }
}

#[test]
fn surviving_rules_do_not_pin_replaced_or_deleted_rules() {
    let mut index = Index::default();
    index.apply(rules(4096));
    let verified = RuleSetContent::from_rules(rules(4096)).unwrap();
    assert!(index.share(&verified));
    let removed = Arc::downgrade(&verified.rules()[0]);
    let reader = Arc::clone(&verified.rules()[1]);
    let changed = Arc::downgrade(&reader);
    let retained = Arc::downgrade(&verified.rules()[2]);
    drop(verified);
    let mut next = reader.as_ref().clone();
    next.effect = RuleEffect::Deny;
    assert_eq!(index.patch(vec![next], vec!["rule-0".into()]), 2);
    assert!(removed.upgrade().is_none());
    assert_eq!(reader.effect, RuleEffect::Allow);
    assert_eq!(index.rule("rule-1").effect, RuleEffect::Deny);
    drop(reader);
    assert!(changed.upgrade().is_none());
    assert!(Arc::ptr_eq(
        &retained.upgrade().unwrap(),
        &index.rules["rule-2"]
    ));
}
