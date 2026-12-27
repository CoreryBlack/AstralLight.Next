//! Differential checks for the direct DarkStar mutations used by the replica.
//! The reference rebuild never consumes a SQL delta or a host-supplied index.
use super::ReplicaCandidate;
use astral_authorization_root::{
    memory_v1_db_rows::{
        BindingConfirmationRow, BindingLayer, BindingRow, IdentityCardRow, RuleSetRow,
        RuleSetVersionRow, TenantRow, UserCardRow, UserCardStatus, UserRow,
    },
    memory_v1_hamt::CandidateBudget,
};
use astral_authorization_root::{
    memory_v1_db_rows::{CandidateRows, RuleSetStatus},
    memory_v1_root::ManagementMutationV2 as Change,
};
fn build(rows: CandidateRows) -> ReplicaCandidate {
    ReplicaCandidate::from_snapshot(
        rows,
        CandidateBudget {
            max_table_rows: 32,
            max_bindings_per_read: 8,
        },
        || Some(256 * 1024 * 1024),
    )
    .unwrap()
}
fn fixture() -> CandidateRows {
    let user_id = [1; 16];
    let tenant_id = [2; 16];
    let mut source = CandidateRows {
        users: vec![UserRow { user_id }],
        identity_cards: vec![IdentityCardRow {
            identity_card_id: [3; 16],
            user_id,
        }],
        tenants: vec![TenantRow {
            tenant_id,
            parent_tenant_id: None,
        }],
        user_cards: vec![UserCardRow {
            user_card_id: [9; 16],
            user_id: [1; 16],
            tenant_id: [2; 16],
            status: UserCardStatus::Active,
        }],
        rule_sets: vec![RuleSetRow {
            rule_set_id: [5; 16],
            owner_tenant_id: [2; 16],
            current_version_bytes: Vec::new(),
            status: astral_authorization_root::memory_v1_db_rows::RuleSetStatus::Active,
        }],
        rule_set_versions: vec![RuleSetVersionRow {
            rule_set_id: [5; 16],
            version_bytes: vec![1],
            content_bytes: vec![1],
            timestamp_bytes: vec![1],
            hash_input_bytes: vec![1],
            hash_bytes: vec![1],
        }],
        bindings: vec![BindingRow {
            binding_id: [6; 16],
            user_card_id: [9; 16],
            rule_set_id: [5; 16],
            binding_layer: BindingLayer::Base,
            valid_from: None,
            valid_until: None,
            owner_scope: Default::default(),
            tenant_scope: Default::default(),
            removed_at: None,
            removed_by: None,
        }],
        ..Default::default()
    };
    use astral_authorization_root::memory_v1_rules::canonical_rule_set_version_bytes;
    use sha2::{Digest, Sha256};

    let version = &mut source.rule_set_versions[0];
    version.content_bytes =
        br#"{"rules":[{"ruleId":"R9","resource":"document","action":"read","effect":"ALLOW"}]}"#
            .to_vec();
    version.hash_input_bytes = canonical_rule_set_version_bytes(
        &version.version_bytes,
        &version.content_bytes,
        &version.timestamp_bytes,
    );
    version.hash_bytes = Sha256::digest(&version.hash_input_bytes).to_vec();
    source.binding_confirmations.push(BindingConfirmationRow {
        confirmation_id: [7; 16],
        binding_id: [6; 16],
        rule_set_id: [5; 16],
        version_bytes: vec![1],
        confirmer_user_id: [1; 16],
        scope_bytes: vec![1],
        operation_id: vec![1],
        confirmed_at_bytes: vec![1],
        revoked_at: None,
        revoked_by: None,
    });
    source.rule_sets[0].current_version_bytes = vec![1];
    source.rule_set_change_confirmations.push(
        astral_authorization_root::memory_v1_db_rows::RuleSetChangeConfirmationRow {
            confirmation_id: [8; 16],
            rule_set_id: [5; 16],
            version_bytes: vec![1],
            confirmer_user_id: [1; 16],
            affected_scope_bytes: vec![1],
            operation_id: vec![1],
            confirmed_at_bytes: vec![1],
            revoked_at: None,
            revoked_by: None,
        },
    );
    source
}

fn advance(
    previous: &ReplicaCandidate,
    source: &CandidateRows,
    change: Change,
) -> ReplicaCandidate {
    let original = previous.digest();
    let next = previous.apply(&change).unwrap();
    assert_eq!(next.digest(), build(source.clone()).digest());
    assert_eq!(previous.digest(), original);
    assert_ne!(next.digest(), original);
    next
}
fn revoke(id: [u8; 16], at: i64) -> Change {
    Change::ConfirmationRevoke {
        confirmation_id: id,
        revoked_at: at,
        revoked_by: [1; 16],
    }
}
#[test]
fn principal_append_matches_cold_and_rejects_reuse_and_orphans() {
    let mut source = fixture();
    let base = build(source.clone());
    let user_id = [71; 16];
    let mut rows = CandidateRows {
        users: vec![UserRow { user_id }],
        ..Default::default()
    };
    assert!(base
        .append_principals(rows.users.clone(), rows.identity_cards.clone())
        .is_err());
    rows.identity_cards.push(IdentityCardRow {
        user_id: [72; 16],
        identity_card_id: [73; 16],
    });
    assert!(base
        .append_principals(rows.users.clone(), rows.identity_cards.clone())
        .is_err());
    rows.identity_cards[0].user_id = user_id;
    let next = base
        .append_principals(rows.users.clone(), rows.identity_cards.clone())
        .unwrap();
    assert!(base.objects().user(user_id).is_none());
    assert!(next
        .append_principals(rows.users.clone(), rows.identity_cards.clone())
        .is_err());
    source.users.extend(rows.users);
    source.identity_cards.extend(rows.identity_cards);
    assert_eq!(next.digest(), build(source).digest());
}

#[test]
fn initial_unbound_issuance_is_a_private_context_append() {
    let mut source = fixture();
    let user_id = [80; 16];
    source.users.push(UserRow { user_id });
    source.identity_cards.push(IdentityCardRow {
        identity_card_id: [81; 16],
        user_id,
    });
    let original = build(source.clone());
    let card = UserCardRow {
        user_card_id: [82; 16],
        user_id,
        tenant_id: [2; 16],
        status: UserCardStatus::Active,
    };
    // Local management still requires existing membership. The replica
    // reconstructs the owner's signed creation, with no new bindings.
    assert!(original
        .apply(&Change::UserCardCreate { row: card.clone() })
        .is_err());
    for invalid in [
        UserCardRow {
            user_id: [110; 16],
            ..card.clone()
        },
        UserCardRow {
            tenant_id: [110; 16],
            ..card.clone()
        },
        UserCardRow {
            status: UserCardStatus::Disabled,
            ..card.clone()
        },
    ] {
        assert!(original.append_unbound_card(invalid).is_err());
    }
    let issued = original.append_unbound_card(card.clone()).unwrap();
    assert_eq!(
        issued
            .objects()
            .validate_serving_delta(std::iter::empty(), [card.user_card_id].into_iter())
            .unwrap()
            .into_iter()
            .collect::<Vec<_>>(),
        vec![card.user_card_id]
    );
    assert!(original.objects().user_card(card.user_card_id).is_none());
    assert!(issued
        .objects()
        .card_candidate(card.user_card_id)
        .unwrap()
        .bindings
        .is_empty());
    assert!(issued.append_unbound_card(card.clone()).is_err());
    source.user_cards.push(card);
    assert_eq!(issued.digest(), build(source).digest());
}

#[test]
fn incremental_binding_lifecycle_matches_cold_root() {
    let mut source = fixture();
    let original = build(source.clone());
    let mut binding = source.bindings[0].clone();
    binding.binding_id = [11; 16];
    let mut confirmation = source.binding_confirmations[0].clone();
    confirmation.binding_id = binding.binding_id;
    confirmation.confirmation_id = [12; 16];
    confirmation.operation_id = vec![2];
    source.bindings.push(binding);
    source.binding_confirmations.push(confirmation);
    let bind = |s: &CandidateRows| Change::BindingCreate {
        row: s.bindings[1].clone(),
        confirmation: s.binding_confirmations[1].clone(),
    };
    assert!(original.apply(&bind(&source)).is_err());
    let mut second_card = source.user_cards[0].clone();
    second_card.user_card_id = [10; 16];
    source.user_cards.push(second_card);
    source.bindings[1].user_card_id = [10; 16];
    let issued = original
        .append_unbound_card(source.user_cards[1].clone())
        .unwrap();
    let bound = advance(&issued, &source, bind(&source));
    source.binding_confirmations[1].revoked_at = Some(3);
    source.binding_confirmations[1].revoked_by = Some([1; 16]);
    let revoked = advance(&bound, &source, revoke([12; 16], 3));
    let mut confirmed = source.binding_confirmations[0].clone();
    confirmed.binding_id = [11; 16];
    confirmed.confirmation_id = [13; 16];
    confirmed.operation_id = vec![4];
    source.binding_confirmations.push(confirmed);
    let reconfirmed = advance(
        &revoked,
        &source,
        Change::ConfirmationCreate {
            row: source.binding_confirmations[2].clone(),
        },
    );
    let mut batch = source.clone();
    for item in &mut batch.binding_confirmations {
        if item.revoked_at.is_none() {
            item.revoked_at = Some(5);
            item.revoked_by = Some([1; 16]);
        }
    }
    let first = reconfirmed
        .apply(&revoke(batch.binding_confirmations[0].confirmation_id, 5))
        .unwrap();
    let unconfirmed = advance(&first, &batch, revoke([13; 16], 5));
    for (index, mut item) in source.binding_confirmations[..2]
        .iter()
        .cloned()
        .enumerate()
    {
        item.confirmation_id = [20 + index as u8; 16];
        item.operation_id = vec![6 + index as u8];
        item.revoked_at = None;
        item.revoked_by = None;
        batch.binding_confirmations.push(item);
    }
    let confirm = |s: &CandidateRows| Change::ConfirmationBatch {
        rows: s.binding_confirmations[3..].to_vec(),
    };
    advance(&unconfirmed, &batch, confirm(&batch));
    batch
        .binding_confirmations
        .last_mut()
        .unwrap()
        .confirmer_user_id = [99; 16];
    assert!(unconfirmed.apply(&confirm(&batch)).is_err());
    assert_eq!(reconfirmed.digest(), build(source.clone()).digest());
    source.bindings[1].removed_at = Some(5);
    source.bindings[1].removed_by = Some([1; 16]);
    advance(
        &reconfirmed,
        &source,
        Change::BindingRemove {
            binding_id: [11; 16],
            removed_at: 5,
            removed_by: [1; 16],
        },
    );
}

#[test]
fn incremental_rule_lifecycle_matches_cold_root() {
    use astral_authorization_root::memory_v1_rules::canonical_rule_set_version_bytes;
    use sha2::{Digest, Sha256};
    let mut source = fixture();
    let original = build(source.clone());
    let mut set = source.rule_sets[0].clone();
    let mut version = source.rule_set_versions[0].clone();
    let mut proof = source.rule_set_change_confirmations[0].clone();
    set.rule_set_id = [15; 16];
    version.rule_set_id = set.rule_set_id;
    proof.rule_set_id = set.rule_set_id;
    proof.confirmation_id = [16; 16];
    proof.operation_id = vec![2];
    source.rule_sets.push(set);
    source.rule_set_versions.push(version.clone());
    source.rule_set_change_confirmations.push(proof.clone());
    let created = advance(
        &original,
        &source,
        Change::RuleSetCreate {
            rule_set: source.rule_sets[1].clone(),
            version: version.clone(),
            change_confirmation: proof.clone(),
        },
    );
    version.version_bytes = vec![2];
    version.hash_input_bytes = canonical_rule_set_version_bytes(
        &version.version_bytes,
        &version.content_bytes,
        &version.timestamp_bytes,
    );
    version.hash_bytes = Sha256::digest(&version.hash_input_bytes).to_vec();
    proof.version_bytes = version.version_bytes.clone();
    proof.confirmation_id = [17; 16];
    proof.operation_id = vec![3];
    source.rule_sets[1].current_version_bytes = version.version_bytes.clone();
    source.rule_set_versions.push(version);
    source.rule_set_change_confirmations.push(proof);
    let published = advance(
        &created,
        &source,
        Change::VersionPublish {
            rule_set_id: [15; 16],
            version_row: source.rule_set_versions[2].clone(),
            new_current_version: vec![2],
            change_confirmation: source.rule_set_change_confirmations[2].clone(),
        },
    );
    source.rule_set_change_confirmations[2].revoked_at = Some(4);
    source.rule_set_change_confirmations[2].revoked_by = Some([1; 16]);
    // Revoking the only confirmation of the selected version must
    // prevent serving. Historical revocation still has a valid successor.
    let revoke = |id| Change::RuleSetChangeConfirmationRevoke {
        confirmation_id: [id; 16],
        revoked_at: 4,
        revoked_by: [1; 16],
    };
    assert!(!published.apply(&revoke(17)).is_ok_and(|r| r
        .objects()
        .validate_serving_delta([[15; 16]].into_iter(), std::iter::empty())
        .is_ok()));
    source.rule_set_change_confirmations[2].revoked_at = None;
    source.rule_set_change_confirmations[2].revoked_by = None;
    source.rule_set_change_confirmations[1].revoked_at = Some(4);
    source.rule_set_change_confirmations[1].revoked_by = Some([1; 16]);
    let revoked = advance(&published, &source, revoke(16));
    source.rule_sets[1].status = RuleSetStatus::Retired;
    advance(
        &revoked,
        &source,
        Change::RuleSetRetire {
            rule_set_id: [15; 16],
        },
    );
}

#[test]
fn issue_and_disable_match_cold_snapshots_without_mutating_predecessor() {
    let mut source = fixture();
    let user_id = [1; 16];
    let tenant_id = [2; 16];
    let original = build(source.clone());
    let card = UserCardRow {
        user_card_id: [4; 16],
        tenant_id,
        user_id,
        status: UserCardStatus::Active,
    };
    let issued = original.append_unbound_card(card.clone()).unwrap();
    source.user_cards.push(card.clone());
    assert_eq!(issued.digest(), build(source.clone()).digest());
    assert!(original.objects().user_card([4; 16]).is_none());
    let mut disabled = card;
    disabled.status = UserCardStatus::Disabled;
    let status = |status| Change::UserCardStatus {
        user_card_id: [4; 16],
        status,
    };
    let next = issued.apply(&status(UserCardStatus::Disabled)).unwrap();
    source.user_cards[1] = disabled.clone();
    assert_eq!(next.digest(), build(source.clone()).digest());
    source.user_cards[1].status = UserCardStatus::Active;
    assert_eq!(
        advance(&next, &source, status(UserCardStatus::Active)).digest(),
        issued.digest()
    );
    assert!(issued.objects().is_user_card_active([4; 16]));
    assert!(!next.objects().is_user_card_active([4; 16]));
    disabled.tenant_id = [9; 16];
    assert!(issued.append_unbound_card(disabled).is_err());
}
