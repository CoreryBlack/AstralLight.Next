use super::*;

fn id(value: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([value; 16])
}

fn active() -> BindingConfirmationRecord {
    BindingConfirmationRecord {
        confirmation_id: id(1),
        binding_id: id(2),
        rule_set_id: id(3),
        observed_version: b"v1".to_vec(),
        confirmer_user_id: id(4),
        scope: b"scope".to_vec(),
        operation_id: b"original".to_vec(),
        confirmed_at: b"10".to_vec(),
        revocation: None,
    }
}

fn input(rows: &[BindingConfirmationRecord]) -> BindingConfirmationRevocationInput<'_> {
    BindingConfirmationRevocationInput {
        binding_id: id(2),
        rule_set_id: id(3),
        beneficiary_user_id: id(5),
        confirmation_id: id(1),
        expected_set_digest: binding_confirmation_set_digest(id(2), id(3), rows).unwrap(),
        confirmations: rows,
        revoked_by: id(6),
        revoked_at: 20,
        observed_at: 20,
    }
}

#[test]
fn candidate_preserves_history_and_changes_only_target_revocation() {
    let rows = vec![active()];
    let before = rows.clone();
    let result = prepare_binding_confirmation_revocation(input(&rows)).unwrap();
    assert_eq!(rows, before);
    assert_ne!(result.before_digest(), result.after_digest());
    let mut expected = active();
    expected.revocation = Some(Removal {
        removed_at: 20,
        removed_by: id(6),
    });
    assert_eq!(result.confirmations(), &[expected]);
}

#[test]
fn rejects_stale_missing_invalid_or_future_before_images() {
    let rows = vec![active()];
    let mut stale = input(&rows);
    stale.expected_set_digest = [7; 32];
    assert!(matches!(
        prepare_binding_confirmation_revocation(stale),
        Err(BindingConfirmationRevocationError::Conflict)
    ));
    let mut missing = input(&rows);
    missing.confirmation_id = id(9);
    assert!(matches!(
        prepare_binding_confirmation_revocation(missing),
        Err(BindingConfirmationRevocationError::Conflict)
    ));
    let mut future = input(&rows);
    future.revoked_at = 21;
    assert!(matches!(
        prepare_binding_confirmation_revocation(future),
        Err(BindingConfirmationRevocationError::Invalid)
    ));
    let mut before_confirmation = input(&rows);
    before_confirmation.revoked_at = 9;
    assert!(matches!(
        prepare_binding_confirmation_revocation(before_confirmation),
        Err(BindingConfirmationRevocationError::Conflict)
    ));
    let mut self_confirmed = input(&rows);
    self_confirmed.beneficiary_user_id = id(4);
    assert!(matches!(
        prepare_binding_confirmation_revocation(self_confirmed),
        Err(BindingConfirmationRevocationError::Conflict)
    ));
}

#[test]
fn rejects_already_withdrawn_target_and_duplicate_active_rows() {
    let mut withdrawn = active();
    withdrawn.revocation = Some(Removal {
        removed_at: 11,
        removed_by: id(6),
    });
    let rows = vec![withdrawn];
    assert!(matches!(
        prepare_binding_confirmation_revocation(input(&rows)),
        Err(BindingConfirmationRevocationError::Conflict)
    ));
    let mut another = active();
    another.confirmation_id = id(7);
    let rows = vec![active(), another];
    assert!(matches!(
        prepare_binding_confirmation_revocation(input(&rows)),
        Err(BindingConfirmationRevocationError::Conflict)
    ));
}
