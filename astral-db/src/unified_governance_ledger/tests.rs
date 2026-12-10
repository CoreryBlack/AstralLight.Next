use super::*;

fn id(value: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([value; 16])
}

fn fixture() -> (BatchLedgerHeader, Vec<BatchLedgerItem>) {
    let actor = CandidateIdentity {
        user_id: id(1),
        identity_card_id: id(2),
        user_card_id: id(3),
        tenant_id: id(4),
    };
    let events = vec![
        GovernanceEvent {
            schema_version: 1,
            operation_id: id(10),
            message_id: id(11),
            tenant_id: id(4),
            kind: GovernanceEventKind::CardBindingChanged,
            aggregate_id: id(6),
            previous_generation: NonZeroU64::new(1).unwrap(),
            next_generation: NonZeroU64::new(2).unwrap(),
            change_digest: [12; 32],
        },
        GovernanceEvent {
            schema_version: 1,
            operation_id: id(13),
            message_id: id(14),
            tenant_id: id(4),
            kind: GovernanceEventKind::CardBindingChanged,
            aggregate_id: id(6),
            previous_generation: NonZeroU64::new(2).unwrap(),
            next_generation: NonZeroU64::new(3).unwrap(),
            change_digest: [15; 32],
        },
    ];
    let header = BatchLedgerHeader {
        batch_id: id(9),
        actor,
        target_tenant_id: id(4),
        operation_count: 2,
        batch_digest: governance_batch_digest(id(9), actor, id(4), &events).unwrap(),
        admission_digest: [16; 32],
        scope_digest: [17; 32],
        committed_at: 100,
    };
    let items = events
        .into_iter()
        .enumerate()
        .map(|(ordinal, event)| BatchLedgerItem {
            ordinal: ordinal as u16,
            actor,
            audit_admission_digest: Some(header.admission_digest),
            audit_scope_digest: Some(header.scope_digest),
            audit_change_hash: Some(event.change_digest),
            audit_change_len: Some(100),
            confirmation_id: Some(id(18)),
            outbox_message_id: Some(event.message_id),
            outbox_state: Some(OutboxState::Pending),
            event,
            committed_at: 100,
        })
        .collect();
    (header, items)
}

#[test]
fn complete_batch_captures_all_correlated_rows() {
    let (header, items) = fixture();
    let capture = validate_capture(header.clone(), items.clone()).unwrap();
    assert_eq!(capture.header, header);
    assert_eq!(capture.items, items);
}

#[test]
fn missing_audit_outbox_and_partial_batch_are_rejected() {
    let (header, items) = fixture();
    let mut missing_audit = items.clone();
    missing_audit[0].audit_admission_digest = None;
    assert!(matches!(
        validate_capture(header.clone(), missing_audit),
        Err(BatchLedgerError::Incomplete)
    ));
    let mut wrong_message = items.clone();
    wrong_message[0].outbox_message_id = Some(id(99));
    assert!(matches!(
        validate_capture(header.clone(), wrong_message),
        Err(BatchLedgerError::Incomplete)
    ));
    assert!(matches!(
        validate_capture(header, items[..1].to_vec()),
        Err(BatchLedgerError::Incomplete)
    ));
}

#[test]
fn foreign_actor_and_missing_ordinal_are_rejected() {
    let (header, items) = fixture();
    let mut foreign = items.clone();
    foreign[0].actor.user_card_id = id(99);
    assert!(matches!(
        validate_capture(header.clone(), foreign),
        Err(BatchLedgerError::Incomplete)
    ));
    let mut skip = items;
    skip[1].ordinal = 2;
    assert!(matches!(
        validate_capture(header, skip),
        Err(BatchLedgerError::Incomplete)
    ));
}

#[test]
fn mismatched_commit_time_and_empty_audit_associations_are_conflicts() {
    let (header, items) = fixture();
    let mut wrong_time = items.clone();
    wrong_time[0].committed_at += 1;
    assert!(matches!(
        validate_capture(header.clone(), wrong_time),
        Err(BatchLedgerError::Conflict)
    ));
    for admission in [true, false] {
        let mut empty_header = header.clone();
        let mut empty_items = items.clone();
        if admission {
            empty_header.admission_digest = [0; 32];
            for item in &mut empty_items {
                item.audit_admission_digest = Some([0; 32]);
            }
        } else {
            empty_header.scope_digest = [0; 32];
            for item in &mut empty_items {
                item.audit_scope_digest = Some([0; 32]);
            }
        }
        assert!(matches!(
            validate_capture(empty_header, empty_items),
            Err(BatchLedgerError::Conflict)
        ));
    }
}

#[test]
fn missing_or_changed_canonical_change_material_is_rejected() {
    let (header, items) = fixture();
    let mut missing = items.clone();
    missing[0].audit_change_hash = None;
    assert!(matches!(
        validate_capture(header.clone(), missing),
        Err(BatchLedgerError::Incomplete)
    ));
    let mut changed = items.clone();
    changed[0].audit_change_hash = Some([99; 32]);
    assert!(matches!(
        validate_capture(header.clone(), changed),
        Err(BatchLedgerError::Conflict)
    ));
    let mut oversized = items;
    oversized[0].audit_change_len = Some(MAX_GOVERNANCE_CHANGE_PREIMAGE_BYTES as u64 + 1);
    assert!(matches!(
        validate_capture(header, oversized),
        Err(BatchLedgerError::Conflict)
    ));
}

#[test]
fn digest_and_source_generation_conflicts_are_rejected() {
    let (header, items) = fixture();
    let mut tampered = items.clone();
    tampered[0].event.change_digest[0] ^= 1;
    assert!(matches!(
        validate_capture(header.clone(), tampered),
        Err(BatchLedgerError::Conflict)
    ));
    let mut skipped = items;
    skipped[1].event.previous_generation = NonZeroU64::new(3).unwrap();
    skipped[1].event.next_generation = NonZeroU64::new(4).unwrap();
    assert!(matches!(
        validate_capture(header, skipped),
        Err(BatchLedgerError::Conflict)
    ));
}

#[test]
fn malformed_fields_are_not_reinterpreted() {
    assert!(event_kind(b"OTHER").is_err());
    assert!(outbox_state(b"UNKNOWN").is_err());
    assert!(id_from_bytes_rejected());
    assert!(generation(u64::MAX).is_err());
}

fn id_from_bytes_rejected() -> bool {
    super::id(vec![0; 16]).is_err() && super::id(vec![1; 17]).is_err()
}
