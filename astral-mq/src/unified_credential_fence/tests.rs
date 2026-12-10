use super::*;

fn id(value: u128) -> AuthorizationId {
    AuthorizationId::from_bytes(value.to_be_bytes())
}

fn payload(sessions: Vec<AuthorizationId>) -> UnifiedCredentialFencePayload {
    UnifiedCredentialFencePayload {
        user_id: id(1),
        credential_id: id(2),
        previous_generation: 3,
        generation: 4,
        session_ids: sessions,
    }
}

#[test]
fn credential_fence_round_trips_a_bounded_complete_ordered_set() {
    let sessions = (1..=MAX_CREDENTIAL_FENCE_SESSIONS as u128)
        .map(id)
        .collect::<Vec<_>>();
    let context = SessionFenceContext::new("region-a".into(), "trace-a".into()).unwrap();
    let event =
        UnifiedCredentialFence::new(id(5), payload(sessions.clone()), &context, 1_700_000_000)
            .unwrap();
    let wire = event.encode().unwrap();
    assert!(wire.len() <= MAX_CREDENTIAL_FENCE_WIRE_BYTES);
    let decoded = UnifiedCredentialFence::decode(&wire).unwrap();
    assert_eq!(decoded.operation_id().unwrap(), id(5));
    assert_eq!(decoded.recorded_at().unwrap(), 1_700_000_000);
    assert_eq!(decoded.payload().session_ids, sessions);

    let mut padded = wire.clone();
    padded.push(b' ');
    assert!(UnifiedCredentialFence::decode(&padded).is_err());
    let mut changed: serde_json::Value = serde_json::from_slice(&wire).unwrap();
    changed["payload"]["generation"] = serde_json::json!(5);
    assert!(UnifiedCredentialFence::decode(&serde_json::to_vec(&changed).unwrap()).is_err());
}

#[test]
fn credential_fence_rejects_incomplete_or_ambiguous_shapes() {
    let context = SessionFenceContext::new("region-a".into(), "trace-a".into()).unwrap();
    for sessions in [vec![], vec![id(1), id(1)], vec![id(2), id(1)], vec![id(0)]] {
        assert!(UnifiedCredentialFence::new(id(5), payload(sessions), &context, 10).is_err());
    }
    let oversized = (1..=MAX_CREDENTIAL_FENCE_SESSIONS as u128 + 1)
        .map(id)
        .collect();
    assert!(UnifiedCredentialFence::new(id(5), payload(oversized), &context, 10).is_err());
    let mut wrong_generation = payload(vec![id(1)]);
    wrong_generation.generation += 1;
    assert!(UnifiedCredentialFence::new(id(5), wrong_generation, &context, 10).is_err());
    assert!(UnifiedCredentialFence::decode(&vec![0; MAX_CREDENTIAL_FENCE_WIRE_BYTES + 1]).is_err());
}
