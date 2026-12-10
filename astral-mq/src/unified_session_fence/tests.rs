use super::*;

fn id(value: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([value; 16])
}

fn payload() -> UnifiedSessionFencePayload {
    UnifiedSessionFencePayload {
        kind: SessionFenceKind::CardSwitch,
        user_id: id(1),
        identity_card_id: id(2),
        session_id: id(3),
        family_id: id(4),
        previous_user_card_id: id(5),
        previous_tenant_id: id(6),
        target_user_card_id: id(7),
        target_tenant_id: id(8),
        previous_session_version: 11,
        session_version: 12,
        previous_session_epoch: 15,
        session_epoch: 16,
    }
}

fn context() -> SessionFenceContext {
    SessionFenceContext::new("test-region".into(), "trace-1".into()).unwrap()
}

fn same_card_payload(kind: SessionFenceKind) -> UnifiedSessionFencePayload {
    let mut value = payload();
    value.kind = kind;
    value.target_user_card_id = value.previous_user_card_id;
    value.target_tenant_id = value.previous_tenant_id;
    value
}

#[test]
fn kind_must_match_the_card_transition_shape() {
    let mut same_card_switch = payload();
    same_card_switch.target_user_card_id = same_card_switch.previous_user_card_id;
    same_card_switch.target_tenant_id = same_card_switch.previous_tenant_id;
    assert!(UnifiedSessionFence::new(id(9), same_card_switch, &context(), 1_700_000_000).is_err());
    let mut moved_refresh = same_card_payload(SessionFenceKind::SessionRefresh);
    moved_refresh.target_user_card_id = id(7);
    assert!(UnifiedSessionFence::new(id(9), moved_refresh, &context(), 1_700_000_000).is_err());
    for kind in [SessionFenceKind::SessionRefresh, SessionFenceKind::Logout] {
        let event =
            UnifiedSessionFence::new(id(9), same_card_payload(kind), &context(), 1_700_000_000)
                .unwrap();
        let decoded = UnifiedSessionFence::decode(&event.encode().unwrap()).unwrap();
        assert_eq!(decoded.payload().kind, kind);
    }
}

#[test]
fn exact_wire_round_trips_and_is_stable() {
    let event = UnifiedSessionFence::new(id(9), payload(), &context(), 1_700_000_000).unwrap();
    let wire = event.encode().unwrap();
    let decoded = UnifiedSessionFence::decode(&wire).unwrap();
    assert_eq!(decoded.payload(), &payload());
    assert_eq!(decoded.operation_id().unwrap(), id(9));
    assert_eq!(decoded.context().unwrap(), context());
    assert_eq!(
        wire,
        UnifiedSessionFence::new(id(9), payload(), &context(), 1_700_000_000)
            .unwrap()
            .encode()
            .unwrap()
    );
    assert_ne!(
        wire,
        UnifiedSessionFence::new(id(9), payload(), &context(), 1_700_000_001)
            .unwrap()
            .encode()
            .unwrap()
    );
}

#[test]
fn malformed_scope_time_or_noncanonical_messages_fail_closed() {
    let event = UnifiedSessionFence::new(id(9), payload(), &context(), 1_700_000_000).unwrap();
    let wire = event.encode().unwrap();
    let mut altered = event.envelope.clone();
    altered.payload["sessionEpoch"] = serde_json::json!(100);
    assert!(UnifiedSessionFence::decode(&serde_json::to_vec(&altered).unwrap()).is_err());
    altered = event.envelope.clone();
    altered.payload["sessionId"] = serde_json::json!(id(10));
    altered.payload_sha256 = payload_digest(&altered.payload).unwrap();
    assert!(UnifiedSessionFence::decode(&serde_json::to_vec(&altered).unwrap()).is_err());
    altered = event.envelope.clone();
    altered.message_id = id(10).to_string();
    assert!(UnifiedSessionFence::decode(&serde_json::to_vec(&altered).unwrap()).is_err());
    altered = event.envelope.clone();
    altered.tenant_id = Some(5);
    assert!(UnifiedSessionFence::decode(&serde_json::to_vec(&altered).unwrap()).is_err());
    let mut extra = wire.clone();
    extra.pop();
    extra.extend_from_slice(br#","unknown":1}"#);
    assert!(UnifiedSessionFence::decode(&extra).is_err());
    let mut whitespace = wire;
    whitespace.push(b' ');
    assert!(UnifiedSessionFence::decode(&whitespace).is_err());
    let mut changed = payload();
    changed.session_epoch += 1;
    assert!(UnifiedSessionFence::new(id(9), changed, &context(), 1_700_000_000).is_err());
    assert!(UnifiedSessionFence::new(id(0), payload(), &context(), 1_700_000_000).is_err());
    assert!(SessionFenceContext::new("bad/region".into(), "trace".into()).is_err());
    assert!(SessionFenceContext::new("region".into(), "\n".into()).is_err());
}
