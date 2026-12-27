use super::*;
use crate::signed::frame;

fn fixture() -> (SigningKey, Roster) {
    let key = SigningKey::from_bytes(&[41; 32]);
    let roster = Roster {
        cluster: [12; 32],
        members: [
            (1, key.verifying_key().to_bytes()),
            (
                2,
                SigningKey::from_bytes(&[42; 32]).verifying_key().to_bytes(),
            ),
        ]
        .into(),
    };
    (key, roster)
}

#[test]
fn signed_rpc_is_bound_to_domain_sender_recipient_cluster_bytes_and_sixty_seconds() {
    let (key, mut roster) = fixture();
    let wire = Wire {
        cluster: roster.cluster,
        to: 2,
        nonce: Uuid::new_v4(),
        timestamp: 120_000,
        body: Message::AppliedThrough(9),
    };
    let frame = frame::encode(DOMAIN, MAX_FRAME, 1, &wire, &key).unwrap();
    for now in [60_001, 179_999] {
        let (from, nonce, msg) = Wire::decode_at(&frame, &roster, 2, now).unwrap();
        assert_eq!((from, nonce), (1, wire.nonce));
        assert!(matches!(msg, Message::AppliedThrough(9)));
    }
    for t in [60_000, 180_000] {
        assert!(matches!(
            Wire::decode_at(&frame, &roster, 2, t),
            Err(Error::Invalid)
        ));
    }
    assert!(Wire::decode_at(&frame, &roster, 1, wire.timestamp).is_err());
    assert!(Wire::decode_at(&frame, &roster, 3, wire.timestamp).is_err());
    for bytes in [
        frame::encode(b"astral/restriction/v2\0", MAX_FRAME, 1, &wire, &key).unwrap(),
        frame::encode(DOMAIN, MAX_FRAME, 2, &wire, &key).unwrap(),
        frame[..frame.len() - 1].to_vec(),
        Vec::new(),
    ] {
        assert!(Wire::decode_at(&bytes, &roster, 2, wire.timestamp).is_err());
    }
    let mut changed = frame.clone();
    let offset = changed.iter().rposition(|b| *b == b'9').unwrap();
    changed[offset] = b'8';
    assert!(Wire::decode_at(&changed, &roster, 2, wire.timestamp).is_err());
    roster.cluster[7] ^= 1;
    assert!(Wire::decode_at(&frame, &roster, 2, wire.timestamp).is_err());
}

#[test]
fn checkpoint_frame_and_destination_are_bounded_before_allocation() {
    let (key, roster) = fixture();
    let part = crate::book::PART;
    let body = (0..part).map(|n| n as u8).collect::<Vec<_>>();
    let mut wire = Wire {
        cluster: roster.cluster,
        to: 2,
        nonce: Uuid::new_v4(),
        timestamp: 165_000,
        body: Message::Snapshot(InstallSnapshotRequest {
            vote: openraft::Vote::new_committed(3, 1),
            meta: Default::default(),
            offset: part as u64,
            data: body.clone(),
            done: false,
        }),
    };
    let frame = frame::encode(DOMAIN, MAX_FRAME, 1, &wire, &key).unwrap();
    assert!(frame.len() < part * 3 / 2);
    assert!(matches!(
        frame::encode(DOMAIN, frame.len() - 1, 1, &wire, &key),
        Err(Error::Capacity)
    ));
    let (_, _, msg) = Wire::decode_at(&frame, &roster, 2, wire.timestamp).unwrap();
    assert!(matches!(msg,Message::Snapshot(s) if s.data==body));
    for offset in [u64::MAX, crate::store::CHECKPOINT_LIMIT as u64] {
        let Message::Snapshot(ref mut chunk) = wire.body else {
            unreachable!()
        };
        chunk.offset = offset;
        let invalid = frame::encode(DOMAIN, MAX_FRAME, 1, &wire, &key).unwrap();
        assert!(matches!(
            Wire::decode_at(&invalid, &roster, 2, wire.timestamp),
            Err(Error::Capacity)
        ));
    }
}
