use super::*;
use crate::{network::unix_ms, store::LogStore};
use reassembly::Pending;
use sha2::{Digest, Sha256};
use std::time::Instant;

/// Deterministic, non-repeating bytes for the raw frame path.
pub(crate) fn uncompressed_fixture(size: usize) -> impl Iterator<Item = u8> {
    let mut state = 17_u64;
    (0..size).map(move |_| {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (state >> 56) as u8
    })
}

fn address(origin: Instance, bytes: &[u8]) -> Address {
    Address {
        op: Id::from_bytes([28; 16]),
        origin,
        proposal: [96; 32],
        digest: Sha256::digest(bytes).into(),
        size: bytes.len() as u32,
        restriction: true,
    }
}

#[test]
fn a07_exact_offsets_duplicate_reorder_and_expiry_do_not_ack_a_gap() {
    let source = Instance::fresh(1);
    let mut input = vec![11; 2 * PART + 7];
    input[PART] = 12;
    let key = address(source, &input);
    let mut queue = Pending::default();
    let id = Uuid::new_v4();
    let now = Instant::now();
    let parts = input.chunks(PART).collect::<Vec<_>>();
    for i in [1, 1, 2] {
        assert!(queue
            .accept(id, source, key, (i * PART) as u32, parts[i], now)
            .unwrap()
            .is_none());
    }
    assert_eq!(
        queue.accept(id, source, key, PART as u32, parts[0], now),
        Err(Error::Conflict)
    );
    assert_eq!(
        queue.accept(id, Instance::fresh(1), key, 0, parts[0], now),
        Err(Error::Conflict)
    );
    assert_eq!(
        queue.accept(id, source, key, 1, parts[0], now),
        Err(Error::Invalid)
    );
    assert_eq!(queue.missing(id, source, key).unwrap(), Some(vec![0]));
    assert_eq!(
        queue.missing(id, Instance::fresh(1), key),
        Err(Error::Conflict)
    );
    let complete = queue
        .accept(id, source, key, 0, parts[0], now)
        .unwrap()
        .unwrap();
    assert_eq!(&*complete, &input);
    assert!(queue.missing(id, source, key).unwrap().is_none());
    assert!(key.matches(&complete));
    for (i, part) in parts.iter().take(2).enumerate() {
        assert!(queue
            .accept(id, source, key, (i * PART) as u32, part, now)
            .unwrap()
            .is_none())
    }
    assert_eq!(queue.missing(id, source, key).unwrap(), Some(vec![2]));
    assert!(queue
        .accept(
            id,
            source,
            key,
            (2 * PART) as u32,
            parts[2],
            now + Duration::from_secs(60)
        )
        .unwrap()
        .is_none());
    assert_eq!(queue.missing(id, source, key).unwrap(), Some(vec![0, 1]));
}

#[test]
fn only_the_proved_body_can_continue_a_partial_without_extending_its_reservation() {
    let source = Instance::fresh(1);
    let mirror = Instance::fresh(3);
    let now = Instant::now();
    let bytes = uncompressed_fixture(2 * PART + 51).collect::<Vec<_>>();
    let key = address(source, &bytes);
    let old = Uuid::new_v4();
    let next = Uuid::new_v4();
    let switched = Uuid::new_v4();
    let mut q = Pending::default();
    assert!(q.resume(old, source, key, now).unwrap().is_empty());
    assert!(q
        .accept(old, source, key, PART as u32, &bytes[PART..2 * PART], now)
        .unwrap()
        .is_none());
    for wrong in [
        Address {
            origin: Instance::fresh(1),
            ..key
        },
        Address {
            proposal: [3; 32],
            ..key
        },
        Address {
            digest: [4; 32],
            ..key
        },
        Address {
            restriction: false,
            ..key
        },
        Address {
            size: key.size - 1,
            ..key
        },
    ] {
        assert_eq!(q.resume(next, mirror, wrong, now), Err(Error::Conflict));
    }
    assert_eq!(q.missing(old, source, key).unwrap(), Some(vec![0, 2]));
    assert_eq!(q.gap(old, 2 * PART), Some(vec![0]));
    assert!(q.gap(old, 2 * PART).is_none());
    assert_eq!(q.resume(next, mirror, key, now).unwrap(), vec![0, 2]);
    assert_eq!(q.missing(next, source, key), Err(Error::Conflict));
    assert_eq!(
        q.accept(old, source, key, 0, &bytes[..PART], now),
        Err(Error::Capacity)
    );
    assert!(q
        .accept(next, mirror, key, 0, &bytes[..PART], now)
        .unwrap()
        .is_none());
    assert_eq!(q.resume(switched, source, key, now).unwrap(), vec![2]);
    let complete = q
        .accept(
            switched,
            source,
            key,
            (2 * PART) as u32,
            &bytes[2 * PART..],
            now,
        )
        .unwrap()
        .unwrap();
    assert_eq!(complete.as_slice(), bytes);
    assert!(key.matches(&complete));
    assert!(q
        .accept(old, source, key, 0, &bytes[..PART], now)
        .unwrap()
        .is_none());
    assert_eq!(
        q.resume(next, mirror, key, now + Duration::from_secs(59))
            .unwrap(),
        vec![1, 2]
    );
    assert!(q
        .resume(switched, source, key, now + Duration::from_secs(60))
        .unwrap()
        .is_empty());
    assert!(q.missing(next, mirror, key).unwrap().is_none());
}

#[test]
fn one_offer_authenticates_the_exact_receiver_boot_and_its_independent_reply_nonce() {
    let origin = Instance::fresh(1);
    let left = Instance::fresh(2);
    let right = Instance::fresh(3);
    let first = Uuid::new_v4();
    let second = Uuid::new_v4();
    let signer = SigningKey::from_bytes(&[1; 32]);
    let roster = Roster {
        cluster: [7; 32],
        members: (1..=4)
            .map(|n| {
                (
                    n,
                    SigningKey::from_bytes(&[n as u8; 32])
                        .verifying_key()
                        .to_bytes(),
                )
            })
            .collect(),
    };
    let material = vec![66; 2 * PART + 11];
    let key = address(origin, &material);
    let mut offer = Transfer::new(
        roster.cluster,
        origin,
        left,
        first,
        key,
        Packet::Chunk {
            pull: false,
            offset: 0,
            bytes: material.clone(),
        },
    )
    .unwrap();
    offer.copies.push((right, second));
    let signed = offer.encode(&signer).unwrap();
    let read = |dest| Transfer::decode(&signed, &roster, dest, offer.at);
    for (receiver, id) in [(left, first), (right, second)] {
        let received = read(receiver).unwrap();
        assert_eq!(received.nonce, id);
        assert_eq!(received.target, receiver);
        assert!(matches!(received.packet,Packet::Chunk{bytes,..} if bytes==material));
    }
    assert!(read(Instance::fresh(3)).is_err());
    assert!(read(Instance::fresh(4)).is_err());
    let rejected =
        |o: &Transfer| Transfer::decode(&o.encode(&signer).unwrap(), &roster, right, o.at).is_err();
    offer.copies.push((right, Uuid::new_v4()));
    assert!(rejected(&offer));
    offer.copies.pop();
    offer.packet = Packet::Stored(Custody::sign(roster.cluster, key, origin, &signer).unwrap());
    assert!(rejected(&offer));
    offer.packet = Packet::Fetch { parts: vec![1] };
    assert!(rejected(&offer));
    offer.packet = Packet::Chunk {
        pull: true,
        offset: 0,
        bytes: material,
    };
    assert!(rejected(&offer));
}

#[test]
fn authenticated_transfer_binds_exact_boot_source_domain_and_deadline() {
    let src = Instance::fresh(1);
    let dst = Instance::fresh(2);
    let signer = SigningKey::from_bytes(&[19; 32]);
    let r = Roster {
        cluster: [2; 32],
        members: std::collections::BTreeMap::from([
            (1, signer.verifying_key().to_bytes()),
            (
                2,
                SigningKey::from_bytes(&[25; 32]).verifying_key().to_bytes(),
            ),
        ]),
    };
    let data = vec![9; PART];
    let key = address(src, &data);
    let now = unix_ms().unwrap();
    let mut t = Transfer::new(
        r.cluster,
        src,
        dst,
        Uuid::new_v4(),
        key,
        Packet::Chunk {
            pull: false,
            offset: 0,
            bytes: data,
        },
    )
    .unwrap();
    t.at = now;
    let mut frame = t.encode(&signer).unwrap();
    assert!(frame.len() < PART / 8);
    let restored = Transfer::decode(&frame, &r, dst, now + 59_999).unwrap();
    assert!(matches!(restored.packet, Packet::Chunk {bytes, ..} if bytes == vec![9; PART]));
    let raw = uncompressed_fixture(PART).collect::<Vec<_>>();
    let plain = Transfer::new(
        r.cluster,
        src,
        dst,
        Uuid::new_v4(),
        address(src, &raw),
        Packet::Chunk {
            pull: false,
            offset: 0,
            bytes: raw.clone(),
        },
    )
    .unwrap();
    let raw_frame = plain.encode(&signer).unwrap();
    assert!((PART..=frame::LIMIT).contains(&raw_frame.len()));
    let received = Transfer::decode(&raw_frame, &r, dst, plain.at).unwrap();
    assert!(matches!(received.packet, Packet::Chunk {bytes, ..} if bytes == raw));
    assert!(Transfer::decode(&frame, &r, dst, now + 60_000).is_err());
    assert!(Transfer::decode(&frame, &r, Instance::fresh(2), now).is_err());
    frame[0] ^= 1;
    assert!(Transfer::decode(&frame, &r, dst, now).is_err());
    t.sender = Instance::fresh(1);
    assert!(Transfer::decode(&t.encode(&signer).unwrap(), &r, dst, now).is_err());
    let c = Custody::sign(r.cluster, key, src, &signer).unwrap();
    c.verify(&r, key).unwrap();
    let mut changed = key;
    changed.origin = Instance::fresh(1);
    assert!(c.verify(&r, changed).is_err());
    changed = key;
    changed.size -= 1;
    assert!(c.verify(&r, changed).is_err());
}

#[tokio::test]
async fn custody_survives_restart_rejects_mismatched_content_and_repeated_ids() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("copy.redb");
    let signer = SigningKey::from_bytes(&[71; 32]);
    let r = Roster {
        cluster: [8; 32],
        members: std::collections::BTreeMap::from([(1, signer.verifying_key().to_bytes())]),
    };
    let s = LogStore::open(&p, &r, 1, true).unwrap().content;
    let data = Arc::new(vec![7; 3 * PART + 1]);
    let k = address(Instance::fresh(1), &data);
    assert!(s.load_body(k).await.unwrap().is_none());
    let mut changed = (*data).clone();
    changed[PART] = 8;
    assert_eq!(
        s.hold_body(k, Arc::new(changed)).await,
        Err(Error::Conflict)
    );
    assert!(s.load_body(k).await.unwrap().is_none());
    s.hold_body(k, data.clone()).await.unwrap();
    s.hold_body(k, data.clone()).await.unwrap();
    let mut wrong = k;
    wrong.proposal[0] ^= 1;
    assert_eq!(s.hold_body(wrong, data.clone()).await, Err(Error::Conflict));
    drop(s);
    let s = LogStore::open(&p, &r, 1, false).unwrap().content;
    assert!(s.load_body(wrong).await.is_err());
    let stored = s.load_body(k).await.unwrap().unwrap();
    assert_eq!(stored.address(), k);
    assert_eq!(stored.bytes(), data.as_slice());
}

#[derive(Default)]
pub(super) struct Loss {
    pub(super) hold_repair: std::sync::OnceLock<Id>,
    operation: std::sync::OnceLock<Id>,
    sent: std::sync::atomic::AtomicUsize,
    dropped: AtomicBool,
    lost_receipt: AtomicBool,
}
impl Loss {
    pub(super) fn chunk(&self, op: Id, offset: u32, len: usize) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        if self.operation.get() != Some(&op) {
            return false;
        }
        self.sent.fetch_add(len, Relaxed);
        offset as usize == PART && !self.dropped.swap(true, Relaxed)
    }
    pub(super) fn receipt(&self, op: Id) -> bool {
        self.operation.get() == Some(&op)
            && !self
                .lost_receipt
                .swap(true, std::sync::atomic::Ordering::Relaxed)
    }
}
impl Lane {
    pub(crate) fn hold_repair_past_first_io_timeout(&self, op: Id) {
        self.link.loss.hold_repair.set(op).unwrap();
    }
    pub(crate) fn lose_part_and_receipt(&self, op: Id) {
        self.link.loss.operation.set(op).unwrap();
    }
    pub(crate) fn verify_selective_repair(&self, op: Id, size: usize) {
        use std::sync::atomic::Ordering::Relaxed;
        let loss = &self.link.loss;
        if loss.operation.get() != Some(&op) {
            return;
        }
        assert!(loss.dropped.load(Relaxed));
        assert!(loss.lost_receipt.load(Relaxed));
        let sent = loss.sent.load(Relaxed);
        assert_eq!(sent, size + PART, "only one missing frame may be replayed");
        eprintln!(
            "RESUMED bytes={size} retry_bytes={} lost_receipt=true",
            sent - size
        );
    }
}

#[test]
fn repair_hints_cannot_assert_custody_or_request_unaligned_parts() {
    let src = Instance::fresh(1);
    let dst = Instance::fresh(2);
    let signer = SigningKey::from_bytes(&[74; 32]);
    let pins = Roster {
        cluster: [2; 32],
        members: std::collections::BTreeMap::from([(2, signer.verifying_key().to_bytes())]),
    };
    let key = address(src, &vec![8; 2 * PART + 1]);
    let now = unix_ms().unwrap();
    let valid = |round, parts| {
        let mut t = Transfer::new(
            pins.cluster,
            dst,
            src,
            Uuid::new_v4(),
            key,
            Packet::Need { round, parts },
        )
        .unwrap();
        t.at = now;
        Transfer::decode(&t.encode(&signer).unwrap(), &pins, src, now).is_ok()
    };
    assert!(valid(1, vec![0, 2]));
    assert!(!valid(0, vec![0]));
    assert!(!valid(REPAIRS + 1, vec![0]));
    assert!(!valid(1, vec![]));
    assert!(!valid(1, vec![0, 0]));
    assert!(!valid(1, vec![2, 1]));
    assert!(!valid(1, vec![3]));
}
