use super::super::{
    prepare_unified_authorization_request, CandidateIdentity, ObservedGatewayRequest,
    TenantRelation, UnifiedTargetCandidate,
};
use super::*;
use astral_common::unified_gateway::{
    encode_unified_gateway_headers, unified_gateway_body_digest,
    verify_unified_gateway_headers_local, UnifiedGatewayContext,
};
use astral_db::unified_rollback_source::SourceRollbackObservation;
use astral_types::unified_authorization::RollbackCheckpoint;
use policy_engine::unified_request_fence::LocalRequestFence;
use std::num::NonZeroU64;

fn id(n: u8) -> Id {
    Id::from_bytes([n; 16])
}

fn bound(tenant: u8, session: u8) -> BoundUnifiedRequest {
    let identity = CandidateIdentity {
        user_id: id(1),
        identity_card_id: id(2),
        user_card_id: id(3),
        tenant_id: id(tenant),
    };
    let actual = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "GET",
        path_and_query: "/main/api/v1/self-context",
        body: b"",
        operation_id: None,
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let context = UnifiedGatewayContext {
        identity,
        session_id: id(session),
        session_generation: NonZeroU64::MIN,
        session_epoch: NonZeroU64::MIN,
        token_id: id(8),
        family_id: id(9),
        token_expires_at: now / 1000 + 60,
        token_digest: [1; 32],
        audience: actual.audience.into(),
        method: actual.method.into(),
        path_and_query: actual.path_and_query.into(),
        body_digest: unified_gateway_body_digest(b""),
        operation_id: None,
        issued_at_ms: now,
    };
    let secret = [2; 32];
    let headers = encode_unified_gateway_headers(&secret, &context).unwrap();
    let gateway =
        verify_unified_gateway_headers_local(&secret, &headers, &actual, 30_000, 1).unwrap();
    prepare_unified_authorization_request(
        &gateway,
        "invoice",
        "read",
        UnifiedTargetCandidate::Object {
            object_key: identity.user_id.as_bytes().to_vec(),
            owner: identity.user_id,
            tenant: identity.tenant_id,
            relation: TenantRelation::Unknown,
            revision: NonZeroU64::MIN,
            valid_until: None,
        },
    )
    .unwrap()
}

fn image(tenant: u8, epoch: u64) -> Loaded {
    let fence = Arc::new(LocalRequestFence::new_with_required_service_lease(64, 64).unwrap());
    let slot = Arc::new(Slot::new(
        fence,
        Arc::new(ed25519_dalek::SigningKey::from_bytes(&[4; 32])),
        Arc::default(),
    ));
    Loaded {
        slot,
        payload: Payload::Context,
        lease: Some(PartitionLease {
            tenant: id(tenant),
            writer: PartitionMember {
                node: id(1),
                incarnation: id(2),
                generation: 1,
            },
            epoch,
            revision: 1,
            session_revision: 1,
            issued_us: 1000,
            observed_us: 1001,
            deadline: Instant::now() + Duration::from_secs(4),
            head: SourceRollbackObservation {
                checkpoint: RollbackCheckpoint {
                    generation: NonZeroU64::MIN,
                    source_commitment: [1; 32],
                    keyset_commitment: [2; 32],
                },
                root_schedule_commitment: [3; 32],
                operation_id: None,
            },
        }),
    }
}

fn key(tenant: u8, session: u8) -> Key {
    Key::new(bound(tenant, session).gateway(), Target::Context)
}

#[test]
fn rotation_is_tenant_local_and_rejects_conflicting_publishers() {
    let d = Directory::default();
    let a = key(10, 5);
    let b = key(10, 6);
    assert!(d.install(key(11, 5), image(11, 1)));
    let unrelated = d.tenants.load()[&id(11)].clone();
    assert!(!d.install(a, image(11, 1)));
    assert!(d.install(a, image(10, 1)));
    assert!(d.install(b, image(10, 1)));
    assert_eq!(d.tenants.load()[&id(10)].entries.len(), 2);
    let mut conflict = image(10, 1);
    conflict.lease.as_mut().unwrap().writer.incarnation = id(7);
    assert!(!d.install(a, conflict));
    assert!(d.install(a, image(10, 2)));
    assert!(!d.install(b, image(10, 1)));
    let mut conflict = image(10, 3);
    conflict
        .lease
        .as_mut()
        .unwrap()
        .head
        .root_schedule_commitment = [9; 32];
    assert!(!d.install(b, conflict));
    assert_eq!(d.tenants.load()[&id(10)].entries.len(), 1);
    assert!(Arc::ptr_eq(&unrelated, &d.tenants.load()[&id(11)]));
}

#[test]
fn newer_scope_cannot_lend_a_duplicate_term_or_bridge_a_gap() {
    let d = Directory::default();
    let mut a = image(10, 1);
    let earlier = Instant::now() + Duration::from_secs(2);
    a.lease.as_mut().unwrap().deadline = earlier;
    assert!(d.install(key(10, 5), a));
    assert!(d.install(key(10, 6), image(10, 1)));
    assert_eq!(d.tenants.load()[&id(10)].lease.unwrap().deadline, earlier);
    let mut jumped = image(10, 1);
    let later = jumped.lease.as_mut().unwrap();
    later.issued_us += 8_000_000;
    later.observed_us += 8_000_000;
    assert!(d.install(key(10, 7), jumped));
    let partition = &d.tenants.load()[&id(10)];
    assert_eq!(partition.entries.len(), 1);
    assert!(partition.entries.contains_key(&key(10, 7)));
}

#[test]
fn bounded_directory_collects_unready_slots_and_empty_tenants() {
    let d = Directory::default();
    for session in 1..=MAX_PER_TENANT {
        assert!(d.install(key(10, session as u8), image(10, 1)));
    }
    assert!(!d.install(key(10, 99), image(10, 1)));
    assert!(d.maintain().is_empty());
    assert!(d.tenants.load().is_empty());
}

#[test]
fn concurrent_misses_share_one_job_until_it_finishes() {
    use futures_util::FutureExt;
    let d = Arc::new(Directory::default());
    let (reads, mut queue) = Reads::channel(policy_engine::PolicyEngine::new(), d, 2);
    let b = bound(10, 6);
    let start = std::sync::Barrier::new(8);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                start.wait();
                for _ in 0..32 {
                    assert!(reads.acquire(&b).now_or_never().unwrap().is_none());
                }
            });
        }
    });
    let job = queue.try_recv().unwrap();
    assert_eq!(job.input.key(), key(10, 6));
    assert!(reads.acquire(&b).now_or_never().unwrap().is_none());
    assert!(queue.try_recv().is_err());
    assert!(reads
        .detail(b.gateway(), id(11))
        .now_or_never()
        .unwrap()
        .is_none());
    assert_eq!(
        queue.try_recv().unwrap().input.key().target,
        Target::Detail(id(11))
    );
    drop(job);
    assert!(reads.acquire(&b).now_or_never().unwrap().is_none());
    assert!(queue.try_recv().is_ok());
}

#[test]
fn ready_loads_pair_by_tenant_without_waiting_or_reordering_others() {
    use futures_util::FutureExt;
    let (reads, mut queue) = Reads::channel(policy_engine::PolicyEngine::new(), Arc::default(), 6);
    let mut ready = VecDeque::new();
    for (tenant, session) in [(10, 6), (11, 7), (10, 8), (12, 9), (10, 10)] {
        let b = bound(tenant, session);
        assert!(reads.acquire(&b).now_or_never().unwrap().is_none());
        ready.push_back(queue.try_recv().unwrap());
    }
    let take = |ready: &mut VecDeque<Job>| {
        next_group(ready, 2)
            .iter()
            .map(|job| job.input.key())
            .collect::<Vec<_>>()
    };
    assert_eq!(take(&mut ready), vec![key(10, 6), key(10, 8)]);
    assert_eq!(take(&mut ready), vec![key(11, 7)]);
    assert_eq!(take(&mut ready), vec![key(12, 9)]);
    assert_eq!(take(&mut ready), vec![key(10, 10)]);
    assert!(take(&mut ready).is_empty());
}

#[test]
fn blocked_loads_coalesce_without_delaying_other_scopes() {
    use futures_util::FutureExt;
    let (reads, mut queue) = Reads::channel(policy_engine::PolicyEngine::new(), Arc::default(), 2);
    let b = bound(10, 6);
    assert!(reads.acquire(&b).now_or_never().unwrap().is_none());
    queue.try_recv().unwrap().blocked();
    for _ in 0..16 {
        assert!(reads.acquire(&b).now_or_never().unwrap().is_none());
    }
    assert!(queue.try_recv().is_err());
    assert!(reads
        .detail(b.gateway(), id(11))
        .now_or_never()
        .unwrap()
        .is_none());
    assert_eq!(
        queue.try_recv().unwrap().input.key().target,
        Target::Detail(id(11))
    );
    assert!(reads
        .acquire(&bound(11, 6))
        .now_or_never()
        .unwrap()
        .is_none());
    assert_eq!(queue.try_recv().unwrap().input.key(), key(11, 6));
}

mod http;
