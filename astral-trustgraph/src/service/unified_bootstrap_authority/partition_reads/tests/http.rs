//! Exercise the real HTTP binding, engine and response guard with a closed pool.
use super::super::{Authority, Directory, Input, PreparedDetail, Reads, Slot};
use super::{bound, id, image};
use crate::service::unified_bootstrap_authority::{
    UnifiedBootstrapAuthorityConfig, UnifiedBootstrapSelfRoute,
};
use astral_common::unified_gateway::{
    encode_unified_gateway_headers, prepare_unified_authorization_request, BoundUnifiedRequest,
    UnifiedGatewayContext,
};
use astral_db::{
    unified_candidate::RuleSetDetailCandidate, unified_snapshot::UnifiedSnapshotLimits,
    UnifiedDatabaseAuthority,
};
use astral_types::unified_authorization::{
    canonical_rule_set_version_bytes, rule_set_version_digest, BindingConfirmationRecord,
    BindingLayer, BindingRecord, IdentityCardRecord, IntegrityCheckedRuleSetVersion,
    LifecycleState, OwnerScope, PublicationBootstrapAnchor, PublicationBoundary, PublicationScope,
    PublicationScopeKind, RegistrationState, RegistryEntry, RegistrySnapshot,
    RuleSetChangeConfirmationRecord, RuleSetRecord, RuleSetState, TenantRecord, TenantScope,
    UserCardRecord, UserCardState, UserRecord,
};
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
};
use policy_engine::{
    unified_request_fence::{LocalFenceScope, LocalRequestFence},
    unified_rules::{
        CandidateDependencyInput, CandidateDependencySnapshot, CandidateSessionDependency,
        RuleSetDependency,
    },
    UnifiedLoadedBinding, UnifiedLoadedRow, UnifiedPolicyEvidence, UnifiedPolicyEvidenceInput,
};
use std::{
    num::NonZeroU64,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tower::ServiceExt;

const ONE: NonZeroU64 = NonZeroU64::MIN;
fn scope(kind: PublicationScopeKind, aggregate: u8) -> PublicationScope {
    PublicationScope {
        tenant_id: id(4),
        aggregate_id: id(aggregate),
        kind,
    }
}

fn registry() -> RegistrySnapshot {
    RegistrySnapshot::new(
        ONE,
        ["invoice", "rule_set"].map(|resource| RegistryEntry {
            resource: resource.into(),
            actions: vec!["read".into()],
            state: RegistrationState::Active,
        }),
    )
    .unwrap()
}

fn publish(authority: &Authority, b: &BoundUnifiedRequest, slot: &Slot, detail: Option<super::Id>) {
    let install = slot
        .begin_install(1, 1, Instant::now() + Duration::from_secs(2))
        .unwrap();
    let req = b.policy_request(id(21), Duration::from_secs(1)).unwrap();
    let req = match detail {
        Some(set) => req.with_rule_set_read_fence(set).unwrap(),
        None => req,
    };
    let token = b.gateway().candidate_token_session();
    let content =
        br#"{"rules":[{"ruleId":"r10","resource":"invoice","action":"read","effect":"ALLOW"},{"ruleId":"r11","resource":"rule_set","action":"read","effect":"ALLOW","ownerScope":"all"}]}"#;
    let version = b"v1";
    let time = b"time";
    let hash = rule_set_version_digest(version, content, time);
    let canonical = canonical_rule_set_version_bytes(version, content, time);
    let binding = UnifiedLoadedBinding {
        binding: BindingRecord {
            binding_id: id(30),
            user_card_id: id(3),
            rule_set_id: id(10),
            layer: BindingLayer::Base,
            validity: None,
            owner_scope: OwnerScope::AllUsers,
            tenant_scope: TenantScope::SelfTenant,
            removal: None,
        },
        rule_set: Some(RuleSetRecord {
            rule_set_id: id(10),
            owner_tenant_id: id(4),
            current_version: version.to_vec(),
            state: RuleSetState::Active,
        }),
        version_rule_set_id: Some(id(10)),
        metadata: None,
        version: Some(
            IntegrityCheckedRuleSetVersion::verify(version, content, time, &canonical, &hash)
                .unwrap(),
        ),
        binding_confirmations: Some(vec![BindingConfirmationRecord {
            confirmation_id: id(50),
            binding_id: id(30),
            rule_set_id: id(10),
            observed_version: version.to_vec(),
            confirmer_user_id: id(8),
            scope: b"scope".to_vec(),
            operation_id: b"operation".to_vec(),
            confirmed_at: b"1".to_vec(),
            revocation: None,
        }]),
        change_confirmations: Some(vec![RuleSetChangeConfirmationRecord {
            confirmation_id: id(70),
            rule_set_id: id(10),
            version: version.to_vec(),
            confirmer_user_id: id(8),
            affected_scope: b"scope".to_vec(),
            operation_id: b"operation".to_vec(),
            confirmed_at: b"1".to_vec(),
            revocation: None,
        }]),
    };
    let dependencies = CandidateDependencySnapshot::new(
        CandidateDependencyInput {
            identity: b.identity(),
            request_digest: *b.digest(),
            identity_generation: ONE,
            session: CandidateSessionDependency {
                token,
                source_facts_hash: [9; 32],
                valid_until: token.token_expires_at,
            },
            binding_set_generation: ONE,
            source_facts_hash: [10; 32],
            registry_generation: ONE,
            registry_hash: *registry().content_hash(),
            tenant_tree_generation: ONE,
            tenant_path_hash: Some([18; 32]),
            target: req.target_dependency().clone(),
        },
        [(
            id(10),
            RuleSetDependency {
                version: version.to_vec(),
                content_hash: hash,
                generation: ONE,
            },
        )],
    )
    .unwrap();
    let publication_heads = [
        scope(PublicationScopeKind::CardBindings, 3),
        scope(PublicationScopeKind::SharedRuleSet, 10),
    ]
    .into_iter()
    .map(|scope| PublicationBoundary {
        scope,
        publication_revision: ONE,
        source_generation: ONE,
        artifact_hash: [11; 32],
        commitment_hash: [12; 32],
    })
    .collect();
    let facts = UnifiedPolicyEvidence::unverified(UnifiedPolicyEvidenceInput {
        user: UserRecord {
            user_id: id(1),
            state: LifecycleState::Active,
        },
        identity_card: IdentityCardRecord {
            identity_card_id: id(2),
            user_id: id(1),
            state: LifecycleState::Active,
            validity: None,
        },
        user_card: UserCardRecord {
            user_card_id: id(3),
            user_id: id(1),
            tenant_id: id(4),
            state: UserCardState::Active,
            validity: None,
        },
        tenant: TenantRecord {
            tenant_id: id(4),
            parent_tenant_id: None,
            state: LifecycleState::Active,
        },
        registry: registry(),
        bindings: vec![UnifiedLoadedRow::Loaded(Box::new(binding))],
        dependencies,
        publication_heads,
        authority_digest: authority.authority_digest,
        observed_at: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64,
        capture_started_at: Instant::now(),
    });
    install.publish(&req, facts).unwrap();
}

async fn closed_authority() -> (
    Arc<Authority>,
    Arc<LocalRequestFence>,
    UnifiedGatewayContext,
) {
    let pool = sqlx::mysql::MySqlPoolOptions::new()
        .connect_lazy_with(sqlx::mysql::MySqlConnectOptions::new());
    pool.close().await;
    let fence = Arc::new(LocalRequestFence::new_with_required_service_lease(64, 64).unwrap());
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence
        .install_recovery_service_lease(&checkpoint, Instant::now(), Duration::from_secs(4))
        .unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    let mut context = bound(4, 5).gateway().context().clone();
    context.issued_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    context.token_expires_at = context.issued_at_ms / 1000 + 60;
    let authority = Arc::new(
        Authority::new(
            pool,
            UnifiedBootstrapAuthorityConfig {
                database: UnifiedDatabaseAuthority::new(id(91), "unit_memory".into()).unwrap(),
                gateway_secret: vec![2; 32],
                signing_seed: [42; 32],
                route: UnifiedBootstrapSelfRoute::new(
                    context.audience.clone(),
                    context.path_and_query.clone(),
                    "invoice".into(),
                    "read".into(),
                )
                .unwrap(),
                registry_generation: ONE,
                registry_hash: *registry().content_hash(),
                anchors: vec![PublicationBootstrapAnchor::prepare(
                    scope(PublicationScopeKind::CardBindings, 3),
                    id(89),
                    [11; 32],
                    [12; 32],
                    b"unit".to_vec(),
                    1,
                )
                .unwrap()],
                limits: UnifiedSnapshotLimits {
                    max_bindings: 64,
                    max_scopes: 64,
                    max_revisions: 64,
                    max_events: 64,
                    max_batches: 64,
                    max_batch_items: 64,
                    timeout: Duration::from_secs(2),
                },
                max_gateway_skew_ms: 30_000,
            },
        )
        .unwrap()
        .with_local_request_fence(fence.clone()),
    );
    (authority, fence, context)
}

fn request(ctx: &UnifiedGatewayContext) -> Request<Body> {
    let mut req = Request::get(&ctx.path_and_query)
        .body(Body::empty())
        .unwrap();
    *req.headers_mut() = encode_unified_gateway_headers(&[2; 32], ctx).unwrap();
    req
}

#[tokio::test]
async fn cold_miss_warm_allow_and_buffered_isolation_with_closed_pool() {
    let (authority, fence, mut context) = closed_authority().await;
    let directory = Arc::new(Directory::default());
    let (reads, mut queue) =
        Reads::channel(authority.policy_engine().unwrap(), directory.clone(), 1);
    let app = authority.clone().memory_router(reads);
    let unsigned = Request::get(&context.path_and_query)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(unsigned).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    assert!(queue.try_recv().is_err());
    let cold = app.clone().oneshot(request(&context)).await.unwrap();
    assert_eq!(cold.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(cold.headers()["retry-after"], "1");
    let job = queue.try_recv().unwrap();
    let Input::Context(gateway) = &job.input else {
        panic!()
    };
    let mut loaded = image(4, 1);
    loaded.slot = Arc::new(Slot::new(
        fence.clone(),
        Arc::new(authority.signer.clone()),
        authority.shared_rules.read_index.clone(),
    ));
    publish(
        &authority,
        &authority.self_actor(gateway).unwrap().bound,
        &loaded.slot,
        None,
    );
    assert!(directory.install(job.input.key(), loaded));
    drop(job);
    context.issued_at_ms += 1;
    let warm = app.clone().oneshot(request(&context)).await.unwrap();
    assert_eq!(warm.status(), StatusCode::OK);
    let length = warm.headers()[axum::http::header::CONTENT_LENGTH].to_owned();
    let body = to_bytes(warm.into_body(), 4096).await.unwrap();
    assert_eq!(length, body.len().to_string());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap()["userCardId"],
        id(3).to_string()
    );
    assert!(queue.try_recv().is_err());
    let mut other = context.clone();
    other.identity.tenant_id = id(14);
    assert_eq!(
        app.clone().oneshot(request(&other)).await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(queue.try_recv().unwrap().input.key().tenant, id(14));
    let mut mismatch = context.clone();
    mismatch.session_epoch = NonZeroU64::new(2).unwrap();
    assert_eq!(
        app.clone()
            .oneshot(request(&mismatch))
            .await
            .unwrap()
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(queue.try_recv().is_err());
    let buffered = app.clone().oneshot(request(&context)).await.unwrap();
    assert_eq!(buffered.status(), StatusCode::OK);
    fence.isolate().unwrap();
    assert!(to_bytes(buffered.into_body(), 4096).await.is_err());
    assert_eq!(
        app.oneshot(request(&context)).await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn group_failure_neither_evicts_a_verified_key_nor_lends_it_to_a_miss() {
    use super::super::{worker, LoadError, Owner};
    let (authority, fence, _) = closed_authority().await;
    let (worker, reads, _queue) = worker(
        authority.clone(),
        Owner::Fixture(Instant::now() + Duration::from_secs(3)),
    )
    .unwrap();
    let b = bound(4, 5);
    let warm = Input::Context(b.gateway().clone());
    let mut loaded = image(4, 1);
    loaded.slot = Arc::new(Slot::new(
        fence,
        Arc::new(authority.signer.clone()),
        authority.shared_rules.read_index.clone(),
    ));
    publish(&authority, &b, &loaded.slot, None);
    let original = loaded.slot.clone();
    assert!(worker.directory.install(warm.key(), loaded));
    let other = Input::Context(bound(4, 6).gateway().clone());
    let detail = Input::Detail(b.gateway().clone(), id(11));
    let results = worker.initialize(&[&other, &warm, &detail]).await;
    assert!(matches!(
        results.as_slice(),
        [
            Err(LoadError::Unavailable),
            Ok(()),
            Err(LoadError::Unavailable)
        ]
    ));
    assert!(worker.directory.get(other.key()).is_none());
    assert!(worker.directory.get(detail.key()).is_none());
    assert!(Arc::ptr_eq(&reads.acquire(&b).await.unwrap(), &original));
    drop(worker);
    assert!(original.refresh_deadline().is_none());
}

#[tokio::test]
async fn publication_coalesces_waiters_across_eviction_and_revalidates_the_new_image() {
    let (authority, fence, _) = closed_authority().await;
    let directory = Arc::new(Directory::default());
    let (reads, mut queue) =
        Reads::channel(authority.policy_engine().unwrap(), directory.clone(), 1);
    let b = bound(4, 5);
    let install = |epoch| {
        let mut loaded = image(4, epoch);
        loaded.slot = Arc::new(Slot::new(
            fence.clone(),
            Arc::new(authority.signer.clone()),
            authority.shared_rules.read_index.clone(),
        ));
        publish(&authority, &b, &loaded.slot, None);
        let slot = loaded.slot.clone();
        assert!(directory.install(Input::Context(b.gateway().clone()).key(), loaded));
        slot
    };
    let old = install(1);
    assert!(Arc::ptr_eq(&old, &reads.acquire(&b).await.unwrap()));
    let scope = LocalFenceScope::GlobalRuleSet { rule_set: id(10) };
    fence.begin(id(75), [75; 32], &[scope]).unwrap();
    let first = reads.acquire(&b);
    tokio::pin!(first);
    assert!(futures_util::poll!(&mut first).is_pending());
    let job = queue.try_recv().unwrap();
    assert!(job.deferred());
    assert!(directory.maintain().is_empty());
    // The queue no longer holds the slot, and joining a flight does not
    // retain the previous image, a reader, a response or a database handle.
    assert_eq!(Arc::strong_count(&old), 1);
    assert_eq!(fence.operation_drained(id(75), [75; 32]), Ok(true));
    let second = reads.acquire(&b);
    tokio::pin!(second);
    assert!(futures_util::poll!(&mut second).is_pending());
    assert!(queue.try_recv().is_err());
    let wake = job.resume();
    tokio::pin!(wake);
    assert!(futures_util::poll!(&mut wake).is_pending());
    fence
        .begin(
            id(76),
            [76; 32],
            &[LocalFenceScope::GlobalRuleSet { rule_set: id(12) }],
        )
        .unwrap();
    fence
        .finish_after_external_reconciliation(id(76), [76; 32])
        .unwrap();
    assert!(futures_util::poll!(&mut wake).is_pending());
    fence
        .finish_after_external_reconciliation(id(75), [75; 32])
        .unwrap();
    let job = wake.await.unwrap();
    assert!(futures_util::poll!(&mut first).is_pending());
    let new = install(2);
    job.ready();
    for result in [first.await, second.await] {
        let current = result.unwrap();
        assert!(!Arc::ptr_eq(&old, &current));
        assert!(Arc::ptr_eq(&new, &current));
    }
    let writer = directory.tenants.load()[&id(4)].lease.unwrap().writer;
    fence.begin(id(79), [79; 32], &[scope]).unwrap();
    assert!(directory.maintain().is_empty());
    let (due, changes) = directory.retiring_writers(writer);
    assert!(due.is_empty());
    assert_eq!(changes.len(), 1);
    let wake = changes.into_iter().next().unwrap().resolved();
    tokio::pin!(wake);
    assert!(futures_util::poll!(&mut wake).is_pending());
    fence
        .finish_after_external_reconciliation(id(79), [79; 32])
        .unwrap();
    assert!(wake.await);
    assert_eq!(directory.retiring_writers(writer).0, vec![id(4)]);
    assert!(directory.retiring_writers(writer).0.is_empty());
    let late = reads.acquire(&b);
    tokio::pin!(late);
    assert!(futures_util::poll!(&mut late).is_pending());
    let job = queue.try_recv().unwrap().resume().await.unwrap();
    let next = install(3);
    job.ready();
    assert!(Arc::ptr_eq(&next, &late.await.unwrap()));
    // The renewal transaction sees PREPARE first. Even if the local AMQP
    // notification arrives after withdrawal, no request can use the old
    // image and the idle publisher still receives its exact closing signal.
    let preparing = fence.watch_publication(id(80), [80; 32]).unwrap();
    let wrong = fence.watch_publication(id(80), [81; 32]).unwrap();
    directory.withdraw(id(4), Some(&preparing));
    assert!(next.refresh_deadline().is_none());
    let (due, changes) = directory.retiring_writers(writer);
    assert!(due.is_empty());
    assert_eq!(changes.len(), 1);
    let wake = changes.into_iter().next().unwrap().resolved();
    tokio::pin!(wake);
    assert!(futures_util::poll!(&mut wake).is_pending());
    fence.begin(id(80), [80; 32], &[scope]).unwrap();
    assert!(wrong.is_resolved().is_err());
    assert!(!preparing.is_resolved().unwrap());
    fence
        .finish_after_external_reconciliation(id(80), [80; 32])
        .unwrap();
    assert!(wake.await);
    assert_eq!(directory.retiring_writers(writer).0, vec![id(4)]);
    assert!(directory.retiring_writers(writer).0.is_empty());
    let late = reads.acquire(&b);
    tokio::pin!(late);
    assert!(futures_util::poll!(&mut late).is_pending());
    let job = queue.try_recv().unwrap().resume().await.unwrap();
    let fresh = install(4);
    job.ready();
    assert!(Arc::ptr_eq(&fresh, &late.await.unwrap()));
    fence.begin(id(77), [77; 32], &[scope]).unwrap();
    let last = reads.acquire(&b);
    tokio::pin!(last);
    assert!(futures_util::poll!(&mut last).is_pending());
    let job = queue.try_recv().unwrap();
    // A close immediately followed by isolation cannot wake a stale reader.
    fence
        .finish_after_external_reconciliation(id(77), [77; 32])
        .unwrap();
    fence.isolate().unwrap();
    assert!(job.resume().await.is_none());
    assert!(last.await.is_none());
}

#[tokio::test]
async fn unbound_detail_is_shared_but_fenced_independently_with_closed_pool() {
    let (authority, fence, mut context) = closed_authority().await;
    let directory = Arc::new(Directory::default());
    let (reads, mut queue) =
        Reads::channel(authority.policy_engine().unwrap(), directory.clone(), 2);
    let app = authority.clone().memory_router(reads.clone());
    let set = id(11);
    context.path_and_query = format!("/main/api/v1/rule-sets/{set}");
    let mut published = None;
    let mut slots = Vec::new();
    for session in [5, 6] {
        context.session_id = id(session);
        let cold = app.clone().oneshot(request(&context)).await.unwrap();
        assert_eq!(cold.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(cold.headers()["retry-after"], "1");
        let job = queue.try_recv().unwrap();
        let Input::Detail(gateway, requested) = &job.input else {
            panic!()
        };
        assert_eq!(*requested, set);
        let candidate = RuleSetDetailCandidate {
            rule_set_id: set,
            tenant_id: id(4),
            state: RuleSetState::Active,
            generation: ONE,
            version: b"v2".to_vec(),
            content: br#"{"rules":[]}"#.to_vec(),
            timestamp: b"time".to_vec(),
            hash: rule_set_version_digest(b"v2", br#"{"rules":[]}"#, b"time"),
        };
        let bound =
            prepare_unified_authorization_request(gateway, "rule_set", "read", candidate.target())
                .unwrap();
        let head = PublicationBoundary {
            scope: scope(PublicationScopeKind::SharedRuleSet, 11),
            publication_revision: ONE,
            source_generation: ONE,
            artifact_hash: [13; 32],
            commitment_hash: [14; 32],
        };
        let mut loaded = image(4, 1);
        loaded.slot = Arc::new(Slot::new(
            fence.clone(),
            Arc::new(authority.signer.clone()),
            authority.shared_rules.read_index.clone(),
        ));
        loaded.payload = super::Payload::Detail(Arc::new(
            PreparedDetail::from_parts(head, candidate).unwrap(),
        ));
        publish(&authority, &bound, &loaded.slot, Some(set));
        assert!(directory.install(job.input.key(), loaded));
        let (slot, detail) = reads.detail(gateway, set).await.unwrap();
        assert!(published
            .as_ref()
            .is_none_or(|old| Arc::ptr_eq(old, &detail)));
        published = Some(detail);
        slots.push(slot);
        drop(job);
        context.issued_at_ms += 1;
        let warm = app.clone().oneshot(request(&context)).await.unwrap();
        assert_eq!(warm.status(), StatusCode::OK);
        let length = warm.headers()[axum::http::header::CONTENT_LENGTH].to_owned();
        let body = to_bytes(warm.into_body(), 4096).await.unwrap();
        assert_eq!(length, body.len().to_string());
        let value = serde_json::from_slice::<serde_json::Value>(&body).unwrap();
        assert_eq!(value["ruleSetId"], set.to_string());
        assert_eq!(value["version"], "v2");
        assert!(queue.try_recv().is_err());
    }
    let mut next = directory.tenants.load()[&id(4)].lease.unwrap();
    next.issued_us += 2_000_000;
    next.observed_us += 2_000_000;
    next.deadline = Instant::now() + Duration::from_secs(3);
    assert_eq!(directory.renew(id(4), next), 2);
    assert!(slots
        .iter()
        .all(|s| s.refresh_deadline() == Some(next.deadline)));
    assert_eq!(directory.renew(id(4), next), 0);
    let mut other = context.clone();
    other.path_and_query = format!("/main/api/v1/rule-sets/{}", id(12));
    let cold = app.clone().oneshot(request(&other)).await.unwrap();
    assert_eq!(cold.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        queue.try_recv().unwrap().input.key().target,
        super::Target::Detail(id(12))
    );
    fence
        .begin(
            id(77),
            [77; 32],
            &[LocalFenceScope::RuleSet {
                tenant: id(4),
                rule_set: id(12),
            }],
        )
        .unwrap();
    let buffered = app.clone().oneshot(request(&context)).await.unwrap();
    assert_eq!(buffered.status(), StatusCode::OK);
    fence
        .begin(
            id(78),
            [78; 32],
            &[LocalFenceScope::RuleSet {
                tenant: id(4),
                rule_set: set,
            }],
        )
        .unwrap();
    assert!(to_bytes(buffered.into_body(), 4096).await.is_err());
    assert_eq!(
        app.oneshot(request(&context)).await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(slots.iter().all(|s| s.refresh_deadline().is_none()));
    next.session_revision += 1;
    assert_eq!(directory.renew(id(4), next), 0);
    assert!(directory.tenants.load().is_empty());
}

#[tokio::test]
async fn collection_authorizes_locally_but_never_invents_a_missing_page() {
    use astral_common::unified_gateway::{
        verify_unified_gateway_headers_local, ObservedGatewayRequest,
    };
    let (authority, fence, mut context) = closed_authority().await;
    let directory = Arc::new(Directory::default());
    let (reads, mut queue) =
        Reads::channel(authority.policy_engine().unwrap(), directory.clone(), 1);
    let app = authority.clone().memory_router(reads.clone());
    context.path_and_query = "/main/api/v1/rule-sets".to_owned();
    let cold = app.clone().oneshot(request(&context)).await.unwrap();
    assert_eq!(cold.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(cold.headers()["retry-after"], "1");
    let job = queue.try_recv().unwrap();
    let Input::Collection(gateway) = &job.input else {
        panic!()
    };
    let actor = authority.collection_actor(gateway, ONE).unwrap();
    let mut loaded = image(4, 1);
    loaded.slot = Arc::new(Slot::new(
        fence.clone(),
        Arc::new(authority.signer.clone()),
        authority.shared_rules.read_index.clone(),
    ));
    loaded.payload = super::Payload::Collection(ONE);
    publish(&authority, &actor.bound, &loaded.slot, None);
    assert!(directory.install(job.input.key(), loaded));
    let mut tampered = request(&context);
    let first = authority
        .authorize_memory_collection(&reads, gateway)
        .await
        .unwrap();
    drop(job);
    context.path_and_query = format!("/main/api/v1/rule-sets?after={}", id(10));
    context.issued_at_ms += 1;
    *tampered.uri_mut() = context.path_and_query.parse().unwrap();
    assert_eq!(
        app.clone().oneshot(tampered).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let next = request(&context);
    let gateway = verify_unified_gateway_headers_local(
        &[2; 32],
        next.headers(),
        &ObservedGatewayRequest {
            audience: "trustgraph",
            method: "GET",
            path_and_query: &context.path_and_query,
            body: &[],
            operation_id: None,
        },
        30_000,
        1,
    )
    .unwrap();
    let (target, validity) = authority
        .authorize_memory_collection(&reads, &gateway)
        .await
        .unwrap();
    assert_eq!(target, first.0);
    assert!(validity.remaining().is_some());
    assert!(queue.try_recv().is_err());
    // Application data still needs an independent tenant page proof. The
    // closed pool cannot satisfy it, even with a valid memory decision.
    let unavailable = app.clone().oneshot(next).await.unwrap();
    assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!unavailable.headers().contains_key("retry-after"));
    assert!(queue.try_recv().is_err());
    fence
        .begin(
            id(83),
            [83; 32],
            &[LocalFenceScope::RuleSet {
                tenant: id(4),
                rule_set: id(10),
            }],
        )
        .unwrap();
    assert!(first.1.remaining().is_none());
    assert!(validity.remaining().is_none());
    assert!(authority
        .authorize_memory_collection(&reads, &gateway)
        .await
        .is_err());
    assert!(matches!(
        queue.try_recv().unwrap().input,
        Input::Collection(_)
    ));
}
