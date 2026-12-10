use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use astral_sdk_contracts::{
    DecisionOutcome, ResourceOperation, SignedUnifiedAuthorizationDecision,
    UnifiedAuthorizationDecision, UNIFIED_AUTHORIZATION_SCHEMA_VERSION,
};
use ed25519_dalek::SigningKey;

use super::*;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn request() -> UnifiedAuthorizationRequest {
    UnifiedAuthorizationRequest {
        schema_version: UNIFIED_AUTHORIZATION_SCHEMA_VERSION,
        app_id: "example_app".into(),
        key_id: "app_key".into(),
        manifest_digest: "a".repeat(64),
        manifest_revision: "manifest-1".into(),
        request_id: "request-1".into(),
        nonce: "AQEBAQEBAQEBAQEBAQEBAQ".into(),
        timestamp_ms: now_ms(),
        session_token_id: "session-token-1".into(),
        subject: ExternalSubject {
            issuer: "issuer.example".into(),
            subject: "subject-1".into(),
        },
        method: "GET".into(),
        path: "/items/7".into(),
        action: "read".into(),
        operation_id: "operation-1".into(),
        facts: UnifiedResourceFacts {
            resource_type: "item".into(),
            target_id: "7".into(),
            external_tenant_id: "tenant-a".into(),
            owner: None,
            revision: 3,
            operation: ResourceOperation::Object,
        },
    }
}

fn context(request: &UnifiedAuthorizationRequest) -> UnifiedReadContext<'_> {
    UnifiedReadContext {
        app_id: &request.app_id,
        subject: &request.subject,
        session_token_id: &request.session_token_id,
        method: &request.method,
        path_and_query: &request.path,
        action: &request.action,
        body: b"",
    }
}

fn proof(
    request: &UnifiedAuthorizationRequest,
    outcome: DecisionOutcome,
    ttl_ms: u64,
) -> VerifiedUnifiedAuthorizationDecision {
    let mut seed = [0_u8; 32];
    getrandom::fill(&mut seed).unwrap();
    let key = SigningKey::from_bytes(&seed);
    seed.fill(0);
    let now = now_ms();
    let decision = UnifiedAuthorizationDecision::bound_to(
        request,
        "mapping-1",
        outcome,
        None,
        now,
        now + ttl_ms,
    )
    .unwrap();
    SignedUnifiedAuthorizationDecision::sign("decision_key", &key, decision)
        .unwrap()
        .verify_current(&key.verifying_key(), "decision_key", request)
        .unwrap()
}

struct Snapshot {
    facts: UnifiedResourceFacts,
    reads: Arc<AtomicUsize>,
    delay: Duration,
    fail: bool,
}

impl UnifiedLockedRead for Snapshot {
    type Output = &'static str;

    fn facts(&self) -> &UnifiedResourceFacts {
        &self.facts
    }

    fn read(self) -> Result<Self::Output, UnifiedReadOwnerError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(self.delay);
        if self.fail {
            Err(UnifiedReadOwnerError)
        } else {
            Ok("owner-held data")
        }
    }
}

fn snapshot(facts: UnifiedResourceFacts, reads: &Arc<AtomicUsize>) -> Snapshot {
    Snapshot {
        facts,
        reads: reads.clone(),
        delay: Duration::ZERO,
        fail: false,
    }
}

#[test]
fn exact_authenticated_context_and_locked_facts_allow_one_read() {
    let request = request();
    let reads = Arc::new(AtomicUsize::new(0));
    let result = consume_unified_locked_read(
        proof(&request, DecisionOutcome::Allow, 5_000),
        &request,
        context(&request),
        snapshot(request.facts.clone(), &reads),
    );
    assert_eq!(result.unwrap(), "owner-held data");
    assert_eq!(reads.load(Ordering::SeqCst), 1);
}

#[test]
fn a_signed_query_must_match_the_complete_observed_query() {
    let mut request = request();
    request.path = "/items/7?view=compact".into();
    let reads = Arc::new(AtomicUsize::new(0));
    assert!(consume_unified_locked_read(
        proof(&request, DecisionOutcome::Allow, 5_000),
        &request,
        context(&request),
        snapshot(request.facts.clone(), &reads),
    )
    .is_ok());
    let mut altered = context(&request);
    altered.path_and_query = "/items/7?view=expanded";
    assert_eq!(
        consume_unified_locked_read(
            proof(&request, DecisionOutcome::Allow, 5_000),
            &request,
            altered,
            snapshot(request.facts.clone(), &reads),
        ),
        Err(UnifiedReadGuardError::RequestMismatch)
    );
    assert_eq!(reads.load(Ordering::SeqCst), 1);
}

#[test]
fn changed_session_route_action_or_owner_facts_never_reads() {
    let request = request();
    let reads = Arc::new(AtomicUsize::new(0));
    let other_subject = ExternalSubject {
        issuer: "issuer.example".into(),
        subject: "other".into(),
    };
    for field in 0..9 {
        let mut observed = context(&request);
        match field {
            0 => observed.app_id = "other_app",
            1 => observed.subject = &other_subject,
            2 => observed.session_token_id = "other-token",
            3 => observed.method = "HEAD",
            4 => observed.path_and_query = "/items/8",
            5 => observed.action = "update",
            6 => observed.method = "POST",
            7 => observed.body = b"unbound request content",
            8 => observed.path_and_query = "/items/7?unbound=true",
            _ => unreachable!(),
        }
        assert_eq!(
            consume_unified_locked_read(
                proof(&request, DecisionOutcome::Allow, 5_000),
                &request,
                observed,
                snapshot(request.facts.clone(), &reads),
            ),
            Err(UnifiedReadGuardError::RequestMismatch)
        );
    }
    for field in 0..5 {
        let mut facts = request.facts.clone();
        match field {
            0 => facts.revision += 1,
            1 => facts.external_tenant_id = "tenant-b".into(),
            2 => facts.target_id = "8".into(),
            3 => facts.owner = Some(other_subject.clone()),
            4 => facts.operation = ResourceOperation::ScopedCollection,
            _ => unreachable!(),
        }
        assert_eq!(
            consume_unified_locked_read(
                proof(&request, DecisionOutcome::Allow, 5_000),
                &request,
                context(&request),
                snapshot(facts, &reads),
            ),
            Err(UnifiedReadGuardError::TargetChanged)
        );
    }
    assert_eq!(reads.load(Ordering::SeqCst), 0);
}

#[test]
fn deny_or_changed_request_cannot_read() {
    let request = request();
    let reads = Arc::new(AtomicUsize::new(0));
    assert!(matches!(
        consume_unified_locked_read(
            proof(&request, DecisionOutcome::Deny, 5_000),
            &request,
            context(&request),
            snapshot(request.facts.clone(), &reads),
        ),
        Err(UnifiedReadGuardError::Decision(
            ContractError::DecisionNotAllowed
        ))
    ));
    let decision = proof(&request, DecisionOutcome::Allow, 5_000);
    let mut changed = request.clone();
    changed.operation_id = "other-operation".into();
    assert!(matches!(
        consume_unified_locked_read(
            decision,
            &changed,
            context(&changed),
            snapshot(changed.facts.clone(), &reads),
        ),
        Err(UnifiedReadGuardError::Decision(
            ContractError::BindingMismatch
        ))
    ));
    assert_eq!(reads.load(Ordering::SeqCst), 0);
}

#[test]
fn owner_failure_and_expiry_after_read_never_return_data() {
    let request = request();
    let reads = Arc::new(AtomicUsize::new(0));
    let mut failing = snapshot(request.facts.clone(), &reads);
    failing.fail = true;
    assert!(matches!(
        consume_unified_locked_read(
            proof(&request, DecisionOutcome::Allow, 5_000),
            &request,
            context(&request),
            failing,
        ),
        Err(UnifiedReadGuardError::Owner(_))
    ));
    let mut slow = snapshot(request.facts.clone(), &reads);
    slow.delay = Duration::from_millis(550);
    assert!(matches!(
        consume_unified_locked_read(
            proof(&request, DecisionOutcome::Allow, 400),
            &request,
            context(&request),
            slow,
        ),
        Err(UnifiedReadGuardError::Decision(
            ContractError::DecisionExpired
        ))
    ));
    assert_eq!(reads.load(Ordering::SeqCst), 2);
}
