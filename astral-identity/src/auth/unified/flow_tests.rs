//! Cross-crate candidate flow. This does not exercise a live DB or admission.

use std::{collections::BTreeMap, num::NonZeroU64};

use super::*;
use astral_common::unified_gateway::{
    encode_unified_gateway_headers, unified_gateway_body_digest, verify_unified_gateway_headers,
    ObservedGatewayRequest, UnifiedAccessVerifier, UnifiedGatewayContext,
};
use astral_db::unified_candidate::{
    CandidateSourceGenerations, CaptureCoverage, CardCandidateCapture, RuleSetCandidateCapture,
    SourceRulesCapture,
};
use astral_db::unified_session_candidate::{
    CandidateLifecycle, FamilyCandidateRow, SessionCandidateCapture, SessionCandidateRow,
    TokenCandidateRow,
};
use astral_types::unified_authorization::{
    canonical_rule_set_version_bytes, rule_set_version_digest, BindingConfirmationRecord,
    BindingLayer, BindingRecord, IdentityCardRecord, OwnerScope, RegistrationState, RegistryEntry,
    RegistrySnapshot, RuleSetChangeConfirmationRecord, RuleSetRecord, RuleSetState,
    RuleSetVersionRecord, TenantRecord, TenantScope, UserCardRecord, UserCardState, UserRecord,
};
use policy_engine::unified_rules::{
    compare_candidate_dependencies, CandidateFreshness, CandidateOutcome, CandidateRequest,
    CandidateTarget, TargetDependency, TenantRelation,
};

fn id(byte: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([byte; 16])
}

fn profile() -> JwtTokenProfile {
    JwtTokenProfile {
        algorithm: "HS256".into(),
        secret: "a-test-secret-with-at-least-32-bytes".into(),
        kid: "unified-access-key".into(),
        issuer: "identity".into(),
        audience: "astral-api".into(),
        expiry_seconds: 900,
        ..Default::default()
    }
}

fn branch(
    effect: &str,
    rule_set_id: AuthorizationId,
    binding_id: AuthorizationId,
    confirmation_id: AuthorizationId,
    change_id: AuthorizationId,
) -> (
    BindingRecord,
    BindingConfirmationRecord,
    RuleSetCandidateCapture,
) {
    let content = format!(
        r#"{{"rules":[{{"ruleId":"r","resource":"invoice","action":"read","effect":"{effect}"}}]}}"#
    )
    .into_bytes();
    let version = b"v1".to_vec();
    let timestamp = b"created".to_vec();
    let hash_input = canonical_rule_set_version_bytes(&version, &content, &timestamp);
    let hash = rule_set_version_digest(&version, &content, &timestamp);
    let binding = BindingRecord {
        binding_id,
        user_card_id: id(3),
        rule_set_id,
        layer: BindingLayer::Base,
        validity: None,
        owner_scope: OwnerScope::SelfUser,
        tenant_scope: TenantScope::SelfTenant,
        removal: None,
    };
    let confirmation = BindingConfirmationRecord {
        confirmation_id,
        binding_id,
        rule_set_id,
        observed_version: version.clone(),
        confirmer_user_id: id(40),
        scope: b"self".to_vec(),
        operation_id: b"binding-op".to_vec(),
        confirmed_at: b"1".to_vec(),
        revocation: None,
    };
    let source = RuleSetCandidateCapture {
        metadata: None,
        rule_set: Some(RuleSetRecord {
            rule_set_id,
            owner_tenant_id: id(4),
            current_version: version.clone(),
            state: RuleSetState::Active,
        }),
        generation: Some(NonZeroU64::MIN),
        current_version: Some(RuleSetVersionRecord {
            rule_set_id,
            version: version.clone(),
            content,
            timestamp,
            hash_input,
            hash: hash.to_vec(),
        }),
        change_confirmations: vec![RuleSetChangeConfirmationRecord {
            confirmation_id: change_id,
            rule_set_id,
            version,
            confirmer_user_id: id(40),
            affected_scope: b"self".to_vec(),
            operation_id: b"change-op".to_vec(),
            confirmed_at: b"1".to_vec(),
            revocation: None,
        }],
    };
    (binding, confirmation, source)
}

#[test]
fn signed_dual_card_candidates_preserve_deny_and_detect_changed_facts() {
    let identity = CandidateIdentity {
        user_id: id(1),
        identity_card_id: id(2),
        user_card_id: id(3),
        tenant_id: id(4),
    };
    let session = CandidateSessionBinding {
        session_id: id(5),
        token_id: id(6),
        family_id: id(7),
        generation: NonZeroU64::new(8).unwrap(),
        epoch: NonZeroU64::new(9).unwrap(),
    };
    let profile = profile();
    let prepared = UnifiedAccessIssuer::new(&profile)
        .unwrap()
        .prepare(identity, session)
        .unwrap();
    let access = UnifiedAccessVerifier::new(&profile)
        .unwrap()
        .verify(&prepared.token)
        .unwrap();
    let now = access.claims().iat as i64;
    let token = access.candidate_token_session();
    let body = b"{}";
    let gateway = UnifiedGatewayContext {
        identity,
        session_id: session.session_id,
        session_generation: session.generation,
        session_epoch: session.epoch,
        token_id: session.token_id,
        family_id: session.family_id,
        token_expires_at: token.token_expires_at,
        token_digest: token.token_digest,
        audience: "trustgraph".into(),
        method: "POST".into(),
        path_and_query: "/main/api/v1/invoices/1".into(),
        body_digest: unified_gateway_body_digest(body),
        operation_id: Some(id(8)),
        issued_at_ms: now * 1_000,
    };
    let actual = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: "/main/api/v1/invoices/1",
        body,
        operation_id: Some(id(8)),
    };
    let headers = encode_unified_gateway_headers(&[42; 32], &gateway).unwrap();
    let verified_gateway =
        verify_unified_gateway_headers(&[42; 32], &headers, &actual, now * 1_000, 30_000, 1024)
            .unwrap();
    assert_eq!(verified_gateway.candidate_token_session(), token);

    let one = NonZeroU64::MIN;
    let sessions = SessionCandidateCapture {
        identity,
        token,
        session: Some(SessionCandidateRow {
            session_id: session.session_id,
            identity,
            family_id: session.family_id,
            credential_id: id(12),
            credential_generation: one,
            version: session.generation,
            epoch: session.epoch,
            state: CandidateLifecycle::Active,
            expires_at: now + 1_200,
        }),
        credential: Some(
            astral_db::unified_session_candidate::CredentialCandidateRow {
                credential_id: id(12),
                user_id: identity.user_id,
                generation: one,
            },
        ),
        family: Some(FamilyCandidateRow {
            family_id: session.family_id,
            user_id: identity.user_id,
            generation: one,
            state: CandidateLifecycle::Active,
            expires_at: now + 1_800,
        }),
        token_row: Some(TokenCandidateRow {
            token_id: session.token_id,
            session_id: session.session_id,
            family_id: session.family_id,
            generation: one,
            state: CandidateLifecycle::Active,
            expires_at: token.token_expires_at,
            token_digest: token.token_digest,
        }),
        coverage: CaptureCoverage::Unknown,
    };
    let session_dependency = sessions.dependency_candidate(now).unwrap();
    let (allow_binding, allow_confirmation, allow_source) =
        branch("ALLOW", id(20), id(22), id(24), id(26));
    let (deny_binding, deny_confirmation, deny_source) =
        branch("DENY", id(21), id(23), id(25), id(27));
    let mut card = CardCandidateCapture {
        observed_at: now,
        requested: identity,
        user: Some(UserRecord {
            user_id: identity.user_id,
            state: astral_types::unified_authorization::LifecycleState::Active,
        }),
        identity_card: Some(IdentityCardRecord {
            identity_card_id: identity.identity_card_id,
            user_id: identity.user_id,
            state: astral_types::unified_authorization::LifecycleState::Active,
            validity: None,
        }),
        user_card: Some(UserCardRecord {
            user_card_id: identity.user_card_id,
            user_id: identity.user_id,
            tenant_id: identity.tenant_id,
            state: UserCardState::Active,
            validity: None,
        }),
        tenant: Some(TenantRecord {
            tenant_id: identity.tenant_id,
            parent_tenant_id: None,
            state: astral_types::unified_authorization::LifecycleState::Active,
        }),
        bindings: vec![allow_binding, deny_binding],
        rules: SourceRulesCapture {
            binding_confirmations: BTreeMap::from([
                (id(22), vec![allow_confirmation]),
                (id(23), vec![deny_confirmation]),
            ]),
            rule_sets: BTreeMap::from([(id(20), allow_source), (id(21), deny_source)]),
        },
        registry: Some(
            RegistrySnapshot::new(
                one,
                [RegistryEntry {
                    resource: "invoice".into(),
                    actions: vec!["read".into()],
                    state: RegistrationState::Active,
                }],
            )
            .unwrap(),
        ),
        generations: CandidateSourceGenerations {
            identity: Some(one),
            binding_set: Some(one),
            registry: Some(one),
            tenant_tree: Some(one),
        },
        coverage: CaptureCoverage::Unknown,
    };
    let request = CandidateRequest {
        user_id: identity.user_id,
        card_tenant_id: identity.tenant_id,
        resource: "invoice",
        action: "read",
        observed_at: now,
        target: CandidateTarget::Object {
            owner: Some(identity.user_id),
            tenant: Some(identity.tenant_id),
            relation: TenantRelation::Unknown,
        },
    };
    let result = card.analyze_untrusted_sources(&request);
    assert_eq!(result.analysis.outcome, CandidateOutcome::MatchingDeny);
    assert_eq!(result.coverage, CaptureCoverage::Unknown);
    let target = TargetDependency::Object {
        identity_digest: [7; 32],
        revision: one,
    };
    let before = card
        .dependency_candidate(
            [5; 32],
            &session_dependency,
            target.clone(),
            Some([8; 32]),
            now,
        )
        .unwrap();
    card.rules.binding_confirmations.get_mut(&id(23)).unwrap()[0].scope = b"changed".to_vec();
    // Simulate a fresh, independently captured candidate at the later time.
    card.observed_at = now + 1;
    let after = card
        .dependency_candidate([5; 32], &session_dependency, target, Some([8; 32]), now + 1)
        .unwrap();
    assert_eq!(
        compare_candidate_dependencies(&before.snapshot, &after.snapshot, now, now + 1, None),
        CandidateFreshness::Changed
    );
}
