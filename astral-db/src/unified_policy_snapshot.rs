//! Shared verification of a bound policy snapshot in the caller's transaction.
//!
//! This module reads facts and verifies publication provenance. It does not
//! prove that the caller holds all required locks, resolve target ownership,
//! sign observations, evaluate policy, or authorize a mutation.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
    time::Instant,
};

use astral_common::unified_gateway::BoundUnifiedRequest;
use astral_types::unified_authorization::{
    AuthorizationId, PublicationBootstrapAnchor, PublicationScope, PublicationScopeKind,
};
use policy_engine::{UnifiedPolicyEvidence, UnifiedPolicyRepositoryError, UnifiedPolicyRequest};
use sqlx::{MySql, Transaction};

use crate::{
    unified_content_mirror::{
        compare_policy_snapshot_content, ContentMirror, ContentObservation, ScopedContentStamp,
    },
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
    unified_publication::{
        resolve_dynamic_card_bootstrap_in_transaction,
        resolve_dynamic_rule_set_bootstrap_in_transaction,
    },
    unified_snapshot::{capture_bound_unified_snapshot_in_transaction, UnifiedSnapshotLimits},
    UnifiedDatabaseAuthority,
};

/// Stable scope key used only for lookup of deployment-pinned anchors.
pub type UnifiedPolicyScopeKey = (u8, AuthorizationId, AuthorizationId);

pub fn unified_policy_scope_key(scope: PublicationScope) -> UnifiedPolicyScopeKey {
    let kind = match scope.kind {
        PublicationScopeKind::CardBindings => 1,
        PublicationScopeKind::SharedRuleSet => 2,
    };
    (kind, scope.tenant_id, scope.aggregate_id)
}

/// Pins are supplied by the service's trusted deployment configuration.
/// The public key verifies governance; this value never contains its signer.
pub struct UnifiedPolicySnapshotPins<'a> {
    pub database: &'a UnifiedDatabaseAuthority,
    pub governance_public_key: [u8; 32],
    pub registry_generation: NonZeroU64,
    pub registry_hash: [u8; 32],
    pub anchors: &'a BTreeMap<UnifiedPolicyScopeKey, PublicationBootstrapAnchor>,
    pub limits: UnifiedSnapshotLimits,
    pub max_gateway_skew_ms: u64,
}

/// The exact card and shared rule-set publication scopes requested together.
#[derive(Clone, Copy)]
pub struct UnifiedPolicyScopes<'a> {
    pub card: PublicationScope,
    pub rule_sets: &'a [PublicationScope],
}

/// A bounded local comparison; it does not establish authorization.
#[derive(Clone, Copy)]
pub struct UnifiedPolicyMirror<'a> {
    pub mirror: &'a ContentMirror,
    pub deadline: Instant,
}

enum MirrorMode<'a> {
    None,
    Whole(UnifiedPolicyMirror<'a>),
    Scoped(UnifiedPolicyMirror<'a>),
}

/// Verify the requested card and rule-set publications against fixed pins and
/// a single transaction's source facts. The returned evidence is explicitly
/// unverified by PolicyEngine: an owning service must sign its fresh challenge
/// and use the engine, while retaining its own session/target/policy locks.
pub async fn capture_pinned_policy_evidence_in_transaction(
    transaction: &mut Transaction<'_, MySql>,
    pins: &UnifiedPolicySnapshotPins<'_>,
    bound: &BoundUnifiedRequest,
    request: &UnifiedPolicyRequest,
    card_scope: PublicationScope,
    rule_set_scopes: &[PublicationScope],
    authority_digest: [u8; 32],
) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
    capture_pinned_inner(
        transaction,
        pins,
        bound,
        request,
        UnifiedPolicyScopes {
            card: card_scope,
            rule_sets: rule_set_scopes,
        },
        authority_digest,
        MirrorMode::None,
    )
    .await
    .map(|(evidence, _, _)| evidence)
}

/// Same snapshot owner with an additional deny-only local-content comparison.
/// The caller must keep and recheck the observation after signing and through
/// its own transaction boundary; matching does not itself authorize a write.
pub async fn capture_pinned_policy_evidence_with_mirror_in_transaction(
    transaction: &mut Transaction<'_, MySql>,
    pins: &UnifiedPolicySnapshotPins<'_>,
    bound: &BoundUnifiedRequest,
    request: &UnifiedPolicyRequest,
    scopes: UnifiedPolicyScopes<'_>,
    authority_digest: [u8; 32],
    mirror: UnifiedPolicyMirror<'_>,
) -> Result<(UnifiedPolicyEvidence, ContentObservation), UnifiedPolicyRepositoryError> {
    let (evidence, observation, _) = capture_pinned_inner(
        transaction,
        pins,
        bound,
        request,
        scopes,
        authority_digest,
        MirrorMode::Whole(mirror),
    )
    .await?;
    Ok((evidence, observation.ok_or(UnifiedPolicyRepositoryError)?))
}

/// As above, but retain the complete represented policy read set and its
/// per-row/collection generations. A stamp is still not a commit permit.
pub async fn capture_pinned_policy_evidence_with_scoped_mirror_in_transaction(
    transaction: &mut Transaction<'_, MySql>,
    pins: &UnifiedPolicySnapshotPins<'_>,
    bound: &BoundUnifiedRequest,
    request: &UnifiedPolicyRequest,
    scopes: UnifiedPolicyScopes<'_>,
    authority_digest: [u8; 32],
    mirror: UnifiedPolicyMirror<'_>,
) -> Result<(UnifiedPolicyEvidence, ScopedContentStamp), UnifiedPolicyRepositoryError> {
    let (evidence, _, stamp) = capture_pinned_inner(
        transaction,
        pins,
        bound,
        request,
        scopes,
        authority_digest,
        MirrorMode::Scoped(mirror),
    )
    .await?;
    Ok((evidence, stamp.ok_or(UnifiedPolicyRepositoryError)?))
}

async fn capture_pinned_inner(
    transaction: &mut Transaction<'_, MySql>,
    pins: &UnifiedPolicySnapshotPins<'_>,
    bound: &BoundUnifiedRequest,
    request: &UnifiedPolicyRequest,
    scopes: UnifiedPolicyScopes<'_>,
    authority_digest: [u8; 32],
    mode: MirrorMode<'_>,
) -> Result<
    (
        UnifiedPolicyEvidence,
        Option<ContentObservation>,
        Option<ScopedContentStamp>,
    ),
    UnifiedPolicyRepositoryError,
> {
    let UnifiedPolicyScopes {
        card: card_scope,
        rule_sets: rule_set_scopes,
    } = scopes;
    let (mirror, scoped) = match mode {
        MirrorMode::None => (None, false),
        MirrorMode::Whole(UnifiedPolicyMirror { mirror, deadline }) => {
            (Some((mirror, deadline)), false)
        }
        MirrorMode::Scoped(UnifiedPolicyMirror { mirror, deadline }) => {
            (Some((mirror, deadline)), true)
        }
    };
    let identity = bound.identity();
    if pins.limits.validate().is_err()
        || pins.registry_generation.get() == u64::MAX
        || pins.registry_hash == [0; 32]
        || authority_digest == [0; 32]
        || !(1..=60_000).contains(&pins.max_gateway_skew_ms)
        || rule_set_scopes.len() + 1 > pins.limits.max_scopes
        || card_scope.kind != PublicationScopeKind::CardBindings
        || card_scope.tenant_id != identity.tenant_id
        || card_scope.aggregate_id != identity.user_card_id
    {
        return Err(UnifiedPolicyRepositoryError);
    }
    let observation = mirror.map(|(owner, _)| owner.observe());
    let verifier =
        UnifiedGovernanceAdmissionVerifier::new(pins.database.clone(), pins.governance_public_key)
            .map_err(|_| UnifiedPolicyRepositoryError)?;
    let mut seen = BTreeSet::new();
    let mut anchors = Vec::with_capacity(rule_set_scopes.len() + 1);
    for scope in std::iter::once(&card_scope).chain(rule_set_scopes) {
        let key = unified_policy_scope_key(*scope);
        if scope.tenant_id != identity.tenant_id
            || scope.aggregate_id.as_bytes() == &[0; 16]
            || !seen.insert(key)
            || (scope != &card_scope && scope.kind != PublicationScopeKind::SharedRuleSet)
        {
            return Err(UnifiedPolicyRepositoryError);
        }
        let anchor = match pins.anchors.get(&key) {
            Some(anchor) if anchor.scope() == *scope => anchor.clone(),
            Some(_) => return Err(UnifiedPolicyRepositoryError),
            None if scope.kind == PublicationScopeKind::CardBindings => {
                resolve_dynamic_card_bootstrap_in_transaction(
                    transaction,
                    pins.database,
                    *scope,
                    pins.governance_public_key,
                )
                .await
                .map_err(|_| UnifiedPolicyRepositoryError)?
            }
            None => resolve_dynamic_rule_set_bootstrap_in_transaction(
                transaction,
                pins.database,
                *scope,
                pins.governance_public_key,
            )
            .await
            .map_err(|_| UnifiedPolicyRepositoryError)?,
        };
        anchors.push(anchor);
    }
    let snapshot = capture_bound_unified_snapshot_in_transaction(
        transaction,
        pins.database,
        bound,
        &anchors,
        pins.limits,
    )
    .await
    .map_err(|_| UnifiedPolicyRepositoryError)?;
    let mut scope_stamp = None;
    if let (Some((owner, deadline)), Some(observed)) = (mirror, observation.as_ref()) {
        let image = observed.image().ok_or(UnifiedPolicyRepositoryError)?;
        if scoped {
            scope_stamp = Some(
                owner
                    .observe_policy_scope(observed.clone(), &snapshot, request, deadline)
                    .map_err(|_| UnifiedPolicyRepositoryError)?,
            );
        } else {
            compare_policy_snapshot_content(image, &snapshot, request, deadline)
                .map_err(|_| UnifiedPolicyRepositoryError)?;
            if !owner.is_current(observed) {
                return Err(UnifiedPolicyRepositoryError);
            }
        }
    }
    let registry = snapshot
        .source()
        .registry
        .as_ref()
        .ok_or(UnifiedPolicyRepositoryError)?;
    if registry.generation() != pins.registry_generation
        || registry.content_hash() != &pins.registry_hash
        || anchors
            .iter()
            .any(|anchor| anchor.created_at() > snapshot.observed_at())
        || snapshot
            .publications()
            .iter()
            .any(|chain| chain.verify_governance_admissions(&verifier).is_err())
    {
        return Err(UnifiedPolicyRepositoryError);
    }
    let database_ms = snapshot
        .observed_at()
        .checked_mul(1_000)
        .ok_or(UnifiedPolicyRepositoryError)?;
    if database_ms.abs_diff(bound.gateway().context().issued_at_ms)
        > pins.max_gateway_skew_ms.saturating_add(999)
    {
        return Err(UnifiedPolicyRepositoryError);
    }
    let evidence = snapshot.unverified_policy_evidence(bound, request, authority_digest)?;
    if let (Some((owner, deadline)), Some(observed)) = (mirror, observation.as_ref()) {
        let current = if scoped {
            scope_stamp
                .as_ref()
                .is_some_and(|stamp| owner.scoped_content_is_current(stamp))
        } else {
            owner.is_current(observed)
        };
        if Instant::now() >= deadline || !current {
            return Err(UnifiedPolicyRepositoryError);
        }
    }
    Ok((evidence, observation, scope_stamp))
}
