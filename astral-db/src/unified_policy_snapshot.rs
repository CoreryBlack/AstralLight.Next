//! Shared verification of a bound policy snapshot in the caller's transaction.
//!
//! This module reads facts and verifies publication provenance. It does not
//! prove that the caller holds all required locks, resolve target ownership,
//! sign observations, evaluate policy, or authorize a mutation.

mod replica;
pub use replica::{scope_replica, TransactionReplica};

use std::{collections::BTreeMap, num::NonZeroU64};

use astral_common::unified_gateway::BoundUnifiedRequest;
use astral_types::unified_authorization::{
    AuthorizationId, PublicationBootstrapAnchor, PublicationScope, PublicationScopeKind,
};
use policy_engine::{UnifiedPolicyEvidence, UnifiedPolicyRepositoryError, UnifiedPolicyRequest};
use sqlx::{MySql, Transaction};

use crate::{unified_snapshot::UnifiedSnapshotLimits, UnifiedDatabaseAuthority};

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

// Exactly two projections of the locked actor, owned by the scope, never
// shared across transactions. No decision, nonce or publication is retained.
#[derive(Default)]
pub(crate) struct LockedActorRows {
    started: Option<std::time::Instant>,
    pub(crate) session: Option<Box<crate::unified_session_candidate::SessionCandidateCapture>>,
    pub(crate) relation: Option<crate::unified_tenant_tree::UnifiedTenantRelationObservation>,
    pub(crate) full: Option<Box<crate::unified_candidate::CardCandidateCapture>>,
    pub(crate) metadata: Option<Box<crate::unified_candidate::CardCandidateCapture>>,
}

impl LockedActorRows {
    // Materialize the smaller view only if a second challenge requests
    // metadata. Keep the verified body in the full slot, never copy it.
    fn metadata_view(
        source: &crate::unified_candidate::CardCandidateCapture,
    ) -> Option<Box<crate::unified_candidate::CardCandidateCapture>> {
        use crate::unified_candidate::{
            CardCandidateCapture, RuleSetCandidateCapture, SourceRulesCapture,
        };
        use astral_types::unified_authorization::RuleSetVersionMetadata;
        let mut rule_sets = std::collections::BTreeMap::new();
        for (id, row) in &source.rules.rule_sets {
            let metadata = match (&row.current_version, &row.metadata) {
                (Some(version), None) => RuleSetVersionMetadata {
                    rule_set_id: version.rule_set_id,
                    version: version.version.clone(),
                    timestamp: version.timestamp.clone(),
                    hash: version.hash.as_slice().try_into().ok()?,
                },
                (None, Some(header)) => header.clone(),
                _ => return None,
            };
            rule_sets.insert(
                *id,
                RuleSetCandidateCapture {
                    rule_set: row.rule_set.clone(),
                    generation: row.generation,
                    current_version: None,
                    metadata: Some(metadata),
                    change_confirmations: row.change_confirmations.clone(),
                },
            );
        }
        Some(Box::new(CardCandidateCapture {
            observed_at: source.observed_at,
            requested: source.requested,
            user: source.user.clone(),
            identity_card: source.identity_card.clone(),
            user_card: source.user_card.clone(),
            tenant: source.tenant.clone(),
            bindings: source.bindings.clone(),
            rules: SourceRulesCapture {
                binding_confirmations: source.rules.binding_confirmations.clone(),
                rule_sets,
            },
            registry: source.registry.clone(),
            generations: source.generations,
            coverage: source.coverage,
        }))
    }

    pub(crate) fn begin_phase(&mut self) {
        *self = Self {
            started: Some(std::time::Instant::now()),
            ..Default::default()
        };
    }

    pub(crate) fn slot(
        &mut self,
        read: astral_types::unified_authorization::RuleVersionRead,
    ) -> &mut Option<Box<crate::unified_candidate::CardCandidateCapture>> {
        match read {
            astral_types::unified_authorization::RuleVersionRead::Full => &mut self.full,
            astral_types::unified_authorization::RuleVersionRead::Metadata => {
                if self.metadata.is_none() {
                    self.metadata = self.full.as_deref().and_then(Self::metadata_view);
                }
                &mut self.metadata
            }
        }
    }
}

pub struct LockedPolicyReader<'a, 'db> {
    pub(crate) transaction: &'a mut Transaction<'db, MySql>,
    pub(crate) rows: &'a mut LockedActorRows,
    pub(crate) context: &'a astral_common::unified_gateway::UnifiedGatewayContext,
}

impl LockedPolicyReader<'_, '_> {
    pub async fn capture(
        &mut self,
        pins: &UnifiedPolicySnapshotPins<'_>,
        bound: &BoundUnifiedRequest,
        request: &UnifiedPolicyRequest,
        scopes: UnifiedPolicyScopes<'_>,
        authority_digest: [u8; 32],
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        if bound.gateway().context() != self.context {
            return Err(UnifiedPolicyRepositoryError);
        }
        if self
            .rows
            .started
            .get_or_insert_with(std::time::Instant::now)
            .elapsed()
            >= pins.limits.timeout
        {
            self.rows.begin_phase();
        }
        capture_pinned_inner(
            self.transaction,
            pins,
            bound,
            request,
            scopes,
            authority_digest,
            Some(self.rows),
        )
        .await
    }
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
        None,
    )
    .await
}

async fn capture_pinned_inner(
    transaction: &mut Transaction<'_, MySql>,
    pins: &UnifiedPolicySnapshotPins<'_>,
    bound: &BoundUnifiedRequest,
    request: &UnifiedPolicyRequest,
    scopes: UnifiedPolicyScopes<'_>,
    authority_digest: [u8; 32],
    locked: Option<&mut LockedActorRows>,
) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
    let UnifiedPolicyScopes {
        card: card_scope,
        rule_sets: rule_set_scopes,
    } = scopes;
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
    if let Some(pinned) = replica::current(bound) {
        return pinned?.capture(pins, bound, request, scopes, authority_digest);
    }
    #[cfg(not(any(test, feature = "test-support")))]
    {
        let _ = (locked, transaction);
        Err(UnifiedPolicyRepositoryError)
    }
    #[cfg(any(test, feature = "test-support"))]
    {
        use crate::{
            unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
            unified_publication::{
                resolve_dynamic_card_bootstrap_in_transaction,
                resolve_dynamic_rule_set_bootstrap_in_transaction,
            },
            unified_snapshot::capture_with_locked_rows,
        };
        use std::collections::BTreeSet;
        let mut locked = locked;
        let verifier = UnifiedGovernanceAdmissionVerifier::new(
            pins.database.clone(),
            pins.governance_public_key,
        )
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
        let snapshot = capture_with_locked_rows(
            transaction,
            pins.database,
            bound,
            &anchors,
            request.rule_read_plan(),
            pins.limits,
            locked
                .as_deref_mut()
                .map(|rows| (rows, request.rule_version_read())),
        )
        .await
        .map_err(|_| UnifiedPolicyRepositoryError)?;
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
        if let Some(rows) = locked {
            *rows.slot(request.rule_version_read()) = Some(Box::new(snapshot.into_locked_source()));
        }
        Ok(evidence)
    }
}
