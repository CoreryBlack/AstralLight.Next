//! Rule-set detail snapshots and the locked target of a collection page.

use std::{collections::BTreeSet, num::NonZeroU64, time::Duration};

use astral_common::unified_gateway::{
    parse_unified_rule_set_detail_path, UnifiedGatewayContext, UnifiedTargetCandidate,
    VerifiedUnifiedGatewayContext,
};
use astral_types::unified_authorization::{
    canonical_rule_set_version_bytes, AuthorizationId, CandidateIdentity,
    IntegrityCheckedRuleSetVersion, PublicationBootstrapAnchor, PublicationBoundary,
    PublicationScope, PublicationScopeKind, RuleSetState, RuleVersionRead,
};
use policy_engine::unified_rules::{CandidateTokenSession, TenantRelation};
use sqlx::{MySql, Row, Transaction};

use super::{generation, id, identity_lock_error, GovernanceBindingLockError as Error};
use crate::{
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
    unified_publication::{read_committed_publication_chain_in_tx, PublicationReadBudget},
    unified_session_candidate::identity_lock,
    UnifiedDatabaseAuthority,
};

const MAX_CONTENT_BYTES: usize = 64 * 1024;
const MAX_HASH_INPUT_BYTES: usize = MAX_CONTENT_BYTES + 1024;

/// Candidate data only; no field or signature in this candidate grants access.
#[derive(Clone, Debug)]
pub struct RuleSetDetailCandidate {
    pub rule_set_id: AuthorizationId,
    pub tenant_id: AuthorizationId,
    pub state: RuleSetState,
    pub generation: NonZeroU64,
    pub version: Vec<u8>,
    pub content: Vec<u8>,
    pub timestamp: Vec<u8>,
    pub hash: [u8; 32],
}

/// Read the response once. Rechecks compare the exact authenticated head and
/// the metadata commitment, including the confirmation set, without the body.
pub struct PublishedRuleSetDetail {
    detail: RuleSetDetailCandidate,
    head: PublicationBoundary,
    observed_at: i64,
}
impl PublishedRuleSetDetail {
    pub fn target(&self) -> UnifiedTargetCandidate {
        UnifiedTargetCandidate::TenantObject {
            object_key: self.detail.rule_set_id.as_bytes().to_vec(),
            tenant: self.detail.tenant_id,
            relation: TenantRelation::Unknown,
            revision: self.detail.generation,
            valid_until: None,
        }
    }
    pub fn into_detail(self) -> RuleSetDetailCandidate {
        self.detail
    }

    pub async fn capture(
        tx: &mut Transaction<'_, MySql>,
        authority: &UnifiedDatabaseAuthority,
        gateway: &VerifiedUnifiedGatewayContext,
        anchor: &PublicationBootstrapAnchor,
        pinned_key: [u8; 32],
        timeout: Duration,
    ) -> Result<Self, Error> {
        let context = gateway.context();
        let scope = anchor.scope();
        if context.method != "GET"
            || context.operation_id.is_some()
            || scope.kind != PublicationScopeKind::SharedRuleSet
            || scope.tenant_id != context.identity.tenant_id
            || parse_unified_rule_set_detail_path(&context.path_and_query)
                != Some(scope.aggregate_id)
        {
            return Err(Error::InvalidRequest);
        }
        let (head, source, observed_at) = read_published(
            tx,
            authority,
            anchor,
            pinned_key,
            timeout,
            RuleVersionRead::Full,
        )
        .await?;
        let set = source.rule_set.ok_or(Error::Conflict)?;
        let v = source.current_version.ok_or(Error::Conflict)?;
        if set.current_version != v.version
            || v.rule_set_id != scope.aggregate_id
            || v.content.len() > MAX_CONTENT_BYTES
            || v.hash_input.len() > MAX_HASH_INPUT_BYTES
        {
            return Err(Error::Conflict);
        }
        let checked = IntegrityCheckedRuleSetVersion::verify(
            &v.version,
            &v.content,
            &v.timestamp,
            &v.hash_input,
            &v.hash,
        )
        .map_err(|_| Error::Conflict)?;
        Ok(Self {
            detail: RuleSetDetailCandidate {
                rule_set_id: scope.aggregate_id,
                tenant_id: scope.tenant_id,
                state: set.state,
                generation: head.source_generation,
                version: v.version,
                content: v.content,
                timestamp: v.timestamp,
                hash: *checked.hash(),
            },
            head,
            observed_at,
        })
    }

    pub async fn recheck(
        &self,
        tx: &mut Transaction<'_, MySql>,
        authority: &UnifiedDatabaseAuthority,
        anchor: &PublicationBootstrapAnchor,
        pinned_key: [u8; 32],
        timeout: Duration,
        snapshot: &crate::unified_snapshot::UnifiedSnapshotCandidate,
    ) -> Result<(), Error> {
        if snapshot.observed_at() < self.observed_at || anchor.scope() != self.head.scope {
            return Err(Error::Conflict);
        }
        // The enclosing authority verifies every admission in this snapshot
        // before signing. Unbound targets require their own publication proof.
        if let Some(proof) = snapshot
            .publications()
            .iter()
            .find(|p| p.head().scope == self.head.scope)
        {
            return if proof.head() == &self.head {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        let (head, _, _) = read_published(
            tx,
            authority,
            anchor,
            pinned_key,
            timeout,
            RuleVersionRead::Metadata,
        )
        .await?;
        if head != self.head {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}

async fn read_published(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    anchor: &PublicationBootstrapAnchor,
    pinned_key: [u8; 32],
    timeout: Duration,
    read: RuleVersionRead,
) -> Result<
    (
        PublicationBoundary,
        super::rule_rows::RuleSetCandidateCapture,
        i64,
    ),
    Error,
> {
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let scope = anchor.scope();
    let now = crate::unified_authority::database_time(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    if now < anchor.created_at() {
        return Err(Error::Conflict);
    }
    let budget =
        PublicationReadBudget::new(64, 64, 64, 64, timeout).map_err(|_| Error::InvalidRequest)?;
    let chain = read_committed_publication_chain_in_tx(tx, anchor, budget)
        .await
        .map_err(|_| Error::Unknown)?;
    let verifier = UnifiedGovernanceAdmissionVerifier::new(authority.clone(), pinned_key)
        .map_err(|_| Error::InvalidRequest)?;
    chain
        .verify_governance_admissions(&verifier)
        .map_err(|_| Error::Conflict)?;
    let mut remaining = super::rule_rows::MAX_VARIABLE_BYTES;
    let source = super::rule_rows::capture_rule_sets(
        tx,
        scope.tenant_id,
        BTreeSet::from([scope.aggregate_id]),
        &mut remaining,
        read,
    )
    .await
    .map_err(|_| Error::Unknown)?
    .remove(&scope.aggregate_id)
    .ok_or(Error::Conflict)?;
    let set = source.rule_set.as_ref().ok_or(Error::Conflict)?;
    if set.owner_tenant_id != scope.tenant_id
        || set.rule_set_id != scope.aggregate_id
        || source.generation != Some(chain.head().source_generation)
        || super::shared_rule_set_hash(scope.aggregate_id, &source) != chain.head().artifact_hash
    {
        return Err(Error::Conflict);
    }
    let later = crate::unified_authority::database_time(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    if later < now {
        return Err(Error::Conflict);
    }
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    Ok((chain.head().clone(), source, later))
}

pub struct LockedRuleSetReadScope<'a, 'db> {
    transaction: &'a mut Transaction<'db, MySql>,
    context: UnifiedGatewayContext,
    token: CandidateTokenSession,
    rule_sets: Vec<AuthorizationId>,
    detail: RuleSetDetailCandidate,
    observed_at: i64,
}

/// The collection owns the actor and selection locks.
pub(super) async fn lock_rule_set_read_target<'a, 'db>(
    tx: &'a mut Transaction<'db, MySql>,
    authority: &UnifiedDatabaseAuthority,
    context: UnifiedGatewayContext,
    token: CandidateTokenSession,
    rule_sets: Vec<AuthorizationId>,
    rule_set_id: AuthorizationId,
    timeout: Duration,
) -> Result<LockedRuleSetReadScope<'a, 'db>, Error> {
    if timeout.is_zero() || timeout > Duration::from_secs(30) || rule_set_id.as_bytes() == &[0; 16]
    {
        return Err(Error::InvalidRequest);
    }
    let (detail, observed_at) = tokio::time::timeout(timeout, async {
            authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
            let now = crate::unified_authority::database_time(tx).await.map_err(|_| Error::Unknown)?;
            identity_lock::lock_tenant_row(tx, context.identity.tenant_id)
                .await.map_err(identity_lock_error)?;
            let row = sqlx::query("SELECT LEFT(owner_tenant_id,17) AS owner_tenant_id, LEFT(current_version,256) AS current_version, LEFT(rule_set_state,17) AS rule_set_state, generation FROM unified_auth_rule_set WHERE rule_set_id=? FOR UPDATE")
                .bind(rule_set_id.as_bytes().as_slice()).fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?
                .ok_or(Error::Conflict)?;
            let tenant = id(row.try_get("owner_tenant_id").map_err(|_| Error::Unknown)?)
                .map_err(|_| Error::Conflict)?;
            if tenant != context.identity.tenant_id { return Err(Error::Conflict); }
            let version: Vec<u8> = row.try_get("current_version").map_err(|_| Error::Unknown)?;
            let state: Vec<u8> = row.try_get("rule_set_state").map_err(|_| Error::Unknown)?;
            let state = match state.as_slice() {
                b"ACTIVE" => RuleSetState::Active,
                b"RETIRED" => RuleSetState::Retired,
                _ => return Err(Error::Conflict),
            };
            let revision = generation(row.try_get("generation").map_err(|_| Error::Unknown)?)
                .map_err(|_| Error::Conflict)?;
            if version.is_empty() || version.len() > 255 { return Err(Error::Conflict); }
            let row = sqlx::query("SELECT LEFT(version_bytes,256) AS version_bytes, LEFT(content_bytes,65537) AS content_bytes, LEFT(timestamp_bytes,256) AS timestamp_bytes, LEFT(hash_input_bytes,66561) AS hash_input_bytes, LEFT(hash_bytes,33) AS hash_bytes FROM unified_auth_rule_set_version WHERE rule_set_id=? AND version_bytes=? FOR UPDATE")
                .bind(rule_set_id.as_bytes().as_slice()).bind(&version)
                .fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?.ok_or(Error::Conflict)?;
            let stored_version: Vec<u8> = row.try_get("version_bytes").map_err(|_| Error::Unknown)?;
            let content: Vec<u8> = row.try_get("content_bytes").map_err(|_| Error::Unknown)?;
            let timestamp: Vec<u8> = row.try_get("timestamp_bytes").map_err(|_| Error::Unknown)?;
            let hash_input: Vec<u8> = row.try_get("hash_input_bytes").map_err(|_| Error::Unknown)?;
            let hash: Vec<u8> = row.try_get("hash_bytes").map_err(|_| Error::Unknown)?;
            if stored_version != version || content.len() > MAX_CONTENT_BYTES || timestamp.len() > 255
                || hash_input.len() > MAX_HASH_INPUT_BYTES || hash.len() != 32
            { return Err(Error::Conflict); }
            let checked = IntegrityCheckedRuleSetVersion::verify(&version, &content, &timestamp, &hash_input, &hash)
                .map_err(|_| Error::Conflict)?;
            let later = crate::unified_authority::database_time(tx).await.map_err(|_| Error::Unknown)?;
            if later < now { return Err(Error::Conflict); }
            authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
            Ok((RuleSetDetailCandidate {
                rule_set_id, tenant_id: tenant, state, generation: revision,
                version, content, timestamp, hash: *checked.hash(),
            }, later))
        }).await.map_err(|_| Error::Unknown)??;
    Ok(LockedRuleSetReadScope {
        transaction: tx,
        context,
        token,
        rule_sets,
        detail,
        observed_at,
    })
}

impl<'db> LockedRuleSetReadScope<'_, 'db> {
    pub fn actor(&self) -> CandidateIdentity {
        self.context.identity
    }
    pub fn token(&self) -> CandidateTokenSession {
        self.token
    }
    pub fn context(&self) -> &UnifiedGatewayContext {
        &self.context
    }
    pub fn rule_sets(&self) -> &[AuthorizationId] {
        &self.rule_sets
    }
    pub fn detail(&self) -> &RuleSetDetailCandidate {
        &self.detail
    }
    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.transaction
    }
    pub fn target(&self) -> UnifiedTargetCandidate {
        UnifiedTargetCandidate::TenantObject {
            object_key: self.detail.rule_set_id.as_bytes().to_vec(),
            tenant: self.detail.tenant_id,
            relation: TenantRelation::Unknown,
            revision: self.detail.generation,
            valid_until: None,
        }
    }

    /// Verify an externally pinned or separately verified signed genesis and
    /// the complete committed history against the locked current source.
    /// The caller remains responsible for authenticating the anchor's origin.
    pub async fn verify_publication(
        &mut self,
        authority: &UnifiedDatabaseAuthority,
        anchor: &PublicationBootstrapAnchor,
        pinned_key: [u8; 32],
        timeout: Duration,
    ) -> Result<(), Error> {
        if timeout.is_zero()
            || timeout > Duration::from_secs(30)
            || anchor.scope()
                != (PublicationScope {
                    tenant_id: self.detail.tenant_id,
                    aggregate_id: self.detail.rule_set_id,
                    kind: PublicationScopeKind::SharedRuleSet,
                })
        {
            return Err(Error::InvalidRequest);
        }
        tokio::time::timeout(timeout, async {
            authority
                .verify_in_tx(self.transaction)
                .await
                .map_err(|_| Error::Unknown)?;
            let now = crate::unified_authority::database_time(self.transaction)
                .await
                .map_err(|_| Error::Unknown)?;
            if now < self.observed_at || now < anchor.created_at() {
                return Err(Error::Conflict);
            }
            let budget = PublicationReadBudget::new(64, 64, 64, 64, timeout)
                .map_err(|_| Error::InvalidRequest)?;
            let chain = read_committed_publication_chain_in_tx(self.transaction, anchor, budget)
                .await
                .map_err(|_| Error::Unknown)?;
            let verifier = UnifiedGovernanceAdmissionVerifier::new(authority.clone(), pinned_key)
                .map_err(|_| Error::InvalidRequest)?;
            chain
                .verify_governance_admissions(&verifier)
                .map_err(|_| Error::Conflict)?;
            let mut remaining = super::rule_rows::MAX_VARIABLE_BYTES;
            let mut captures = super::rule_rows::capture_rule_sets(
                self.transaction,
                self.detail.tenant_id,
                BTreeSet::from([self.detail.rule_set_id]),
                &mut remaining,
                astral_types::unified_authorization::RuleVersionRead::Full,
            )
            .await
            .map_err(|_| Error::Unknown)?;
            let source = captures
                .remove(&self.detail.rule_set_id)
                .ok_or(Error::Unknown)?;
            let set = source.rule_set.as_ref().ok_or(Error::Unknown)?;
            let version = source.current_version.as_ref().ok_or(Error::Unknown)?;
            if set.rule_set_id != self.detail.rule_set_id
                || set.owner_tenant_id != self.detail.tenant_id
                || set.state != self.detail.state
                || set.current_version != self.detail.version
                || source.generation != Some(self.detail.generation)
                || version.rule_set_id != self.detail.rule_set_id
                || version.version != self.detail.version
                || version.content != self.detail.content
                || version.timestamp != self.detail.timestamp
                || version.hash.as_slice() != self.detail.hash
                || version.hash_input
                    != canonical_rule_set_version_bytes(
                        &self.detail.version,
                        &self.detail.content,
                        &self.detail.timestamp,
                    )
                || self.detail.generation != chain.head().source_generation
                || super::shared_rule_set_hash(self.detail.rule_set_id, &source)
                    != chain.head().artifact_hash
            {
                return Err(Error::Unknown);
            }
            let later = crate::unified_authority::database_time(self.transaction)
                .await
                .map_err(|_| Error::Unknown)?;
            if later < now {
                return Err(Error::Unknown);
            }
            authority
                .verify_in_tx(self.transaction)
                .await
                .map_err(|_| Error::Unknown)?;
            Ok(())
        })
        .await
        .map_err(|_| Error::Unknown)?
    }
}
