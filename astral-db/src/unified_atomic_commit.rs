//! Stage the source, signed versions, audit and pending messages atomically.
//!
//! TrustGraph owns distributed fencing and independent node application.
//! A caller must retain the authoritative locks, prove the fence and recheck
//! admission before COMMIT. Any error or cancellation requires rollback and
//! disposal of the connection; unknown COMMIT must be reconciled, not replayed.

use std::{collections::BTreeMap, num::NonZeroU64, time::Duration};

use astral_common::unified_gateway::BoundUnifiedGovernanceRequest;
use astral_types::unified_authorization::{
    witness_governance_mutation_digest, AtomicCommitPlan, AtomicScopeChange, AuthorizationId,
    GovernanceEventKind, PublicationBootstrapAnchor, PublicationScope, PublicationScopeKind,
    RuleDelta, RuleVersionRead, SignedGovernanceAdmission, SignedRollbackTransition,
    SignedRuleDelta,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sqlx::{MySql, Row, Transaction};

use crate::{
    unified_candidate::{capture_publication_source_in_tx, LockedGovernanceScope},
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
    unified_governance_keys::{
        governance_key_id, governance_key_signature_message, GovernanceKeySet,
    },
    unified_governance_reconcile::recover_signed_governance_in_transaction,
    unified_governance_write::stage_verified_governance,
    unified_rollback_source::RollbackSourceWriter,
    UnifiedDatabaseAuthority,
};

mod history;
mod witnessed;
pub use history::{
    verify_atomic_scope_current_in_transaction, verify_atomic_scope_metadata_in_transaction,
    AtomicScopeCurrentObservation,
};
pub use witnessed::{
    observe_pending_witnessed_atomic_governance_in_transaction,
    observe_witnessed_atomic_governance_in_transaction,
};

type ScopeKey = (AuthorizationId, u8, AuthorizationId);

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum AtomicGovernanceStageError {
    #[error("atomic governance source, version or admission conflicts")]
    Conflict,
    #[error("atomic governance staging is unavailable; roll back")]
    Unknown,
}

/// Facts staged in the caller's still-open transaction, not a durable receipt.
pub struct UncommittedAtomicGovernance {
    deltas: Vec<SignedRuleDelta>,
    plan: AtomicCommitPlan,
    recorded_at: i64,
}

/// Trusted signer and resource limits for the transaction owner.
pub struct AtomicGovernanceWriteOptions<'a> {
    signer: &'a SigningKey,
    max_bindings: usize,
    timeout: Duration,
}

/// Source marker and signed witness intent for the same governance batch.
pub struct WitnessedAtomicWriteOptions<'a> {
    pub atomic: AtomicGovernanceWriteOptions<'a>,
    pub source: &'a RollbackSourceWriter,
    pub transition: &'a SignedRollbackTransition,
    pub keyset: &'a GovernanceKeySet,
}

impl<'a> AtomicGovernanceWriteOptions<'a> {
    pub fn new(signer: &'a SigningKey, max_bindings: usize, timeout: Duration) -> Self {
        Self {
            signer,
            max_bindings,
            timeout,
        }
    }
}

pub(crate) fn commitment_message(fingerprint: &[u8; 32], digest: &[u8; 32]) -> Vec<u8> {
    let mut message = b"astrallight/unified-authorization/atomic-scope-signature/1\0".to_vec();
    message.extend_from_slice(fingerprint);
    message.extend_from_slice(digest);
    message
}

impl UncommittedAtomicGovernance {
    pub fn take_rule_deltas(&mut self) -> Vec<SignedRuleDelta> {
        std::mem::take(&mut self.deltas)
    }
    pub fn plan(&self) -> &AtomicCommitPlan {
        &self.plan
    }

    pub fn recorded_at(&self) -> i64 {
        self.recorded_at
    }
}

fn kind(scope: PublicationScopeKind) -> (u8, &'static str) {
    match scope {
        PublicationScopeKind::CardBindings => (1, "CARD_BINDING_CHANGED"),
        PublicationScopeKind::SharedRuleSet => (2, "RULE_SET_VERSION_CHANGED"),
    }
}

fn event_scope(event: &astral_types::unified_authorization::GovernanceEvent) -> PublicationScope {
    PublicationScope {
        tenant_id: event.tenant_id,
        aggregate_id: event.aggregate_id,
        kind: match event.kind {
            GovernanceEventKind::CardBindingChanged => PublicationScopeKind::CardBindings,
            GovernanceEventKind::RuleSetVersionChanged => PublicationScopeKind::SharedRuleSet,
        },
    }
}

fn key(scope: PublicationScope) -> ScopeKey {
    (scope.tenant_id, kind(scope.kind).0, scope.aggregate_id)
}

fn fixed_hash(bytes: Vec<u8>) -> Result<[u8; 32], AtomicGovernanceStageError> {
    bytes
        .try_into()
        .map_err(|_| AtomicGovernanceStageError::Unknown)
}

/// Called only after the existing bootstrap owner has independently validated
/// the source and pinned initial anchor in this same transaction.
pub(crate) async fn stage_initial_head(
    tx: &mut Transaction<'_, MySql>,
    anchor: &PublicationBootstrapAnchor,
) -> Result<(), AtomicGovernanceStageError> {
    let initial = anchor.boundary();
    let (_, event_kind) = kind(initial.scope.kind);
    sqlx::query("INSERT INTO unified_auth_atomic_scope_head (tenant_id,event_kind,aggregate_id,source_generation,artifact_hash,commitment_hash) VALUES (?,?,?,?,?,?)")
        .bind(initial.scope.tenant_id.as_bytes().as_slice())
        .bind(event_kind)
        .bind(initial.scope.aggregate_id.as_bytes().as_slice())
        .bind(initial.source_generation.get())
        .bind(initial.artifact_hash.as_slice())
        .bind(initial.commitment_hash.as_slice())
        .execute(&mut **tx).await.map_err(|_| AtomicGovernanceStageError::Unknown)?;
    Ok(())
}

fn fixed_id(bytes: Vec<u8>) -> Result<AuthorizationId, AtomicGovernanceStageError> {
    let bytes: [u8; 16] = bytes
        .try_into()
        .map_err(|_| AtomicGovernanceStageError::Unknown)?;
    if bytes == [0; 16] {
        return Err(AtomicGovernanceStageError::Conflict);
    }
    Ok(AuthorizationId::from_bytes(bytes))
}

/// An observation of one current batch in one writer snapshot. It is not an
/// admission, durable COMMIT proof by itself, FENCED/APPLIED or service permit.
pub struct AtomicGovernanceObservation {
    plan: AtomicCommitPlan,
    observed_at: i64,
}

impl AtomicGovernanceObservation {
    pub fn plan(&self) -> &AtomicCommitPlan {
        &self.plan
    }
    pub fn observed_at(&self) -> i64 {
        self.observed_at
    }
}

/// Rebuild a current atomic candidate from a signed ledger and independently
/// observed source and head rows in the caller's consistent transaction.
/// An advanced head, missing row, changed source or incomplete batch remains
/// UNKNOWN. The caller must establish transaction isolation and topology and
/// independently prove fencing, node application and complete writer coverage.
pub async fn observe_atomic_governance_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    verifier: &UnifiedGovernanceAdmissionVerifier,
    batch_id: AuthorizationId,
    batch_digest: &[u8; 32],
    max_bindings: usize,
    timeout: Duration,
) -> Result<AtomicGovernanceObservation, AtomicGovernanceStageError> {
    observe_source(
        tx,
        authority,
        verifier,
        batch_id,
        batch_digest,
        (max_bindings, RuleVersionRead::Full),
        timeout,
    )
    .await
}

/// Rebuild the source commitment from headers only. Callers must authenticate
/// the signed transition and an already verified base before applying a delta.
pub async fn observe_atomic_governance_metadata_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    verifier: &UnifiedGovernanceAdmissionVerifier,
    batch_id: AuthorizationId,
    batch_digest: &[u8; 32],
    max_bindings: usize,
    timeout: Duration,
) -> Result<AtomicGovernanceObservation, AtomicGovernanceStageError> {
    observe_source(
        tx,
        authority,
        verifier,
        batch_id,
        batch_digest,
        (max_bindings, RuleVersionRead::Metadata),
        timeout,
    )
    .await
}

async fn observe_source(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    verifier: &UnifiedGovernanceAdmissionVerifier,
    batch_id: AuthorizationId,
    batch_digest: &[u8; 32],
    (max_bindings, read): (usize, RuleVersionRead),
    timeout: Duration,
) -> Result<AtomicGovernanceObservation, AtomicGovernanceStageError> {
    use AtomicGovernanceStageError as Error;
    if timeout.is_zero() || timeout > Duration::from_secs(30) || max_bindings == 0 {
        return Err(Error::Conflict);
    }
    tokio::time::timeout(timeout, async {
        let (plan, committed_at) = recover_atomic_plan_in_transaction(
            tx, authority, verifier, batch_id, batch_digest, timeout,
        ).await?;
        let now = crate::unified_authority::database_time(tx).await.map_err(|_| Error::Unknown)?;
        if now < committed_at { return Err(Error::Unknown); }
        for committed in plan.scopes() {
            let change = committed.change();
            let (_, event_kind) = kind(change.scope.kind);
            let head = sqlx::query("SELECT source_generation,artifact_hash,commitment_hash FROM unified_auth_atomic_scope_head WHERE tenant_id=? AND event_kind=? AND aggregate_id=?")
                .bind(change.scope.tenant_id.as_bytes().as_slice()).bind(event_kind)
                .bind(change.scope.aggregate_id.as_bytes().as_slice()).fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?
                .ok_or(Error::Unknown)?;
            let generation: u64 = head.try_get("source_generation").map_err(|_| Error::Unknown)?;
            let artifact = fixed_hash(head.try_get("artifact_hash").map_err(|_| Error::Unknown)?)?;
            let commitment = fixed_hash(head.try_get("commitment_hash").map_err(|_| Error::Unknown)?)?;
            if generation != change.after_generation.get() || artifact != change.after_hash || commitment != *committed.digest() { return Err(Error::Unknown); }
            let current = capture_publication_source_in_tx(tx, change.scope, now, max_bindings, timeout, read).await.map_err(|_| Error::Unknown)?;
            if current.generation != change.after_generation || current.artifact_hash != change.after_hash { return Err(Error::Unknown); }
        }
        authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
        Ok(AtomicGovernanceObservation { plan, observed_at: now })
    }).await.unwrap_or(Err(Error::Unknown))
}

/// Reconstruct every scope of one signed batch, including its audit ledger.
/// This is historical data, not evidence that the chain is anchored or current.
pub(crate) async fn recover_atomic_plan_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    verifier: &UnifiedGovernanceAdmissionVerifier,
    batch_id: AuthorizationId,
    batch_digest: &[u8; 32],
    timeout: Duration,
) -> Result<(AtomicCommitPlan, i64), AtomicGovernanceStageError> {
    use AtomicGovernanceStageError as Error;
    let ledger = recover_signed_governance_in_transaction(
        tx,
        authority,
        verifier,
        batch_id,
        batch_digest,
        timeout,
    )
    .await
    .map_err(|_| Error::Unknown)?;
    let capture = ledger.capture();
    let (plan, signatures) = reconstruct_scope_batch(tx, capture).await?;
    verify_scope_signatures(verifier, &signatures)?;
    Ok((plan, capture.header.committed_at))
}

#[derive(Debug)]
pub(crate) struct ScopeSignature {
    pub(crate) digest: [u8; 32],
    pub(crate) signature: [u8; 64],
}

pub(crate) fn verify_scope_signatures(
    verifier: &UnifiedGovernanceAdmissionVerifier,
    signatures: &[ScopeSignature],
) -> Result<(), AtomicGovernanceStageError> {
    let key = VerifyingKey::from_bytes(&verifier.pinned_key())
        .map_err(|_| AtomicGovernanceStageError::Unknown)?;
    for proof in signatures {
        key.verify_strict(
            &commitment_message(&verifier.database_fingerprint(), &proof.digest),
            &Signature::from_bytes(&proof.signature),
        )
        .map_err(|_| AtomicGovernanceStageError::Unknown)?;
    }
    Ok(())
}

pub(crate) async fn reconstruct_scope_batch(
    tx: &mut Transaction<'_, MySql>,
    capture: &crate::unified_governance_ledger::BatchLedgerCapture,
) -> Result<(AtomicCommitPlan, Vec<ScopeSignature>), AtomicGovernanceStageError> {
    use AtomicGovernanceStageError as Error;
    let batch_id = capture.header.batch_id;
    let batch_digest = &capture.header.batch_digest;
    let mut signatures = Vec::new();
    let events: Vec<_> = capture
        .items
        .iter()
        .map(|item| item.event.clone())
        .collect();
    let rows = sqlx::query("SELECT tenant_id,event_kind,aggregate_id,previous_generation,source_generation,previous_artifact_hash,previous_commitment_hash,artifact_hash,commitment_hash,commitment_signature,event_count,recorded_at FROM unified_auth_atomic_scope_commit WHERE batch_id=? ORDER BY tenant_id,event_kind,aggregate_id LIMIT 65")
            .bind(batch_id.as_bytes().as_slice()).fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    if rows.is_empty() || rows.len() > 64 {
        return Err(Error::Unknown);
    }
    let mut observations = Vec::with_capacity(rows.len());
    let mut records = BTreeMap::new();
    for row in rows {
        let tenant_id = fixed_id(row.try_get("tenant_id").map_err(|_| Error::Unknown)?)?;
        let aggregate_id = fixed_id(row.try_get("aggregate_id").map_err(|_| Error::Unknown)?)?;
        let event_kind: Vec<u8> = row.try_get("event_kind").map_err(|_| Error::Unknown)?;
        let scope_kind = match event_kind.as_slice() {
            b"CARD_BINDING_CHANGED" => PublicationScopeKind::CardBindings,
            b"RULE_SET_VERSION_CHANGED" => PublicationScopeKind::SharedRuleSet,
            _ => return Err(Error::Unknown),
        };
        let source_scope = PublicationScope {
            tenant_id,
            aggregate_id,
            kind: scope_kind,
        };
        let previous_generation = NonZeroU64::new(
            row.try_get::<u64, _>("previous_generation")
                .map_err(|_| Error::Unknown)?,
        )
        .ok_or(Error::Unknown)?;
        let source_generation = NonZeroU64::new(
            row.try_get::<u64, _>("source_generation")
                .map_err(|_| Error::Unknown)?,
        )
        .ok_or(Error::Unknown)?;
        let recorded_at: i64 = row.try_get("recorded_at").map_err(|_| Error::Unknown)?;
        let count: u16 = row.try_get("event_count").map_err(|_| Error::Unknown)?;
        if recorded_at != capture.header.committed_at {
            return Err(Error::Unknown);
        }
        let digest = fixed_hash(row.try_get("commitment_hash").map_err(|_| Error::Unknown)?)?;
        let signature: [u8; 64] = row
            .try_get::<Vec<u8>, _>("commitment_signature")
            .map_err(|_| Error::Unknown)?
            .try_into()
            .map_err(|_| Error::Unknown)?;
        if records
            .insert(key(source_scope), (digest, count, signature))
            .is_some()
        {
            return Err(Error::Unknown);
        }
        observations.push(AtomicScopeChange {
            scope: source_scope,
            before_generation: previous_generation,
            before_hash: fixed_hash(
                row.try_get("previous_artifact_hash")
                    .map_err(|_| Error::Unknown)?,
            )?,
            before_commitment: fixed_hash(
                row.try_get("previous_commitment_hash")
                    .map_err(|_| Error::Unknown)?,
            )?,
            after_generation: source_generation,
            after_hash: fixed_hash(row.try_get("artifact_hash").map_err(|_| Error::Unknown)?)?,
        });
    }
    let plan = AtomicCommitPlan::from_event_rows(
        batch_id,
        capture.header.actor,
        capture.header.target_tenant_id,
        batch_digest,
        &events,
        &observations,
    )
    .map_err(|_| Error::Unknown)?;
    for committed in plan.scopes() {
        let change = committed.change();
        let (digest, count, signature) = records.get(&key(change.scope)).ok_or(Error::Unknown)?;
        if digest != committed.digest() || usize::from(*count) != committed.events().len() {
            return Err(Error::Unknown);
        }
        signatures.push(ScopeSignature {
            digest: *digest,
            signature: *signature,
        });
    }
    Ok((plan, signatures))
}

/// Stage the source rollback marker and atomic governance under the same
/// caller-owned transaction. The caller must first reserve the exact external
/// witness intent and retain all node/writer fences through reconciliation.
/// Any error requires rolling back the whole transaction and isolating until
/// the external pending intent is safely reconciled.
pub async fn stage_witnessed_atomic_governance(
    scope: &mut LockedGovernanceScope<'_, '_>,
    authority: &UnifiedDatabaseAuthority,
    verifier: &UnifiedGovernanceAdmissionVerifier,
    request: &BoundUnifiedGovernanceRequest,
    admission: &SignedGovernanceAdmission,
    options: &WitnessedAtomicWriteOptions<'_>,
) -> Result<UncommittedAtomicGovernance, AtomicGovernanceStageError> {
    let intent = &options.transition.transition;
    let epoch = intent.next().generation;
    let signer = options.atomic.signer;
    let key_id = governance_key_id(&signer.verifying_key().to_bytes())
        .map_err(|_| AtomicGovernanceStageError::Conflict)?;
    if !options.source.matches_authority(authority)
        || intent.operation_id() != request.batch().batch_id()
        || intent.mutation_digest() != &witness_governance_mutation_digest(request.batch())
        || options.keyset.source_authority() != &authority.fingerprint()
        || options.keyset.commitment() != &intent.next().keyset_commitment
        || options.keyset.active_key_id() != &key_id
        || !options.keyset.active_at(epoch)
    {
        return Err(AtomicGovernanceStageError::Conflict);
    }
    options
        .source
        .stage_transition(scope.transaction(), options.transition)
        .await
        .map_err(|_| AtomicGovernanceStageError::Unknown)?;
    let staged = stage_atomic_governance(
        scope,
        authority,
        verifier,
        request,
        admission,
        &options.atomic,
    )
    .await?;
    let payload = witness_governance_mutation_digest(request.batch());
    let message =
        governance_key_signature_message(&authority.fingerprint(), &key_id, epoch, &payload)
            .map_err(|_| AtomicGovernanceStageError::Conflict)?;
    let signature = signer.sign(&message).to_bytes();
    options
        .keyset
        .verify_at(&key_id, epoch, &payload, &signature)
        .map_err(|_| AtomicGovernanceStageError::Conflict)?;
    sqlx::query("INSERT INTO unified_auth_witnessed_governance (batch_id,witness_generation,key_id,payload_digest,signature) VALUES (?,?,?,?,?)")
        .bind(request.batch().batch_id().as_bytes().as_slice()).bind(epoch.get()).bind(key_id.as_slice())
        .bind(payload.as_slice()).bind(signature.as_slice()).execute(&mut **scope.transaction()).await
        .map_err(|_| AtomicGovernanceStageError::Unknown)?;
    Ok(staged)
}

/// Stage admitted source changes and their exact version commitments together.
///
/// The scope heads must already be initialized by an independently verified
/// bootstrap owner. This function never creates missing heads or treats a
/// stored head as proof of source coverage or trusted initialization.
pub async fn stage_atomic_governance(
    scope: &mut LockedGovernanceScope<'_, '_>,
    authority: &UnifiedDatabaseAuthority,
    verifier: &UnifiedGovernanceAdmissionVerifier,
    request: &BoundUnifiedGovernanceRequest,
    admission: &SignedGovernanceAdmission,
    options: &AtomicGovernanceWriteOptions<'_>,
) -> Result<UncommittedAtomicGovernance, AtomicGovernanceStageError> {
    use AtomicGovernanceStageError as Error;
    let AtomicGovernanceWriteOptions {
        signer,
        max_bindings,
        timeout,
    } = *options;
    if timeout.is_zero()
        || timeout > Duration::from_secs(30)
        || max_bindings == 0
        || signer.verifying_key().to_bytes() != verifier.pinned_key()
    {
        return Err(Error::Conflict);
    }
    tokio::time::timeout(timeout, async {
        let batch = request.batch();
        let observed_at = scope.observed_at();
        let mut affected = BTreeMap::new();
        for change in batch.changes() {
            let scope = event_scope(change.event());
            affected.insert(key(scope), scope);
        }

        // Source locks were acquired by LockedGovernanceScope before these
        // canonical head locks. Missing or inconsistent heads fail closed.
        let mut before = BTreeMap::new();
        let mut versions = BTreeMap::new();
        let mut patches = BTreeMap::new();
        let mut deltas = Vec::new();
        for (key, affected_scope) in &affected {
            let (_, event_kind) = kind(affected_scope.kind);
            let row = sqlx::query("SELECT publication_revision,source_generation,artifact_hash,commitment_hash FROM unified_auth_atomic_scope_head WHERE tenant_id=? AND event_kind=? AND aggregate_id=? FOR UPDATE")
                .bind(affected_scope.tenant_id.as_bytes().as_slice())
                .bind(event_kind)
                .bind(affected_scope.aggregate_id.as_bytes().as_slice())
                .fetch_optional(&mut **scope.transaction()).await.map_err(|_| Error::Unknown)?
                .ok_or(Error::Conflict)?;
            let generation = NonZeroU64::new(row.try_get::<u64, _>("source_generation").map_err(|_| Error::Unknown)?)
                .ok_or(Error::Conflict)?;
            let artifact = fixed_hash(row.try_get("artifact_hash").map_err(|_| Error::Unknown)?)?;
            let commitment = fixed_hash(row.try_get("commitment_hash").map_err(|_| Error::Unknown)?)?;
            let source = capture_publication_source_in_tx(scope.transaction(), *affected_scope, observed_at, max_bindings, timeout, RuleVersionRead::Full)
                .await.map_err(|_| Error::Unknown)?;
            if source.generation != generation || source.artifact_hash != artifact || commitment == [0; 32] {
                return Err(Error::Conflict);
            }
            let revision: u64 = row.try_get("publication_revision").map_err(|_| Error::Unknown)?;
            if revision == 0 || revision >= u64::MAX - 1 {return Err(Error::Conflict);}
            if let Some(content) = source.rules { versions.insert(*key, content); }
            before.insert(*key, (generation, artifact, commitment,revision));
        }

        let staged = stage_verified_governance(scope, authority, verifier, request, admission, timeout)
            .await.map_err(|_| Error::Unknown)?;
        if staged.batch_id() != batch.batch_id() || staged.batch_digest() != batch.digest() {
            return Err(Error::Conflict);
        }
        let mut observations = Vec::with_capacity(affected.len());
        for (key, affected_scope) in &affected {
            let (before_generation, before_hash, before_commitment,_) = before.get(key).copied().ok_or(Error::Unknown)?;
            let after = capture_publication_source_in_tx(scope.transaction(), *affected_scope, observed_at, max_bindings, timeout, RuleVersionRead::Full)
                .await.map_err(|_| Error::Unknown)?;
            if affected_scope.kind == PublicationScopeKind::SharedRuleSet {
                let prior = versions.remove(key).ok_or(Error::Unknown)?;
                let next = after.rules.ok_or(Error::Unknown)?;
                patches.insert(*key, RuleDelta::difference(&prior, &next));
            }
            observations.push(AtomicScopeChange {
                scope: *affected_scope,
                before_generation,
                before_hash,
                before_commitment,
                after_generation: after.generation,
                after_hash: after.artifact_hash,
            });
        }
        let plan = AtomicCommitPlan::prepare(batch, &observations).map_err(|_| Error::Conflict)?;
        for committed in plan.scopes() {
            let change = committed.change();
            let (_, event_kind) = kind(change.scope.kind);
            if change.scope.kind == PublicationScopeKind::SharedRuleSet {
                let (upserts, removed) = patches.remove(&key(change.scope)).ok_or(Error::Unknown)?;
                let patch = RuleDelta {
                    tenant: change.scope.tenant_id, rule_set: change.scope.aggregate_id,
                    revision: before.get(&key(change.scope)).ok_or(Error::Unknown)?.3 + 1,
                    before_generation: change.before_generation.get(),
                    generation: change.after_generation.get(), commitment: *committed.digest(), upserts, removed,
                };
                let digest = patch.signing_digest(&authority.fingerprint(), batch.batch_id(), batch.digest()).map_err(|_| Error::Conflict)?;
                deltas.push(SignedRuleDelta {patch, signature: signer.sign(&digest).to_bytes().to_vec()});
            }
            let signature = signer.sign(&commitment_message(&authority.fingerprint(), committed.digest())).to_bytes();
            sqlx::query("INSERT INTO unified_auth_atomic_scope_commit (publication_revision,batch_id,tenant_id,event_kind,aggregate_id,previous_generation,source_generation,previous_artifact_hash,previous_commitment_hash,artifact_hash,commitment_hash,commitment_signature,event_count,recorded_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
                .bind(before.get(&key(change.scope)).ok_or(Error::Unknown)?.3+1)
                .bind(batch.batch_id().as_bytes().as_slice())
                .bind(change.scope.tenant_id.as_bytes().as_slice())
                .bind(event_kind)
                .bind(change.scope.aggregate_id.as_bytes().as_slice())
                .bind(change.before_generation.get())
                .bind(change.after_generation.get())
                .bind(change.before_hash.as_slice())
                .bind(change.before_commitment.as_slice())
                .bind(change.after_hash.as_slice())
                .bind(committed.digest().as_slice())
                .bind(signature.as_slice())
                .bind(committed.events().len() as u16)
                .bind(staged.recorded_at())
                .execute(&mut **scope.transaction()).await.map_err(|_| Error::Unknown)?;
            let updated = sqlx::query("UPDATE unified_auth_atomic_scope_head SET publication_revision=publication_revision+1,source_generation=?,artifact_hash=?,commitment_hash=? WHERE tenant_id=? AND event_kind=? AND aggregate_id=? AND source_generation=? AND artifact_hash=? AND commitment_hash=?")
                .bind(change.after_generation.get())
                .bind(change.after_hash.as_slice())
                .bind(committed.digest().as_slice())
                .bind(change.scope.tenant_id.as_bytes().as_slice())
                .bind(event_kind)
                .bind(change.scope.aggregate_id.as_bytes().as_slice())
                .bind(change.before_generation.get())
                .bind(change.before_hash.as_slice())
                .bind(change.before_commitment.as_slice())
                .execute(&mut **scope.transaction()).await.map_err(|_| Error::Unknown)?;
            if updated.rows_affected() != 1 { return Err(Error::Conflict); }
        }
        authority.verify_in_tx(scope.transaction()).await.map_err(|_| Error::Unknown)?;
        Ok(UncommittedAtomicGovernance { plan, deltas, recorded_at: staged.recorded_at() })
    }).await.unwrap_or(Err(Error::Unknown))
}
