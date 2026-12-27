//! Lock a mapping's signed before-image and all candidate tenant scopes.
//!
//! These locks are not authorization. The service must evaluate the explicit
//! action on every target with PolicyEngine, recheck while holding this guard,
//! and atomically commit source, history and signed audit in this transaction.

use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};

use astral_common::unified_gateway::{
    UnifiedGatewayContext, UnifiedTargetCandidate, VerifiedUnifiedGatewayContext,
    UNIFIED_SDK_MAPPING_CHANGE_PATH,
};
use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity, LifecycleState};
use policy_engine::unified_rules::CandidateTokenSession;
use sha2::{Digest, Sha256};
use sqlx::{MySql, Row, Transaction};
use uuid::Uuid;

use crate::{
    unified_session_candidate::{identity_lock, SessionCandidateError},
    unified_tenant_tree::{capture_in_tx as tenant_relation, UnifiedTenantRelationError},
    UnifiedDatabaseAuthority,
};

use super::{
    rows, SdkMappingAction, SdkMappingAdmission, SdkMappingAdmissionVerifier,
    SdkMappingCaptureError, SdkMappingRecord, SdkMappingState, SdkMappingTransition,
    SdkMappingValue,
};

pub(super) const SCOPE_DOMAIN: &[u8] = b"astrallight/unified-sdk/mapping-locked-scope/1\0";
const SCOPE_FIXED_BYTES: usize = 306;
const SCOPE_RELATION_BYTES: usize = 56;

/// Validate the bounded canonical scope layout before checking its signed
/// digest. The signed scope preserves actor/session and tenant-path evidence.
pub(super) fn scope_bytes_match(scope: &[u8], digest: [u8; 32]) -> bool {
    let fixed_end = SCOPE_DOMAIN.len() + SCOPE_FIXED_BYTES;
    if scope.len() <= fixed_end || scope.len() > 1024 || !scope.starts_with(SCOPE_DOMAIN) {
        return false;
    }
    let action = scope[fixed_end - 18];
    let count = usize::from(scope[fixed_end - 1]);
    if !(1..=3).contains(&action) || !(1..=2).contains(&count) {
        return false;
    }
    let flag_at = fixed_end + count * SCOPE_RELATION_BYTES;
    let Some(flag) = scope.get(flag_at) else {
        return false;
    };
    let expected_len = match flag {
        0 => flag_at + 1,
        1 => flag_at + 1 + 32,
        _ => return false,
    };
    scope.len() == expected_len && <[u8; 32]>::from(Sha256::digest(scope)) == digest
}

/// Match the retained scope to the independently signed admission. Session
/// identifiers remain auditable; a valid layout alone never grants access.
pub(super) fn scope_matches_admission(scope: &[u8], admission: &SdkMappingAdmission) -> bool {
    if !scope_bytes_match(scope, admission.scope_digest) {
        return false;
    }
    fn take<'a>(data: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
        let (head, tail) = data.split_at_checked(n)?;
        *data = tail;
        Some(head)
    }
    fn number(data: &mut &[u8]) -> Option<u64> {
        Some(u64::from_be_bytes(take(data, 8)?.try_into().ok()?))
    }
    let Some(mut data) = scope.strip_prefix(SCOPE_DOMAIN) else {
        return false;
    };
    let mut check = || -> Option<bool> {
        if take(&mut data, 16)? != admission.scope_id.as_bytes()
            || take(&mut data, 32)? != admission.database_fingerprint
            || take(&mut data, 32)? != admission.request_digest
        {
            return Some(false);
        }
        for id in [
            admission.actor.user_id,
            admission.actor.identity_card_id,
            admission.actor.user_card_id,
            admission.actor.tenant_id,
        ] {
            if take(&mut data, 16)? != id.as_bytes() {
                return Some(false);
            }
        }
        for _ in 0..3 {
            if take(&mut data, 16)?.iter().all(|byte| *byte == 0) {
                return Some(false);
            }
        }
        let generation = number(&mut data)?;
        let epoch = number(&mut data)?;
        let issued_ms = i64::from_be_bytes(take(&mut data, 8)?.try_into().ok()?);
        if generation == 0
            || generation == u64::MAX
            || epoch == 0
            || epoch == u64::MAX
            || issued_ms <= 0
        {
            return Some(false);
        }
        if take(&mut data, 32)? != admission.record.key_digest().ok()?
            || take(&mut data, 32)? != admission.record.digest().ok()?
        {
            return Some(false);
        }
        let expected = number(&mut data)?;
        let action = take(&mut data, 1)?[0];
        let identity_generation = number(&mut data)?;
        let identity_until = i64::from_be_bytes(take(&mut data, 8)?.try_into().ok()?);
        let count = usize::from(take(&mut data, 1)?[0]);
        if expected.checked_add(1) != Some(admission.record.generation.get())
            || (expected == 0 && action != 1)
            || (admission.record.state == SdkMappingState::Active && !matches!(action, 1 | 2))
            || (admission.record.state != SdkMappingState::Active && action != 3)
            || identity_generation == u64::MAX
            || identity_until < 0
            || (matches!(admission.record.value, SdkMappingValue::Subject { .. })
                && admission.record.state == SdkMappingState::Active
                && identity_generation == 0)
            || !(1..=2).contains(&count)
        {
            return Some(false);
        }
        let mut target_present = false;
        let mut previous_tenant: Option<Vec<u8>> = None;
        for _ in 0..count {
            let tenant = take(&mut data, 16)?;
            let tree_generation = number(&mut data)?;
            let path_hash = take(&mut data, 32)?;
            if tenant.iter().all(|byte| *byte == 0)
                || tree_generation == 0
                || tree_generation == u64::MAX
                || path_hash.iter().all(|byte| *byte == 0)
                || previous_tenant.as_deref().is_some_and(|old| old >= tenant)
            {
                return Some(false);
            }
            target_present |= tenant == admission.target_tenant_id.as_bytes();
            previous_tenant = Some(tenant.to_vec());
        }
        let previous = take(&mut data, 1)?[0];
        match (expected, previous) {
            (0, 0) => {}
            (value, 1) if value > 0 => {
                if take(&mut data, 32)?.iter().all(|byte| *byte == 0) {
                    return Some(false);
                }
            }
            _ => return Some(false),
        }
        Some(target_present && data.is_empty())
    };
    check().unwrap_or(false)
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum SdkMappingWriteError {
    #[error("invalid mapping governance request")]
    Invalid,
    #[error("mapping, operation or locked scope conflicts")]
    Conflict,
    #[error("mapping writer or transaction outcome is unknown")]
    Unknown,
}

fn mapping_error(error: SdkMappingCaptureError) -> SdkMappingWriteError {
    match error {
        SdkMappingCaptureError::Invalid => SdkMappingWriteError::Invalid,
        SdkMappingCaptureError::Incomplete | SdkMappingCaptureError::Conflict => {
            SdkMappingWriteError::Conflict
        }
        SdkMappingCaptureError::Unknown => SdkMappingWriteError::Unknown,
    }
}

fn identity_error(error: SessionCandidateError) -> SdkMappingWriteError {
    match error {
        SessionCandidateError::InvalidBudget
        | SessionCandidateError::Missing
        | SessionCandidateError::Invalid
        | SessionCandidateError::Inactive => SdkMappingWriteError::Conflict,
        SessionCandidateError::Timeout
        | SessionCandidateError::AuthorityUnavailable
        | SessionCandidateError::Database(_) => SdkMappingWriteError::Unknown,
    }
}

fn relation_error(error: UnifiedTenantRelationError) -> SdkMappingWriteError {
    match error {
        UnifiedTenantRelationError::InvalidRequest => SdkMappingWriteError::Invalid,
        UnifiedTenantRelationError::Incomplete
        | UnifiedTenantRelationError::Conflict
        | UnifiedTenantRelationError::BudgetExceeded => SdkMappingWriteError::Conflict,
        UnifiedTenantRelationError::Unknown => SdkMappingWriteError::Unknown,
    }
}

/// One or two exact tenant targets, derived while the tree head and target
/// rows are held. A moved tenant mapping requires policy decisions on both.
pub struct LockedSdkMappingScope<'a, 'db> {
    transaction: &'a mut Transaction<'db, MySql>,
    context: UnifiedGatewayContext,
    token: CandidateTokenSession,
    rule_sets: Vec<AuthorizationId>,
    scope_id: AuthorizationId,
    scope_digest: [u8; 32],
    scope_bytes: Vec<u8>,
    transition: SdkMappingTransition,
    previous: Option<SdkMappingRecord>,
    action: SdkMappingAction,
    targets: Vec<UnifiedTargetCandidate>,
    observed_at: i64,
    identity_valid_until: Option<i64>,
}

/// Lock order follows the existing authenticated actor-policy owner, then
/// exact mapping source, history and operation, target identity and sorted
/// tenant rows. All other mapping writers must follow this same contract.
pub async fn lock_sdk_mapping_scope<'a, 'db: 'a>(
    actor: &'a mut impl super::SdkActor<'db>,
    authority: &UnifiedDatabaseAuthority,
    verifier: &SdkMappingAdmissionVerifier,
    gateway: &VerifiedUnifiedGatewayContext,
    global_registration_tenant: AuthorizationId,
    transition: &SdkMappingTransition,
    timeout: Duration,
) -> Result<LockedSdkMappingScope<'a, 'db>, SdkMappingWriteError> {
    use SdkMappingWriteError as Error;
    let context = gateway.context().clone();
    let token = actor.token();
    let record = transition.record();
    if timeout.is_zero()
        || timeout > Duration::from_secs(30)
        || verifier.authority().fingerprint() != authority.fingerprint()
        || global_registration_tenant.as_bytes() == &[0; 16]
        || context.identity != actor.actor()
        || gateway.candidate_token_session() != token
        || context.method != "POST"
        || context.path_and_query != UNIFIED_SDK_MAPPING_CHANGE_PATH
        || context.operation_id != Some(record.operation_id)
    {
        return Err(Error::Invalid);
    }
    if matches!(record.value, SdkMappingValue::Application { .. })
        && context.identity.tenant_id != global_registration_tenant
    {
        return Err(Error::Conflict);
    }
    let rule_sets = actor.rule_sets().to_vec();
    let transaction = actor.transaction();
    let started = Instant::now();
    let result = tokio::time::timeout(
        timeout,
        lock_inner(
            transaction,
            authority,
            verifier,
            gateway,
            global_registration_tenant,
            transition,
        ),
    )
    .await
    .unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_sdk_mapping_lock_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_sdk_mapping_lock_total", "outcome" => match &result {
        Ok(_) => "locked",
        Err(Error::Invalid) => "invalid",
        Err(Error::Conflict) => "conflict",
        Err(Error::Unknown) => "unknown",
    })
    .increment(1);
    let result = result?;
    Ok(LockedSdkMappingScope {
        transaction,
        context,
        token,
        rule_sets,
        scope_id: result.scope_id,
        scope_digest: result.scope_digest,
        scope_bytes: result.scope_bytes,
        transition: transition.clone(),
        previous: result.previous,
        action: result.action,
        targets: result.targets,
        observed_at: result.observed_at,
        identity_valid_until: result.identity_valid_until,
    })
}

struct LockedFacts {
    scope_id: AuthorizationId,
    scope_digest: [u8; 32],
    scope_bytes: Vec<u8>,
    previous: Option<SdkMappingRecord>,
    action: SdkMappingAction,
    targets: Vec<UnifiedTargetCandidate>,
    observed_at: i64,
    identity_valid_until: Option<i64>,
}

async fn lock_inner(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    verifier: &SdkMappingAdmissionVerifier,
    gateway: &VerifiedUnifiedGatewayContext,
    global_registration_tenant: AuthorizationId,
    transition: &SdkMappingTransition,
) -> Result<LockedFacts, SdkMappingWriteError> {
    use SdkMappingWriteError as Error;
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let context = gateway.context();
    let replica = verifier
        .replica
        .as_ref()
        .map(|f| f(gateway).ok_or(Error::Unknown))
        .transpose()?;
    let now = crate::unified_authority::database_time(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let record = transition.record();
    if now <= 0 || record.valid_until <= now {
        return Err(Error::Conflict);
    }
    let key = record.key_digest().map_err(|_| Error::Invalid)?;
    let previous = rows::lock_current(tx, record)
        .await
        .map_err(mapping_error)?;
    // The range lock also protects the vacant-key case. A writer bypassing
    // this owner remains a deployment violation, not an authorization proof.
    let latest = sqlx::query("SELECT generation,operation_id,record_digest FROM unified_auth_sdk_mapping_history WHERE key_digest=? ORDER BY generation DESC LIMIT 1 FOR SHARE")
        .bind(key.as_slice()).fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?;
    match (&previous, latest) {
        (None, None) => {}
        (Some(old), Some(row)) => {
            let generation: u64 = row.try_get("generation").map_err(|_| Error::Unknown)?;
            let operation: Vec<u8> = row.try_get("operation_id").map_err(|_| Error::Unknown)?;
            let digest: Vec<u8> = row.try_get("record_digest").map_err(|_| Error::Unknown)?;
            if generation != old.generation.get()
                || operation != old.operation_id.as_bytes()
                || digest != old.digest().map_err(|_| Error::Conflict)?
            {
                return Err(Error::Conflict);
            }
            rows::committed(tx, verifier, old.clone(), now)
                .await
                .map_err(mapping_error)?;
        }
        _ => return Err(Error::Conflict),
    }
    let used_operation: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM unified_auth_sdk_mapping_change WHERE operation_id=? FOR SHARE",
    )
    .bind(record.operation_id.as_bytes().as_slice())
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| Error::Unknown)?;
    if used_operation.is_some() {
        // A retry after a lost COMMIT response must be reconciled by its
        // original operation and request, never submitted as a new change.
        return Err(Error::Unknown);
    }
    let action = transition
        .action_at(previous.as_ref(), now)
        .map_err(|_| Error::Conflict)?;
    // An UPDATE decision stops being applicable when its active before-image
    // expires; after that point restoring the mapping requires CREATE.
    let action_valid_until = if action == SdkMappingAction::Update {
        previous.as_ref().ok_or(Error::Conflict)?.valid_until
    } else {
        i64::MAX
    };

    let (identity_generation, identity_valid_until) = if let SdkMappingValue::Subject {
        user_id,
        identity_card_id,
        scope_tenant_id,
        ..
    } = &record.value
    {
        if record.state == SdkMappingState::Active {
            if let Some(root) = &replica {
                let facts =
                    rows::IdentityObservation::from_replica(root, *user_id, *identity_card_id)
                        .map_err(mapping_error)?;
                if !facts.active_at(now) {
                    return Err(Error::Conflict);
                }
                (Some(facts.generation), facts.valid_until)
            } else {
                let identity = identity_lock::lock_identity_rows(
                    tx,
                    CandidateIdentity {
                        user_id: *user_id,
                        identity_card_id: *identity_card_id,
                        user_card_id: context.identity.user_card_id,
                        tenant_id: *scope_tenant_id,
                    },
                )
                .await
                .map_err(identity_error)?;
                if identity.identity_card.state != LifecycleState::Active
                    || identity
                        .identity_card
                        .validity
                        .is_some_and(|window| !window.is_valid() || !window.contains(now))
                {
                    return Err(Error::Conflict);
                }
                (
                    Some(identity.generation),
                    identity
                        .identity_card
                        .validity
                        .and_then(|window| window.until),
                )
            }
        } else {
            (None, None)
        }
    } else {
        (None, None)
    };

    let new_tenant = target_tenant(record, global_registration_tenant);
    let mut tenants = BTreeSet::from([new_tenant]);
    if let Some(old) = &previous {
        tenants.insert(target_tenant(old, global_registration_tenant));
    }
    for tenant in &tenants {
        if let Some(root) = &replica {
            let path = root.root().path(*tenant).map_err(|_| Error::Conflict)?;
            if matches!(record.value, SdkMappingValue::Application { .. })
                && (*tenant != global_registration_tenant || path.len() != 1)
            {
                return Err(Error::Conflict);
            }
            continue;
        }
        let locked_tenant = identity_lock::lock_tenant_row(tx, *tenant)
            .await
            .map_err(identity_error)?;
        if matches!(record.value, SdkMappingValue::Application { .. })
            && (*tenant != global_registration_tenant || locked_tenant.parent_tenant_id.is_some())
        {
            return Err(Error::Conflict);
        }
    }
    let mut targets = Vec::with_capacity(tenants.len());
    let mut relation_commitments = Vec::with_capacity(tenants.len());
    for tenant in tenants {
        let relation = match &replica {
            Some(root) => root
                .root()
                .tenant_relation(context.identity.tenant_id, tenant)
                .map_err(|_| Error::Conflict)?,
            None => tenant_relation(tx, context.identity.tenant_id, tenant)
                .await
                .map_err(relation_error)?,
        };
        relation_commitments.push((tenant, relation.tree_generation(), *relation.path_hash()));
        targets.push(UnifiedTargetCandidate::TenantObject {
            object_key: key.to_vec(),
            tenant,
            relation: relation.candidate_relation(),
            revision: relation.tree_generation(),
            valid_until: Some(
                record
                    .valid_until
                    .min(identity_valid_until.unwrap_or(i64::MAX))
                    .min(action_valid_until),
            ),
        });
    }
    let later = crate::unified_authority::database_time(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    if later < now
        || later >= record.valid_until
        || identity_valid_until.is_some_and(|until| later >= until)
        || transition.action_at(previous.as_ref(), later).ok() != Some(action)
    {
        return Err(Error::Conflict);
    }
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let scope_id = AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes());
    let mut scope_bytes = Vec::with_capacity(512);
    scope_bytes.extend_from_slice(SCOPE_DOMAIN);
    scope_bytes.extend_from_slice(scope_id.as_bytes());
    scope_bytes.extend_from_slice(&authority.fingerprint());
    scope_bytes.extend_from_slice(&context.body_digest);
    for id in [
        context.identity.user_id,
        context.identity.identity_card_id,
        context.identity.user_card_id,
        context.identity.tenant_id,
        context.session_id,
        context.token_id,
        context.family_id,
    ] {
        scope_bytes.extend_from_slice(id.as_bytes());
    }
    scope_bytes.extend_from_slice(&context.session_generation.get().to_be_bytes());
    scope_bytes.extend_from_slice(&context.session_epoch.get().to_be_bytes());
    scope_bytes.extend_from_slice(&context.issued_at_ms.to_be_bytes());
    scope_bytes.extend_from_slice(&key);
    scope_bytes.extend_from_slice(&record.digest().map_err(|_| Error::Conflict)?);
    scope_bytes.extend_from_slice(&transition.expected_generation().to_be_bytes());
    scope_bytes.push(match action {
        SdkMappingAction::Create => 1,
        SdkMappingAction::Update => 2,
        SdkMappingAction::Delete => 3,
    });
    scope_bytes.extend_from_slice(
        &identity_generation
            .map_or(0, |generation| generation.get())
            .to_be_bytes(),
    );
    scope_bytes.extend_from_slice(&identity_valid_until.unwrap_or(0).to_be_bytes());
    scope_bytes.push(u8::try_from(relation_commitments.len()).map_err(|_| Error::Conflict)?);
    for (tenant, generation, path_hash) in relation_commitments {
        scope_bytes.extend_from_slice(tenant.as_bytes());
        scope_bytes.extend_from_slice(&generation.get().to_be_bytes());
        scope_bytes.extend_from_slice(&path_hash);
    }
    if let Some(old) = &previous {
        scope_bytes.push(1);
        scope_bytes.extend_from_slice(&old.digest().map_err(|_| Error::Conflict)?);
    } else {
        scope_bytes.push(0);
    }
    let scope_digest = Sha256::digest(&scope_bytes).into();
    if !scope_bytes_match(&scope_bytes, scope_digest) {
        return Err(Error::Conflict);
    }
    Ok(LockedFacts {
        scope_id,
        scope_digest,
        scope_bytes,
        previous,
        action,
        targets,
        observed_at: later,
        identity_valid_until,
    })
}

fn target_tenant(record: &SdkMappingRecord, root: AuthorizationId) -> AuthorizationId {
    match &record.value {
        SdkMappingValue::Application { .. } => root,
        SdkMappingValue::Subject {
            scope_tenant_id, ..
        } => *scope_tenant_id,
        SdkMappingValue::Tenant { tenant_id, .. } => *tenant_id,
    }
}

impl<'db> LockedSdkMappingScope<'_, 'db> {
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
    pub fn scope_id(&self) -> AuthorizationId {
        self.scope_id
    }
    pub fn scope_digest(&self) -> [u8; 32] {
        self.scope_digest
    }
    pub fn scope_bytes(&self) -> &[u8] {
        &self.scope_bytes
    }
    pub fn transition(&self) -> &SdkMappingTransition {
        &self.transition
    }
    pub fn previous(&self) -> Option<&SdkMappingRecord> {
        self.previous.as_ref()
    }
    pub fn action(&self) -> SdkMappingAction {
        self.action
    }
    pub fn targets(&self) -> &[UnifiedTargetCandidate] {
        &self.targets
    }
    pub fn observed_at(&self) -> i64 {
        self.observed_at
    }
    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.transaction
    }

    pub async fn database_time(
        &mut self,
        authority: &UnifiedDatabaseAuthority,
        timeout: Duration,
    ) -> Result<i64, SdkMappingWriteError> {
        use SdkMappingWriteError as Error;
        if timeout.is_zero() || timeout > Duration::from_secs(30) {
            return Err(Error::Invalid);
        }
        tokio::time::timeout(timeout, async {
            authority
                .verify_in_tx(self.transaction)
                .await
                .map_err(|_| Error::Unknown)?;
            let now = crate::unified_authority::database_time(self.transaction)
                .await
                .map_err(|_| Error::Unknown)?;
            if now < self.observed_at
                || now >= self.transition.record().valid_until
                || self.identity_valid_until.is_some_and(|until| now >= until)
                || self.transition.action_at(self.previous.as_ref(), now).ok() != Some(self.action)
            {
                return Err(Error::Conflict);
            }
            Ok(now)
        })
        .await
        .map_err(|_| Error::Unknown)?
    }
}
