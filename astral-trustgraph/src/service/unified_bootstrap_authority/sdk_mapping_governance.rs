//! Policy-authorized SDK mapping changes on the unified MySQL writer.
//!
//! The runtime mounts this owner only when explicitly configured and after
//! checking a signed deployment statement and the actual writer privileges.
//! External writer, topology and DDL fences remain operational requirements.

use std::{
    num::NonZeroU64,
    sync::Arc,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use astral_common::unified_gateway::{
    prepare_unified_authorization_request, verify_unified_gateway_headers, ObservedGatewayRequest,
    UnifiedTargetCandidate, VerifiedUnifiedGatewayContext, UNIFIED_SDK_MAPPING_CHANGE_MAX_BODY,
    UNIFIED_SDK_MAPPING_CHANGE_PATH, UNIFIED_SDK_MAPPING_RECONCILE_PATH,
};
use astral_db::{
    unified_sdk_mapping::{
        lock_sdk_mapping_scope, reconcile_sdk_mapping, stage_sdk_mapping,
        verify_sdk_mapping_deployment, verify_unified_sdk_mapping_schema, SdkMappingAdmission,
        SdkMappingAdmissionVerifier, SdkMappingReconcileExpectation, SdkMappingRecord,
        SdkMappingState, SdkMappingTransition, SdkMappingValue, SdkMappingWriteError,
        SignedSdkMappingAdmission, VerifiedSdkMappingDeployment,
    },
    UnifiedDatabaseAuthority,
};
use astral_types::unified_authorization::AuthorizationId;
use axum::http::HeaderMap;
use ed25519_dalek::Signer;
use policy_engine::{
    UnifiedGroupRecheck, UnifiedMutationCandidate, UnifiedMutationPlan, UnifiedPolicyDecision,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySql, Transaction};

use super::{UnifiedBootstrapAuthorityError, UnifiedBootstrapSelfAuthority};

pub(super) const MAX_SDK_MAPPING_BODY: usize = UNIFIED_SDK_MAPPING_CHANGE_MAX_BODY;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MappingCommand {
    schema_version: u16,
    operation_id: AuthorizationId,
    expected_generation: u64,
    app_id: String,
    valid_until: i64,
    state: MappingState,
    value: MappingValue,
}

#[derive(Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum MappingState {
    Active,
    Disabled,
    Revoked,
}

#[derive(Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "SCREAMING_SNAKE_CASE",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum MappingValue {
    Application {
        registration_digest: String,
    },
    Subject {
        scope_tenant_id: AuthorizationId,
        issuer: String,
        subject: String,
        user_id: AuthorizationId,
        identity_card_id: AuthorizationId,
    },
    Tenant {
        external_tenant_id: String,
        tenant_id: AuthorizationId,
    },
}

impl MappingCommand {
    fn transition(self) -> Result<SdkMappingTransition, SdkMappingGovernanceError> {
        use SdkMappingGovernanceError as Error;
        if self.schema_version != 1 {
            return Err(Error::BadRequest);
        }
        let generation = self
            .expected_generation
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::BadRequest)?;
        let state = match self.state {
            MappingState::Active => SdkMappingState::Active,
            MappingState::Disabled => SdkMappingState::Disabled,
            MappingState::Revoked => SdkMappingState::Revoked,
        };
        let value = match self.value {
            MappingValue::Application {
                registration_digest,
            } => {
                let raw = hex::decode(&registration_digest).map_err(|_| Error::BadRequest)?;
                let digest: [u8; 32] = raw.try_into().map_err(|_| Error::BadRequest)?;
                if hex::encode(digest) != registration_digest {
                    return Err(Error::BadRequest);
                }
                SdkMappingValue::Application {
                    registration_digest: digest,
                }
            }
            MappingValue::Subject {
                scope_tenant_id,
                issuer,
                subject,
                user_id,
                identity_card_id,
            } => SdkMappingValue::Subject {
                scope_tenant_id,
                issuer,
                subject,
                user_id,
                identity_card_id,
            },
            MappingValue::Tenant {
                external_tenant_id,
                tenant_id,
            } => SdkMappingValue::Tenant {
                external_tenant_id,
                tenant_id,
            },
        };
        SdkMappingTransition::new(
            SdkMappingRecord {
                app_id: self.app_id,
                generation,
                state,
                valid_until: self.valid_until,
                operation_id: self.operation_id,
                value,
            },
            self.expected_generation,
        )
        .map_err(|_| Error::BadRequest)
    }
}

struct TrustedMappingChange {
    material: Vec<u8>,
    gateway: VerifiedUnifiedGatewayContext,
    transition: SdkMappingTransition,
    authority_digest: [u8; 32],
    instance_id: AuthorizationId,
    gateway_deadline: Instant,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SdkMappingReceipt {
    operation_id: AuthorizationId,
    generation: u64,
    record_digest: String,
}

#[derive(Debug)]
pub(super) enum SdkMappingGovernanceError {
    BadRequest,
    Unauthenticated,
    Denied(Box<UnifiedPolicyDecision>, Instant),
    Conflict,
    Unknown,
}

fn mapping_error(error: SdkMappingWriteError) -> SdkMappingGovernanceError {
    match error {
        SdkMappingWriteError::Invalid => SdkMappingGovernanceError::BadRequest,
        SdkMappingWriteError::Conflict => SdkMappingGovernanceError::Conflict,
        SdkMappingWriteError::Unknown => SdkMappingGovernanceError::Unknown,
    }
}

fn audit_id(operation_id: AuthorizationId, tenant: AuthorizationId) -> AuthorizationId {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-sdk/mapping-governance-audit/1\0");
    hash.update(operation_id.as_bytes());
    hash.update(tenant.as_bytes());
    let digest = hash.finalize();
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&digest[..16]);
    if bytes == [0; 16] {
        bytes[15] = 1;
    }
    AuthorizationId::from_bytes(bytes)
}

/// Construct only from deployment-owned configuration. Application changes
/// additionally require the actor's card to belong to this pinned root tenant.
#[cfg_attr(
    not(feature = "test-support"),
    doc = r#"
Without the isolated-test feature, there is no candidate constructor:

```compile_fail
use astral_trustgraph::service::unified_bootstrap_authority::UnifiedSdkMappingGovernance;
let _ = UnifiedSdkMappingGovernance::new_candidate_for_test;
```

The earlier writer-only constructor is also unavailable:

```compile_fail
use astral_trustgraph::service::unified_bootstrap_authority::UnifiedSdkMappingGovernance;
let _ = UnifiedSdkMappingGovernance::new_with_checked_writer;
```
"#
)]
pub struct UnifiedSdkMappingGovernance {
    authority: Arc<UnifiedBootstrapSelfAuthority>,
    global_registration_tenant: AuthorizationId,
    verifier: SdkMappingAdmissionVerifier,
    deployment: SdkMappingDeploymentGate,
}

enum SdkMappingDeploymentGate {
    Verified(Box<VerifiedSdkMappingDeployment>),
    #[cfg(feature = "test-support")]
    TestOnly,
}

impl SdkMappingDeploymentGate {
    async fn check_in_tx(
        &self,
        tx: &mut Transaction<'_, MySql>,
        authority: &UnifiedDatabaseAuthority,
    ) -> Result<(), SdkMappingGovernanceError> {
        match self {
            Self::Verified(deployment) => deployment
                .check_in_tx(tx, authority)
                .await
                .map_err(|_| SdkMappingGovernanceError::Unknown),
            #[cfg(feature = "test-support")]
            Self::TestOnly => Ok(()),
        }
    }

    fn check_time(&self, database_now: i64) -> Result<(), SdkMappingGovernanceError> {
        match self {
            Self::Verified(deployment) => deployment
                .check_observed_database_time(database_now)
                .map_err(|_| SdkMappingGovernanceError::Unknown),
            #[cfg(feature = "test-support")]
            Self::TestOnly => Ok(()),
        }
    }

    fn run_id(&self) -> Option<AuthorizationId> {
        match self {
            Self::Verified(deployment) => Some(deployment.run_id()),
            #[cfg(feature = "test-support")]
            Self::TestOnly => None,
        }
    }
}

impl UnifiedSdkMappingGovernance {
    async fn new_base(
        authority: Arc<UnifiedBootstrapSelfAuthority>,
        global_registration_tenant: AuthorizationId,
        deployment: SdkMappingDeploymentGate,
    ) -> Result<Self, UnifiedBootstrapAuthorityError> {
        if global_registration_tenant.as_bytes() == &[0; 16]
            || authority
                .platform_tenant
                .is_some_and(|tenant| tenant != global_registration_tenant)
        {
            return Err(UnifiedBootstrapAuthorityError::Configuration);
        }
        verify_unified_sdk_mapping_schema(
            authority.sdk_pool(),
            authority.sdk_database(),
            authority.limits.timeout,
        )
        .await
        .map_err(|_| UnifiedBootstrapAuthorityError::Configuration)?;
        let verifier = SdkMappingAdmissionVerifier::new(
            authority.sdk_database().clone(),
            authority.signer.verifying_key().to_bytes(),
        )
        .map_err(|_| UnifiedBootstrapAuthorityError::Configuration)?;
        let verifier = if authority.sdk_writer.get().is_some() {
            verifier.with_replica(authority.sdk_provider())
        } else {
            verifier
        };
        Ok(Self {
            authority,
            global_registration_tenant,
            verifier,
            deployment,
        })
    }

    /// Isolated-test-only construction; it must not be enabled for deployment.
    #[cfg(feature = "test-support")]
    pub async fn new_candidate_for_test(
        authority: Arc<UnifiedBootstrapSelfAuthority>,
        global_registration_tenant: AuthorizationId,
    ) -> Result<Self, UnifiedBootstrapAuthorityError> {
        Self::new_base(
            authority,
            global_registration_tenant,
            SdkMappingDeploymentGate::TestOnly,
        )
        .await
    }

    /// Verify a separately reviewed deployment statement and pin its writer,
    /// root tenant and bounded lifetime. External topology/DDL controls remain
    /// deployment responsibilities; the statement is not a policy decision.
    pub async fn new_with_deployment(
        authority: Arc<UnifiedBootstrapSelfAuthority>,
        global_registration_tenant: AuthorizationId,
        deployment_public_key: [u8; 32],
        signed_deployment: &[u8],
    ) -> Result<Self, UnifiedBootstrapAuthorityError> {
        if global_registration_tenant.as_bytes() == &[0; 16]
            || deployment_public_key == authority.signer.verifying_key().to_bytes()
        {
            return Err(UnifiedBootstrapAuthorityError::Configuration);
        }
        if let Ok(mut seed) = <[u8; 32]>::try_from(authority.gateway_secret.as_slice()) {
            let reused = ed25519_dalek::SigningKey::from_bytes(&seed)
                .verifying_key()
                .to_bytes()
                == deployment_public_key;
            seed.fill(0);
            if reused {
                return Err(UnifiedBootstrapAuthorityError::Configuration);
            }
        }
        let deployment = verify_sdk_mapping_deployment(
            authority.sdk_pool(),
            authority.sdk_database(),
            global_registration_tenant,
            deployment_public_key,
            signed_deployment,
            authority.limits.timeout,
        )
        .await
        .map_err(|_| UnifiedBootstrapAuthorityError::Configuration)?;
        Self::new_base(
            authority,
            global_registration_tenant,
            SdkMappingDeploymentGate::Verified(Box::new(deployment)),
        )
        .await
    }

    fn bind(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
        path: &str,
    ) -> Result<TrustedMappingChange, SdkMappingGovernanceError> {
        use SdkMappingGovernanceError as Error;
        let authority = &self.authority;
        if actual.audience != authority.route.audience
            || actual.method != "POST"
            || actual.path_and_query != path
            || actual.body.is_empty()
            || actual.body.len() > MAX_SDK_MAPPING_BODY
            || actual.operation_id.is_none()
        {
            return Err(Error::BadRequest);
        }
        let command: MappingCommand =
            serde_json::from_slice(actual.body).map_err(|_| Error::BadRequest)?;
        if actual.operation_id != Some(command.operation_id) {
            return Err(Error::BadRequest);
        }
        let transition = command.transition()?;
        let clock_started = Instant::now();
        let now_ms: i64 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Unknown)?
            .as_millis()
            .try_into()
            .map_err(|_| Error::Unknown)?;
        let gateway = verify_unified_gateway_headers(
            &authority.gateway_secret,
            headers,
            actual,
            now_ms,
            authority.max_gateway_skew_ms,
            MAX_SDK_MAPPING_BODY,
        )
        .map_err(|_| Error::Unauthenticated)?;
        let gateway_deadline = gateway
            .transport_deadline(clock_started, now_ms, authority.max_gateway_skew_ms)
            .map_err(|_| Error::Unknown)?;
        Ok(TrustedMappingChange {
            material: actual.body.to_vec(),
            gateway,
            transition,
            authority_digest: authority.authority_digest,
            instance_id: authority.instance_id,
            gateway_deadline,
        })
    }

    pub(super) async fn change_http(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<
        (
            SdkMappingReceipt,
            Vec<policy_engine::UnifiedMutationCandidate>,
            Instant,
        ),
        SdkMappingGovernanceError,
    > {
        use SdkMappingGovernanceError as Error;
        let trusted = self.bind(headers, actual, UNIFIED_SDK_MAPPING_CHANGE_PATH)?;
        let started = Instant::now();
        let result =
            tokio::time::timeout(self.authority.limits.timeout, self.change_inner(&trusted))
                .await
                .unwrap_or(Err(Error::Unknown));
        let result = if Instant::now() >= trusted.gateway_deadline {
            Err(Error::Unknown)
        } else {
            result
        };
        metrics::histogram!("astral_unified_sdk_mapping_governance_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_sdk_mapping_governance_total", "outcome" => match &result {
            Ok(_) => "verified", Err(Error::BadRequest) => "invalid",
            Err(Error::Unauthenticated) => "unauthenticated", Err(Error::Denied(..)) => "denied",
            Err(Error::Conflict) => "conflict", Err(Error::Unknown) => "unknown",
        }).increment(1);
        result.map(|(receipt, candidates)| (receipt, candidates, trusted.gateway_deadline))
    }

    /// Reconcile the original exact command without re-executing it. The
    /// receipt is historical evidence at its read boundary, not a current
    /// business authorization or a guarantee that the mapping remains active.
    pub(super) async fn reconcile_http(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<
        (
            SdkMappingReceipt,
            Option<super::guarded_response::LocalResponseFence>,
        ),
        SdkMappingGovernanceError,
    > {
        use SdkMappingGovernanceError as Error;
        let trusted = self.bind(headers, actual, UNIFIED_SDK_MAPPING_RECONCILE_PATH)?;
        let started = Instant::now();
        let result = tokio::time::timeout(
            self.authority.limits.timeout,
            self.reconcile_inner(&trusted),
        )
        .await
        .unwrap_or(Err(Error::Unknown));
        let result = if Instant::now() >= trusted.gateway_deadline {
            Err(Error::Unknown)
        } else {
            result
        };
        metrics::histogram!("astral_unified_sdk_mapping_http_reconcile_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_sdk_mapping_http_reconcile_total", "outcome" => match &result {
            Ok(_) => "verified", Err(Error::BadRequest) => "invalid",
            Err(Error::Unauthenticated) => "unauthenticated", Err(Error::Denied(..)) => "denied",
            Err(Error::Conflict) => "conflict", Err(Error::Unknown) => "unknown",
        }).increment(1);
        result
    }

    async fn reconcile_inner(
        &self,
        trusted: &TrustedMappingChange,
    ) -> Result<
        (
            SdkMappingReceipt,
            Option<super::guarded_response::LocalResponseFence>,
        ),
        SdkMappingGovernanceError,
    > {
        use SdkMappingGovernanceError as Error;
        let authority = &self.authority;
        if trusted.authority_digest != authority.authority_digest
            || trusted.instance_id != authority.instance_id
            || Instant::now() >= trusted.gateway_deadline
        {
            return Err(Error::Conflict);
        }
        let local = match &authority.local_request_fence {
            Some(fence) => {
                let scopes =
                    super::guarded_response::gateway_actor_scopes(trusted.gateway.context());
                let observation = fence.observe(&scopes).map_err(|_| Error::Unknown)?;
                Some((Arc::clone(fence), observation))
            }
            None => None,
        };
        let first_deadline = self.check_reconcile_actor(trusted).await?;
        let expected = SdkMappingReconcileExpectation {
            record: trusted.transition.record().clone(),
            actor: trusted.gateway.context().identity,
            request_digest: trusted.gateway.context().body_digest,
        };
        let receipt = reconcile_sdk_mapping(
            authority.sdk_pool(),
            authority.sdk_database(),
            &self.verifier,
            &expected,
            authority.limits.timeout,
        )
        .await
        .map_err(mapping_error)?;

        // A signed Gateway context alone does not establish that the actor
        // remained valid while the exact original receipt was read.
        let second_deadline = self.check_reconcile_actor(trusted).await?;
        let deadline = trusted
            .gateway_deadline
            .min(first_deadline)
            .min(second_deadline);
        if Instant::now() >= deadline
            || local
                .as_ref()
                .is_some_and(|(fence, observation)| fence.recheck(observation).is_err())
        {
            return Err(Error::Unknown);
        }
        if let Some(stage) = authority.replica_stage.get() {
            stage
                .control
                .complete_mutation(
                    receipt.operation_id(),
                    expected.request_digest,
                    receipt.record_digest(),
                    deadline,
                )
                .await
                .map_err(|_| Error::Unknown)?;
        }
        Ok((
            SdkMappingReceipt {
                operation_id: receipt.operation_id(),
                generation: receipt.generation(),
                record_digest: hex::encode(receipt.record_digest()),
            },
            local.map(|(fence, observation)| {
                super::guarded_response::LocalResponseFence::new(fence, observation, deadline)
            }),
        ))
    }

    async fn check_reconcile_actor(
        &self,
        trusted: &TrustedMappingChange,
    ) -> Result<Instant, SdkMappingGovernanceError> {
        use SdkMappingGovernanceError as Error;
        let authority = &self.authority;
        let observed_at = trusted.gateway.context().issued_at_ms / 1_000;
        let mut connection = authority
            .sdk_pool()
            .acquire()
            .await
            .map_err(|_| Error::Unknown)?;
        connection.close_on_drop();
        let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
        let (final_now, identity_deadline) = {
            let mut actor = authority
                .sdk_actor(&mut tx, &trusted.gateway)
                .await
                .map_err(|_| Error::Unknown)?;
            let session_valid_until = actor.until;
            if actor.actor() != trusted.gateway.context().identity {
                return Err(Error::Conflict);
            }
            self.deployment
                .check_in_tx(actor.transaction(), authority.sdk_database())
                .await?;
            sqlx::query("SET timestamp=DEFAULT")
                .execute(&mut **actor.transaction())
                .await
                .map_err(|_| Error::Unknown)?;
            let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
                .fetch_one(&mut **actor.transaction())
                .await
                .map_err(|_| Error::Unknown)?;
            if now < observed_at || now >= session_valid_until {
                return Err(Error::Conflict);
            }
            self.deployment.check_time(now)?;
            let final_now = authority
                .sdk_database()
                .verified_time(actor.transaction())
                .await
                .map_err(|_| Error::Unknown)?;
            if final_now < now || final_now >= session_valid_until {
                return Err(Error::Conflict);
            }
            let deadline = actor.deadline;
            (final_now, deadline)
        };
        authority
            .sdk_database()
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| Error::Unknown)?;
        tx.rollback().await.map_err(|_| Error::Unknown)?;
        if Instant::now() >= identity_deadline {
            return Err(Error::Unknown);
        }
        self.deployment.check_time(final_now)?;
        Ok(identity_deadline)
    }

    async fn change_inner(
        &self,
        trusted: &TrustedMappingChange,
    ) -> Result<
        (
            SdkMappingReceipt,
            Vec<policy_engine::UnifiedMutationCandidate>,
        ),
        SdkMappingGovernanceError,
    > {
        use SdkMappingGovernanceError as Error;
        let authority = &self.authority;
        if trusted.authority_digest != authority.authority_digest
            || trusted.instance_id != authority.instance_id
            || Instant::now() >= trusted.gateway_deadline
        {
            return Err(Error::Conflict);
        }
        use astral_generation::mutation::{ChangeRequest, Pass};
        let mut decided = false;
        let record = trusted.transition.record();
        let op = record.operation_id;
        loop {
            let mut connection = authority
                .sdk_pool()
                .acquire()
                .await
                .map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *connection)
                .await
                .map_err(|_| Error::Unknown)?;
            let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
            let staged: Result<Pass<Vec<policy_engine::UnifiedMutationCandidate>>, Error> = async {
                self.deployment
                    .check_in_tx(&mut tx, authority.sdk_database())
                    .await?;
                let context = trusted.gateway.context();
                let mut actor = authority
                    .sdk_actor(&mut tx, &trusted.gateway)
                    .await
                    .map_err(|_| Error::Unknown)?;
                let mut scope = lock_sdk_mapping_scope(
                    &mut actor,
                    authority.sdk_database(),
                    &self.verifier,
                    &trusted.gateway,
                    self.global_registration_tenant,
                    &trusted.transition,
                    authority.limits.timeout,
                )
                .await
                .map_err(mapping_error)?;
                let engine = authority
                    .policy_engine()
                    .map_err(|_| Error::Unknown)?
                    .with_unified_platform_tenant(self.global_registration_tenant);
                let targets = scope.targets().to_vec();
                let audit_ids = targets
                    .iter()
                    .map(|target| match target {
                        UnifiedTargetCandidate::TenantObject { tenant, .. } => {
                            Ok(audit_id(trusted.transition.record().operation_id, *tenant))
                        }
                        _ => Err(Error::Conflict),
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let mut planned = Vec::new();
                let mut requests = Vec::new();
                let rejection = |decision: Box<UnifiedPolicyDecision>| {
                    if decision.is_denial() {
                        Error::Denied(decision, trusted.gateway_deadline)
                    } else {
                        Error::Unknown
                    }
                };
                for (target, audit) in targets.into_iter().zip(audit_ids) {
                    let bound = prepare_unified_authorization_request(
                        &trusted.gateway,
                        scope.transition().record().value.governance_resource(),
                        scope.action().as_str(),
                        target,
                    )
                    .map_err(|_| Error::Conflict)?;
                    let request = bound
                        .policy_request(audit, authority.limits.timeout)
                        .map_err(|_| Error::Unknown)?;
                    planned.push(bound);
                    requests.push(request);
                }
                let plan = UnifiedMutationPlan::new(requests).map_err(rejection)?;
                let repository = authority
                    .sdk_mapping_policy_repository(
                        &mut scope,
                        &trusted.gateway,
                        planned.iter().collect(),
                    )
                    .map_err(|_| Error::Unknown)?;
                let drafts = engine
                    .evaluate(&plan, &repository)
                    .await
                    .map_err(rejection)?;
                drop(repository);
                let decisions = planned
                    .into_iter()
                    .zip(drafts)
                    .map(|(context, (r, c))| (context, r, c))
                    .collect::<Vec<_>>();
                let now = scope
                    .database_time(authority.sdk_database(), authority.limits.timeout)
                    .await
                    .map_err(mapping_error)?;
                let mut valid_until = now
                    .checked_add(120)
                    .ok_or(Error::Unknown)?
                    .min(trusted.transition.record().valid_until);
                let mut digest = Sha256::new();
                digest.update(b"astrallight/unified-sdk/mapping-governance-decisions/1\0");
                digest.update(scope.scope_digest());
                let current = |at| {
                    UnifiedMutationCandidate::all_current_at(
                        decisions
                            .iter()
                            .map(|(_, request, candidate)| (request, candidate.as_ref())),
                        at,
                    )
                };
                if !current(now) {
                    return Err(Error::Conflict);
                }
                for (_, _, candidate) in &decisions {
                    valid_until = valid_until.min(candidate.valid_until());
                    digest.update(candidate.request_digest());
                    digest.update(candidate.evidence_digest());
                    digest.update(candidate.observed_at().to_be_bytes());
                    digest.update(candidate.valid_until().to_be_bytes());
                }
                if valid_until <= now {
                    return Err(Error::Conflict);
                }
                if !decided && authority.replica_stage.get().is_some() {
                    return Ok(Pass::Authorized(
                        decisions.into_iter().map(|(_, _, c)| *c).collect(),
                    ));
                }
                let record = trusted.transition.record().clone();
                let target_tenant_id = match &record.value {
                    SdkMappingValue::Application { .. } => self.global_registration_tenant,
                    SdkMappingValue::Subject {
                        scope_tenant_id, ..
                    } => *scope_tenant_id,
                    SdkMappingValue::Tenant { tenant_id, .. } => *tenant_id,
                };
                let material = SdkMappingAdmission {
                    record,
                    actor: context.identity,
                    target_tenant_id,
                    scope_id: scope.scope_id(),
                    database_fingerprint: authority.sdk_database().fingerprint(),
                    scope_digest: scope.scope_digest(),
                    request_digest: context.body_digest,
                    decisions_digest: digest.finalize().into(),
                    issued_at: now,
                    valid_until,
                    recorded_at: now,
                };
                let signature = authority
                    .signer
                    .sign(&material.signature_message().map_err(|_| Error::Conflict)?)
                    .to_bytes();
                let signed = SignedSdkMappingAdmission {
                    material,
                    signature,
                };
                stage_sdk_mapping(
                    &mut scope,
                    authority.sdk_database(),
                    &self.verifier,
                    &signed,
                    authority.limits.timeout,
                )
                .await
                .map_err(mapping_error)?;
                let repository = authority
                    .sdk_mapping_policy_repository(
                        &mut scope,
                        &trusted.gateway,
                        decisions.iter().map(|(b, _, _)| b).collect(),
                    )
                    .map_err(|_| Error::Unknown)?;
                let recheck =
                    UnifiedGroupRecheck::new(decisions.iter().map(|(_, r, c)| (r, c.as_ref())))
                        .map_err(|_| Error::Unknown)?;
                engine
                    .evaluate(&recheck, &repository)
                    .await
                    .map_err(|_| Error::Unknown)?;
                drop(repository);
                self.deployment
                    .check_in_tx(scope.transaction(), authority.sdk_database())
                    .await?;
                let later = scope
                    .database_time(authority.sdk_database(), authority.limits.timeout)
                    .await
                    .map_err(mapping_error)?;
                if later < now || later >= valid_until || !current(later) {
                    return Err(Error::Conflict);
                }
                self.deployment.check_time(later)?;
                Ok(Pass::Staged(
                    decisions
                        .into_iter()
                        .map(|(_, _, candidate)| *candidate)
                        .collect(),
                ))
            }
            .await;
            let candidates = match staged {
                Ok(Pass::Authorized(candidates)) => {
                    tx.rollback().await.map_err(|_| Error::Unknown)?;
                    drop(connection);
                    let stage = authority.replica_stage.get().ok_or(Error::Unknown)?;
                    let app = Sha256::digest(record.app_id.as_bytes()).into();
                    let spec = ChangeRequest {
                        id: op,
                        digest: trusted.gateway.context().body_digest,
                        actor: trusted.gateway.context().identity.user_id,
                        deadline: trusted.gateway_deadline,
                        material: &trusted.material,
                        scopes: vec![astral_generation::Scope::SdkApplication { app }],
                        kind: astral_generation::Change::Mapping,
                    };
                    stage
                        .control
                        .decide_mutation(spec, candidates)
                        .await
                        .map_err(|_| Error::Unknown)?;
                    decided = true;
                    continue;
                }
                Ok(Pass::Staged(candidates))
                    if Instant::now() < trusted.gateway_deadline
                        && candidates
                            .iter()
                            .all(|candidate| candidate.remaining().is_some()) =>
                {
                    candidates
                }
                Ok(_) => {
                    tx.rollback().await.map_err(|_| Error::Unknown)?;
                    return Err(Error::Unknown);
                }
                Err(error) => {
                    return match tx.rollback().await {
                        Ok(()) => Err(error),
                        Err(_) => Err(Error::Unknown),
                    };
                }
            };
            // Declared after the candidates so cancellation isolates the node
            // before their request registrations can be released.
            let mut pending_commit = super::commit_uncertainty::PendingCommitIsolation::new(
                authority.local_request_fence.as_ref(),
            );
            if let Some(stage) = authority.replica_stage.get() {
                stage.control.check_write(op).map_err(|_| Error::Unknown)?;
            }
            pending_commit.arm();
            tx.commit().await.map_err(|_| Error::Unknown)?;
            drop(connection);
            let expected = SdkMappingReconcileExpectation {
                record: trusted.transition.record().clone(),
                actor: trusted.gateway.context().identity,
                request_digest: trusted.gateway.context().body_digest,
            };
            let receipt = reconcile_sdk_mapping(
                authority.sdk_pool(),
                authority.sdk_database(),
                &self.verifier,
                &expected,
                authority.limits.timeout,
            )
            .await
            .map_err(|_| Error::Unknown)?;
            pending_commit.resolved();
            if let Some(stage) = authority.replica_stage.get() {
                stage
                    .control
                    .complete_mutation(
                        op,
                        trusted.gateway.context().body_digest,
                        receipt.record_digest(),
                        trusted.gateway_deadline,
                    )
                    .await
                    .map_err(|_| Error::Unknown)?;
            }
            if let Some(deployment_run_id) = self.deployment.run_id() {
                tracing::info!(
                    %deployment_run_id,
                    operation_id = %receipt.operation_id(),
                    generation = receipt.generation(),
                    "SDK mapping commit independently reconciled"
                );
            }
            return Ok((
                SdkMappingReceipt {
                    operation_id: receipt.operation_id(),
                    generation: receipt.generation(),
                    record_digest: hex::encode(receipt.record_digest()),
                },
                candidates,
            ));
        }
    }
}

use astral_db::unified_sdk_mapping::SdkActor;
