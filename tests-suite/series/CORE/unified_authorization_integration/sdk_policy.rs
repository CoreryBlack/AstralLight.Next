//! Isolated SDK-to-PolicyEngine observations. Signed fixture mappings are not
//! evidence that a real mapping governance writer has approved a change.

use std::{
    future::Future,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{SystemTime, UNIX_EPOCH},
};

use astral_common::unified_gateway::encode_unified_gateway_headers;
use astral_db::{
    unified_sdk_business_operation::{
        UnifiedSdkBusinessOperation, UnifiedSdkBusinessOperationError,
        UnifiedSdkBusinessOperationStore, UnifiedSdkBusinessPostconditionError,
        UnifiedSdkBusinessPostconditionReader,
    },
    unified_sdk_mapping::{
        SdkMappingAdmission, SdkMappingRecord, SdkMappingState, SdkMappingStore, SdkMappingValue,
    },
    unified_sdk_replay::UnifiedSdkReplayStore,
};
use astral_sdk_axum::{
    ResolvedUnifiedTarget, UnifiedTargetLookupError, UnifiedTargetOwner, UnifiedTargetOwnerConfig,
    UnifiedTargetResolver,
};
use astral_sdk_contracts::{
    ApplicationManifest, ExternalSubject, ManifestRoute, ResourceOperation, ResourceResolver,
    SignedUnifiedAuthorizationRequest, SignedUnifiedWriteBundle, UnifiedAuthorizationRequest,
    UnifiedResourceFacts, UnifiedSdkBusinessRecoveryLookup, UnifiedSdkWriteExecution,
    UnifiedTargetChallenge, UnifiedWriteContext, UnifiedWriteIntent,
    UNIFIED_AUTHORIZATION_SCHEMA_VERSION, UNIFIED_SDK_READ_EXECUTION_PATH,
    UNIFIED_SDK_WRITE_EXECUTION_PATH,
};
use astral_trustgraph::service::{
    unified_bootstrap_authority::{
        CandidateUnifiedSdkRecoveryApi, CandidateUnifiedSdkWriteApi,
        UnifiedBootstrapAuthorityConfig, UnifiedBootstrapSelfAuthority, UnifiedBootstrapSelfRoute,
        UnifiedSdkLocalBusinessReadError, UnifiedSdkLocalBusinessReader, UnifiedSdkRecoveryError,
        UnifiedSdkWriteAttempt, UnifiedSdkWriteAttemptError, UnifiedSdkWriteAttemptInput,
        UNIFIED_SDK_BUSINESS_RECOVERY_PATH,
    },
    unified_target_owner::{
        UnifiedSdkAdmission, UnifiedSdkAdmittedRequest, UnifiedSdkAdmittedWrite,
        UnifiedSdkLocalBusinessWriter, UnifiedSdkLocalStageError, UnifiedSdkLocalTargetError,
        UnifiedSdkLocalTargetOwner, UnifiedSdkLocalWrite, UnifiedSdkMappedAdmission,
        UnifiedTargetOwnerClient, UnifiedTargetOwnerClientConfig,
    },
};
use ed25519_dalek::{Signer, SigningKey};
use sqlx::Row;
use tokio::{net::TcpListener, task::JoinHandle};

use super::*;

#[cfg(any(unix, feature = "sdk-mapping-test-support"))]
#[path = "sdk_policy/host.rs"]
mod host;
#[cfg(any(unix, feature = "sdk-mapping-test-support"))]
use host::dispatch_from_independent_host;

#[cfg(feature = "sdk-mapping-test-support")]
#[path = "sdk_policy/http.rs"]
mod http;

#[cfg(feature = "sdk-mapping-test-support")]
#[path = "sdk_policy/case_2.rs"]
mod case_2;

const PURCHASE: &[u8] = br#"{"vendor":"north","currency":"EUR","amount_cents":175000}"#;

/// Decode the persisted policy v1 receipt independently of the SDK response.
fn policy_audit_fields<'a>(payload: &'a [u8], digest: &[u8]) -> Vec<&'a [u8]> {
    assert_eq!(Sha256::digest(payload).as_slice(), digest);
    let mut bytes = payload
        .strip_prefix(b"astrallight/unified-policy-deny-audit/1\0")
        .unwrap();
    let mut fields = Vec::new();
    while !bytes.is_empty() {
        let len = u64::from_be_bytes(bytes[..8].try_into().unwrap()) as usize;
        let (value, rest) = bytes[8..].split_at(len);
        fields.push(value);
        bytes = rest;
    }
    assert_eq!(fields.len(), 12);
    fields
}

#[path = "sdk_policy/case_3b.rs"]
mod case_3b;

#[cfg(unix)]
#[path = "case_3b_r1_r5.rs"]
mod case_3b_r1_r5;

#[path = "sdk_policy/case_3b_full.rs"]
mod case_3b_full;
#[cfg(unix)]
#[path = "sdk_policy/payment_process.rs"]
pub(crate) mod payment_process;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn key() -> SigningKey {
    SigningKey::from_bytes(&Sha256::digest(Uuid::new_v4().as_bytes()).into())
}

/// Synthetic audit scope for the candidate read fixture, not a governed write.
fn fixture_scope(material: &SdkMappingAdmission) -> Vec<u8> {
    let mut scope = b"astrallight/unified-sdk/mapping-locked-scope/1\0".to_vec();
    scope.extend_from_slice(material.scope_id.as_bytes());
    scope.extend_from_slice(&material.database_fingerprint);
    scope.extend_from_slice(&material.request_digest);
    for value in [
        material.actor.user_id,
        material.actor.identity_card_id,
        material.actor.user_card_id,
        material.actor.tenant_id,
        id(),
        id(),
        id(),
    ] {
        scope.extend_from_slice(value.as_bytes());
    }
    scope.extend_from_slice(&1_u64.to_be_bytes());
    scope.extend_from_slice(&1_u64.to_be_bytes());
    scope.extend_from_slice(&(material.issued_at * 1_000).to_be_bytes());
    scope.extend_from_slice(&material.record.key_digest().unwrap());
    scope.extend_from_slice(&material.record.digest().unwrap());
    let expected = material.record.generation.get() - 1;
    scope.extend_from_slice(&expected.to_be_bytes());
    scope.push(if material.record.state == SdkMappingState::Active {
        1
    } else {
        3
    });
    scope.extend_from_slice(&1_u64.to_be_bytes());
    scope.extend_from_slice(&0_i64.to_be_bytes());
    scope.push(1);
    scope.extend_from_slice(material.target_tenant_id.as_bytes());
    scope.extend_from_slice(&1_u64.to_be_bytes());
    scope.extend_from_slice(&[34; 32]);
    scope.push(u8::from(expected != 0));
    if expected != 0 {
        scope.extend_from_slice(&[35; 32]);
    }
    scope
}

/// Exercise an authority stall longer than the owner's five-second window.
/// This recorder is local to the test thread and pauses only one snapshot.
struct SnapshotPause(AtomicBool);

impl metrics::HistogramFn for SnapshotPause {
    fn record(&self, _: f64) {
        if !self.0.swap(true, Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5_100));
        }
    }
}

struct SnapshotPauseRecorder(Arc<SnapshotPause>);

impl metrics::Recorder for SnapshotPauseRecorder {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }

    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }

    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }

    fn register_counter(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        metrics::Counter::noop()
    }

    fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::noop()
    }

    fn register_histogram(
        &self,
        key: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        if key.name() == "astral_unified_sdk_policy_phase_seconds"
            && key
                .labels()
                .any(|label| label.key() == "phase" && label.value() == "snapshot")
        {
            metrics::Histogram::from_arc(self.0.clone())
        } else {
            metrics::Histogram::noop()
        }
    }
}

struct OwnerData {
    facts: UnifiedResourceFacts,
}

struct Owner {
    data: Arc<Mutex<OwnerData>>,
    calls: Arc<AtomicUsize>,
    changed_at: Arc<AtomicUsize>,
}

impl UnifiedTargetResolver for Owner {
    fn resolve<'a>(
        &'a self,
        challenge: &'a UnifiedTargetChallenge,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<ResolvedUnifiedTarget, UnifiedTargetLookupError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            let count = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            let mut facts = self.data.lock().unwrap().facts.clone();
            let changed_at = self.changed_at.load(Ordering::SeqCst);
            if changed_at > 0 && count >= changed_at {
                facts.revision += 1;
            }
            Ok(ResolvedUnifiedTarget {
                facts,
                observed_at_ms: now_ms(),
                expires_at_ms: challenge.expires_at_ms,
            })
        })
    }
}

/// This writes only a test fixture and does not implement mapping governance.
async fn seed_mapping(
    pool: &MySqlPool,
    signer: &SigningKey,
    identity: CandidateIdentity,
    app_id: &str,
    value: SdkMappingValue,
) {
    seed_mapping_on_writer(
        pool,
        signer,
        identity,
        app_id,
        value,
        authority().fingerprint(),
    )
    .await;
}

async fn seed_mapping_on_writer(
    pool: &MySqlPool,
    signer: &SigningKey,
    identity: CandidateIdentity,
    app_id: &str,
    value: SdkMappingValue,
    fingerprint: [u8; 32],
) {
    let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(pool)
        .await
        .unwrap();
    let record = SdkMappingRecord {
        app_id: app_id.into(),
        generation: NonZeroU64::new(1).unwrap(),
        state: SdkMappingState::Active,
        valid_until: now + 600,
        operation_id: id(),
        value,
    };
    let mut material = SdkMappingAdmission {
        record: record.clone(),
        actor: identity,
        target_tenant_id: identity.tenant_id,
        scope_id: id(),
        database_fingerprint: fingerprint,
        scope_digest: [21; 32],
        request_digest: [22; 32],
        decisions_digest: [23; 32],
        issued_at: now - 1,
        valid_until: now + 60,
        recorded_at: now,
    };
    let scope_bytes = fixture_scope(&material);
    material.scope_digest = Sha256::digest(&scope_bytes).into();
    let signature = signer
        .sign(&material.signature_message().unwrap())
        .to_bytes();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_sdk_mapping_change (operation_id,app_id,kind,record_bytes,record_digest,actor_user_id,actor_identity_card_id,actor_user_card_id,actor_tenant_id,target_tenant_id,scope_id,database_fingerprint,scope_digest,request_digest,decisions_digest,issued_at,valid_until,recorded_at,signature) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
        .bind(record.operation_id.as_bytes().as_slice()).bind(record.app_id.as_bytes()).bind(record.value.kind().as_str())
        .bind(record.canonical_bytes().unwrap()).bind(record.digest().unwrap().as_slice())
        .bind(identity.user_id.as_bytes().as_slice()).bind(identity.identity_card_id.as_bytes().as_slice())
        .bind(identity.user_card_id.as_bytes().as_slice()).bind(identity.tenant_id.as_bytes().as_slice())
        .bind(material.target_tenant_id.as_bytes().as_slice()).bind(material.scope_id.as_bytes().as_slice())
        .bind(material.database_fingerprint.as_slice()).bind(material.scope_digest.as_slice()).bind(material.request_digest.as_slice())
        .bind(material.decisions_digest.as_slice()).bind(material.issued_at).bind(material.valid_until).bind(material.recorded_at)
        .bind(signature.as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_sdk_mapping_history (key_digest,generation,operation_id,record_digest,scope_bytes) VALUES (?,?,?,?,?)")
        .bind(record.key_digest().unwrap().as_slice()).bind(record.generation.get())
        .bind(record.operation_id.as_bytes().as_slice()).bind(record.digest().unwrap().as_slice())
        .bind(scope_bytes)
        .execute(&mut *tx).await.unwrap();
    match &record.value {
        SdkMappingValue::Application {
            registration_digest,
        } => {
            sqlx::query("INSERT INTO unified_auth_sdk_mapping_application (app_id,registration_digest,generation,mapping_state,valid_until,operation_id) VALUES (?,?,?,?,?,?)")
                .bind(app_id.as_bytes()).bind(registration_digest.as_slice()).bind(record.generation.get())
                .bind(record.state.as_str()).bind(record.valid_until).bind(record.operation_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        }
        SdkMappingValue::Subject {
            scope_tenant_id,
            issuer,
            subject,
            user_id,
            identity_card_id,
        } => {
            sqlx::query("INSERT INTO unified_auth_sdk_mapping_subject (app_id,scope_tenant_id,issuer,subject,user_id,identity_card_id,generation,mapping_state,valid_until,operation_id) VALUES (?,?,?,?,?,?,?,?,?,?)")
                .bind(app_id.as_bytes()).bind(scope_tenant_id.as_bytes().as_slice()).bind(issuer.as_bytes()).bind(subject.as_bytes())
                .bind(user_id.as_bytes().as_slice()).bind(identity_card_id.as_bytes().as_slice()).bind(record.generation.get())
                .bind(record.state.as_str()).bind(record.valid_until).bind(record.operation_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        }
        SdkMappingValue::Tenant {
            external_tenant_id,
            tenant_id,
        } => {
            sqlx::query("INSERT INTO unified_auth_sdk_mapping_tenant (app_id,external_tenant_id,tenant_id,generation,mapping_state,valid_until,operation_id) VALUES (?,?,?,?,?,?,?)")
                .bind(app_id.as_bytes()).bind(external_tenant_id.as_bytes()).bind(tenant_id.as_bytes().as_slice()).bind(record.generation.get())
                .bind(record.state.as_str()).bind(record.valid_until).bind(record.operation_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        }
    }
    tx.commit().await.unwrap();
}

struct Harness {
    authority: Arc<UnifiedBootstrapSelfAuthority>,
    fault_config: Option<UnifiedBootstrapAuthorityConfig>,
    wrong_signer: UnifiedBootstrapSelfAuthority,
    wrong_gateway: UnifiedBootstrapSelfAuthority,
    admission: Arc<UnifiedSdkMappedAdmission>,
    app_key: SigningKey,
    #[cfg(feature = "sdk-mapping-test-support")]
    platform_key: SigningKey,
    #[cfg(feature = "sdk-mapping-test-support")]
    owner_public_key: ed25519_dalek::VerifyingKey,
    #[cfg(feature = "sdk-mapping-test-support")]
    owner_endpoint: reqwest::Url,
    manifest: ApplicationManifest,
    context: UnifiedGatewayContext,
    secret: Vec<u8>,
    calls: Arc<AtomicUsize>,
    changed_at: Arc<AtomicUsize>,
    #[cfg(feature = "sdk-mapping-test-support")]
    owner_data: Arc<Mutex<OwnerData>>,
    server: JoinHandle<()>,
}

/// Synthetic business owner used only with the isolated test schema. Its SQL
/// locks and reads the real fixture row in the transaction passed by the SDK.
struct LocalSqlOwner {
    registration: [u8; 32],
    resource: String,
}

impl UnifiedSdkLocalTargetOwner for LocalSqlOwner {
    fn registration_digest(&self) -> [u8; 32] {
        self.registration
    }

    fn lock_and_read<'a, 'db>(
        &'a self,
        transaction: &'a mut sqlx::Transaction<'db, sqlx::MySql>,
        selector: &'a UnifiedResourceFacts,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<UnifiedResourceFacts, UnifiedSdkLocalTargetError>>
                + Send
                + 'a,
        >,
    >
    where
        'db: 'a,
    {
        Box::pin(async move {
            let target: u64 = selector
                .target_id
                .parse()
                .map_err(|_| UnifiedSdkLocalTargetError)?;
            let row = sqlx::query("SELECT target_id,external_tenant,generation FROM unified_rehearsal_sdk_target WHERE target_id=? FOR UPDATE")
                .bind(target)
                .fetch_optional(&mut **transaction)
                .await
                .map_err(|_| UnifiedSdkLocalTargetError)?
                .ok_or(UnifiedSdkLocalTargetError)?;
            let target_id: u64 = row
                .try_get("target_id")
                .map_err(|_| UnifiedSdkLocalTargetError)?;
            let tenant: Vec<u8> = row
                .try_get("external_tenant")
                .map_err(|_| UnifiedSdkLocalTargetError)?;
            Ok(UnifiedResourceFacts {
                resource_type: self.resource.clone(),
                target_id: target_id.to_string(),
                external_tenant_id: String::from_utf8(tenant)
                    .map_err(|_| UnifiedSdkLocalTargetError)?,
                owner: None,
                revision: row
                    .try_get("generation")
                    .map_err(|_| UnifiedSdkLocalTargetError)?,
                operation: ResourceOperation::Object,
            })
        })
    }
}

impl UnifiedSdkLocalBusinessWriter for LocalSqlOwner {
    fn registration_digest(&self) -> [u8; 32] {
        self.registration
    }

    fn stage<'a, 'db>(
        &'a self,
        transaction: &'a mut sqlx::Transaction<'db, sqlx::MySql>,
        local: &'a UnifiedSdkLocalWrite<'_>,
    ) -> Pin<Box<dyn Future<Output = Result<[u8; 32], UnifiedSdkLocalStageError>> + Send + 'a>>
    where
        'db: 'a,
    {
        Box::pin(async move {
            let approval = local.context().action == "approve";
            let expected: &[u8] = if approval { PURCHASE } else { b"owner-write" };
            if local.body() != expected || local.metadata() != b"if-match:7" {
                return Err(UnifiedSdkLocalStageError);
            }
            let update = if approval {
                "UPDATE unified_rehearsal_sdk_target SET generation=8,approved_cents=175000 WHERE target_id=7 AND generation=7 AND approved_cents IS NULL"
            } else {
                "UPDATE unified_rehearsal_sdk_target SET generation=8 WHERE target_id=7 AND generation=7"
            };
            let result = sqlx::query(update)
                .execute(&mut **transaction)
                .await
                .map_err(|_| UnifiedSdkLocalStageError)?;
            if result.rows_affected() != 1 {
                return Err(UnifiedSdkLocalStageError);
            }
            sqlx::query("INSERT INTO unified_rehearsal_sdk_business_audit (operation_id,result_digest) VALUES (?,?)")
                .bind(local.context().operation_id.as_bytes()).bind([9_u8; 32].as_slice())
                .execute(&mut **transaction).await.map_err(|_| UnifiedSdkLocalStageError)?;
            Ok([9; 32])
        })
    }
}

/// Test-only same-writer reader constrained to one object.
struct LocalSqlReader {
    registration: [u8; 32],
    calls: Arc<AtomicUsize>,
}

impl UnifiedSdkLocalBusinessReader for LocalSqlReader {
    fn registration_digest(&self) -> [u8; 32] {
        self.registration
    }

    fn read<'a, 'db>(
        &'a self,
        transaction: &'a mut sqlx::Transaction<'db, sqlx::MySql>,
        request: &'a UnifiedAuthorizationRequest,
        _owner: astral_types::unified_authorization::OwnerScope,
        _tenant: astral_types::unified_authorization::TenantScope,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, UnifiedSdkLocalBusinessReadError>> + Send + 'a>>
    where
        'db: 'a,
    {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if request.method != "GET"
                || request.path != "/items/7"
                || request.facts.target_id != "7"
            {
                return Err(UnifiedSdkLocalBusinessReadError);
            }
            let revision: u64 = sqlx::query_scalar("SELECT generation FROM unified_rehearsal_sdk_target WHERE target_id=7 AND external_tenant=?")
                .bind(b"tenant-a".as_slice()).fetch_one(&mut **transaction).await.map_err(|_| UnifiedSdkLocalBusinessReadError)?;
            if request.action == "source" {
                assert_eq!(revision, 7);
                return Ok(br#"{"vendors":["north","south"]}"#.to_vec());
            }
            Ok(format!("source:{revision}").into_bytes())
        })
    }
}

struct LocalSqlPostcondition {
    app: String,
}

impl UnifiedSdkBusinessPostconditionReader for LocalSqlPostcondition {
    fn app_id(&self) -> &str {
        &self.app
    }

    fn read<'a, 'db>(
        &'a self,
        transaction: &'a mut sqlx::Transaction<'db, sqlx::MySql>,
        operation: &'a UnifiedSdkBusinessOperation,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<[u8; 32], UnifiedSdkBusinessPostconditionError>> + Send + 'a,
        >,
    >
    where
        'db: 'a,
    {
        Box::pin(async move {
            let row = sqlx::query("SELECT a.result_digest FROM unified_rehearsal_sdk_target t JOIN unified_rehearsal_sdk_business_audit a ON a.operation_id=? WHERE t.target_id=7 AND t.generation=8")
                .bind(operation.operation_id().as_bytes()).fetch_optional(&mut **transaction)
                .await.map_err(|_| UnifiedSdkBusinessPostconditionError)?
                .ok_or(UnifiedSdkBusinessPostconditionError)?;
            let digest: Vec<u8> = row
                .try_get("result_digest")
                .map_err(|_| UnifiedSdkBusinessPostconditionError)?;
            digest
                .try_into()
                .map_err(|_| UnifiedSdkBusinessPostconditionError)
        })
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Harness {
    fn signed_request(
        &self,
    ) -> (
        axum::http::HeaderMap,
        SignedUnifiedAuthorizationRequest,
        Vec<u8>,
    ) {
        let now = now_ms();
        let request = UnifiedAuthorizationRequest {
            schema_version: UNIFIED_AUTHORIZATION_SCHEMA_VERSION,
            app_id: self.manifest.app_id.clone(),
            key_id: "app_key".into(),
            manifest_digest: self.manifest.digest().unwrap(),
            manifest_revision: self.manifest.revision.clone(),
            request_id: format!("req_{}", Uuid::new_v4().simple()),
            nonce: Uuid::new_v4().simple().to_string(),
            timestamp_ms: now,
            session_token_id: self.context.token_id.to_string(),
            subject: ExternalSubject {
                issuer: "issuer.example".into(),
                subject: "subject-1".into(),
            },
            method: "GET".into(),
            path: "/items/7".into(),
            action: "read".into(),
            operation_id: format!("op_{}", Uuid::new_v4().simple()),
            facts: UnifiedResourceFacts {
                resource_type: self.manifest.routes[0].resource_type.clone(),
                target_id: "7".into(),
                external_tenant_id: "tenant-a".into(),
                owner: None,
                revision: 7,
                operation: ResourceOperation::Object,
            },
        };
        let read =
            astral_sdk_contracts::SignedUnifiedSdkBusinessReadRequest::sign(&self.app_key, request)
                .unwrap();
        let body = serde_json::to_vec(&read).unwrap();
        let signed = read.authorization;
        let mut context = self.context.clone();
        context.method = "POST".into();
        context.path_and_query = UNIFIED_SDK_READ_EXECUTION_PATH.into();
        context.body_digest = unified_gateway_body_digest(&body);
        context.issued_at_ms = now as i64;
        let headers = encode_unified_gateway_headers(&self.secret, &context).unwrap();
        (headers, signed, body)
    }

    async fn admit(&self) -> UnifiedSdkAdmittedRequest {
        let (headers, _, body) = self.signed_request();
        let actual = ObservedGatewayRequest {
            audience: "trustgraph",
            method: "POST",
            path_and_query: UNIFIED_SDK_READ_EXECUTION_PATH,
            body: &body,
            operation_id: None,
        };
        self.admission
            .begin_read_execution(&headers, &actual)
            .await
            .unwrap()
    }

    async fn admit_write(&self) -> UnifiedSdkAdmittedWrite {
        self.admit_payload("read", b"owner-write").await
    }

    async fn admit_body(&self, payload: &[u8]) -> UnifiedSdkAdmittedWrite {
        self.admit_payload(&self.manifest.routes[1].action, payload)
            .await
    }

    async fn admit_payload(&self, action: &str, payload: &[u8]) -> UnifiedSdkAdmittedWrite {
        let (_, signed, _) = self.signed_request();
        let mut request = signed.request;
        request.method = "POST".into();
        request.action = action.into();
        let now = request.timestamp_ms;
        let bundle = SignedUnifiedWriteBundle::sign(
            &self.app_key,
            UnifiedWriteIntent::from_actual(request, payload, b"if-match:7").unwrap(),
        )
        .unwrap();
        let body = serde_json::to_vec(
            &astral_sdk_contracts::UnifiedSdkWriteExecution::new(bundle, payload, b"if-match:7")
                .unwrap(),
        )
        .unwrap();
        let mut context = self.context.clone();
        context.method = "POST".into();
        context.path_and_query = UNIFIED_SDK_WRITE_EXECUTION_PATH.into();
        context.body_digest = unified_gateway_body_digest(&body);
        context.issued_at_ms = now as i64;
        let headers = encode_unified_gateway_headers(&self.secret, &context).unwrap();
        let actual = ObservedGatewayRequest {
            audience: "trustgraph",
            method: "POST",
            path_and_query: UNIFIED_SDK_WRITE_EXECUTION_PATH,
            body: &body,
            operation_id: None,
        };
        let (write, bytes, metadata) = self
            .admission
            .begin_write_execution(&headers, &actual)
            .await
            .unwrap();
        assert_eq!(bytes, payload);
        assert_eq!(metadata, b"if-match:7");
        write
    }

    async fn evaluate(
        &self,
        admitted: &UnifiedSdkAdmittedRequest,
        audit_id: AuthorizationId,
    ) -> UnifiedPolicyDecision {
        let request = admitted
            .bound()
            .policy_request(audit_id, Duration::from_secs(25))
            .unwrap();
        let repository = self
            .authority
            .sdk_policy_repository(&self.admission, admitted)
            .unwrap();
        self.authority
            .policy_engine()
            .unwrap()
            .evaluate(&request, &repository)
            .await
    }
}

async fn harness(pool: &MySqlPool, effect: &str) -> Harness {
    scoped_harness(pool, effect, "read", "read", "read").await
}

async fn scoped_harness(
    pool: &MySqlPool,
    effect: &str,
    get: &str,
    post: &str,
    granted: &str,
) -> Harness {
    let resource = format!("r{}", Uuid::new_v4().simple());
    let registered = if get == post {
        vec![get]
    } else {
        vec![get, post]
    };
    harness_routes(pool, effect, resource, [get, post], &[granted], &registered).await
}

async fn harness_actions(
    pool: &MySqlPool,
    effect: &str,
    resource: String,
    actions: &[&str],
) -> Harness {
    harness_routes(pool, effect, resource, [actions[0]; 2], actions, actions).await
}

async fn harness_routes(
    pool: &MySqlPool,
    effect: &str,
    resource: String,
    [get, post]: [&str; 2],
    granted: &[&str],
    registered: &[&str],
) -> Harness {
    let fixture = fixture_with_recovery_option(
        pool,
        false,
        effect,
        resource.clone(),
        granted,
        registered,
        FixtureOptions {
            all_owners: true,
            sdk_recovery: true,
        },
    )
    .await;
    let (context, _) = database_clock::live_context(pool, &fixture, 600).await;
    let now = context.issued_at_ms / 1_000;
    let registry = capture_card_candidates(
        pool,
        fixture.identity,
        now,
        CaptureBudget::new(8, CAPTURE_DEADLINE).unwrap(),
    )
    .await
    .unwrap()
    .registry
    .unwrap();
    let app_key = key();
    let platform_key = key();
    let owner_key = key();
    let governance_key = key();
    let secret: Vec<u8> = Sha256::digest(Uuid::new_v4().as_bytes()).to_vec();
    let manifest = ApplicationManifest {
        app_id: format!("sdk_{}", Uuid::new_v4().simple()),
        revision: "revision-1".into(),
        routes: ["GET", "POST"]
            .into_iter()
            .map(|method| ManifestRoute {
                method: method.into(),
                path: "/items/{id}".into(),
                resource_type: resource.clone(),
                action: if method == "GET" { get } else { post }.into(),
                operation: ResourceOperation::Object,
                resolver: ResourceResolver::Object {
                    target_id_path: "/{id}".into(),
                },
            })
            .collect(),
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let changed_at = Arc::new(AtomicUsize::new(0));
    let owner_data = Arc::new(Mutex::new(OwnerData {
        facts: UnifiedResourceFacts {
            resource_type: resource.clone(),
            target_id: "7".into(),
            external_tenant_id: "tenant-a".into(),
            owner: None,
            revision: 7,
            operation: ResourceOperation::Object,
        },
    }));
    let owner = Arc::new(Owner {
        data: owner_data.clone(),
        calls: calls.clone(),
        changed_at: changed_at.clone(),
    });
    let router = Arc::new(
        UnifiedTargetOwner::new(
            UnifiedTargetOwnerConfig {
                manifest: manifest.clone(),
                platform_key_id: "platform_key".into(),
                platform_key: platform_key.verifying_key(),
                owner_key_id: "owner_key".into(),
                owner_key: owner_key.clone(),
                max_in_flight: 4,
                lookup_timeout: Duration::from_secs(2),
            },
            owner,
        )
        .unwrap(),
    )
    .router();
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let endpoint: reqwest::Url = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let client = UnifiedTargetOwnerClient::new(UnifiedTargetOwnerClientConfig {
        manifest: manifest.clone(),
        app_key_id: "app_key".into(),
        app_key: app_key.verifying_key(),
        platform_key_id: "platform_key".into(),
        platform_key: platform_key.clone(),
        owner_key_id: "owner_key".into(),
        owner_key: owner_key.verifying_key(),
        endpoint: endpoint.clone(),
        timeout: Duration::from_secs(2),
        allow_insecure_loopback: true,
    })
    .unwrap();
    for value in [
        SdkMappingValue::Application {
            registration_digest: client.registration_digest(),
        },
        SdkMappingValue::Subject {
            scope_tenant_id: fixture.identity.tenant_id,
            issuer: "issuer.example".into(),
            subject: "subject-1".into(),
            user_id: fixture.identity.user_id,
            identity_card_id: fixture.identity.identity_card_id,
        },
        SdkMappingValue::Tenant {
            external_tenant_id: "tenant-a".into(),
            tenant_id: fixture.identity.tenant_id,
        },
    ] {
        seed_mapping(
            pool,
            &governance_key,
            fixture.identity,
            &manifest.app_id,
            value,
        )
        .await;
    }
    let replay = UnifiedSdkReplayStore::open(pool, &authority(), Duration::from_secs(25))
        .await
        .unwrap();
    let mappings = SdkMappingStore::open(
        pool,
        &authority(),
        governance_key.verifying_key().to_bytes(),
        Duration::from_secs(25),
    )
    .await
    .unwrap();
    let admission = Arc::new(
        UnifiedSdkMappedAdmission::new(
            UnifiedSdkAdmission::new(client, replay, secret.clone(), 30_000).unwrap(),
            mappings,
        )
        .unwrap(),
    );
    let build_authority = |gateway_secret: Vec<u8>, signing_seed: [u8; 32]| {
        UnifiedBootstrapSelfAuthority::new(
            pool.clone(),
            UnifiedBootstrapAuthorityConfig {
                database: authority(),
                gateway_secret,
                signing_seed,
                route: UnifiedBootstrapSelfRoute::new(
                    "trustgraph".into(),
                    "/main/api/v1/test".into(),
                    resource.clone(),
                    "read".into(),
                )
                .unwrap(),
                registry_generation: registry.generation(),
                registry_hash: *registry.content_hash(),
                anchors: fixture.anchors.clone(),
                limits: limits(),
                max_gateway_skew_ms: 30_000,
            },
        )
        .unwrap()
    };
    let wrong_signer = build_authority(secret.clone(), key().to_bytes());
    let wrong_gateway = build_authority(
        Sha256::digest(Uuid::new_v4().as_bytes()).to_vec(),
        governance_key.to_bytes(),
    );
    let fault_config = UnifiedBootstrapAuthorityConfig {
        database: authority(),
        gateway_secret: secret.clone(),
        signing_seed: governance_key.to_bytes(),
        route: UnifiedBootstrapSelfRoute::new(
            "trustgraph".into(),
            "/main/api/v1/test".into(),
            resource.clone(),
            "read".into(),
        )
        .unwrap(),
        registry_generation: registry.generation(),
        registry_hash: *registry.content_hash(),
        anchors: fixture.anchors.clone(),
        limits: limits(),
        max_gateway_skew_ms: 30_000,
    };
    let authority = Arc::new(build_authority(secret.clone(), governance_key.to_bytes()));
    Harness {
        authority,
        fault_config: Some(fault_config),
        wrong_signer,
        wrong_gateway,
        admission,
        app_key,
        #[cfg(feature = "sdk-mapping-test-support")]
        platform_key,
        #[cfg(feature = "sdk-mapping-test-support")]
        owner_public_key: owner_key.verifying_key(),
        #[cfg(feature = "sdk-mapping-test-support")]
        owner_endpoint: endpoint,
        manifest,
        context,
        secret,
        calls,
        changed_at,
        #[cfg(feature = "sdk-mapping-test-support")]
        owner_data,
        server,
    }
}

#[tokio::test]
#[ignore = "requires guarded run-owned MySQL 8 with the current unified schema"]
async fn sdk_policy_uses_engine_and_rechecks_owner_mapping_and_deny_audit() {
    let pool = isolated_pool().await;
    let allow = harness(&pool, "ALLOW").await;
    let admitted = allow.admit().await;
    assert!(allow
        .wrong_signer
        .sdk_policy_repository(&allow.admission, &admitted)
        .is_err());
    assert!(allow
        .wrong_gateway
        .sdk_policy_repository(&allow.admission, &admitted)
        .is_err());
    let started = std::time::Instant::now();
    let pause = Arc::new(SnapshotPause(AtomicBool::new(false)));
    let recorder = SnapshotPauseRecorder(pause.clone());
    let recorder_guard = metrics::set_default_local_recorder(&recorder);
    let decision = allow.evaluate(&admitted, id()).await;
    drop(recorder_guard);
    assert!(pause.0.load(Ordering::SeqCst));
    assert!(
        matches!(decision, UnifiedPolicyDecision::Allow { .. }),
        "SDK decision {decision:?}, evaluation {:?}, owner calls {}, target deadline {:?}, current second {}",
        started.elapsed(),
        allow.calls.load(Ordering::SeqCst),
        admitted.bound().target_valid_until(),
        now_ms() / 1_000,
    );
    assert_eq!(allow.calls.load(Ordering::SeqCst), 3);

    let admitted = allow.admit().await;
    allow
        .changed_at
        .store(allow.calls.load(Ordering::SeqCst) + 2, Ordering::SeqCst);
    assert!(matches!(
        allow.evaluate(&admitted, id()).await,
        UnifiedPolicyDecision::Pending { .. }
    ));
    allow.changed_at.store(0, Ordering::SeqCst);
    let admitted = allow.admit().await;
    let owner_calls = allow.calls.load(Ordering::SeqCst);
    sqlx::query("DELETE FROM unified_auth_sdk_replay_claim WHERE app_id=?")
        .bind(allow.manifest.app_id.as_bytes())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        allow.evaluate(&admitted, id()).await,
        UnifiedPolicyDecision::Pending { .. }
    ));
    assert_eq!(allow.calls.load(Ordering::SeqCst), owner_calls);
    // The deletion above deliberately corrupts this disposable fixture; repair
    // its capacity counter before exercising the next independent request.
    sqlx::query("UPDATE unified_auth_sdk_replay_budget SET claim_count=0 WHERE app_id=?")
        .bind(allow.manifest.app_id.as_bytes())
        .execute(&pool)
        .await
        .unwrap();
    let admitted = allow.admit().await;
    sqlx::query("UPDATE unified_auth_sdk_mapping_subject SET generation=2 WHERE app_id=?")
        .bind(allow.manifest.app_id.as_bytes())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        allow.evaluate(&admitted, id()).await,
        UnifiedPolicyDecision::Pending { .. }
    ));

    let deny = harness(&pool, "DENY").await;
    let admitted = deny.admit().await;
    let audit_id = id();
    assert!(matches!(
        deny.evaluate(&admitted, audit_id).await,
        UnifiedPolicyDecision::Deny { .. }
    ));
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_deny_audit WHERE audit_id=?")
            .bind(audit_id.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
#[ignore = "requires guarded run-owned MySQL 8 with the current unified schema"]
async fn sdk_write_probe_uses_the_engine_but_does_not_issue_a_commit_permit() {
    use policy_engine::UnifiedMutationProbeDecision;

    let pool = isolated_pool().await;
    let allow = harness(&pool, "ALLOW").await;
    let write = allow.admit_write().await;
    assert!(allow
        .wrong_signer
        .probe_sdk_write(&allow.admission, &write)
        .await
        .is_err());
    let probe = allow
        .authority
        .probe_sdk_write(&allow.admission, &write)
        .await
        .unwrap();
    assert!(matches!(
        probe.decision(),
        UnifiedMutationProbeDecision::Candidate(_)
    ));
    assert_eq!(
        probe.request().request_digest(),
        write.request().bound().digest()
    );

    let changed = allow.admit_write().await;
    allow
        .changed_at
        .store(allow.calls.load(Ordering::SeqCst) + 1, Ordering::SeqCst);
    let probe = allow
        .authority
        .probe_sdk_write(&allow.admission, &changed)
        .await
        .unwrap();
    assert!(matches!(
        probe.decision(),
        UnifiedMutationProbeDecision::Rejected(UnifiedPolicyDecision::Pending { .. })
    ));

    let deny = harness(&pool, "DENY").await;
    let write = deny.admit_write().await;
    let probe = deny
        .authority
        .probe_sdk_write(&deny.admission, &write)
        .await
        .unwrap();
    assert!(matches!(
        probe.decision(),
        UnifiedMutationProbeDecision::Rejected(UnifiedPolicyDecision::Deny { .. })
    ));
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_deny_audit WHERE audit_id=?")
            .bind(probe.request().audit_id().as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
#[ignore = "requires guarded run-owned MySQL 8 with the current unified schema"]
async fn sdk_write_transaction_locks_the_same_actor_mapping_and_nonce() {
    use astral_db::unified_session_candidate::lock_access_session_candidate;

    let pool = isolated_pool().await;
    let database_authority = authority();
    let ledger =
        UnifiedSdkBusinessOperationStore::open(&pool, &database_authority, Duration::from_secs(25))
            .await
            .unwrap();
    let fixture = harness(&pool, "ALLOW").await;
    let first = fixture.admit_write().await;
    let second = fixture.admit_write().await;
    sqlx::query("CREATE TABLE unified_rehearsal_sdk_target (target_id BIGINT UNSIGNED NOT NULL PRIMARY KEY, external_tenant VARBINARY(256) NOT NULL, generation BIGINT UNSIGNED NOT NULL) ENGINE=InnoDB")
        .execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO unified_rehearsal_sdk_target (target_id,external_tenant,generation) VALUES (7,?,7)")
        .bind(b"tenant-a".as_slice()).execute(&pool).await.unwrap();
    sqlx::query("CREATE TABLE unified_rehearsal_sdk_business_audit (operation_id VARBINARY(64) NOT NULL PRIMARY KEY, result_digest BINARY(32) NOT NULL) ENGINE=InnoDB")
        .execute(&pool).await.unwrap();
    let signed = &first.bundle().authorization.request;
    let actual_facts = signed.facts.clone();
    let context = UnifiedWriteContext {
        app_id: &signed.app_id,
        subject: &signed.subject,
        session_token_id: &signed.session_token_id,
        method: "POST",
        path_and_query: "/items/7",
        action: "read",
        operation_id: &signed.operation_id,
        facts: &actual_facts,
    };
    let local = fixture
        .admission
        .verify_local_write(&first, context, b"owner-write", b"if-match:7")
        .unwrap();
    let owner = LocalSqlOwner {
        registration: fixture.admission.registration_digest(),
        resource: actual_facts.resource_type.clone(),
    };
    let bound = first.request().bound();
    let mut connection = pool.acquire().await.unwrap();
    connection.close_on_drop();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *connection)
        .await
        .unwrap();
    let mut tx = connection.begin().await.unwrap();
    let mut session = lock_access_session_candidate(
        &mut tx,
        &database_authority,
        bound.gateway(),
        bound.gateway().context().issued_at_ms / 1_000,
        Duration::from_secs(25),
    )
    .await
    .unwrap();
    let mut actor = session
        .lock_actor_policy_scope(&database_authority, Duration::from_secs(25))
        .await
        .unwrap();
    let mut mappings = fixture
        .admission
        .lock_write_mapping_sources(&first, &mut actor)
        .await
        .unwrap();
    assert!(fixture
        .admission
        .recheck_write_mapping_sources(&second, &mut mappings)
        .await
        .is_err());
    assert!(fixture
        .admission
        .lock_write_replay(&second, &mut mappings)
        .await
        .is_err());
    fixture
        .admission
        .recheck_write_mapping_sources(&first, &mut mappings)
        .await
        .unwrap();
    let replay = fixture
        .admission
        .lock_write_replay(&first, &mut mappings)
        .await
        .unwrap();
    let mut target = fixture
        .admission
        .lock_local_target(replay, &local, &owner, Duration::from_secs(3))
        .await
        .unwrap();
    target.recheck().await.unwrap();
    let mut policy = fixture
        .authority
        .probe_locked_sdk_write(&mut target)
        .await
        .unwrap();
    assert_eq!(policy.request_digest(), first.request().bound().digest());
    policy.recheck().await.unwrap();
    drop(policy);
    let mut competitor = pool.acquire().await.unwrap();
    competitor.close_on_drop();
    sqlx::query("SET SESSION innodb_lock_wait_timeout = 1")
        .execute(&mut *competitor)
        .await
        .unwrap();
    let mut competitor_tx = competitor.begin().await.unwrap();
    let blocked = tokio::time::timeout(
        Duration::from_secs(10),
        sqlx::query("UPDATE unified_rehearsal_sdk_target SET generation=8 WHERE target_id=7")
            .execute(&mut *competitor_tx),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert!(matches!(blocked, sqlx::Error::Database(ref error) if error
        .try_downcast_ref::<sqlx::mysql::MySqlDatabaseError>()
        .is_some_and(|database| database.number() == 1205)));
    competitor_tx.rollback().await.unwrap();
    drop(competitor);
    let policy = fixture
        .authority
        .probe_locked_sdk_write(&mut target)
        .await
        .unwrap();
    let mut staged = policy.stage(&owner, &ledger).await.unwrap();
    staged.recheck_before_commit().await.unwrap();
    let operation = staged.operation().clone();
    drop(staged);
    assert!(target.recheck().await.is_err());
    drop(target);
    drop(mappings);
    drop(actor);
    tx.rollback().await.unwrap();
    drop(connection);
    assert_eq!(
        ledger.observe(&operation).await.unwrap_err(),
        UnifiedSdkBusinessOperationError::Unknown
    );
    let revision: u64 =
        sqlx::query_scalar("SELECT generation FROM unified_rehearsal_sdk_target WHERE target_id=7")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(revision, 7);
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT CAST(COUNT(*) AS SIGNED) FROM unified_rehearsal_sdk_business_audit",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audit_count, 0);
    sqlx::query("DROP TABLE unified_rehearsal_sdk_business_audit")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DROP TABLE unified_rehearsal_sdk_target")
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires guarded run-owned MySQL 8 with the current unified schema"]
async fn sdk_read_transaction_locks_only_the_original_actor_mapping_and_nonce() {
    use astral_db::unified_session_candidate::lock_access_session_candidate;

    let pool = isolated_pool().await;
    let database_authority = authority();
    let fixture = harness(&pool, "ALLOW").await;
    sqlx::query("CREATE TABLE unified_rehearsal_sdk_target (target_id BIGINT UNSIGNED NOT NULL PRIMARY KEY, external_tenant VARBINARY(256) NOT NULL, generation BIGINT UNSIGNED NOT NULL) ENGINE=InnoDB").execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO unified_rehearsal_sdk_target VALUES (7,?,7)")
        .bind(b"tenant-a".as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let first = fixture.admit().await;
    let second = fixture.admit().await;
    let write = fixture.admit_write().await;
    let bound = first.bound();
    let mut connection = pool.acquire().await.unwrap();
    connection.close_on_drop();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *connection)
        .await
        .unwrap();
    let mut tx = connection.begin().await.unwrap();
    let mut session = lock_access_session_candidate(
        &mut tx,
        &database_authority,
        bound.gateway(),
        bound.gateway().context().issued_at_ms / 1_000,
        Duration::from_secs(25),
    )
    .await
    .unwrap();
    let mut actor = session
        .lock_actor_policy_scope(&database_authority, Duration::from_secs(25))
        .await
        .unwrap();
    assert!(fixture
        .admission
        .lock_read_mapping_sources(write.request(), &mut actor)
        .await
        .is_err());
    let mut mappings = fixture
        .admission
        .lock_read_mapping_sources(&first, &mut actor)
        .await
        .unwrap();
    assert!(fixture
        .admission
        .recheck_read_mapping_sources(&second, &mut mappings)
        .await
        .is_err());
    assert!(fixture
        .admission
        .lock_read_replay(&second, &mut mappings)
        .await
        .is_err());
    fixture
        .admission
        .recheck_read_mapping_sources(&first, &mut mappings)
        .await
        .unwrap();
    let replay = fixture
        .admission
        .lock_read_replay(&first, &mut mappings)
        .await
        .unwrap();
    assert_eq!(replay.actor(), bound.identity());
    assert_eq!(replay.token(), bound.token());
    assert!(std::ptr::eq(replay.request(), &first));
    let owner = LocalSqlOwner {
        registration: fixture.admission.registration_digest(),
        resource: first.signed_request().request.facts.resource_type.clone(),
    };
    let mut target = fixture
        .admission
        .lock_read_target(replay, &owner, Duration::from_secs(3))
        .await
        .unwrap();
    target.recheck().await.unwrap();
    assert!(fixture
        .wrong_signer
        .evaluate_locked_sdk_read(&mut target)
        .await
        .is_err());
    let mut policy = fixture
        .authority
        .evaluate_locked_sdk_read(&mut target)
        .await
        .unwrap();
    assert_eq!(policy.request_digest(), first.bound().digest());
    policy.recheck().await.unwrap();
    assert!(policy.remaining().is_some());
    drop(policy);
    sqlx::query("UPDATE unified_rehearsal_sdk_target SET generation=8 WHERE target_id=7")
        .execute(&mut **target.transaction())
        .await
        .unwrap();
    assert!(target.recheck().await.is_err());
    drop(target);
    drop(mappings);
    drop(actor);
    tx.rollback().await.unwrap();
    let revision: u64 =
        sqlx::query_scalar("SELECT generation FROM unified_rehearsal_sdk_target WHERE target_id=7")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(revision, 7);
    sqlx::query("DROP TABLE unified_rehearsal_sdk_target")
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires guarded run-owned MySQL 8 with the current unified schema"]
async fn sdk_business_read_requires_current_target_and_durable_audit() {
    use astral_trustgraph::service::unified_bootstrap_authority::UnifiedSdkBusinessReadError;
    let pool = isolated_pool().await;
    let fixture = harness(&pool, "ALLOW").await;
    sqlx::query("CREATE TABLE unified_rehearsal_sdk_target (target_id BIGINT UNSIGNED NOT NULL PRIMARY KEY, external_tenant VARBINARY(256) NOT NULL, generation BIGINT UNSIGNED NOT NULL) ENGINE=InnoDB").execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO unified_rehearsal_sdk_target VALUES (7,?,7)")
        .bind(b"tenant-a".as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let owner = LocalSqlOwner {
        registration: fixture.admission.registration_digest(),
        resource: fixture.manifest.routes[0].resource_type.clone(),
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let reader = LocalSqlReader {
        registration: fixture.admission.registration_digest(),
        calls: calls.clone(),
    };
    let first = fixture.admit().await;
    let observed = fixture
        .authority
        .read_sdk_business_once(&fixture.admission, first, &owner, &reader)
        .await
        .unwrap();
    assert_eq!(observed.body, b"source:7");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let digest: Vec<u8> = sqlx::query_scalar(
        "SELECT output_sha256 FROM unified_auth_sensitive_read_audit WHERE audit_id=?",
    )
    .bind(observed.audit_id.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(digest, Sha256::digest(b"source:7").to_vec());
    let stale = fixture.admit().await;
    sqlx::query("UPDATE unified_rehearsal_sdk_target SET generation=8 WHERE target_id=7")
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        fixture
            .authority
            .read_sdk_business_once(&fixture.admission, stale, &owner, &reader)
            .await,
        Err(UnifiedSdkBusinessReadError::Unavailable)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    sqlx::query("UPDATE unified_rehearsal_sdk_target SET generation=7 WHERE target_id=7")
        .execute(&pool)
        .await
        .unwrap();
    let denied = harness(&pool, "DENY").await;
    let denied_owner = LocalSqlOwner {
        registration: denied.admission.registration_digest(),
        resource: denied.manifest.routes[0].resource_type.clone(),
    };
    let denied_reader = LocalSqlReader {
        registration: denied.admission.registration_digest(),
        calls: calls.clone(),
    };
    let denied_request = denied.admit().await;
    assert!(matches!(
        denied
            .authority
            .read_sdk_business_once(
                &denied.admission,
                denied_request,
                &denied_owner,
                &denied_reader
            )
            .await,
        Err(UnifiedSdkBusinessReadError::Decision(_))
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    sqlx::query("DROP TABLE unified_rehearsal_sdk_target")
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires guarded run-owned MySQL 8 with the current unified schema"]
async fn sdk_owned_transaction_commits_once_and_observes_source_and_audit() {
    exercise_sdk_owned_transaction(false).await;
}

#[tokio::test]
#[ignore = "requires guarded run-owned MySQL 8 with the current unified schema"]
async fn sdk_execution_transport_rejects_tamper_and_commits_once() {
    use tower::ServiceExt;
    let pool = isolated_pool().await;
    let mut fixture = harness(&pool, "ALLOW").await;
    let fence =
        Arc::new(policy_engine::unified_request_fence::LocalRequestFence::new(64, 64).unwrap());
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    let config = fixture.fault_config.take().unwrap();
    fixture.authority = Arc::new(
        UnifiedBootstrapSelfAuthority::new(pool.clone(), config)
            .unwrap()
            .with_local_request_fence(Arc::clone(&fence)),
    );
    sqlx::query("CREATE TABLE unified_rehearsal_sdk_target (target_id BIGINT UNSIGNED NOT NULL PRIMARY KEY, external_tenant VARBINARY(256) NOT NULL, generation BIGINT UNSIGNED NOT NULL) ENGINE=InnoDB").execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO unified_rehearsal_sdk_target VALUES (7,?,7)")
        .bind(b"tenant-a".as_slice())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("CREATE TABLE unified_rehearsal_sdk_business_audit (operation_id VARBINARY(64) NOT NULL PRIMARY KEY, result_digest BINARY(32) NOT NULL) ENGINE=InnoDB").execute(&pool).await.unwrap();
    let (_, signed, _) = fixture.signed_request();
    let mut original = signed.request;
    original.method = "POST".into();
    let operation = original.operation_id.clone();
    let app = original.app_id.clone();
    let resource = original.facts.resource_type.clone();
    let bundle = SignedUnifiedWriteBundle::sign(
        &fixture.app_key,
        UnifiedWriteIntent::from_actual(original, b"owner-write", b"if-match:7").unwrap(),
    )
    .unwrap();
    let execution = UnifiedSdkWriteExecution::new(bundle, b"owner-write", b"if-match:7").unwrap();
    let body = serde_json::to_vec(&execution).unwrap();
    let mut context = fixture.context.clone();
    context.method = "POST".into();
    context.path_and_query = UNIFIED_SDK_WRITE_EXECUTION_PATH.into();
    context.body_digest = unified_gateway_body_digest(&body);
    context.issued_at_ms = now_ms() as i64;
    let headers = encode_unified_gateway_headers(&fixture.secret, &context).unwrap();
    let owner = Arc::new(LocalSqlOwner {
        registration: fixture.admission.registration_digest(),
        resource,
    });
    let decision_key = key();
    let api = Arc::new(
        CandidateUnifiedSdkWriteApi::new(
            fixture.authority.clone(),
            fixture.admission.clone(),
            owner.clone(),
            owner,
            Arc::new(LocalSqlPostcondition { app: app.clone() }),
            "decision_key".into(),
            decision_key.clone(),
        )
        .await
        .unwrap(),
    );
    let request = |bytes: Vec<u8>| {
        let mut request = axum::http::Request::builder()
            .method("POST")
            .uri(UNIFIED_SDK_WRITE_EXECUTION_PATH)
            .header(axum::http::header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(bytes))
            .unwrap();
        request.headers_mut().extend(headers.clone());
        request
    };
    let mut tampered = body.clone();
    tampered.push(b' ');
    let response = api
        .clone()
        .router()
        .oneshot(request(tampered))
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );
    let response = api
        .clone()
        .router()
        .oneshot(request(body.clone()))
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let fence_operation = id();
    let scope = policy_engine::unified_request_fence::LocalFenceScope::Card {
        tenant: fixture.context.identity.tenant_id,
        card: fixture.context.identity.user_card_id,
    };
    fence.begin(fence_operation, [88; 32], &[scope]).unwrap();
    assert_eq!(
        fence.operation_drained(fence_operation, [88; 32]),
        Ok(false)
    );
    let result = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    assert_eq!(fence.operation_drained(fence_operation, [88; 32]), Ok(true));
    fence
        .finish_after_external_reconciliation(fence_operation, [88; 32])
        .unwrap();
    let envelope: astral_sdk_contracts::ApiResponseEnvelope<
        astral_sdk_contracts::SignedUnifiedSdkBusinessObservation,
    > = serde_json::from_slice(&result).unwrap();
    envelope
        .data
        .unwrap()
        .verify_current(
            &decision_key.verifying_key(),
            "decision_key",
            UNIFIED_SDK_WRITE_EXECUTION_PATH,
            &body,
            &UnifiedSdkBusinessRecoveryLookup {
                app_id: app,
                operation_id: operation,
            },
        )
        .unwrap();
    let replay = api.router().oneshot(request(body)).await.unwrap();
    assert_eq!(replay.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
    let count: i64 = sqlx::query_scalar(
        "SELECT CAST(COUNT(*) AS SIGNED) FROM unified_rehearsal_sdk_business_audit",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 1);
    sqlx::query("DROP TABLE unified_rehearsal_sdk_business_audit")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DROP TABLE unified_rehearsal_sdk_target")
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires guarded run-owned MySQL 8 with the current unified schema"]
async fn sdk_owned_transaction_lost_commit_reply_reconciles_without_replay() {
    exercise_sdk_owned_transaction(true).await;
}

async fn exercise_sdk_owned_transaction(lose_commit_reply: bool) {
    exercise_transaction(lose_commit_reply, false).await
}

async fn exercise_transaction(lose_commit_reply: bool, purchase: bool) {
    use sqlx::mysql::{MySqlPoolOptions, MySqlSslMode};

    let pool = isolated_pool().await;
    let database_authority = authority();
    let ledger =
        UnifiedSdkBusinessOperationStore::open(&pool, &database_authority, Duration::from_secs(25))
            .await
            .unwrap();
    let mut fixture = if purchase {
        scoped_harness(&pool, "ALLOW", "source", "approve", "approve").await
    } else {
        harness(&pool, "ALLOW").await
    };
    let (action, payload): (&str, &[u8]) = if purchase {
        ("approve", PURCHASE)
    } else {
        ("read", b"owner-write")
    };
    sqlx::query("CREATE TABLE unified_rehearsal_sdk_target (target_id BIGINT UNSIGNED NOT NULL PRIMARY KEY, external_tenant VARBINARY(256) NOT NULL, generation BIGINT UNSIGNED NOT NULL) ENGINE=InnoDB")
        .execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO unified_rehearsal_sdk_target VALUES (7,?,7)")
        .bind(b"tenant-a".as_slice())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("CREATE TABLE unified_rehearsal_sdk_business_audit (operation_id VARBINARY(64) NOT NULL PRIMARY KEY, result_digest BINARY(32) NOT NULL) ENGINE=InnoDB")
        .execute(&pool).await.unwrap();
    if purchase {
        sqlx::query("ALTER TABLE unified_rehearsal_sdk_target ADD approved_cents BIGINT NULL")
            .execute(&pool)
            .await
            .unwrap();
    }
    let write = fixture.admit_payload(action, payload).await;
    let signed = &write.bundle().authorization.request;
    let facts = signed.facts.clone();
    let context = UnifiedWriteContext {
        app_id: &signed.app_id,
        subject: &signed.subject,
        session_token_id: &signed.session_token_id,
        method: "POST",
        path_and_query: "/items/7",
        action,
        operation_id: &signed.operation_id,
        facts: &facts,
    };
    let owner = LocalSqlOwner {
        registration: fixture.admission.registration_digest(),
        resource: facts.resource_type.clone(),
    };
    let reader = LocalSqlPostcondition {
        app: signed.app_id.clone(),
    };
    let commit_fence = if lose_commit_reply {
        let fence =
            Arc::new(policy_engine::unified_request_fence::LocalRequestFence::new(64, 64).unwrap());
        let checkpoint = fence.recovery_checkpoint().unwrap();
        fence.record_externally_reconciled(&checkpoint).unwrap();
        Some(fence)
    } else {
        None
    };
    let (transaction_authority, mut fault) = if lose_commit_reply {
        let options = (*pool.connect_options()).clone();
        let upstream =
            std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, options.get_port()));
        let (address, proxy) = super::super::commit_fault_proxy::start(upstream, false)
            .await
            .unwrap();
        let proxy_pool = MySqlPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(CAPTURE_DEADLINE)
            .connect_with(
                options
                    .host("127.0.0.1")
                    .port(address.port())
                    .ssl_mode(MySqlSslMode::Disabled),
            )
            .await
            .unwrap();
        let owner =
            UnifiedBootstrapSelfAuthority::new(proxy_pool, fixture.fault_config.take().unwrap())
                .unwrap()
                .with_local_request_fence(Arc::clone(commit_fence.as_ref().unwrap()));
        (Arc::new(owner), Some(proxy))
    } else {
        (fixture.authority.clone(), None)
    };
    let mut attempt = UnifiedSdkWriteAttempt::new(UnifiedSdkWriteAttemptInput {
        authority: &transaction_authority,
        admission: &fixture.admission,
        write: &write,
        context,
        body: payload,
        metadata: b"if-match:7",
        target_owner: &owner,
        business_writer: &owner,
        postcondition_reader: &reader,
        ledger: &ledger,
        timeout: Duration::from_secs(25),
    })
    .unwrap();
    let protected_original = attempt.original().clone();
    let ticket_bytes = attempt.recovery_ticket().to_bytes().unwrap();
    let ticket_json: serde_json::Value = serde_json::from_slice(&ticket_bytes).unwrap();
    assert_eq!(ticket_json["version"], 2);
    assert_eq!(
        ticket_json["clientRequestDigest"].as_str(),
        Some(signed.digest().unwrap().as_str())
    );
    assert_eq!(
        transaction_authority
            .verify_sdk_recovery_ticket(&fixture.admission, &ticket_bytes)
            .unwrap(),
        protected_original
    );
    assert!(fixture
        .wrong_signer
        .verify_sdk_recovery_ticket(&fixture.admission, &ticket_bytes)
        .is_err());
    assert!(fixture
        .wrong_gateway
        .verify_sdk_recovery_ticket(&fixture.admission, &ticket_bytes)
        .is_err());
    for field in [
        "actorUserId",
        "operationDigest",
        "requestDigest",
        "clientRequestDigest",
        "registrationDigest",
    ] {
        let mut altered: serde_json::Value = serde_json::from_slice(&ticket_bytes).unwrap();
        altered[field] = if field == "actorUserId" {
            id().to_string().into()
        } else {
            "11".repeat(32).into()
        };
        assert!(transaction_authority
            .verify_sdk_recovery_ticket(&fixture.admission, &serde_json::to_vec(&altered).unwrap())
            .is_err());
    }
    let mut altered: serde_json::Value = serde_json::from_slice(&ticket_bytes).unwrap();
    altered["version"] = 1.into();
    assert!(transaction_authority
        .verify_sdk_recovery_ticket(&fixture.admission, &serde_json::to_vec(&altered).unwrap())
        .is_err());
    let mut altered: serde_json::Value = serde_json::from_slice(&ticket_bytes).unwrap();
    altered["unexpected"] = true.into();
    assert!(transaction_authority
        .verify_sdk_recovery_ticket(&fixture.admission, &serde_json::to_vec(&altered).unwrap())
        .is_err());
    assert!(matches!(
        attempt.execute().await,
        Err(UnifiedSdkWriteAttemptError::Unknown)
    ));
    attempt.prepare_recovery_ticket().await.unwrap();
    let result = attempt.execute().await;
    if let Some(proxy) = fault.as_mut() {
        let actual = tokio::time::timeout(CAPTURE_DEADLINE, &mut *proxy).await;
        let committed = match actual {
            Ok(result) => result.unwrap().unwrap(),
            Err(_) => {
                proxy.abort();
                panic!("fault proxy did not observe COMMIT");
            }
        };
        assert!(committed);
        assert!(matches!(&result, Err(UnifiedSdkWriteAttemptError::Unknown)));
        assert_eq!(commit_fence.as_ref().unwrap().is_isolated(), Ok(false));
        let original = attempt.operation().unwrap().original();
        assert_eq!(
            original.request_digest(),
            protected_original.request_digest()
        );
    }
    assert!(attempt.commit_dispatched());
    assert!(attempt.operation().is_some());
    assert!(matches!(
        attempt.execute().await,
        Err(UnifiedSdkWriteAttemptError::AlreadyAttempted)
    ));
    let reconciled = attempt.reconcile().await.unwrap();
    if !lose_commit_reply {
        let observed = result.unwrap();
        assert!(observed.observed_at >= observed.recorded_at);
        assert_eq!(reconciled.recorded_at, observed.recorded_at);
    }
    if purchase {
        let (generation, amount, entries, audits): (u64,i64,i64,i64) = sqlx::query_as("SELECT generation,approved_cents,(SELECT COUNT(*) FROM unified_auth_sdk_business_operation WHERE app_id=? AND operation_id=?),(SELECT COUNT(*) FROM unified_rehearsal_sdk_business_audit WHERE operation_id=?) FROM unified_rehearsal_sdk_target WHERE target_id=7")
            .bind(signed.app_id.as_bytes()).bind(signed.operation_id.as_bytes()).bind(signed.operation_id.as_bytes()).fetch_one(&pool).await.unwrap();
        assert_eq!((generation, amount, entries, audits), (8, 175000, 1, 1));
        println!(
            "CASE2 {}",
            serde_json::json!({"case":"2","probe":"authorized_control_lost_commit_reply","app":signed.app_id,"operation":signed.operation_id,"action":action,"request_digest":signed.digest().unwrap(),"body_sha256":hex::encode(Sha256::digest(payload)),"initial":"Unknown","retry_same_attempt":"AlreadyAttempted","effect":"applied","generation":generation,"approved_eur_cents":amount,"ledger":entries,"business_audit":audits,"recorded_at":reconciled.recorded_at})
        );
    }
    let persisted_ticket = ledger
        .load_recovery_ticket(&signed.app_id, &signed.operation_id)
        .await
        .unwrap();
    assert_eq!(persisted_ticket, ticket_bytes);
    let restored_original = transaction_authority
        .verify_sdk_recovery_ticket(&fixture.admission, &persisted_ticket)
        .unwrap();
    let (_, restarted_observation) = ledger
        .observe_original_with_postcondition(&restored_original, &reader)
        .await
        .unwrap();
    assert_eq!(restarted_observation.recorded_at, reconciled.recorded_at);
    let mut recovery_context = fixture.context.clone();
    recovery_context.method = "POST".into();
    recovery_context.path_and_query = UNIFIED_SDK_BUSINESS_RECOVERY_PATH.into();
    recovery_context.body_digest = unified_gateway_body_digest(&ticket_bytes);
    recovery_context.issued_at_ms = now_ms() as i64;
    let recovery_headers =
        encode_unified_gateway_headers(&fixture.secret, &recovery_context).unwrap();
    let recovery_request = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_SDK_BUSINESS_RECOVERY_PATH,
        body: &ticket_bytes,
        operation_id: None,
    };
    let audit_before: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_sensitive_read_audit WHERE session_id=? AND resource_type='sdk_business_operation' AND action_code='read'")
        .bind(recovery_context.session_id.as_bytes().as_slice()).fetch_one(&pool).await.unwrap();
    let recovered = fixture
        .authority
        .observe_sdk_business_recovery(
            &fixture.admission,
            &recovery_headers,
            &recovery_request,
            &ledger,
            &reader,
        )
        .await
        .unwrap();
    assert_eq!(recovered.recorded_at, reconciled.recorded_at);
    let audit_after: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_sensitive_read_audit WHERE session_id=? AND resource_type='sdk_business_operation' AND action_code='read'")
        .bind(recovery_context.session_id.as_bytes().as_slice()).fetch_one(&pool).await.unwrap();
    assert_eq!(audit_after, audit_before + 1);
    let lookup = UnifiedSdkBusinessRecoveryLookup {
        app_id: signed.app_id.clone(),
        operation_id: signed.operation_id.clone(),
    };
    let query = astral_sdk_contracts::UnifiedSdkBusinessRecoveryRequest::new(
        lookup.clone(),
        &hex::encode(protected_original.operation_digest()),
        &signed.digest().unwrap(),
        *Uuid::new_v4().as_bytes(),
    )
    .unwrap();
    let lookup_body = serde_json::to_vec(&query).unwrap();
    let mut lookup_context = recovery_context.clone();
    lookup_context.body_digest = unified_gateway_body_digest(&lookup_body);
    let lookup_headers = encode_unified_gateway_headers(&fixture.secret, &lookup_context).unwrap();
    let lookup_request = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_SDK_BUSINESS_RECOVERY_PATH,
        body: &lookup_body,
        operation_id: None,
    };
    let recovered_by_key = fixture
        .authority
        .observe_sdk_business_recovery(
            &fixture.admission,
            &lookup_headers,
            &lookup_request,
            &ledger,
            &reader,
        )
        .await
        .unwrap();
    assert_eq!(recovered_by_key.recorded_at, reconciled.recorded_at);
    {
        use tower::ServiceExt;
        let decision_key = key();
        let api = Arc::new(
            CandidateUnifiedSdkRecoveryApi::new(
                fixture.authority.clone(),
                fixture.admission.clone(),
                Arc::new(LocalSqlPostcondition {
                    app: signed.app_id.clone(),
                }),
                "decision_key".into(),
                decision_key.clone(),
            )
            .await
            .unwrap(),
        );
        let mut http_request = axum::http::Request::builder()
            .method("POST")
            .uri(UNIFIED_SDK_BUSINESS_RECOVERY_PATH)
            .header(axum::http::header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(lookup_body.clone()))
            .unwrap();
        http_request.headers_mut().extend(lookup_headers.clone());
        let response = api.router().oneshot(http_request).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        assert_eq!(
            response.headers()[axum::http::header::CACHE_CONTROL],
            "no-store"
        );
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let envelope: astral_sdk_contracts::ApiResponseEnvelope<
            astral_sdk_contracts::SignedUnifiedSdkBusinessObservation,
        > = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            envelope.trace_id.as_deref(),
            Some(signed.operation_id.as_str())
        );
        envelope
            .data
            .unwrap()
            .verify_current(
                &decision_key.verifying_key(),
                "decision_key",
                UNIFIED_SDK_BUSINESS_RECOVERY_PATH,
                &lookup_body,
                &lookup,
            )
            .unwrap();
    }
    let mut other_lookup = lookup.clone();
    other_lookup.operation_id = format!("o{}", Uuid::new_v4().simple());
    let missing_query = astral_sdk_contracts::UnifiedSdkBusinessRecoveryRequest::new(
        other_lookup,
        &hex::encode(protected_original.operation_digest()),
        &signed.digest().unwrap(),
        *Uuid::new_v4().as_bytes(),
    )
    .unwrap();
    let missing_body = serde_json::to_vec(&missing_query).unwrap();
    let mut missing_context = recovery_context.clone();
    missing_context.body_digest = unified_gateway_body_digest(&missing_body);
    let missing_headers =
        encode_unified_gateway_headers(&fixture.secret, &missing_context).unwrap();
    let missing_request = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_SDK_BUSINESS_RECOVERY_PATH,
        body: &missing_body,
        operation_id: None,
    };
    assert_eq!(
        fixture
            .authority
            .observe_sdk_business_recovery(
                &fixture.admission,
                &missing_headers,
                &missing_request,
                &ledger,
                &reader
            )
            .await
            .unwrap_err(),
        UnifiedSdkRecoveryError::Unavailable
    );
    let mut other_actor = recovery_context.clone();
    other_actor.identity.user_card_id = id();
    let other_headers = encode_unified_gateway_headers(&fixture.secret, &other_actor).unwrap();
    assert_eq!(
        fixture
            .authority
            .observe_sdk_business_recovery(
                &fixture.admission,
                &other_headers,
                &recovery_request,
                &ledger,
                &reader
            )
            .await
            .unwrap_err(),
        UnifiedSdkRecoveryError::Invalid
    );
    let mut wrong_token = recovery_context.clone();
    wrong_token.token_id = id();
    let wrong_headers = encode_unified_gateway_headers(&fixture.secret, &wrong_token).unwrap();
    assert_eq!(
        fixture
            .authority
            .observe_sdk_business_recovery(
                &fixture.admission,
                &wrong_headers,
                &recovery_request,
                &ledger,
                &reader
            )
            .await
            .unwrap_err(),
        UnifiedSdkRecoveryError::Unavailable
    );
    sqlx::query("RENAME TABLE unified_auth_sensitive_read_audit TO unified_rehearsal_hidden_sensitive_audit")
        .execute(&pool).await.unwrap();
    let missing_audit = fixture
        .authority
        .observe_sdk_business_recovery(
            &fixture.admission,
            &recovery_headers,
            &recovery_request,
            &ledger,
            &reader,
        )
        .await;
    sqlx::query("RENAME TABLE unified_rehearsal_hidden_sensitive_audit TO unified_auth_sensitive_read_audit")
        .execute(&pool).await.unwrap();
    assert!(matches!(
        missing_audit,
        Err(UnifiedSdkRecoveryError::AuditUnknown(_))
    ));
    let generation: u64 =
        sqlx::query_scalar("SELECT generation FROM unified_rehearsal_sdk_target WHERE target_id=7")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(generation, 8);
    let count: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM unified_rehearsal_sdk_business_audit WHERE operation_id=?")
        .bind(signed.operation_id.as_bytes()).fetch_one(&pool).await.unwrap();
    assert_eq!(count, 1);
    sqlx::query(
        "UPDATE unified_rehearsal_sdk_business_audit SET result_digest=? WHERE operation_id=?",
    )
    .bind([10_u8; 32].as_slice())
    .bind(signed.operation_id.as_bytes())
    .execute(&pool)
    .await
    .unwrap();
    assert!(matches!(
        attempt.reconcile().await,
        Err(UnifiedSdkWriteAttemptError::Unknown)
    ));
    drop(attempt);
    sqlx::query("DROP TABLE unified_rehearsal_sdk_business_audit")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DROP TABLE unified_rehearsal_sdk_target")
        .execute(&pool)
        .await
        .unwrap();
}
