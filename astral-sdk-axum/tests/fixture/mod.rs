//! Loopback-only owner fixture. Claims and effects live in RAM for one Rust test.
mod owner;
use astral_sdk::{AccessToken, ClientConfig, SdkClient};
use astral_sdk::{
    UnifiedWriteRecoveryClaim, UnifiedWriteRecoveryClaimError, UnifiedWriteRecoveryStore,
};
use astral_sdk_axum::{ApplicationBinding, AuthenticatedActor, UnifiedBusinessClient};
use astral_sdk_contracts::{
    ApplicationManifest, ExternalSubject, SignedUnifiedSdkBusinessDenial,
    SignedUnifiedSdkBusinessObservation, SignedUnifiedSdkBusinessReadRequest,
    SignedUnifiedSdkBusinessReadResponse, UnifiedAuthorizationRequest,
    UnifiedSdkBusinessReadResponse, UnifiedSdkBusinessRecoveryLookup,
    UnifiedSdkBusinessRecoveryObservation, UnifiedSdkBusinessRecoveryRequest,
    UnifiedSdkWriteExecution, UNIFIED_SDK_BUSINESS_RECOVERY_PATH, UNIFIED_SDK_READ_EXECUTION_PATH,
    UNIFIED_SDK_WRITE_EXECUTION_PATH,
};
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
pub use owner::{manifest, principal, Owner, APP, CAPACITY, TENANT};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

#[derive(Default)]
pub struct Claims(Mutex<BTreeMap<(String, String), UnifiedWriteRecoveryClaim>>);
impl Claims {
    pub fn load(&self, app: &str, op: &str) -> UnifiedWriteRecoveryClaim {
        self.0.lock().unwrap()[&(app.into(), op.into())].clone()
    }
}
impl UnifiedWriteRecoveryStore for Claims {
    fn claim_once<'a>(
        &'a self,
        c: &'a UnifiedWriteRecoveryClaim,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<UnifiedWriteRecoveryClaim, UnifiedWriteRecoveryClaimError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            let mut claims = self.0.lock().unwrap();
            let key = (c.lookup.app_id.clone(), c.lookup.operation_id.clone());
            if let Some(old) = claims.get(&key) {
                return Err(if old.operation_digest == c.operation_digest {
                    UnifiedWriteRecoveryClaimError::AlreadyExists
                } else {
                    UnifiedWriteRecoveryClaimError::Conflict
                });
            }
            if claims.len() >= 4096 {
                return Err(UnifiedWriteRecoveryClaimError::Unknown);
            }
            claims.insert(key, c.clone());
            Ok(c.clone())
        })
    }
}
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum Fault {
    None,
    Deny,
    Unavailable,
    DropAfterCommit,
    BadSignature,
    WrongTrace,
}
struct Server {
    owner: Arc<Mutex<Owner>>,
    app: VerifyingKey,
    manifest: Arc<ApplicationManifest>,
    signer: SigningKey,
    actor: ExternalSubject,
    tenant: String,
    token: String,
    nonces: BTreeSet<String>,
    commits: BTreeMap<String, (UnifiedWriteRecoveryClaim, i64)>,
    fault: Fault,
    calls: usize,
}
pub struct Harness {
    pub owner: Arc<Mutex<Owner>>,
    pub actor: AuthenticatedActor,
    pub binding: ApplicationBinding,
    pub app_key: SigningKey,
    pub client: SdkClient,
    pub claims: Claims,
    server: Arc<Mutex<Server>>,
    task: tokio::task::JoinHandle<()>,
}
pub(super) fn key() -> SigningKey {
    let mut b = [0; 32];
    getrandom::fill(&mut b).unwrap();
    SigningKey::from_bytes(&b)
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}
impl Harness {
    pub async fn start() -> Self {
        let owner = Owner::default();
        let subject = principal();
        let manifest = manifest();
        let manifest = Arc::new(manifest);
        let app = key();
        let signer = key();
        let public = signer.verifying_key();
        let token = Uuid::new_v4().to_string();
        let owner = Arc::new(Mutex::new(owner));
        let server = Arc::new(Mutex::new(Server {
            owner: owner.clone(),
            app: app.verifying_key(),
            manifest: manifest.clone(),
            signer,
            actor: subject.clone(),
            tenant: TENANT.into(),
            token: format!("Bearer {token}"),
            nonces: BTreeSet::new(),
            commits: BTreeMap::new(),
            fault: Fault::None,
            calls: 0,
        }));
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let client = SdkClient::new(
            ClientConfig::new(
                url.parse().unwrap(),
                Duration::from_secs(4),
                65536,
                "platform",
                public,
            )
            .with_insecure_loopback_http(true),
        )
        .unwrap();
        let router = Router::new()
            .route(UNIFIED_SDK_READ_EXECUTION_PATH, post(handle))
            .route(UNIFIED_SDK_WRITE_EXECUTION_PATH, post(handle))
            .route(UNIFIED_SDK_BUSINESS_RECOVERY_PATH, post(handle))
            .with_state(server.clone());
        let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        Self {
            owner,
            actor: AuthenticatedActor {
                subject,
                session_token_id: "session-1".into(),
                gateway_access_token: AccessToken::new(token).unwrap(),
            },
            binding: ApplicationBinding::new(manifest, "application".into(), app.clone()).unwrap(),
            app_key: app,
            client,
            claims: Claims::default(),
            server,
            task,
        }
    }
    pub fn api(&self) -> UnifiedBusinessClient<'_> {
        UnifiedBusinessClient {
            binding: &self.binding,
            client: &self.client,
        }
    }
    pub fn fault(&self, fault: Fault) {
        self.server.lock().unwrap().fault = fault;
    }
    pub fn calls(&self) -> usize {
        self.server.lock().unwrap().calls
    }
}
impl Drop for Harness {
    fn drop(&mut self) {
        self.task.abort()
    }
}
async fn handle(
    State(server): State<Arc<Mutex<Server>>>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut state = server.lock().unwrap();
    state.calls += 1;
    if headers.get("authorization").and_then(|h| h.to_str().ok()) != Some(state.token.as_str()) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if state.fault != Fault::Unavailable {
        if let Some(response) = state.execute(uri.path(), &body) {
            return response;
        }
    }
    StatusCode::SERVICE_UNAVAILABLE.into_response()
}
impl Server {
    fn admit(&mut self, r: &UnifiedAuthorizationRequest) -> bool {
        r.key_id == "application"
            && r.validate_at(now()).is_ok()
            && self.manifest.permits_unified_request(r)
            && r.session_token_id == "session-1"
            && r.subject == self.actor
            && r.facts.external_tenant_id == self.tenant
            && self.nonces.len() < 4096
            && self.nonces.insert(r.nonce.clone())
            && self.fault != Fault::Deny
    }
    fn execute(&mut self, path: &str, wire: &[u8]) -> Option<Response> {
        let audit = Uuid::new_v4().to_string();
        let denied = |key: &SigningKey| {
            let d = SignedUnifiedSdkBusinessDenial::sign_until(
                "platform",
                key,
                path,
                wire,
                &audit,
                now() + 4000,
            )
            .unwrap();
            (
                StatusCode::FORBIDDEN,
                [
                    ("cache-control", "no-store"),
                    ("x-authorization-audit-id", &audit),
                ],
                Json(d),
            )
                .into_response()
        };
        let (trace, mut data) = match path {
            UNIFIED_SDK_READ_EXECUTION_PATH => {
                let read: SignedUnifiedSdkBusinessReadRequest =
                    serde_json::from_slice(wire).ok()?;
                read.verify(&self.app).ok()?;
                let r = read.authorization.request;
                if !self.admit(&r) {
                    return Some(denied(&self.signer));
                }
                let Ok(bytes) = self.owner.lock().unwrap().read(&r) else {
                    return Some(denied(&self.signer));
                };
                let result = UnifiedSdkBusinessReadResponse::new(
                    &r,
                    &audit,
                    (now() / 1000 + 4) as i64,
                    &bytes,
                )
                .ok()?;
                let signed =
                    SignedUnifiedSdkBusinessReadResponse::sign("platform", &self.signer, result)
                        .ok()?;
                (r.request_id, serde_json::to_value(signed).ok()?)
            }
            UNIFIED_SDK_WRITE_EXECUTION_PATH => {
                let write: UnifiedSdkWriteExecution = serde_json::from_slice(wire).ok()?;
                let (body, meta) = write.decode_inputs().ok()?;
                write
                    .bundle
                    .verify_envelope(&self.app, "application", &self.manifest, now())
                    .ok()?;
                let r = write.bundle.authorization.request;
                if !meta.is_empty()
                    || !self.admit(&r)
                    || self.commits.contains_key(&r.operation_id)
                    || self.commits.len() >= 4096
                {
                    return Some(denied(&self.signer));
                }
                let claim = UnifiedWriteRecoveryClaim {
                    lookup: UnifiedSdkBusinessRecoveryLookup {
                        app_id: r.app_id.clone(),
                        operation_id: r.operation_id.clone(),
                    },
                    operation_digest: write.bundle.write.intent.operation_digest().ok()?,
                    request_digest: r.digest().ok()?,
                };
                let at = (now() / 1000) as i64;
                {
                    let mut owner = self.owner.lock().unwrap();
                    if owner.write(&r, &body).is_err() {
                        return Some(denied(&self.signer));
                    }
                    self.commits.insert(r.operation_id.clone(), (claim, at));
                }
                if self.fault == Fault::DropAfterCommit {
                    return None;
                }
                self.observation(path, wire, &r.operation_id, at)?
            }
            UNIFIED_SDK_BUSINESS_RECOVERY_PATH => {
                let query: UnifiedSdkBusinessRecoveryRequest = serde_json::from_slice(wire).ok()?;
                query.validate().ok()?;
                let (original, at) = self.commits.get(&query.lookup.operation_id)?;
                if original.lookup != query.lookup
                    || original.operation_digest != query.operation_digest
                    || original.request_digest != query.original_request_digest
                {
                    return None;
                }
                self.observation(path, wire, &query.lookup.operation_id, *at)?
            }
            _ => return None,
        };
        if self.fault == Fault::BadSignature {
            data["signature"] = "invalid".into()
        }
        let trace = if self.fault == Fault::WrongTrace {
            "mismatch".into()
        } else {
            trace
        };
        let envelope = serde_json::json!({
            "success": true, "code": 200, "message": "ok",
            "timestamp": now(), "traceId": trace, "data": data,
        });
        Some(
            (
                [
                    ("cache-control", "no-store"),
                    ("x-authorization-audit-id", audit.as_str()),
                ],
                Json(envelope),
            )
                .into_response(),
        )
    }
    fn observation(
        &self,
        path: &str,
        wire: &[u8],
        op: &str,
        at: i64,
    ) -> Option<(String, serde_json::Value)> {
        let result = UnifiedSdkBusinessRecoveryObservation {
            app_id: self.manifest.app_id.clone(),
            operation_id: op.into(),
            recorded_at: at,
            observed_at: (now() / 1000) as i64,
        };
        let signed =
            SignedUnifiedSdkBusinessObservation::sign("platform", &self.signer, path, wire, result)
                .ok()?;
        Some((op.into(), serde_json::to_value(signed).ok()?))
    }
}
