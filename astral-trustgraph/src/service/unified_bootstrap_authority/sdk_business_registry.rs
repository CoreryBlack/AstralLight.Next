//! Immutable, explicitly injected multi-app SDK business route selection.
use super::{
    sdk_business_read_http, sdk_business_recovery_http, sdk_recovery_ticket::MAX_TICKET_BYTES,
    sdk_write_execution_http, CandidateUnifiedSdkBusinessReadApi, CandidateUnifiedSdkRecoveryApi,
    CandidateUnifiedSdkWriteApi, UnifiedBootstrapSelfAuthority, UnifiedSdkLocalBusinessReader,
};
use crate::service::unified_target_owner::{
    UnifiedSdkAdmission, UnifiedSdkLocalBusinessWriter, UnifiedSdkLocalTargetOwner,
    UnifiedSdkMappedAdmission, UnifiedTargetOwnerClient, UnifiedTargetOwnerClientConfig,
};
use astral_db::{
    unified_sdk_business_operation::UnifiedSdkBusinessPostconditionReader,
    unified_sdk_mapping::SdkMappingStore, unified_sdk_replay::UnifiedSdkReplayStore,
};
use astral_sdk_contracts::{
    ApplicationManifest, SignedUnifiedSdkBusinessReadRequest, UnifiedSdkBusinessRecoveryRequest,
    UnifiedSdkWriteExecution, MAX_REQUEST_BODY_BYTES, MAX_UNIFIED_WRITE_TRANSPORT_BYTES,
    UNIFIED_SDK_BUSINESS_RECOVERY_PATH, UNIFIED_SDK_READ_EXECUTION_PATH,
    UNIFIED_SDK_WRITE_EXECUTION_PATH,
};
use astral_types::unified_authorization::{RegistryLookup, RegistrySnapshot};
use axum::{
    body::{to_bytes, Body},
    extract::{Request, State},
    http::{
        header::{CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE},
        Method, StatusCode,
    },
    response::{IntoResponse, Response},
    routing::post,
    Router,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

const MAX_APPLICATIONS: usize = 64;
const MAX_IN_FLIGHT: usize = 16;

fn store_timeout(authority_timeout: Duration) -> Duration {
    authority_timeout.min(Duration::from_secs(30))
}

fn remaining_budget(started: Instant, budget: Duration) -> Option<Duration> {
    budget
        .checked_sub(started.elapsed())
        .filter(|v| !v.is_zero())
}

pub(super) fn registered_business_actions(
    registry: &RegistrySnapshot,
    manifest: &ApplicationManifest,
    reads: bool,
    writes: bool,
    recovery: bool,
) -> bool {
    manifest.validate().is_ok()
        && manifest.routes.iter().all(|route| {
            let read = matches!(route.method.as_str(), "GET" | "HEAD");
            let enabled = if read { reads } else { writes };
            !enabled
                || registry.lookup(&route.resource_type, &route.action) == RegistryLookup::Active
        })
        && (!recovery
            || registry.lookup("sdk_business_operation", "read") == RegistryLookup::Active)
}

pub(super) fn registry_matches_authority(
    authority: &UnifiedBootstrapSelfAuthority,
    registry: &RegistrySnapshot,
) -> bool {
    registry.generation() == authority.registry_generation
        && registry.content_hash() == &authority.registry_hash
}

/// Deployment-selected key; do not construct from an incoming request.
#[derive(Clone)]
pub struct UnifiedSdkDecisionSigningKey {
    pub key_id: String,
    pub key: ed25519_dalek::SigningKey,
}

/// The host must review these implementations and fence every writer. All
/// selected source, mapping, replay, policy and audit tables must share the
/// same approved writer. No field is inferred from an incoming application.
pub struct UnifiedSdkBusinessRegistration {
    pub admission: Arc<UnifiedSdkMappedAdmission>,
    pub target_owner: Option<Arc<dyn UnifiedSdkLocalTargetOwner>>,
    pub read_owner: Option<Arc<dyn UnifiedSdkLocalBusinessReader>>,
    pub write_owner: Option<Arc<dyn UnifiedSdkLocalBusinessWriter>>,
    pub postcondition_reader: Option<Arc<dyn UnifiedSdkBusinessPostconditionReader>>,
    pub decision_signer: Option<UnifiedSdkDecisionSigningKey>,
}

/// Startup material; the authority supplies its writer and trust pins.
pub struct UnifiedSdkBusinessRegistrationConfig {
    pub target: UnifiedTargetOwnerClientConfig,
    pub target_owner: Option<Arc<dyn UnifiedSdkLocalTargetOwner>>,
    pub read_owner: Option<Arc<dyn UnifiedSdkLocalBusinessReader>>,
    pub write_owner: Option<Arc<dyn UnifiedSdkLocalBusinessWriter>>,
    pub postcondition_reader: Option<Arc<dyn UnifiedSdkBusinessPostconditionReader>>,
    pub decision_signer: UnifiedSdkDecisionSigningKey,
}

#[derive(Clone)]
struct ApplicationRoutes {
    read: Option<Arc<CandidateUnifiedSdkBusinessReadApi>>,
    write: Option<Arc<CandidateUnifiedSdkWriteApi>>,
    recovery: Option<Arc<CandidateUnifiedSdkRecoveryApi>>,
}

/// Fixed registrations and global memory/concurrency bounds. This is not a
/// deployment approval, owner attestation or cluster membership proof.
pub struct CandidateUnifiedSdkBusinessRegistry {
    apps: BTreeMap<String, ApplicationRoutes>,
    capacity: Semaphore,
}

impl CandidateUnifiedSdkBusinessRegistry {
    /// Build admissions on the running authority's writer and pins. This does
    /// not establish owner honesty, writer fencing or deployment readiness.
    pub async fn from_configs(
        authority: Arc<UnifiedBootstrapSelfAuthority>,
        configs: Vec<UnifiedSdkBusinessRegistrationConfig>,
        budget: Duration,
    ) -> Result<Self, &'static str> {
        if configs.is_empty()
            || configs.len() > MAX_APPLICATIONS
            || budget.is_zero()
            || budget > Duration::from_secs(120)
        {
            return Err("invalid SDK business registry bounds");
        }
        let started = Instant::now();
        tokio::time::timeout(budget, async move {
            // `open` retains this timeout for future requests. The outer
            // timeout, not the stored per-request value, bounds startup.
            let store_timeout = store_timeout(authority.limits.timeout);
            let mut registrations = Vec::with_capacity(configs.len());
            for config in configs {
                let target = UnifiedTargetOwnerClient::new(config.target)
                    .map_err(|_| "invalid SDK target configuration")?;
                if remaining_budget(started, budget).is_none() {
                    return Err("SDK business registry preflight timed out");
                }
                let replay = UnifiedSdkReplayStore::open(
                    authority.sdk_pool(),
                    authority.sdk_database(),
                    store_timeout,
                )
                .await
                .map_err(|_| "SDK replay schema unavailable")?;
                if remaining_budget(started, budget).is_none() {
                    return Err("SDK business registry preflight timed out");
                }
                let mappings = SdkMappingStore::open(
                    authority.sdk_pool(),
                    authority.sdk_database(),
                    authority.signer.verifying_key().to_bytes(),
                    store_timeout,
                )
                .await
                .map_err(|_| "SDK mapping schema unavailable")?;
                let mappings = if authority.sdk_writer.get().is_some() {
                    mappings.with_replica(authority.sdk_provider())
                } else {
                    mappings
                };
                let inner = UnifiedSdkAdmission::new(
                    target,
                    replay,
                    authority.gateway_secret.clone(),
                    authority.max_gateway_skew_ms,
                )
                .map_err(|_| "invalid SDK admission pins")?;
                let admission = Arc::new(
                    UnifiedSdkMappedAdmission::new(inner, mappings)
                        .map_err(|_| "invalid SDK mapping pins")?,
                );
                registrations.push(UnifiedSdkBusinessRegistration {
                    admission,
                    target_owner: config.target_owner,
                    read_owner: config.read_owner,
                    write_owner: config.write_owner,
                    postcondition_reader: config.postcondition_reader,
                    decision_signer: Some(config.decision_signer),
                });
            }
            let remaining = remaining_budget(started, budget)
                .ok_or("SDK business registry preflight timed out")?;
            Self::new(authority, registrations, remaining).await
        })
        .await
        .map_err(|_| "SDK business registry preflight timed out")?
    }

    /// Construct all enabled capabilities before a caller mounts any route.
    /// The timeout bounds read-only schema preflights; no service is started.
    pub async fn new(
        authority: Arc<UnifiedBootstrapSelfAuthority>,
        registrations: Vec<UnifiedSdkBusinessRegistration>,
        budget: Duration,
    ) -> Result<Self, &'static str> {
        if registrations.is_empty()
            || registrations.len() > MAX_APPLICATIONS
            || budget.is_zero()
            || budget > Duration::from_secs(120)
        {
            return Err("invalid SDK business registry bounds");
        }
        let mut seen = BTreeSet::new();
        for registration in &registrations {
            let app = registration.admission.application_id();
            if app.len() > 64
                || astral_sdk_contracts::identifier(app).is_err()
                || !seen.insert(app.to_owned())
                || registration.decision_signer.is_none()
                || ((registration.read_owner.is_some() || registration.write_owner.is_some())
                    && registration.target_owner.is_none())
                || (registration.write_owner.is_some()
                    && registration.postcondition_reader.is_none())
                || (registration.read_owner.is_none()
                    && registration.write_owner.is_none()
                    && registration.postcondition_reader.is_none())
            {
                return Err("invalid or duplicate SDK business registration");
            }
        }
        if !key_roles_separated(
            registrations
                .iter()
                .map(|entry| entry.admission.application_key_roles()),
        ) || registrations.iter().any(|registration| {
            registration.decision_signer.as_ref().is_some_and(|signer| {
                registrations
                    .iter()
                    .any(|other| !other.admission.has_independent_decision_key(&signer.key))
            })
        }) {
            return Err("SDK business registry key roles overlap");
        }
        tokio::time::timeout(budget, async move {
            let registry = authority
                .startup_registry()
                .await
                .map_err(|_| "SDK business registry authority unavailable")?;
            for registration in &registrations {
                if !registered_business_actions(
                    &registry,
                    registration.admission.manifest(),
                    registration.read_owner.is_some(),
                    registration.write_owner.is_some(),
                    registration.postcondition_reader.is_some(),
                ) {
                    return Err("SDK business resource or action is not active");
                }
            }
            let mut apps = BTreeMap::new();
            for registration in registrations {
                let app = registration.admission.application_id().to_owned();
                let signer = registration
                    .decision_signer
                    .ok_or("missing decision signer")?;
                let read = match registration.read_owner {
                    Some(reader) => Some(Arc::new(
                        CandidateUnifiedSdkBusinessReadApi::new_with_registry(
                            authority.clone(),
                            registration.admission.clone(),
                            registration
                                .target_owner
                                .clone()
                                .ok_or("missing target owner")?,
                            reader,
                            signer.key_id.clone(),
                            signer.key.clone(),
                            &registry,
                        )
                        .await?,
                    )),
                    None => None,
                };
                let write = match registration.write_owner {
                    Some(writer) => Some(Arc::new(
                        CandidateUnifiedSdkWriteApi::new_with_registry(
                            authority.clone(),
                            registration.admission.clone(),
                            registration
                                .target_owner
                                .clone()
                                .ok_or("missing target owner")?,
                            writer,
                            registration
                                .postcondition_reader
                                .clone()
                                .ok_or("missing postcondition reader")?,
                            (signer.key_id.clone(), signer.key.clone()),
                            &registry,
                        )
                        .await?,
                    )),
                    None => None,
                };
                let recovery = match registration.postcondition_reader {
                    Some(reader) => Some(Arc::new(
                        CandidateUnifiedSdkRecoveryApi::new_with_registry(
                            authority.clone(),
                            registration.admission,
                            reader,
                            signer.key_id,
                            signer.key,
                            &registry,
                        )
                        .await?,
                    )),
                    None => None,
                };
                apps.insert(
                    app,
                    ApplicationRoutes {
                        read,
                        write,
                        recovery,
                    },
                );
            }
            Ok(Self {
                apps,
                capacity: Semaphore::new(MAX_IN_FLIGHT),
            })
        })
        .await
        .map_err(|_| "SDK business registry preflight timed out")?
    }

    /// Explicit caller assembly only. Default platform runtime remains closed.
    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route(UNIFIED_SDK_READ_EXECUTION_PATH, post(dispatch))
            .route(UNIFIED_SDK_WRITE_EXECUTION_PATH, post(dispatch))
            .route(UNIFIED_SDK_BUSINESS_RECOVERY_PATH, post(dispatch))
            .with_state(self)
    }
}

fn key_roles_separated(roles: impl IntoIterator<Item = [[u8; 32]; 3]>) -> bool {
    let mut business_keys = BTreeSet::new();
    let mut platform_keys = BTreeSet::new();
    for [app, owner, platform] in roles {
        if !business_keys.insert(app) || !business_keys.insert(owner) {
            return false;
        }
        platform_keys.insert(platform);
    }
    business_keys.is_disjoint(&platform_keys)
}

#[derive(Clone, Copy)]
enum Operation {
    Read,
    Write,
    Recovery,
}

fn select_app(operation: Operation, body: &[u8]) -> Option<String> {
    let app = match operation {
        Operation::Read => {
            serde_json::from_slice::<SignedUnifiedSdkBusinessReadRequest>(body)
                .ok()?
                .authorization
                .request
                .app_id
        }
        Operation::Write => {
            serde_json::from_slice::<UnifiedSdkWriteExecution>(body)
                .ok()?
                .bundle
                .authorization
                .request
                .app_id
        }
        Operation::Recovery => {
            serde_json::from_slice::<UnifiedSdkBusinessRecoveryRequest>(body)
                .ok()?
                .lookup
                .app_id
        }
    };
    (app.len() <= 64 && astral_sdk_contracts::identifier(&app).is_ok()).then_some(app)
}

async fn dispatch(
    State(registry): State<Arc<CandidateUnifiedSdkBusinessRegistry>>,
    request: Request,
) -> Response {
    let Ok(_permit) = registry.capacity.try_acquire() else {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    };
    let (parts, body) = request.into_parts();
    let (operation, limit) = match parts.uri.path_and_query().map(|v| v.as_str()) {
        Some(UNIFIED_SDK_READ_EXECUTION_PATH) => (Operation::Read, MAX_REQUEST_BODY_BYTES),
        Some(UNIFIED_SDK_WRITE_EXECUTION_PATH) => {
            (Operation::Write, MAX_UNIFIED_WRITE_TRANSPORT_BYTES)
        }
        Some(UNIFIED_SDK_BUSINESS_RECOVERY_PATH) => (Operation::Recovery, MAX_TICKET_BYTES),
        _ => return status(StatusCode::BAD_REQUEST),
    };
    let mut types = parts.headers.get_all(CONTENT_TYPE).iter();
    let mut encodings = parts.headers.get_all(CONTENT_ENCODING).iter();
    if parts.method != Method::POST
        || types.next().and_then(|v| v.to_str().ok()) != Some("application/json")
        || types.next().is_some()
        || encodings
            .next()
            .is_some_and(|v| v.as_bytes() != b"identity")
        || encodings.next().is_some()
    {
        return status(StatusCode::BAD_REQUEST);
    }
    let body = match tokio::time::timeout(Duration::from_secs(10), to_bytes(body, limit)).await {
        Ok(Ok(value)) if !value.is_empty() => value,
        _ => return status(StatusCode::BAD_REQUEST),
    };
    let app = match select_app(operation, &body) {
        Some(value) => value,
        None => return status(StatusCode::BAD_REQUEST),
    };
    let routes = match registry.apps.get(&app) {
        Some(value) => value,
        None => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    let request = Request::from_parts(parts, Body::from(body));
    match operation {
        Operation::Read => match &routes.read {
            Some(api) => sdk_business_read_http::handle(State(api.clone()), request).await,
            None => status(StatusCode::SERVICE_UNAVAILABLE),
        },
        Operation::Write => match &routes.write {
            Some(api) => sdk_write_execution_http::handle(State(api.clone()), request).await,
            None => status(StatusCode::SERVICE_UNAVAILABLE),
        },
        Operation::Recovery => match &routes.recovery {
            Some(api) => sdk_business_recovery_http::handle(State(api.clone()), request).await,
            None => status(StatusCode::SERVICE_UNAVAILABLE),
        },
    }
}

fn status(code: StatusCode) -> Response {
    let mut response = code.into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, "no-store".parse().expect("static header"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use astral_sdk_contracts::{
        ExternalSubject, ResourceOperation, SignedUnifiedSdkBusinessReadRequest,
        SignedUnifiedWriteBundle, UnifiedAuthorizationRequest, UnifiedResourceFacts,
        UnifiedSdkBusinessRecoveryLookup, UnifiedWriteIntent, UNIFIED_AUTHORIZATION_SCHEMA_VERSION,
    };
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use sha2::{Digest, Sha256};
    use uuid::Uuid;

    fn request(app: &str, method: &str) -> UnifiedAuthorizationRequest {
        UnifiedAuthorizationRequest {
            schema_version: UNIFIED_AUTHORIZATION_SCHEMA_VERSION,
            app_id: app.into(),
            key_id: "app_key".into(),
            manifest_digest: "a".repeat(64),
            manifest_revision: "revision-1".into(),
            request_id: "req-1".into(),
            nonce: URL_SAFE_NO_PAD.encode(Uuid::new_v4().as_bytes()),
            timestamp_ms: 1_800_000_000_000,
            session_token_id: "session-1".into(),
            subject: ExternalSubject {
                issuer: "issuer.example".into(),
                subject: "subject-1".into(),
            },
            method: method.into(),
            path: "/items/7".into(),
            action: "read".into(),
            operation_id: "op-1".into(),
            facts: UnifiedResourceFacts {
                resource_type: "item".into(),
                target_id: "7".into(),
                external_tenant_id: "tenant-a".into(),
                owner: None,
                revision: 1,
                operation: ResourceOperation::Object,
            },
        }
    }

    #[test]
    fn startup_budget_does_not_shorten_later_store_operations() {
        let started = Instant::now().checked_sub(Duration::from_secs(59)).unwrap();
        let remaining = remaining_budget(started, Duration::from_secs(60)).unwrap();
        assert!(remaining <= Duration::from_secs(1));
        assert_eq!(
            store_timeout(Duration::from_secs(25)),
            Duration::from_secs(25)
        );
        assert_eq!(
            store_timeout(Duration::from_secs(60)),
            Duration::from_secs(30)
        );
        assert!(remaining_budget(started, Duration::from_secs(1)).is_none());
    }

    #[test]
    fn registered_actions_follow_enabled_business_capabilities() {
        use astral_sdk_contracts::{ManifestRoute, ResourceResolver};
        use astral_types::unified_authorization::{RegistrationState, RegistryEntry};
        use std::num::NonZeroU64;
        let manifest = ApplicationManifest {
            app_id: "app".into(),
            revision: "v1".into(),
            routes: [("GET", "read"), ("POST", "update")]
                .into_iter()
                .map(|(method, action)| ManifestRoute {
                    method: method.into(),
                    path: "/items/{id}".into(),
                    resource_type: "item".into(),
                    action: action.into(),
                    operation: ResourceOperation::Object,
                    resolver: ResourceResolver::Object {
                        target_id_path: "/{id}".into(),
                    },
                })
                .collect(),
        };
        let entry = |resource: &str, actions: &[&str], state| RegistryEntry {
            resource: resource.into(),
            actions: actions.iter().map(|value| (*value).into()).collect(),
            state,
        };
        let read_only = RegistrySnapshot::new(
            NonZeroU64::MIN,
            [entry("item", &["read"], RegistrationState::Active)],
        )
        .unwrap();
        assert!(registered_business_actions(
            &read_only, &manifest, true, false, false
        ));
        assert!(!registered_business_actions(
            &read_only, &manifest, true, true, false
        ));
        assert!(!registered_business_actions(
            &read_only, &manifest, true, false, true
        ));
        let complete = RegistrySnapshot::new(
            NonZeroU64::MIN,
            [
                entry("item", &["read", "update"], RegistrationState::Active),
                entry(
                    "sdk_business_operation",
                    &["read"],
                    RegistrationState::Active,
                ),
            ],
        )
        .unwrap();
        assert!(registered_business_actions(
            &complete, &manifest, true, true, true
        ));
        let retired = RegistrySnapshot::new(
            NonZeroU64::MIN,
            [entry(
                "item",
                &["read", "update"],
                RegistrationState::Retired,
            )],
        )
        .unwrap();
        assert!(!registered_business_actions(
            &retired, &manifest, true, false, false
        ));
    }

    #[test]
    fn cross_application_key_roles_do_not_overlap() {
        let app_a = [1; 32];
        let owner_a = [2; 32];
        let platform = [3; 32];
        let app_b = [4; 32];
        let owner_b = [5; 32];
        assert!(key_roles_separated([
            [app_a, owner_a, platform],
            [app_b, owner_b, platform]
        ]));
        assert!(!key_roles_separated([
            [app_a, owner_a, platform],
            [app_a, owner_b, platform]
        ]));
        assert!(!key_roles_separated([
            [app_a, owner_a, platform],
            [app_b, app_a, platform]
        ]));
        assert!(!key_roles_separated([
            [app_a, owner_a, platform],
            [app_b, owner_b, owner_a]
        ]));
        assert!(!key_roles_separated([
            [app_a, owner_a, platform],
            [app_b, platform, [6; 32]]
        ]));
    }

    #[test]
    fn selection_is_bounded_and_never_implies_authentication() {
        let seed: [u8; 32] = Sha256::digest(Uuid::new_v4().as_bytes()).into();
        let key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let read =
            SignedUnifiedSdkBusinessReadRequest::sign(&key, request("app_a", "GET")).unwrap();
        assert_eq!(
            select_app(Operation::Read, &serde_json::to_vec(&read).unwrap()).as_deref(),
            Some("app_a")
        );
        let mut altered = read;
        altered.authorization.request.app_id = "app_b".into();
        assert_eq!(
            select_app(Operation::Read, &serde_json::to_vec(&altered).unwrap()).as_deref(),
            Some("app_b")
        );
        assert!(altered.verify(&key.verifying_key()).is_err());
        let bundle = SignedUnifiedWriteBundle::sign(
            &key,
            UnifiedWriteIntent::from_actual(request("app_b", "POST"), b"body", b"").unwrap(),
        )
        .unwrap();
        let write = UnifiedSdkWriteExecution::new(bundle, b"body", b"").unwrap();
        assert_eq!(
            select_app(Operation::Write, &serde_json::to_vec(&write).unwrap()).as_deref(),
            Some("app_b")
        );
        let lookup = UnifiedSdkBusinessRecoveryLookup {
            app_id: "app_a".into(),
            operation_id: "op-1".into(),
        };
        let query = UnifiedSdkBusinessRecoveryRequest::new(
            lookup,
            &"1".repeat(64),
            &"2".repeat(64),
            *Uuid::new_v4().as_bytes(),
        )
        .unwrap();
        assert_eq!(
            select_app(Operation::Recovery, &serde_json::to_vec(&query).unwrap()).as_deref(),
            Some("app_a")
        );
        assert!(select_app(
            Operation::Recovery,
            br#"{"lookup":{"appId":"app_a","appId":"app_b","operationId":"op-1"},"nonce":"11111111111111111111111111111111"}"#
        )
        .is_none());
    }
}
