//! Exact Gateway-authenticated transport for unified session issuance.

use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use astral_common::unified_login_transport::{
    verify_credential_revocation_transport, UnifiedCredentialRevocationRequest,
    UNIFIED_CREDENTIAL_REVOCATION_MAX_BODY, UNIFIED_CREDENTIAL_REVOCATION_PATH,
};
use astral_common::{
    config::AppConfig,
    unified_login_transport::{
        unified_login_enabled_from_env, verify_card_options_transport,
        verify_credential_reconcile_transport, verify_issue_reconcile_transport,
        verify_login_transport, verify_logout_transport, verify_refresh_transport,
        verify_session_reconcile_transport, verify_switch_transport, UnifiedCardOptionsRequest,
        UnifiedCredentialReconcileRequest, UnifiedLoginRequest, UnifiedLogoutRequest,
        UnifiedRefreshRequest, UnifiedSessionReconcileKind, UnifiedSessionReconcileRequest,
        UnifiedSwitchRequest, UNIFIED_CARD_OPTIONS_MAX_BODY, UNIFIED_CARD_OPTIONS_PATH,
        UNIFIED_CREDENTIAL_RECONCILE_MAX_BODY, UNIFIED_CREDENTIAL_RECONCILE_PATH,
        UNIFIED_ISSUE_RECONCILE_MAX_BODY, UNIFIED_ISSUE_RECONCILE_PATH, UNIFIED_LOGIN_MAX_BODY,
        UNIFIED_LOGIN_PATH, UNIFIED_LOGOUT_MAX_BODY, UNIFIED_LOGOUT_PATH, UNIFIED_REFRESH_MAX_BODY,
        UNIFIED_REFRESH_PATH, UNIFIED_SESSION_RECONCILE_MAX_BODY, UNIFIED_SESSION_RECONCILE_PATH,
        UNIFIED_SWITCH_MAX_BODY, UNIFIED_SWITCH_PATH,
    },
};
use astral_db::UnifiedDatabaseAuthority;
use astral_mq::unified_session_fence::SessionFenceContext;
use axum::{
    body::to_bytes,
    extract::{Request, State},
    http::{
        header::{CACHE_CONTROL, CONTENT_TYPE},
        StatusCode,
    },
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use sqlx::mysql::MySqlPoolOptions;

use crate::auth::unified::{
    IssuedUnifiedSession, SessionBarrierAuthorityPins, UnifiedLoginError, UnifiedLoginService,
};

pub struct UnifiedLoginHttp {
    service: Arc<UnifiedLoginService>,
    gateway_secret: Vec<u8>,
    region_id: String,
    session_barrier: Option<SessionBarrierAuthorityPins>,
}

impl UnifiedLoginHttp {
    #[cfg(any(test, feature = "test-support"))]
    pub fn new(
        service: Arc<UnifiedLoginService>,
        gateway_secret: Vec<u8>,
        region_id: String,
        session_barrier: Option<SessionBarrierAuthorityPins>,
    ) -> anyhow::Result<Self> {
        Self::new_inner(service, gateway_secret, region_id, session_barrier)
    }

    fn new_inner(
        service: Arc<UnifiedLoginService>,
        gateway_secret: Vec<u8>,
        region_id: String,
        session_barrier: Option<SessionBarrierAuthorityPins>,
    ) -> anyhow::Result<Self> {
        if !(32..=1024).contains(&gateway_secret.len()) {
            return Err(anyhow::anyhow!("invalid unified Gateway key"));
        }
        SessionFenceContext::new(region_id.clone(), "configuration-check".into())
            .map_err(|_| anyhow::anyhow!("invalid unified Identity region"))?;
        Ok(Self {
            service,
            gateway_secret,
            region_id,
            session_barrier,
        })
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route(UNIFIED_LOGIN_PATH, post(login))
            .route(UNIFIED_ISSUE_RECONCILE_PATH, post(reconcile_issue))
            .route(UNIFIED_CARD_OPTIONS_PATH, post(card_options))
            .route(UNIFIED_LOGOUT_PATH, post(logout))
            .route(UNIFIED_REFRESH_PATH, post(refresh))
            .route(UNIFIED_SWITCH_PATH, post(switch))
            .route(UNIFIED_SESSION_RECONCILE_PATH, post(reconcile_session))
            .route(
                UNIFIED_CREDENTIAL_RECONCILE_PATH,
                post(reconcile_credential),
            )
            .with_state(self)
    }

    fn credential_revocation_router(self: Arc<Self>) -> Router {
        Router::new()
            .route(UNIFIED_CREDENTIAL_REVOCATION_PATH, post(revoke_credential))
            .with_state(self)
    }

    fn runtime_router(self: Arc<Self>, credential_revocation: bool) -> Router {
        let mut router = self.clone().router();
        if credential_revocation {
            router = router.merge(self.credential_revocation_router());
        }
        // A lost host scope is an admission failure, never a request for
        // the standalone transaction fixtures.
        router.route_layer(axum::middleware::from_fn(require_issuer))
    }

    /// Isolated fixture assembly; the ordinary router remains closed.
    #[cfg(feature = "test-support")]
    pub fn credential_revocation_router_for_test(self: Arc<Self>) -> Router {
        self.credential_revocation_router()
    }
}

async fn require_issuer(request: Request, next: axum::middleware::Next) -> Response {
    if astral_generation::request_control().is_none() {
        return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    }
    next.run(request).await
}

async fn reconcile_issue(State(state): State<Arc<UnifiedLoginHttp>>, request: Request) -> Response {
    let body = match receive(&state, request, SessionOperation::IssueReconcile).await {
        Ok(body) => body,
        Err((status, code)) => return error(status, code),
    };
    let input: UnifiedLoginRequest = match serde_json::from_slice(&body) {
        Ok(input) => input,
        Err(_) => return error(StatusCode::BAD_REQUEST, "invalid_request"),
    };
    match state
        .service
        .reconcile_issue(
            input.operation_id,
            &input.login_name,
            input.password,
            input.user_card_id,
        )
        .await
    {
        Ok(session) => session_response(session),
        Err(value) => login_error(value),
    }
}

async fn reconcile_session(
    State(state): State<Arc<UnifiedLoginHttp>>,
    request: Request,
) -> Response {
    let body = match receive(&state, request, SessionOperation::SessionReconcile).await {
        Ok(body) => body,
        Err((status, code)) => return error(status, code),
    };
    let input: UnifiedSessionReconcileRequest = match serde_json::from_slice(&body) {
        Ok(input) => input,
        Err(_) => return error(StatusCode::BAD_REQUEST, "invalid_request"),
    };
    let context =
        match SessionFenceContext::new(state.region_id.clone(), input.operation_id.to_string()) {
            Ok(context) => context,
            Err(_) => return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        };
    match (
        input.kind,
        input.target_user_card_id,
        input.target_tenant_id,
    ) {
        (UnifiedSessionReconcileKind::Logout, None, None) => match state
            .service
            .reconcile_logout(input.operation_id, &input.refresh_token, &context)
            .await
        {
            Ok(()) => {
                let mut response = Json(serde_json::json!({"status":"RECONCILED"})).into_response();
                no_store(&mut response);
                response
            }
            Err(value) => login_error(value),
        },
        (UnifiedSessionReconcileKind::Refresh, None, None) => match state
            .service
            .reconcile_refresh(input.operation_id, &input.refresh_token, &context)
            .await
        {
            Ok(session) => session_response(session),
            Err(value) => login_error(value),
        },
        (UnifiedSessionReconcileKind::Switch, Some(card), Some(tenant)) => match state
            .service
            .reconcile_switch(
                input.operation_id,
                &input.refresh_token,
                card,
                tenant,
                &context,
            )
            .await
        {
            Ok(session) => session_response(session),
            Err(value) => login_error(value),
        },
        _ => error(StatusCode::BAD_REQUEST, "invalid_request"),
    }
}

async fn card_options(State(state): State<Arc<UnifiedLoginHttp>>, request: Request) -> Response {
    let body = match receive(&state, request, SessionOperation::CardOptions).await {
        Ok(body) => body,
        Err((status, code)) => return error(status, code),
    };
    let request: UnifiedCardOptionsRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(_) => return error(StatusCode::BAD_REQUEST, "invalid_request"),
    };
    match state
        .service
        .card_options(
            request.operation_id,
            &request.login_name,
            request.password,
            request.after_user_card_id,
        )
        .await
    {
        Ok(options) => {
            let mut response = Json(options).into_response();
            no_store(&mut response);
            response
        }
        Err(error) => login_error(error),
    }
}

async fn login(State(state): State<Arc<UnifiedLoginHttp>>, request: Request) -> Response {
    let body = match receive(&state, request, SessionOperation::Login).await {
        Ok(body) => body,
        Err((status, code)) => return error(status, code),
    };
    let login: UnifiedLoginRequest = match serde_json::from_slice(&body) {
        Ok(login) => login,
        Err(_) => return error(StatusCode::BAD_REQUEST, "invalid_request"),
    };
    match state
        .service
        .issue_with_factor(
            login.operation_id,
            &login.login_name,
            login.password,
            login.user_card_id,
            login.factor_code,
        )
        .await
    {
        Ok(session) => session_response(session),
        Err(error) => login_error(error),
    }
}

async fn logout(State(state): State<Arc<UnifiedLoginHttp>>, request: Request) -> Response {
    let body = match receive(&state, request, SessionOperation::Logout).await {
        Ok(body) => body,
        Err((status, code)) => return error(status, code),
    };
    let request: UnifiedLogoutRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(_) => return error(StatusCode::BAD_REQUEST, "invalid_request"),
    };
    if state
        .session_barrier
        .as_ref()
        .and_then(SessionBarrierAuthorityPins::serving_authority)
        .is_none()
    {
        return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    }
    let result = state
        .service
        .apply_session_change(
            request.operation_id,
            &request.refresh_token,
            astral_generation::Change::Session,
            None,
        )
        .await
        .and_then(|session| session.map_or(Ok(()), |_| Err(UnifiedLoginError::Unknown)));
    match result {
        Ok(()) => {
            let mut response = Json(serde_json::json!({"revoked": true})).into_response();
            no_store(&mut response);
            response
        }
        Err(error) => login_error(error),
    }
}

async fn reconcile_credential(
    State(state): State<Arc<UnifiedLoginHttp>>,
    request: Request,
) -> Response {
    let body = match receive(&state, request, SessionOperation::CredentialReconcile).await {
        Ok(body) => body,
        Err((status, code)) => return error(status, code),
    };
    let request: UnifiedCredentialReconcileRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(_) => return error(StatusCode::BAD_REQUEST, "invalid_request"),
    };
    match state
        .service
        .reconcile_credential_revocation(request.operation_id, &request.refresh_token)
        .await
    {
        Ok(()) => {
            let mut response = Json(serde_json::json!({"status": "RECONCILED"})).into_response();
            no_store(&mut response);
            response
        }
        Err(error) => login_error(error),
    }
}

async fn revoke_credential(
    State(state): State<Arc<UnifiedLoginHttp>>,
    request: Request,
) -> Response {
    let body = match receive(&state, request, SessionOperation::CredentialRevocation).await {
        Ok(body) => body,
        Err((status, code)) => return error(status, code),
    };
    let request: UnifiedCredentialRevocationRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(_) => return error(StatusCode::BAD_REQUEST, "invalid_request"),
    };
    if state
        .session_barrier
        .as_ref()
        .and_then(SessionBarrierAuthorityPins::serving_authority)
        .is_none()
    {
        return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    }
    let result = state
        .service
        .apply_session_change(
            request.operation_id,
            &request.refresh_token,
            astral_generation::Change::Credential,
            None,
        )
        .await
        .and_then(|session| session.map_or(Ok(()), |_| Err(UnifiedLoginError::Unknown)));
    match result {
        Ok(()) => {
            let mut response = Json(serde_json::json!({"revoked": true})).into_response();
            no_store(&mut response);
            response
        }
        Err(value) => login_error(value),
    }
}

async fn refresh(State(state): State<Arc<UnifiedLoginHttp>>, request: Request) -> Response {
    let body = match receive(&state, request, SessionOperation::Refresh).await {
        Ok(body) => body,
        Err((status, code)) => return error(status, code),
    };
    let request: UnifiedRefreshRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(_) => return error(StatusCode::BAD_REQUEST, "invalid_request"),
    };
    let context =
        match SessionFenceContext::new(state.region_id.clone(), request.operation_id.to_string()) {
            Ok(context) => context,
            Err(_) => return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        };
    match state
        .service
        .refresh_session(request.operation_id, &request.refresh_token, &context)
        .await
    {
        Ok(session) => session_response(session),
        Err(error) => login_error(error),
    }
}

async fn switch(State(state): State<Arc<UnifiedLoginHttp>>, request: Request) -> Response {
    let body = match receive(&state, request, SessionOperation::Switch).await {
        Ok(body) => body,
        Err((status, code)) => return error(status, code),
    };
    let request: UnifiedSwitchRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(_) => return error(StatusCode::BAD_REQUEST, "invalid_request"),
    };
    if state
        .session_barrier
        .as_ref()
        .and_then(SessionBarrierAuthorityPins::serving_authority)
        .is_none()
    {
        return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    }
    let fenced = state
        .service
        .apply_session_change(
            request.operation_id,
            &request.refresh_token,
            astral_generation::Change::Rotation,
            Some((request.target_user_card_id, request.target_tenant_id)),
        )
        .await
        .and_then(|session| session.ok_or(UnifiedLoginError::Unknown));
    match fenced {
        Ok(session) => session_response(session),
        Err(error) => login_error(error),
    }
}

fn session_response(session: IssuedUnifiedSession) -> Response {
    let mut response = Json(serde_json::json!({
        "accessToken": session.access_token(),
        "refreshToken": session.refresh_token(),
        "accessExpiresAt": session.access_expires_at(),
        "refreshExpiresAt": session.refresh_expires_at(),
        "userId": session.identity.user_id,
        "identityCardId": session.identity.identity_card_id,
        "userCardId": session.identity.user_card_id,
        "tenantId": session.identity.tenant_id,
    }))
    .into_response();
    response.extensions_mut().insert(session.local_notice());
    no_store(&mut response);
    response
}

#[derive(Clone, Copy)]
enum SessionOperation {
    Login,
    IssueReconcile,
    CardOptions,
    Logout,
    Refresh,
    Switch,
    SessionReconcile,
    CredentialReconcile,
    CredentialRevocation,
}

async fn receive(
    state: &UnifiedLoginHttp,
    request: Request,
    operation: SessionOperation,
) -> Result<axum::body::Bytes, (StatusCode, &'static str)> {
    let (parts, body) = request.into_parts();
    let mut content_types = parts.headers.get_all(CONTENT_TYPE).iter();
    if content_types.next().and_then(|v| v.to_str().ok()) != Some("application/json")
        || content_types.next().is_some()
    {
        return Err((StatusCode::BAD_REQUEST, "invalid_request"));
    }
    let max_body = match operation {
        SessionOperation::Login => UNIFIED_LOGIN_MAX_BODY,
        SessionOperation::IssueReconcile => UNIFIED_ISSUE_RECONCILE_MAX_BODY,
        SessionOperation::CardOptions => UNIFIED_CARD_OPTIONS_MAX_BODY,
        SessionOperation::Logout => UNIFIED_LOGOUT_MAX_BODY,
        SessionOperation::Refresh => UNIFIED_REFRESH_MAX_BODY,
        SessionOperation::Switch => UNIFIED_SWITCH_MAX_BODY,
        SessionOperation::SessionReconcile => UNIFIED_SESSION_RECONCILE_MAX_BODY,
        SessionOperation::CredentialReconcile => UNIFIED_CREDENTIAL_RECONCILE_MAX_BODY,
        SessionOperation::CredentialRevocation => UNIFIED_CREDENTIAL_REVOCATION_MAX_BODY,
    };
    let body = match tokio::time::timeout(Duration::from_secs(10), to_bytes(body, max_body)).await {
        Ok(Ok(body)) if !body.is_empty() => body,
        _ => return Err((StatusCode::BAD_REQUEST, "invalid_request")),
    };
    let now = match SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|v| v.as_millis().try_into().ok())
    {
        Some(now) => now,
        None => return Err((StatusCode::SERVICE_UNAVAILABLE, "unavailable")),
    };
    let verify = match operation {
        SessionOperation::Login => verify_login_transport,
        SessionOperation::IssueReconcile => verify_issue_reconcile_transport,
        SessionOperation::CardOptions => verify_card_options_transport,
        SessionOperation::Logout => verify_logout_transport,
        SessionOperation::Refresh => verify_refresh_transport,
        SessionOperation::Switch => verify_switch_transport,
        SessionOperation::SessionReconcile => verify_session_reconcile_transport,
        SessionOperation::CredentialReconcile => verify_credential_reconcile_transport,
        SessionOperation::CredentialRevocation => verify_credential_revocation_transport,
    };
    if verify(
        &state.gateway_secret,
        &parts.method,
        parts.uri.path_and_query().map(|v| v.as_str()).unwrap_or(""),
        &parts.headers,
        &body,
        now,
    )
    .is_err()
    {
        return Err((StatusCode::UNAUTHORIZED, "invalid_transport"));
    }
    Ok(body)
}

fn login_error(value: UnifiedLoginError) -> Response {
    match value {
        UnifiedLoginError::InvalidInput => error(StatusCode::BAD_REQUEST, "invalid_request"),
        UnifiedLoginError::InvalidCredentials | UnifiedLoginError::MfaRequired => {
            error(StatusCode::UNAUTHORIZED, "invalid_credentials")
        }
        UnifiedLoginError::Conflict => error(StatusCode::CONFLICT, "operation_conflict"),
        UnifiedLoginError::Unknown => error(StatusCode::SERVICE_UNAVAILABLE, "outcome_unknown"),
    }
}

fn error(status: StatusCode, code: &'static str) -> Response {
    tracing::debug!(target:"astral::generation_phase", %status, code,"issuer request rejected");
    let mut response = (status, Json(serde_json::json!({"error": code}))).into_response();
    no_store(&mut response);
    response
}

fn no_store(response: &mut Response) {
    response
        .headers_mut()
        .insert(CACHE_CONTROL, "no-store".parse().expect("static header"));
}

/// Configured writer identity is deployment-owned and independently verified.
/// The router and relay share the same startup-pinned database authority.
pub(crate) struct UnifiedLoginRuntime {
    pub(crate) service: Arc<UnifiedLoginService>,
    pub(crate) router: Router,
    pub(crate) pool: sqlx::MySqlPool,
    pub(crate) authority: UnifiedDatabaseAuthority,
    pub(crate) session_barrier: SessionBarrierAuthorityPins,
}

pub(crate) async fn from_env(
    config: &AppConfig,
    credential_revocation: bool,
) -> anyhow::Result<Option<UnifiedLoginRuntime>> {
    if !unified_login_enabled_from_env()? {
        return Ok(None);
    }
    let secret = std::env::var("ASTRAL_UNIFIED_GATEWAY_HMAC_SECRET")
        .map_err(|_| anyhow::anyhow!("unified Gateway key unavailable"))?;
    astral_common::config::validate_gateway_hmac_secret(&secret)?;
    if secret == config.gateway.hmac_secret
        || (!config.jwt.access.secret.is_empty() && secret == config.jwt.access.secret)
        || (!config.jwt.refresh.secret.is_empty() && secret == config.jwt.refresh.secret)
    {
        return Err(anyhow::anyhow!("unified Gateway key must be independent"));
    }
    let server = std::env::var("ASTRAL_UNIFIED_DATABASE_SERVER_ID")
        .map_err(|_| anyhow::anyhow!("unified database server identity unavailable"))?
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid unified database server identity"))?;
    let database = std::env::var("ASTRAL_UNIFIED_DATABASE_NAME")
        .map_err(|_| anyhow::anyhow!("unified database name unavailable"))?;
    let authority = UnifiedDatabaseAuthority::new(server, database)?;
    let database_url = std::env::var("ASTRAL_UNIFIED_DATABASE_URL")
        .map_err(|_| anyhow::anyhow!("unified database configuration unavailable"))?;
    let pool = MySqlPoolOptions::new()
        .max_connections(16)
        .acquire_timeout(Duration::from_secs(5))
        .connect_lazy(&database_url)
        .map_err(|_| anyhow::anyhow!("unified database unavailable"))?;
    if std::env::var("ASTRAL_GENERATION_GENESIS").as_deref() != Ok("false") {
        let mut tx = pool
            .begin()
            .await
            .map_err(|_| anyhow::anyhow!("unified database unavailable"))?;
        authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| anyhow::anyhow!("unified database authority mismatch"))?;
        tx.rollback()
            .await
            .map_err(|_| anyhow::anyhow!("unified database unavailable"))?;
        // Both inspections own a read-only transaction and verify the pinned
        // database. Neither result on its own permits login startup.
        tokio::try_join!(
            async {
                astral_db::unified_credential_fence_schema::verify_credential_fence_schema(
                    &pool,
                    &authority,
                    Duration::from_secs(25),
                )
                .await
                .map_err(|_| anyhow::anyhow!("unified credential fence schema unavailable"))
            },
            async {
                astral_db::unified_identity_security_schema::verify_identity_security_schema(
                    &pool,
                    &authority,
                    Duration::from_secs(25),
                )
                .await
                .map_err(|_| anyhow::anyhow!("unified Identity security schema unavailable"))
            },
        )?;
    }
    let session_barrier = crate::auth::unified::session_barrier_authority::from_env(&authority)
        .map_err(|error| anyhow::anyhow!("session barrier authority unavailable: {error}"))?;
    let service = Arc::new(UnifiedLoginService::new(
        pool.clone(),
        authority.clone(),
        &config.jwt.access,
        &config.jwt.refresh,
        Duration::from_secs(25),
    )?);
    let owner = Arc::new(UnifiedLoginHttp::new_inner(
        service.clone(),
        secret.into_bytes(),
        config.region_id.clone(),
        Some(session_barrier.clone()),
    )?);
    let router = owner.runtime_router(credential_revocation);
    Ok(Some(UnifiedLoginRuntime {
        service,
        router,
        pool,
        authority,
        session_barrier,
    }))
}
