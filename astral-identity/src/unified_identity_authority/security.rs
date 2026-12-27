//! Personal security operations derive both the subject and the owner from the
//! signed session. An administrator cannot supply an alternative subject.
use super::{
    PublicationScope, PublicationScopeKind, RequestOwner, UnifiedIdentityAuthority,
    UnifiedIdentityTransactionRepository,
};
use astral_common::unified_gateway::{
    guarded_response::{hold_buffered_response, hold_denial_response, hold_mutation_response},
    prepare_unified_authorization_request, verify_unified_gateway_headers_local,
    BoundUnifiedRequest, ObservedGatewayRequest, UnifiedTargetCandidate,
};
use astral_db::unified_candidate::LockedAuthenticatedActorPolicyScope;
use astral_db::unified_session_candidate::lock_access_session_candidate;
use astral_types::unified_authorization::AuthorizationId;
use axum::{
    body::to_bytes,
    extract::{Request, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Router,
};
use policy_engine::{
    unified_rules::TenantRelation, UnifiedLockedRead, UnifiedLockedReadProbe,
    UnifiedMutationCandidate, UnifiedMutationProbe, UnifiedMutationProbeDecision,
    UnifiedMutationRecheck, UnifiedMutationRecheckDecision,
};
use sha2::{Digest, Sha256};
use sqlx::Row;

use std::{num::NonZeroU64, sync::Arc, time::Instant};
use uuid::Uuid;
const UNKNOWN: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
const MAX_BODY: usize = 16384;
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Verification {
    code: String,
}

impl UnifiedIdentityAuthority {
    pub fn with_security_writer(
        mut self,
        login: Arc<UnifiedLoginService>,
        pins: SessionBarrierAuthorityPins,
        region: String,
    ) -> Self {
        self.security_writer = Some(SecurityWriter {
            login,
            pins,
            region,
        });
        self
    }
    pub fn security_router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/auth/mfa/status", axum::routing::get(handle))
            .route("/api/v1/auth/mfa/verify", axum::routing::post(handle))
            .route("/api/v1/auth/mfa/enable", axum::routing::post(handle))
            .route("/api/v1/auth/mfa/disable", axum::routing::post(handle))
            .route(
                "/api/v1/auth/mfa/recovery-codes",
                axum::routing::post(handle),
            )
            .with_state(self)
    }
    fn security_repository<'a, 'db>(
        &'a self,
        scope: &'a mut LockedAuthenticatedActorPolicyScope<'_, 'db>,
        bound: &'a BoundUnifiedRequest,
    ) -> Result<UnifiedIdentityTransactionRepository<'a, 'db>, StatusCode> {
        let actor = scope.actor();
        if actor != bound.identity()
            || scope.token() != bound.token()
            || scope.rule_sets().len() + 1 > self.limits.max_scopes
        {
            return Err(UNKNOWN);
        }
        let gateway_deadline = bound.gateway().local_transport_deadline().ok_or(UNKNOWN)?;
        let card_scope = PublicationScope {
            tenant_id: actor.tenant_id,
            aggregate_id: actor.user_card_id,
            kind: PublicationScopeKind::CardBindings,
        };
        let rule_set_scopes = scope
            .rule_sets()
            .iter()
            .map(|id| PublicationScope {
                tenant_id: actor.tenant_id,
                aggregate_id: *id,
                kind: PublicationScopeKind::SharedRuleSet,
            })
            .collect();
        Ok(UnifiedIdentityTransactionRepository {
            authority: self,
            transaction: RequestOwner::new(scope.transaction()),
            bound,
            gateway_deadline,
            card_scope,
            rule_set_scopes,
        })
    }
}

async fn handle(State(host): State<Arc<UnifiedIdentityAuthority>>, req: Request) -> Response {
    let budget = host.limits.timeout;
    let mut response = match tokio::time::timeout(budget, host.process(req)).await {
        Ok(Ok(r)) => r,
        Ok(Err(code)) => code.into_response(),
        Err(_) => UNKNOWN.into_response(),
    };
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

enum Guard {
    Read(Box<UnifiedLockedRead>),
    Write(Box<UnifiedMutationCandidate>),
}

impl Guard {
    fn current(&self) -> bool {
        match self {
            Self::Read(r) => r.validity().remaining().is_some(),
            Self::Write(w) => w.remaining().is_some(),
        }
    }
}

impl UnifiedIdentityAuthority {
    async fn process(self: &Arc<Self>, req: Request) -> Result<Response, StatusCode> {
        let authority = self;
        let (parts, body) = req.into_parts();
        let action = match (parts.method.as_str(), parts.uri.path()) {
            ("GET", "/api/v1/auth/mfa/status") => "read",
            ("POST", "/api/v1/auth/mfa/verify") => "verify",
            ("POST", "/api/v1/auth/mfa/enable") => "enable",
            ("POST", "/api/v1/auth/mfa/disable") => "disable",
            ("POST", "/api/v1/auth/mfa/recovery-codes") => "regenerate",
            _ => return Err(StatusCode::BAD_REQUEST),
        };
        if parts.uri.query().is_some() {
            return Err(StatusCode::BAD_REQUEST);
        }
        let write = action != "read";
        let operation_id = parts
            .headers
            .get("x-gateway-context-operation-id")
            .and_then(|v| v.to_str().ok()?.parse::<AuthorizationId>().ok());
        if write != operation_id.is_some() || (write && parts.uri.query().is_some()) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let body = to_bytes(body, MAX_BODY)
            .await
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        if !write && !body.is_empty() {
            return Err(StatusCode::BAD_REQUEST);
        }
        let path = parts
            .uri
            .path_and_query()
            .ok_or(StatusCode::BAD_REQUEST)?
            .as_str();
        let actual = ObservedGatewayRequest {
            audience: "identity",
            method: parts.method.as_str(),
            path_and_query: path,
            body: &body,
            operation_id,
        };
        let gateway = verify_unified_gateway_headers_local(
            &authority.gateway_secret,
            &parts.headers,
            &actual,
            authority.max_gateway_skew_ms,
            MAX_BODY,
        )
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
        let deadline = gateway.local_transport_deadline().ok_or(UNKNOWN)?;
        let context = gateway.context();
        let actor = context.identity;

        let bound = prepare_unified_authorization_request(
            &gateway,
            "personal_security",
            action,
            UnifiedTargetCandidate::Object {
                object_key: actor.user_id.as_bytes().to_vec(),
                owner: actor.user_id,
                tenant: actor.tenant_id,
                relation: TenantRelation::Unknown,
                revision: NonZeroU64::MIN,
                valid_until: None,
            },
        )
        .map_err(|_| UNKNOWN)?;
        let audit_id = AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes());
        let operation = operation_id.unwrap_or(audit_id);
        let budget = authority.limits.timeout;
        let request = bound
            .policy_request(audit_id, budget)
            .map_err(|_| UNKNOWN)?;
        let writer = self
            .security_writer
            .as_ref()
            .filter(|writer| writer.pins.serving_authority().is_some());
        let change = if matches!(action, "enable" | "disable" | "regenerate") {
            let input: ChangeInput =
                serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
            writer
                .ok_or(UNKNOWN)?
                .login
                .reauthenticate(
                    &input.login_name,
                    input.password.clone(),
                    context.session_id,
                    actor.user_id,
                )
                .await
                .map_err(|_| StatusCode::FORBIDDEN)?;
            Some(input)
        } else {
            None
        };
        let engine = authority.policy_engine().map_err(|_| UNKNOWN)?;
        let mut tx = authority.pool.begin().await.map_err(|_| UNKNOWN)?;
        let guard = {
            let mut session = lock_access_session_candidate(
                &mut tx,
                &authority.database,
                &gateway,
                context.issued_at_ms / 1000,
                budget,
            )
            .await
            .map_err(|_| UNKNOWN)?;
            let mut scope = session
                .lock_actor_policy_scope(&authority.database, budget)
                .await
                .map_err(|_| UNKNOWN)?;
            let repo = authority
                .security_repository(&mut scope, &bound)
                .map_err(|_| UNKNOWN)?;
            if write {
                let probe = UnifiedMutationProbe::new(&request).map_err(|_| UNKNOWN)?;
                match engine.evaluate(&probe, &repo).await {
                    UnifiedMutationProbeDecision::Candidate(w) => Guard::Write(w),
                    UnifiedMutationProbeDecision::Rejected(d) => {
                        return hold_denial_response(d, deadline).map_err(|_| UNKNOWN)
                    }
                }
            } else {
                let probe = UnifiedLockedReadProbe::new(&request).map_err(|_| UNKNOWN)?;
                match engine.evaluate(&probe, &repo).await {
                    Ok(r) => Guard::Read(Box::new(r)),
                    Err(d) => return hold_denial_response(*d, deadline).map_err(|_| UNKNOWN),
                }
            }
        };
        if !guard.current() || Instant::now() >= deadline {
            return Err(UNKNOWN);
        }

        let user = actor.user_id.as_bytes().as_slice();
        let mut submission = None;
        let mut private_output = None;
        let result = if let Some(input) = change {
            let prepared = self
                .prepare_change(&mut tx, action, operation, &bound, input)
                .await?;
            private_output = prepared.private_output;
            submission = prepared.submission;
            prepared.audit
        } else if write {
            let input: Verification =
                serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
            let verified =
                crate::auth::unified::verify_self_factor(&mut tx, actor.user_id, &input.code)
                    .await
                    .map_err(|_| UNKNOWN)?;
            serde_json::json!({"verified":verified})
        } else {
            let row=sqlx::query("SELECT encrypted_secret IS NOT NULL AS totp,JSON_LENGTH(recovery_hashes) AS remaining FROM unified_auth_user_mfa WHERE user_id=? FOR UPDATE")
                .bind(user).fetch_optional(&mut *tx).await.map_err(|_|UNKNOWN)?;
            match row {
                Some(row) => {
                    serde_json::json!({"enabled":true,"totp":row.try_get::<i64,_>("totp").map_err(|_|UNKNOWN)?!=0,"recoveryCodesRemaining":row.try_get::<i64,_>("remaining").map_err(|_|UNKNOWN)?})
                }
                None => serde_json::json!({"enabled":false}),
            }
        };
        let bytes = serde_json::to_vec(&result).map_err(|_| UNKNOWN)?;
        let output = Sha256::digest(&bytes);
        // Never persist the code or a low-entropy digest of the code.
        let input = [
            actor.tenant_id.as_bytes().as_slice(),
            actor.user_card_id.as_bytes().as_slice(),
            context.session_id.as_bytes().as_slice(),
            action.as_bytes(),
        ]
        .concat();
        let kind = if change_action(action) {
            "MFA_INTENT"
        } else if write {
            "MFA_VERIFY"
        } else {
            "MFA_STATUS"
        };
        let intent_id = if submission.is_some() {
            audit_id
        } else {
            operation
        };
        let changed=sqlx::query("INSERT INTO unified_auth_identity_security_audit(operation_id,event_kind,user_id,identity_card_id,identity_generation,credential_id,credential_generation,input_bytes,input_digest,output_bytes,output_digest,created_at)
            SELECT ?,?,s.user_id,s.identity_card_id,i.generation,s.credential_id,s.credential_generation,?,?,?,?,UNIX_TIMESTAMP()
            FROM unified_auth_session s JOIN memory_identity_card i ON i.identity_card_id=s.identity_card_id AND i.user_id=s.user_id WHERE s.session_id=? AND s.user_id=?")
            .bind(intent_id.as_bytes().as_slice()).bind(kind).bind(&input).bind(Sha256::digest(&input).as_slice()).bind(&bytes).bind(output.as_slice())
            .bind(context.session_id.as_bytes().as_slice()).bind(user).execute(&mut *tx).await.map_err(|e|if e.as_database_error().is_some_and(|e|e.is_unique_violation()){StatusCode::CONFLICT}else{UNKNOWN})?;
        if changed.rows_affected() != 1 {
            return Err(UNKNOWN);
        }
        {
            let mut session = lock_access_session_candidate(
                &mut tx,
                &authority.database,
                &gateway,
                context.issued_at_ms / 1000,
                budget,
            )
            .await
            .map_err(|_| UNKNOWN)?;
            let mut scope = session
                .lock_actor_policy_scope(&authority.database, budget)
                .await
                .map_err(|_| UNKNOWN)?;
            let repo = authority
                .security_repository(&mut scope, &bound)
                .map_err(|_| UNKNOWN)?;
            match &guard {
                Guard::Read(r) => engine
                    .evaluate(r.as_ref(), &repo)
                    .await
                    .map_err(|_| UNKNOWN)?,
                Guard::Write(w) => {
                    let recheck = UnifiedMutationRecheck::new(&request, w).map_err(|_| UNKNOWN)?;
                    if engine.evaluate(&recheck, &repo).await
                        != UnifiedMutationRecheckDecision::Unchanged
                    {
                        return Err(UNKNOWN);
                    }
                }
            }
        }
        authority
            .database
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| UNKNOWN)?;
        if !guard.current() || Instant::now() >= deadline {
            return Err(UNKNOWN);
        }

        if tx.commit().await.is_err() {
            tracing::warn!(%operation,"Reconciling MFA transaction");
        }
        let mut read = self.pool.begin().await.map_err(|_| UNKNOWN)?;
        self.database
            .verify_in_tx(&mut read)
            .await
            .map_err(|_| UNKNOWN)?;
        let seen:i64=sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_identity_security_audit WHERE operation_id=? AND user_id=? AND event_kind=? AND input_bytes=? AND output_digest=? AND output_bytes=?")
            .bind(intent_id.as_bytes().as_slice()).bind(user).bind(kind).bind(&input).bind(output.as_slice()).bind(&bytes)
            .fetch_one(&mut *read).await.map_err(|_|UNKNOWN)?;
        read.rollback().await.map_err(|_| UNKNOWN)?;
        if seen != 1 || !guard.current() || Instant::now() >= deadline {
            return Err(UNKNOWN);
        }
        if let Some((change, refresh)) = submission {
            drop(guard);
            let writer = writer.ok_or(UNKNOWN)?;
            let ctx = astral_mq::unified_session_fence::SessionFenceContext::new(
                writer.region.clone(),
                hex::encode(change.digest()),
            )
            .map_err(|_| UNKNOWN)?;
            writer
                .login
                .fenced_change_factor(&writer.pins, &change, &refresh, &ctx)
                .await
                .map_err(|_| UNKNOWN)?;
            let mut response =
                axum::Json(serde_json::json!({"sessionsRevoked":true,"operationId":operation}))
                    .into_response();
            response.headers_mut().insert(
                "x-authorization-audit-id",
                operation.to_string().parse().map_err(|_| UNKNOWN)?,
            );
            return Ok(response);
        }
        let mut response = axum::Json(private_output.unwrap_or(result)).into_response();
        response.headers_mut().insert(
            "x-authorization-audit-id",
            operation.to_string().parse().map_err(|_| UNKNOWN)?,
        );
        match guard {
            Guard::Read(r) => hold_buffered_response(response, r.into_validity(), deadline),
            Guard::Write(w) => hold_mutation_response(response, *w, deadline),
        }
        .map_err(|_| UNKNOWN)
    }
}

use crate::auth::unified::{FactorChange, SessionBarrierAuthorityPins, UnifiedLoginService};
use serde_json::{json, Value};
use sqlx::{MySql, Transaction};

pub(super) struct SecurityWriter {
    pub(super) login: Arc<UnifiedLoginService>,
    pub(super) pins: SessionBarrierAuthorityPins,
    pub(super) region: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ChangeInput {
    login_name: String,
    password: String,
    refresh_token: Option<String>,
    enrollment_id: Option<AuthorizationId>,
    method: Option<String>,
    current_code: Option<String>,
    new_code: Option<String>,
}

struct PreparedChange {
    private_output: Option<Value>,
    submission: Option<(FactorChange, String)>,
    audit: Value,
}
fn change_action(action: &str) -> bool {
    matches!(action, "enable" | "disable" | "regenerate")
}

impl UnifiedIdentityAuthority {
    pub(crate) async fn recheck_security(
        &self,
        tx: &mut Transaction<'_, MySql>,
        bound: &BoundUnifiedRequest,
        operation: AuthorizationId,
    ) -> Result<Box<UnifiedMutationCandidate>, StatusCode> {
        let gateway = bound.gateway();
        let budget = self.limits.timeout;
        let mut session = lock_access_session_candidate(
            tx,
            &self.database,
            gateway,
            gateway.context().issued_at_ms / 1000,
            budget,
        )
        .await
        .map_err(|_| UNKNOWN)?;
        let mut scope = session
            .lock_actor_policy_scope(&self.database, budget)
            .await
            .map_err(|_| UNKNOWN)?;
        let repo = self.security_repository(&mut scope, bound)?;
        let request = bound
            .policy_request(operation, budget)
            .map_err(|_| UNKNOWN)?;
        let probe = UnifiedMutationProbe::new(&request).map_err(|_| UNKNOWN)?;
        let engine = self.policy_engine().map_err(|_| UNKNOWN)?;
        let UnifiedMutationProbeDecision::Candidate(candidate) =
            engine.evaluate(&probe, &repo).await
        else {
            return Err(StatusCode::FORBIDDEN);
        };
        let check = UnifiedMutationRecheck::new(&request, &candidate).map_err(|_| UNKNOWN)?;
        if engine.evaluate(&check, &repo).await != UnifiedMutationRecheckDecision::Unchanged {
            return Err(UNKNOWN);
        }
        Ok(candidate)
    }

    async fn prepare_change(
        self: &Arc<Self>,
        tx: &mut Transaction<'_, MySql>,
        action: &'static str,
        operation: AuthorizationId,
        bound: &BoundUnifiedRequest,
        input: ChangeInput,
    ) -> Result<PreparedChange, StatusCode> {
        let user = bound.identity().user_id;
        let uid = user.as_bytes().as_slice();
        let session = bound.gateway().context().session_id;
        let sid = session.as_bytes().as_slice();
        let active =
            sqlx::query("SELECT generation FROM unified_auth_user_mfa WHERE user_id=? FOR UPDATE")
                .bind(uid)
                .fetch_optional(&mut **tx)
                .await
                .map_err(|_| UNKNOWN)?
                .is_some();
        if !active && action != "enable" {
            return Err(StatusCode::CONFLICT);
        }
        if action != "disable" && input.enrollment_id.is_none() {
            if input.refresh_token.is_some()
                || input.current_code.is_some()
                || input.new_code.is_some()
            {
                return Err(StatusCode::BAD_REQUEST);
            }
            let (plain, encrypted) = match (action, input.method.as_deref()) {
                ("enable", Some("TOTP")) => {
                    let (key, cipher) =
                        crate::srv::mfa::prepare_totp_secret().map_err(|_| UNKNOWN)?;
                    (Some(key), Some(cipher))
                }
                ("enable", Some("RECOVERY")) | ("regenerate", None) => (None, None),
                _ => return Err(StatusCode::BAD_REQUEST),
            };
            let (codes, hashes) = crate::srv::mfa::generate_recovery_codes();
            sqlx::query("DELETE FROM unified_auth_mfa_enrollment WHERE user_id=?")
                .bind(uid)
                .execute(&mut **tx)
                .await
                .map_err(|_| UNKNOWN)?;
            sqlx::query("INSERT INTO unified_auth_mfa_enrollment(user_id,session_id,operation_id,action_code,encrypted_secret,recovery_hashes,expires_at) VALUES (?,?,?,?,?,?,UNIX_TIMESTAMP()+300)")
                .bind(uid).bind(sid).bind(operation.as_bytes().as_slice()).bind(action).bind(encrypted).bind(hashes).execute(&mut **tx).await.map_err(|_|UNKNOWN)?;
            return Ok(PreparedChange {
                private_output: Some(
                    json!({"enrollmentId":operation,"totpSecretB32":plain,"recoveryCodes":codes,"expiresIn":300}),
                ),
                submission: None,
                audit: json!({"prepared":true,"operationId":operation}),
            });
        }
        if input.method.is_some()
            || (action == "disable" && (input.enrollment_id.is_some() || input.new_code.is_some()))
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        let refresh = input
            .refresh_token
            .filter(|v| !v.is_empty())
            .ok_or(StatusCode::BAD_REQUEST)?;
        let mut counter = None;
        if let Some(enrollment) = input.enrollment_id {
            let pending=sqlx::query("SELECT encrypted_secret,recovery_hashes FROM unified_auth_mfa_enrollment WHERE user_id=? AND session_id=? AND action_code=? AND operation_id=? AND expires_at>UNIX_TIMESTAMP() FOR UPDATE")
                .bind(uid).bind(sid).bind(action).bind(enrollment.as_bytes().as_slice()).fetch_optional(&mut **tx).await.map_err(|_|UNKNOWN)?.ok_or(StatusCode::CONFLICT)?;
            let new = input.new_code.as_deref().ok_or(StatusCode::BAD_REQUEST)?;
            if let Some(secret) = pending
                .try_get::<Option<Vec<u8>>, _>("encrypted_secret")
                .map_err(|_| UNKNOWN)?
            {
                counter = crate::srv::mfa::encrypted_totp_counter(&secret, new, None)
                    .map_err(|_| UNKNOWN)?;
                if counter.is_none() {
                    return Err(StatusCode::FORBIDDEN);
                }
            } else {
                let sqlx::types::Json(mut hashes): sqlx::types::Json<Vec<String>> =
                    pending.try_get("recovery_hashes").map_err(|_| UNKNOWN)?;
                let hash = format!("{:x}", Sha256::digest(new.as_bytes()));
                if !hashes.contains(&hash) {
                    return Err(StatusCode::FORBIDDEN);
                }
                hashes.retain(|h| *h != hash);
                sqlx::query(
                    "UPDATE unified_auth_mfa_enrollment SET recovery_hashes=? WHERE user_id=?",
                )
                .bind(sqlx::types::Json(hashes))
                .bind(uid)
                .execute(&mut **tx)
                .await
                .map_err(|_| UNKNOWN)?;
            }
        }
        if active
            && !crate::auth::unified::verify_self_factor(
                tx,
                user,
                input
                    .current_code
                    .as_deref()
                    .ok_or(StatusCode::BAD_REQUEST)?,
            )
            .await
            .map_err(|_| UNKNOWN)?
        {
            return Ok(PreparedChange {
                private_output: None,
                submission: None,
                audit: json!({"verified":false,"operationId":operation}),
            });
        }
        Ok(PreparedChange {
            private_output: None,
            submission: Some((
                FactorChange {
                    user,
                    session,
                    operation,
                    enrollment: input.enrollment_id,
                    counter,
                    action,
                    bound: bound.clone(),
                    owner: self.clone(),
                },
                refresh,
            )),
            audit: json!({"operationId":operation,"action":action}),
        })
    }
}
