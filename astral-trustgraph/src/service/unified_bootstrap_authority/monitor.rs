//! Monitor HTTP admission lives on the distributed TrustGraph node. The
//! collector has no business endpoints. Sensitive reads and business writes
//! share the locked session, card and rule-set snapshot with their audit row.
use super::UnifiedBootstrapSelfAuthority;
use astral_common::{
    middleware::{monitor_routes as routes, protected_routes::Route},
    unified_gateway::{
        guarded_response::{hold_buffered_response, hold_denial_response, hold_mutation_response},
        prepare_unified_authorization_request, verify_unified_gateway_headers_local,
        BoundUnifiedRequest, ObservedGatewayRequest, UnifiedTargetCandidate,
        VerifiedUnifiedGatewayContext,
    },
};
use astral_db::unified_session_candidate::lock_access_session_candidate;
use astral_monitor::{notifications::PendingTest, repository::MonitorTransaction, MonitorRequest};
use astral_types::unified_authorization::AuthorizationId;
use axum::{
    body::{to_bytes, Body, Bytes},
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
use sqlx::{MySql, Transaction};
use std::{num::NonZeroU64, sync::Arc, time::Instant};
use tower::ServiceExt;
use uuid::Uuid;

const UNKNOWN: StatusCode = StatusCode::SERVICE_UNAVAILABLE;

#[derive(Clone)]
struct Host {
    authority: Arc<UnifiedBootstrapSelfAuthority>,
    handlers: Router,
    schema: Arc<tokio::sync::OnceCell<()>>,
}

impl UnifiedBootstrapSelfAuthority {
    async fn verify_monitor_storage(&self) -> anyhow::Result<()> {
        astral_db::validate_monitor_schema_contract(&self.pool).await?;
        for (table, primary, columns) in [
            ("monitor_operation", "tenant_id,operation_id",
            "operation_id:binary(16),tenant_id:binary(16),actor_user_id:binary(16),actor_card_id:binary(16),identity_card_id:binary(16),session_id:binary(16),resource_type:varbinary(64),action_code:varbinary(64),route_path:varbinary(512),request_digest:binary(32),output_digest:binary(32),created_at:timestamp(6)"),
            ("monitor_separation", "tenant_id,resource_a,action_a,resource_b,action_b",
            "tenant_id:binary(16),resource_a:varbinary(64),action_a:varbinary(64),resource_b:varbinary(64),action_b:varbinary(64)")
        ] {
            let valid:i64=sqlx::query_scalar(r#"SELECT COUNT(*) FROM information_schema.TABLES t
                WHERE t.TABLE_SCHEMA=DATABASE() AND t.TABLE_NAME=? AND t.ENGINE='InnoDB'
                AND NOT EXISTS (SELECT 1 FROM information_schema.TRIGGERS
                    WHERE TRIGGER_SCHEMA=DATABASE() AND EVENT_OBJECT_TABLE=t.TABLE_NAME)
                AND (SELECT GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX)
                    FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=t.TABLE_NAME
                    AND INDEX_NAME='PRIMARY' AND SUB_PART IS NULL)=?
                AND (SELECT GROUP_CONCAT(CONCAT(COLUMN_NAME,':',COLUMN_TYPE,IF(IS_NULLABLE='NO','','?')) ORDER BY ORDINAL_POSITION)
                    FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=t.TABLE_NAME)=?"#)
                .bind(table).bind(primary).bind(columns).fetch_one(&self.pool).await?;
            anyhow::ensure!(valid==1,"invalid Monitor table {table}");
        }
        Ok(())
    }
    pub async fn monitor_router(self: Arc<Self>) -> anyhow::Result<Router> {
        routes::validate()?;
        let schema = Arc::new(tokio::sync::OnceCell::new());
        if !super::startup::rejoining() {
            schema
                .get_or_try_init(|| self.verify_monitor_storage())
                .await?;
        }
        let mut router = Router::new();
        for route in routes::ROUTES {
            router = router.route(
                &format!("{}{}", routes::PREFIX, route.path),
                axum::routing::on(route.operation.filter(), handle),
            );
        }
        Ok(router.with_state(Host {
            authority: self,
            schema,
            handlers: astral_monitor::business_routes(),
        }))
    }
}

pub(super) fn bind(
    gateway: &VerifiedUnifiedGatewayContext,
    route: &Route,
) -> Result<BoundUnifiedRequest, StatusCode> {
    let tenant = gateway.context().identity.tenant_id;
    // The target is the tenant's immutable namespace, not a caller-supplied
    // object. Repository statements resolve every object within that namespace.
    prepare_unified_authorization_request(
        gateway,
        routes::policy_resource(route),
        route.operation.action(),
        UnifiedTargetCandidate::TenantObject {
            object_key: tenant.as_bytes().to_vec(),
            tenant,
            relation: TenantRelation::Unknown,
            revision: NonZeroU64::MIN,
            valid_until: None,
        },
    )
    .map_err(|_| UNKNOWN)
}

async fn handle(State(host): State<Host>, req: Request) -> Response {
    let budget = host.authority.limits.timeout;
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

impl Host {
    async fn process(&self, req: Request) -> Result<Response, StatusCode> {
        let (parts, body) = req.into_parts();
        let authority = &self.authority;
        self.schema
            .get_or_try_init(|| authority.verify_monitor_storage())
            .await
            .map_err(|_| UNKNOWN)?;
        let route = routes::operation(parts.uri.path(), parts.method.as_str())
            .ok_or(StatusCode::BAD_REQUEST)?;
        let write = route.operation.method() != "GET";
        let operation_id = parts
            .headers
            .get("x-gateway-context-operation-id")
            .and_then(|v| v.to_str().ok()?.parse::<AuthorizationId>().ok());
        if write != operation_id.is_some() || (write && parts.uri.query().is_some()) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let body = to_bytes(body, routes::MAX_BODY)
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
            audience: &authority.route.audience,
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
            routes::MAX_BODY,
        )
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
        let deadline = gateway.local_transport_deadline().ok_or(UNKNOWN)?;
        let context = gateway.context();
        let actor = context.identity;
        let bound = bind(&gateway, route)?;
        let audit_id = AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes());
        let operation = operation_id.unwrap_or(audit_id);
        let budget = authority.limits.timeout;
        let request = bound
            .policy_request(audit_id, budget)
            .map_err(|_| UNKNOWN)?;
        let observation = authority
            .read_source_observation()
            .await
            .map_err(|_| UNKNOWN)?;
        let engine = authority.policy_engine().map_err(|_| UNKNOWN)?;
        let mut tx = authority.pool.begin().await.map_err(|_| UNKNOWN)?;
        let exclusions = lock_exclusions(&mut tx, actor.tenant_id, route).await?;
        let request = request.with_exclusions(exclusions).map_err(|_| UNKNOWN)?;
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
                .monitor_policy_repository(&mut scope, &bound)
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
        let lease = MonitorTransaction::new(tx);
        let scope = routes::tenant_owned(route).then_some(actor.tenant_id);
        let service = MonitorRequest::new(lease.clone(), scope).map_err(|_| UNKNOWN)?;
        let inner = Request::builder()
            .uri(path.strip_prefix(routes::PREFIX).ok_or(UNKNOWN)?)
            .method(parts.method)
            .header(header::CONTENT_TYPE, "application/json")
            .extension(service)
            .body(Body::from(body))
            .map_err(|_| UNKNOWN)?;
        let mut out = self
            .handlers
            .clone()
            .oneshot(inner)
            .await
            .map_err(|_| UNKNOWN)?;
        if !out.status().is_success() {
            return Err(out.status());
        }
        let pending = out.extensions_mut().remove::<PendingTest>();
        let bytes = to_bytes(out.into_body(), routes::MAX_RESPONSE)
            .await
            .map_err(|_| UNKNOWN)?;
        let mut tx = lease.take().await.ok_or(UNKNOWN)?;
        let receipt = Receipt {
            bound: &bound,
            operation,
            route,
            output: Sha256::digest(&bytes).into(),
        };
        receipt.stage(&mut tx).await?;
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
                .monitor_policy_repository(&mut scope, &bound)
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
            tracing::warn!(%operation,"Monitor commit reply unavailable, reconciling");
        }
        receipt.reconcile(authority).await?;
        if observation
            != authority
                .read_source_observation()
                .await
                .map_err(|_| UNKNOWN)?
            || !guard.current()
            || Instant::now() >= deadline
        {
            return Err(UNKNOWN);
        }
        let mut response = if let Some(test) = pending {
            test.deliver(authority.pool.clone(), actor.tenant_id)
                .await
                .map_err(|_| UNKNOWN)?
                .into_response()
        } else {
            json_response(bytes)
        };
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

fn json_response(bytes: Bytes) -> Response {
    ([(header::CONTENT_TYPE, "application/json")], bytes).into_response()
}

struct Receipt<'a> {
    bound: &'a BoundUnifiedRequest,
    route: &'a Route,
    operation: AuthorizationId,
    output: [u8; 32],
}

impl Receipt<'_> {
    async fn stage(&self, tx: &mut Transaction<'_, MySql>) -> Result<(), StatusCode> {
        let ctx = self.bound.gateway().context();
        let actor = ctx.identity;
        sqlx::query("INSERT INTO monitor_operation(tenant_id,operation_id,actor_user_id,actor_card_id,identity_card_id,session_id,resource_type,action_code,route_path,request_digest,output_digest) VALUES(?,?,?,?,?,?,?,?,?,?,?)")
            .bind(actor.tenant_id.as_bytes().as_slice()).bind(self.operation.as_bytes().as_slice()).bind(actor.user_id.as_bytes().as_slice())
            .bind(actor.user_card_id.as_bytes().as_slice()).bind(actor.identity_card_id.as_bytes().as_slice()).bind(ctx.session_id.as_bytes().as_slice())
            .bind(routes::policy_resource(self.route).as_bytes()).bind(self.route.operation.action().as_bytes()).bind(ctx.path_and_query.split('?').next().unwrap_or_default().as_bytes())
            .bind(self.bound.digest().as_slice()).bind(self.output.as_slice())
            .execute(&mut **tx).await.map_err(|error|if error.as_database_error().is_some_and(|e|e.is_unique_violation()){StatusCode::CONFLICT}else{UNKNOWN})?;
        Ok(())
    }

    async fn reconcile(&self, authority: &UnifiedBootstrapSelfAuthority) -> Result<(), StatusCode> {
        let mut tx = authority.pool.begin().await.map_err(|_| UNKNOWN)?;
        authority
            .database
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| UNKNOWN)?;
        let ctx = self.bound.gateway().context();
        let actor = ctx.identity;
        let count:i64=sqlx::query_scalar("SELECT COUNT(*) FROM monitor_operation WHERE tenant_id=? AND operation_id=? AND actor_user_id=? AND actor_card_id=? AND identity_card_id=? AND session_id=? AND resource_type=? AND action_code=? AND route_path=? AND request_digest=? AND output_digest=?")
            .bind(actor.tenant_id.as_bytes().as_slice()).bind(self.operation.as_bytes().as_slice()).bind(actor.user_id.as_bytes().as_slice())
            .bind(actor.user_card_id.as_bytes().as_slice()).bind(actor.identity_card_id.as_bytes().as_slice()).bind(ctx.session_id.as_bytes().as_slice())
            .bind(routes::policy_resource(self.route).as_bytes()).bind(self.route.operation.action().as_bytes()).bind(ctx.path_and_query.split('?').next().unwrap_or_default().as_bytes())
            .bind(self.bound.digest().as_slice()).bind(self.output.as_slice())
            .fetch_one(&mut *tx).await.map_err(|_|UNKNOWN)?;
        tx.rollback().await.map_err(|_| UNKNOWN)?;
        if count != 1 {
            return Err(UNKNOWN);
        }
        Ok(())
    }
}

async fn lock_exclusions(
    tx: &mut Transaction<'_, MySql>,
    tenant: AuthorizationId,
    route: &Route,
) -> Result<Vec<(String, String)>, StatusCode> {
    let resource = routes::policy_resource(route).as_bytes();
    let action = route.operation.action().as_bytes();
    let rows:Vec<(Vec<u8>,Vec<u8>)>=sqlx::query_as(
        "SELECT IF(resource_a=? AND action_a=?,resource_b,resource_a), IF(resource_a=? AND action_a=?,action_b,action_a) FROM monitor_separation WHERE tenant_id=? AND ((resource_a=? AND action_a=?) OR (resource_b=? AND action_b=?)) LIMIT 65 FOR SHARE")
        .bind(resource).bind(action).bind(resource).bind(action).bind(tenant.as_bytes().as_slice())
        .bind(resource).bind(action).bind(resource).bind(action)
        .fetch_all(&mut **tx).await.map_err(|_|UNKNOWN)?;
    rows.into_iter()
        .map(|(r, a)| {
            Ok((
                String::from_utf8(r).map_err(|_| UNKNOWN)?,
                String::from_utf8(a).map_err(|_| UNKNOWN)?,
            ))
        })
        .collect()
}
