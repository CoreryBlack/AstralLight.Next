//! End-to-end issuer affinity, old-delivery invalidation and exact recovery.
use super::*;
use astral_common::unified_login_transport::{
    UNIFIED_REFRESH_PATH, UNIFIED_SESSION_RECONCILE_PATH, UNIFIED_SWITCH_PATH,
};
use reqwest::StatusCode;
use serde_json::{json, Value};

pub(super) async fn run(
    evidence: &offline::Evidence<'_>,
    client: &reqwest::Client,
    bases: [&str; 2],
    spec: &UnifiedInitialSpec,
    access: [&str; 2],
    old_refresh: &str,
    issuer: &Service,
) {
    let [peer, base] = bases;
    let [admin, initial] = access;
    let alternate = id();
    let mut old_access = initial.to_owned();
    let mut refresh = old_refresh.to_owned();
    let mut previous = None;
    for target in [None, Some(alternate), Some(spec.admin_user_card_id)] {
        if target == Some(alternate) {
            let result = composite_business::create_once(
                client, peer, admin, UNIFIED_USER_CARD_ISSUANCE_PATH,
                astral_common::unified_gateway::UNIFIED_USER_CARD_ISSUANCE_RECONCILE_PATH,
                json!({"schemaVersion":1, "operationId":id(), "beneficiaryUserId":spec.admin_user_id, "userCardId":alternate}),
                issuer,
            ).await;
            let body: Value = result.json().await.unwrap();
            assert_eq!(body["initialState"], "UNBOUND");
        }
        let operation = id();
        let mut request = json!({"operationId":operation,"refreshToken":refresh});
        let (path, kind) = if let Some(card) = target {
            request["targetUserCardId"] = json!(card);
            request["targetTenantId"] = json!(spec.tenant_id);
            (UNIFIED_SWITCH_PATH, "SWITCH")
        } else {
            (UNIFIED_REFRESH_PATH, "REFRESH")
        };
        let post = |node: &str, route: &str, input: &Value| {
            client.post(format!("{node}{route}")).json(input).send()
        };
        let original = post(base, path, &request).await.unwrap();
        assert_eq!(
            original.status(),
            StatusCode::OK,
            "{kind} {}",
            issuer.diagnostics()
        );
        let written: Value = original.json().await.unwrap();
        request["kind"] = json!(kind);
        let reconcile = |host: &str, msg: &Value| post(host, UNIFIED_SESSION_RECONCILE_PATH, msg);
        let wrong = reconcile(peer, &request).await.unwrap();
        assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
        let same = reconcile(base, &request).await.unwrap();
        assert_eq!(
            same.status(),
            StatusCode::OK,
            "{kind} recovery {}",
            issuer.diagnostics()
        );
        assert_eq!(same.headers()["cache-control"], "no-store");
        let recovered: Value = same.json().await.unwrap();
        assert!(
            written == recovered,
            "issuer must reproduce the exact committed tokens"
        );
        assert_eq!(
            written["userCardId"],
            target.unwrap_or(spec.admin_user_card_id).to_string()
        );
        let current = written["accessToken"].as_str().unwrap();
        let get = |host: &str, token: &str| {
            client
                .get(format!("{host}{UNIFIED_SELF_CONTEXT_PATH}"))
                .bearer_auth(token)
                .send()
        };
        assert!(
            !get(base, &old_access).await.unwrap().status().is_success(),
            "old token survived {kind}"
        );
        assert_eq!(
            get(peer, current).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(get(peer, admin).await.unwrap().status(), StatusCode::OK);
        if let Some(stale) = previous.take() {
            assert!(
                !reconcile(base, &stale).await.unwrap().status().is_success(),
                "old result was reinstalled after a later switch"
            );
        }
        if target != Some(alternate) {
            assert_eq!(get(base, current).await.unwrap().status(), StatusCode::OK);
        }
        evidence.transition(operation).await;
        println!(
            "GENERATION_ROTATION kind={kind} rows=1 same_issuer=1 foreign_rejected=1 old_invalid=1"
        );
        old_access = current.to_owned();
        refresh = written["refreshToken"].as_str().unwrap().to_owned();
        previous = Some(request);
    }
}
