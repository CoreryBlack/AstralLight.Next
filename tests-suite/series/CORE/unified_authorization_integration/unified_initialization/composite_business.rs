//! Business probes share the same API assertions across process topologies.
use super::*;
pub(super) async fn discover(
    evidence: &offline::Evidence<'_>,
    client: &reqwest::Client,
    base: &str,
    spec: &UnifiedInitialSpec,
    password: &str,
) {
    let discovery_operation = id();
    let discovery = client
        .post(format!("{base}/api/v1/auth/sessions/card-options"))
        .json(&serde_json::json!({
            "operationId": discovery_operation,
            "loginName": spec.login_name,
            "password": password,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(discovery.status(), reqwest::StatusCode::OK);
    assert_eq!(discovery.headers()["cache-control"], "no-store");
    let options: serde_json::Value = discovery.json().await.unwrap();
    assert_eq!(options["cards"].as_array().unwrap().len(), 1);
    assert_eq!(
        options["cards"][0]["userCardId"],
        spec.admin_user_card_id.to_string()
    );
    assert_eq!(options["cards"][0]["tenantId"], spec.tenant_id.to_string());
    assert!(options.get("accessToken").is_none());
    evidence.event(discovery_operation, "CARD_OPTIONS").await;
    let wrong_password = client
        .post(format!("{base}/api/v1/auth/sessions/card-options"))
        .json(&serde_json::json!({
            "operationId": id(), "loginName": spec.login_name, "password": "invalid",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_password.status(), reqwest::StatusCode::UNAUTHORIZED);
}
pub(super) async fn provision(
    pool: &MySqlPool,
    client: &reqwest::Client,
    bases: [&str; 2],
    spec: &UnifiedInitialSpec,
    accesses: [&str; 2],
    gateway: &Service,
    identity: &Service,
) -> AuthorizationId {
    let [base, second_base] = bases;
    let [access, peer] = accesses;
    // The initial administrator can create a user and an empty card through
    // the running Gateway/Identity/TrustGraph, without granting that card.
    let beneficiary = id();
    let identity_card = id();
    let credential = id();
    let beneficiary_card = id();
    let identity_operation = id();
    let beneficiary_password = Uuid::new_v4().to_string();
    let identity_body = serde_json::json!({
        "schemaVersion": 1, "operationId": identity_operation, "userId": beneficiary,
        "identityCardId": identity_card, "credentialId": credential,
        "loginName": format!("created-{}", Uuid::new_v4().simple()),
        "passwordHash": astral_identity::auth::hash_password(&beneficiary_password).unwrap(),
    });
    let created_user = create_once(
        client,
        base,
        access,
        "/api/v1/auth/users",
        astral_common::unified_gateway::UNIFIED_USER_CREATION_RECONCILE_PATH,
        identity_body,
        gateway,
    )
    .await;
    assert!(created_user.status().is_success());
    let issued_card = create_once(
        client,
        base,
        access,
        UNIFIED_USER_CARD_ISSUANCE_PATH,
        astral_common::unified_gateway::UNIFIED_USER_CARD_ISSUANCE_RECONCILE_PATH,
        serde_json::json!({
            "schemaVersion": 1, "operationId": id(),
            "beneficiaryUserId": beneficiary, "userCardId": beneficiary_card,
        }),
        gateway,
    )
    .await;
    let card_receipt: serde_json::Value = issued_card.json().await.unwrap();
    assert_eq!(card_receipt["initialState"], "UNBOUND");

    // The formal read route must use each running node's authorization and
    // durably queue the exact returned metadata digest for the checked writer.
    for (gateway_base, access) in [(base, access), (second_base, peer)] {
        let response = client
            .get(format!(
                "{gateway_base}/main/api/v1/user-cards/{beneficiary_card}"
            ))
            .bearer_auth(access)
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            reqwest::StatusCode::OK,
            "card read failed: {} {}",
            gateway.diagnostics(),
            identity.diagnostics()
        );
        let audit_id = Uuid::parse_str(
            response.headers()["x-authorization-audit-id"]
                .to_str()
                .unwrap(),
        )
        .unwrap();
        let body = response.bytes().await.unwrap();
        let detail: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(detail["userCardId"], beneficiary_card.to_string());
        assert_eq!(detail["userId"], beneficiary.to_string());
        assert_eq!(detail["tenantId"], spec.tenant_id.to_string());
        let output:Vec<u8>=tokio::time::timeout(Duration::from_secs(60),async{
            for _ in 0..240 {
            if let Some(bytes)=sqlx::query_scalar(
            "SELECT output_sha256 FROM unified_auth_sensitive_read_audit WHERE audit_id=? AND actor_user_id=? AND target_id=?",
        )
        .bind(audit_id.as_bytes().as_slice())
        .bind(spec.admin_user_id.as_bytes().as_slice())
        .bind(beneficiary_card.as_bytes().as_slice())
        .fetch_optional(pool).await.unwrap(){return bytes;}
        tokio::time::sleep(Duration::from_millis(250)).await;
        }
        panic!("missing committed user-card read attempt")
        }).await.unwrap();
        assert_eq!(output, Sha256::digest(&body).as_slice());
    }

    // A rule set created through one node must be verifiable through the other.
    let rule_set = id();
    let _created_set=create_once(client,base,access,UNIFIED_RULE_SET_CREATION_PATH,astral_common::unified_gateway::UNIFIED_RULE_SET_CREATION_RECONCILE_PATH,serde_json::json!({
            "schemaVersion": 1, "operationId": id(), "ruleSetId": rule_set,"version":"v1","content":r#"{"rules":[]}"#,"changeConfirmationId":id(),"affectedScope":"tenant",
        }),gateway).await;
    let detail = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let response = client
                .get(format!("{second_base}/main/api/v1/rule-sets/{rule_set}"))
                .bearer_auth(peer)
                .send()
                .await
                .unwrap();
            if response.status() != reqwest::StatusCode::SERVICE_UNAVAILABLE {
                break response;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    })
    .await
    .expect("new rule set did not reach peer root");
    assert_eq!(detail.status(), reqwest::StatusCode::OK);
    let detail: serde_json::Value = detail.json().await.unwrap();
    assert_eq!(detail["ruleSetId"], rule_set.to_string());
    assert_eq!(
        client
            .get(format!("{base}/api/v1/auth/users/1/cards"))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
    println!("CLUSTER {}", serde_json::json!({"event":"new_rule_detail"}));

    beneficiary_card
}
pub(super) struct Cluster<'a> {
    pub evidence: &'a offline::Evidence<'a>,
    pub client: &'a reqwest::Client,
    pub bases: [&'a str; 2],
    pub nodes: [&'a mut Service; 2],
    pub spec: &'a UnifiedInitialSpec,
    pub password: &'a str,
}
impl Cluster<'_> {
    pub async fn revoke(self, access: &str, refresh: &str, beneficiary_card: AuthorizationId) {
        let Self {
            evidence,
            client,
            bases: [base, second_base],

            nodes: [first, second],
            spec,
            password,
        } = self;
        let context = format!("{base}{UNIFIED_SELF_CONTEXT_PATH}");
        let second_context = format!("{second_base}{UNIFIED_SELF_CONTEXT_PATH}");
        let logout_operation = id();
        let logout = client
            .post(format!("{base}/api/v1/auth/sessions/logout"))
            .json(&serde_json::json!({"operationId": logout_operation, "refreshToken": refresh}))
            .send()
            .await
            .unwrap_or_else(|error| {
                panic!(
                    "logout transport {error:?} / {} / {}",
                    first.diagnostics(),
                    second.diagnostics()
                )
            });
        let logout_status = logout.status();
        assert_eq!(logout.headers()["cache-control"], "no-store");
        let logout_body = logout.text().await.unwrap_or_default();
        assert_eq!(
            logout_status,
            reqwest::StatusCode::OK,
            "logout response was {logout_status}: {logout_body}; node A {} node B {}",
            first.diagnostics(),
            second.diagnostics(),
        );

        evidence.transition(logout_operation).await;
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&logout_body).unwrap()["revoked"],
            true
        );
        // Only the issuing process may verify the refresh credential.
        let reconcile = astral_common::unified_login_transport::UNIFIED_SESSION_RECONCILE_PATH;
        for gateway_base in [base, second_base] {
            let replay = client
                .post(format!("{gateway_base}{reconcile}"))
                .json(&serde_json::json!({
                    "operationId": logout_operation, "refreshToken": refresh, "kind": "LOGOUT"
                }))
                .send()
                .await
                .unwrap();
            if gateway_base == second_base {
                assert_eq!(replay.status(), reqwest::StatusCode::UNAUTHORIZED);
                continue;
            }
            assert_eq!(replay.status(), reqwest::StatusCode::OK);
            assert_eq!(replay.headers()["cache-control"], "no-store");
            assert_eq!(
                replay.json::<serde_json::Value>().await.unwrap()["status"],
                "RECONCILED"
            );
        }
        let after = client
            .get(&context)
            .bearer_auth(access)
            .send()
            .await
            .unwrap();
        assert_eq!(
            after.status(),
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            "revoked session must not be authorized"
        );
        let second_after = client
            .get(&second_context)
            .bearer_auth(access)
            .send()
            .await
            .unwrap();
        assert_eq!(
            second_after.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "the other node must reject the revoked session"
        );
        for gateway_base in [&base, &second_base] {
            assert_ne!(
                client
                    .get(format!(
                        "{gateway_base}/main/api/v1/user-cards/{beneficiary_card}"
                    ))
                    .bearer_auth(access)
                    .send()
                    .await
                    .unwrap()
                    .status(),
                reqwest::StatusCode::OK,
                "revoked session must not read user-card metadata"
            );
        }

        let final_login = client.post(format!("{base}/api/v1/auth/sessions"))
        .json(&serde_json::json!({"operationId": id(), "loginName": spec.login_name, "password": password, "userCardId": spec.admin_user_card_id}))
        .send().await.unwrap();
        assert_eq!(final_login.status(), reqwest::StatusCode::OK);
        let final_tokens: serde_json::Value = final_login.json().await.unwrap();
        let final_refresh = final_tokens["refreshToken"].as_str().unwrap();
        let credential_operation = id();
        let revoke_body =
            serde_json::json!({"operationId": credential_operation, "refreshToken": final_refresh});
        let revoke_path =
            astral_common::unified_login_transport::UNIFIED_CREDENTIAL_REVOCATION_PATH;
        let revoked = client
            .post(format!("{base}{revoke_path}"))
            .json(&revoke_body)
            .send()
            .await
            .unwrap();
        assert_eq!(
            revoked.status(),
            reqwest::StatusCode::OK,
            "credential revocation failed: {} / {}",
            first.diagnostics(),
            second.diagnostics()
        );
        assert_eq!(
            revoked.json::<serde_json::Value>().await.unwrap()["revoked"],
            true
        );
        let reconcile_path =
            astral_common::unified_login_transport::UNIFIED_CREDENTIAL_RECONCILE_PATH;
        let reconciled = client
            .post(format!("{second_base}{reconcile_path}"))
            .json(&revoke_body)
            .send()
            .await
            .unwrap();
        assert_eq!(reconciled.status(), reqwest::StatusCode::UNAUTHORIZED);
        let local = client
            .post(format!("{base}{reconcile_path}"))
            .json(&revoke_body)
            .send()
            .await
            .unwrap();
        assert_eq!(local.status(), reqwest::StatusCode::OK);
        evidence.transition(credential_operation).await;
    }
}

// Keep the original command and operation ID. Never replay the write when
// the delivery lease expires after a successful COMMIT.
pub(super) async fn create_once(
    client: &reqwest::Client,
    base: &str,
    access: &str,
    path: &str,
    reconcile: &str,
    command: serde_json::Value,
    node: &Service,
) -> reqwest::Response {
    let send = |route: &str| {
        client
            .post(format!("{base}{route}"))
            .bearer_auth(access)
            .json(&command)
            .send()
    };
    let result = send(path).await.unwrap();
    if result.status() == reqwest::StatusCode::CREATED {
        return result;
    }
    if result.status() == reqwest::StatusCode::ACCEPTED {
        assert_eq!(path, UNIFIED_RULE_SET_CREATION_PATH);
        let local = result.json::<serde_json::Value>().await.unwrap();
        assert_eq!(local["operationId"], command["operationId"]);
        assert_eq!(local["state"], "LOCAL_APPLIED");
        assert_eq!(local["activation"], "PENDING");
        assert_eq!(local["restrictionInstalled"], false);
        return tokio::time::timeout(std::time::Duration::from_secs(90), async {
            loop {
                let receipt = send(reconcile).await.unwrap();
                if receipt.status() == reqwest::StatusCode::OK {
                    assert_eq!(receipt.headers()["cache-control"], "no-store");
                    break receipt;
                }
                assert_eq!(
                    receipt.status(),
                    reqwest::StatusCode::SERVICE_UNAVAILABLE,
                    "{}",
                    node.diagnostics()
                );
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
        })
        .await
        .expect("rule set failed to reconcile after local registration");
    }
    assert_eq!(
        result.status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE,
        "{path} {}",
        node.diagnostics()
    );
    assert_eq!(
        result
            .headers()
            .get("x-operation-id")
            .and_then(|h| h.to_str().ok()),
        command["operationId"].as_str(),
        "{path} {}",
        node.diagnostics()
    );
    let outcome = send(reconcile).await.unwrap();
    assert_eq!(
        outcome.status(),
        reqwest::StatusCode::OK,
        "{path} reconciliation {}",
        node.diagnostics()
    );
    let body = outcome.headers().get("cache-control").unwrap();
    assert_eq!(body, "no-store");
    eprintln!("reconciled {path} after ambiguous delivery");
    outcome
}
