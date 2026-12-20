//! Run the public SDK host entry points in separate OS processes. The owner
//! and its fixed synthetic EUR transfer are linked only into this test target.
use super::case_3b_full::{payment_state, setup_payment_tables, Payment, PAY};
use super::*;
use astral_sdk::{AccessToken, ClientConfig, SdkClient, SdkWriteExecutionError};
use astral_trustgraph::service::unified_bootstrap_authority::{
    UnifiedSdkBusinessRegistrationConfig, UnifiedSdkDecisionSigningKey,
};
use std::path::Path;

struct PaymentResolver(MySqlPool);
impl UnifiedTargetResolver for PaymentResolver {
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
            let (revision,tenant):(u64,Vec<u8>)=sqlx::query_as(
                "SELECT generation,external_tenant FROM unified_rehearsal_sdk_target WHERE target_id=7"
            ).fetch_one(&self.0).await.map_err(|_|UnifiedTargetLookupError::Unavailable)?;
            Ok(ResolvedUnifiedTarget {
                facts: UnifiedResourceFacts {
                    resource_type: "purchase".into(),
                    target_id: "7".into(),
                    external_tenant_id: String::from_utf8(tenant)
                        .map_err(|_| UnifiedTargetLookupError::Unavailable)?,
                    owner: None,
                    revision,
                    operation: ResourceOperation::Object,
                },
                observed_at_ms: now_ms(),
                expires_at_ms: challenge.expires_at_ms,
            })
        })
    }
}
pub(crate) struct Payments {
    port: u16,
    server: Option<JoinHandle<()>>,
    app: SigningKey,
    decision: SigningKey,
    platform: SigningKey,
    owner: SigningKey,
}
impl Drop for Payments {
    fn drop(&mut self) {
        if let Some(server) = self.server.take() {
            server.abort();
        }
    }
}
impl Payments {
    fn manifest(&self) -> ApplicationManifest {
        ApplicationManifest {
            app_id: format!(
                "sdk_{}",
                hex::encode(&self.app.verifying_key().as_bytes()[..16])
            ),
            revision: "revision-1".into(),
            routes: vec![ManifestRoute {
                method: "POST".into(),
                path: "/items/{id}".into(),
                resource_type: "purchase".into(),
                action: "pay".into(),
                operation: ResourceOperation::Object,
                resolver: ResourceResolver::Object {
                    target_id_path: "/{id}".into(),
                },
            }],
        }
    }
    fn target(&self) -> UnifiedTargetOwnerClientConfig {
        UnifiedTargetOwnerClientConfig {
            manifest: self.manifest(),
            app_key_id: "app_key".into(),
            app_key: self.app.verifying_key(),
            platform_key_id: "platform_key".into(),
            platform_key: self.platform.clone(),
            owner_key_id: "owner_key".into(),
            owner_key: self.owner.verifying_key(),
            endpoint: format!("http://{}:{}/", std::net::Ipv4Addr::LOCALHOST, self.port)
                .parse()
                .unwrap(),
            timeout: Duration::from_secs(2),
            allow_insecure_loopback: true,
        }
    }
    fn digest(&self) -> [u8; 32] {
        UnifiedTargetOwnerClient::new(self.target())
            .unwrap()
            .registration_digest()
    }
    pub(crate) async fn prepare(
        pool: &MySqlPool,
        identity: CandidateIdentity,
        seed: [u8; 32],
        fingerprint: [u8; 32],
    ) -> Self {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let mut p = Self {
            port: listener.local_addr().unwrap().port(),
            server: None,
            app: key(),
            decision: key(),
            platform: key(),
            owner: key(),
        };
        setup_payment_tables(pool).await;
        let router = Arc::new(
            UnifiedTargetOwner::new(
                UnifiedTargetOwnerConfig {
                    manifest: p.manifest(),
                    platform_key_id: "platform_key".into(),
                    platform_key: p.platform.verifying_key(),
                    owner_key_id: "owner_key".into(),
                    owner_key: p.owner.clone(),
                    max_in_flight: 4,
                    lookup_timeout: Duration::from_secs(2),
                },
                Arc::new(PaymentResolver(pool.clone())),
            )
            .unwrap(),
        )
        .router();
        p.server = Some(tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap()
        }));
        for value in [
            SdkMappingValue::Application {
                registration_digest: p.digest(),
            },
            SdkMappingValue::Subject {
                scope_tenant_id: identity.tenant_id,
                issuer: "issuer.example".into(),
                subject: "subject-1".into(),
                user_id: identity.user_id,
                identity_card_id: identity.identity_card_id,
            },
            SdkMappingValue::Tenant {
                external_tenant_id: "tenant-a".into(),
                tenant_id: identity.tenant_id,
            },
        ] {
            seed_mapping_on_writer(
                pool,
                &SigningKey::from_bytes(&seed),
                identity,
                &p.manifest().app_id,
                value,
                fingerprint,
            )
            .await;
        }
        p
    }
    pub(crate) fn config(&self) -> Vec<u8> {
        let mut bytes = [
            self.app.to_bytes(),
            self.decision.to_bytes(),
            self.platform.to_bytes(),
            self.owner.to_bytes(),
        ]
        .concat();
        bytes.extend_from_slice(&self.port.to_be_bytes());
        bytes
    }
    pub(crate) async fn probe(
        &self,
        pool: &MySqlPool,
        base: &str,
        access: &str,
        token_id: &str,
        expected: &str,
    ) -> serde_json::Value {
        let before = payment_state(pool).await;
        let manifest = self.manifest();
        let request = UnifiedAuthorizationRequest {
            schema_version: UNIFIED_AUTHORIZATION_SCHEMA_VERSION,
            app_id: manifest.app_id.clone(),
            key_id: "app_key".into(),
            manifest_digest: manifest.digest().unwrap(),
            manifest_revision: manifest.revision,
            request_id: format!("req_{}", Uuid::new_v4().simple()),
            nonce: Uuid::new_v4().simple().to_string(),
            timestamp_ms: now_ms(),
            session_token_id: token_id.into(),
            subject: ExternalSubject {
                issuer: "issuer.example".into(),
                subject: "subject-1".into(),
            },
            method: "POST".into(),
            path: "/items/7".into(),
            action: "pay".into(),
            operation_id: format!("op_{}", Uuid::new_v4().simple()),
            facts: UnifiedResourceFacts {
                resource_type: "purchase".into(),
                target_id: "7".into(),
                external_tenant_id: "tenant-a".into(),
                owner: None,
                revision: before.0,
                operation: ResourceOperation::Object,
            },
        };
        let op = request.operation_id.clone();
        let metadata = format!("if-match:{}", before.0);
        let bundle = SignedUnifiedWriteBundle::sign(
            &self.app,
            UnifiedWriteIntent::from_actual(request, PAY, metadata.as_bytes()).unwrap(),
        )
        .unwrap();
        let client = SdkClient::new(
            ClientConfig::new(
                base.parse().unwrap(),
                Duration::from_secs(30),
                8192,
                "decision_key",
                self.decision.verifying_key(),
            )
            .with_insecure_loopback_http(true),
        )
        .unwrap();
        let result = client
            .execute_unified_business_write(
                &bundle,
                PAY,
                metadata.as_bytes(),
                &AccessToken::new(access.to_owned()).unwrap(),
            )
            .await;
        let after = payment_state(pool).await;
        let (outcome, audit) = match result {
            Ok(_) => ("Applied", None),
            Err(SdkWriteExecutionError::Denied { audit_id }) => ("Denied", Some(audit_id)),
            Err(SdkWriteExecutionError::Unknown) => ("Unknown", None),
            Err(e) => panic!("payment failed before dispatch: {e}"),
        };
        if let Some(id) = audit.as_ref() {
            let parsed = id
                .parse::<astral_types::unified_authorization::AuthorizationId>()
                .unwrap();
            let matched:i64=sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_deny_audit WHERE audit_id=? AND resource_type='purchase' AND action_code='pay'").bind(parsed.as_bytes().as_slice()).fetch_one(pool).await.unwrap();
            assert_eq!(matched, 1);
        }
        let evidence = serde_json::json!({"operation":op,"outcome":outcome,"audit":audit,"before":before,"after":after});
        println!("PAYMENT {evidence}");
        assert_eq!(outcome, expected, "{evidence}");
        match expected {
            "Applied" => assert_eq!(after, (8, Some(175000), 1, 1, before.4)),
            "Denied" => assert_eq!(
                after,
                (before.0, before.1, before.2, before.3, before.4 + 1)
            ),
            "Unknown" => assert_eq!(before, after),
            _ => unreachable!(),
        }
        evidence
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "child of isolated R2 harness only"]
async fn sdk_payment_host_child() {
    astral_common::tracing::init_tracing();
    let addr = std::env::var("LISTEN_ADDR").unwrap();
    assert!(addr
        .parse::<std::net::SocketAddr>()
        .unwrap()
        .ip()
        .is_loopback());
    let shutdown = async {
        let mut term =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
        tokio::select! {
            result = tokio::signal::ctrl_c() => result.unwrap(),
            _ = term.recv() => {}
        }
    };
    match std::env::var("PAYMENT_ROLE").unwrap().as_str() {
        "astral-gateway" => {
            astral_gateway::run_unified_with_sdk_and_shutdown(&addr, shutdown, true)
                .await
                .unwrap()
        }
        "astral-trustgraph" => {
            let data = std::fs::read(Path::new("payment-test-keys")).unwrap();
            let k = |i: usize| SigningKey::from_bytes(data[i..i + 32].try_into().unwrap());
            let p = Payments {
                server: None,
                port: u16::from_be_bytes(data[128..].try_into().unwrap()),
                app: k(0),
                decision: k(32),
                platform: k(64),
                owner: k(96),
            };
            let registration = p.digest();
            let config = UnifiedSdkBusinessRegistrationConfig {
                target: p.target(),
                target_owner: Some(Arc::new(LocalSqlOwner {
                    registration,
                    resource: "purchase".into(),
                })),
                write_owner: Some(Arc::new(Payment(registration))),
                read_owner: None,
                postcondition_reader: Some(Arc::new(LocalSqlPostcondition {
                    app: p.manifest().app_id,
                })),
                decision_signer: UnifiedSdkDecisionSigningKey {
                    key_id: "decision_key".into(),
                    key: p.decision.clone(),
                },
            };
            astral_trustgraph::run_unified_with_sdk_configs_and_shutdown_and_drain(
                &addr,
                shutdown,
                async {},
                vec![config],
                Duration::from_secs(60),
            )
            .await
            .unwrap();
        }
        _ => panic!("unexpected SDK host"),
    }
}
