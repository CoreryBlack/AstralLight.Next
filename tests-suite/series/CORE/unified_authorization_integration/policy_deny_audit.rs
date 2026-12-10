//! Isolated MySQL verification of the PolicyEngine deny-audit owner.

use astral_db::{
    unified_deny_audit::{UnifiedPolicyAuditedRepository, UnifiedPolicyDenyAuditStore},
    UnifiedDatabaseAuthority,
};
use policy_engine::{
    UnifiedCaptureNonce, UnifiedDenyAuditIntent, UnifiedDenyAuditReceipt, UnifiedDenyReason,
    UnifiedPolicyEvidence, UnifiedPolicyRepository, UnifiedPolicyRepositoryError,
    UnifiedPolicyRequest,
};
use sqlx::mysql::MySqlSslMode;

use super::*;

use super::commit_fault_proxy;

fn authority() -> UnifiedDatabaseAuthority {
    UnifiedDatabaseAuthority::new(
        env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID")
            .unwrap()
            .parse()
            .unwrap(),
        env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
    )
    .unwrap()
}

fn intent() -> UnifiedDenyAuditIntent {
    UnifiedDenyAuditIntent {
        audit_id: id(),
        actor: actor(),
        session_id: id(),
        resource: "invoice".into(),
        action: "read".into(),
        reason: UnifiedDenyReason::MatchingDeny,
        request_digest: [7; 32],
        evidence_digest: [8; 32],
        decided_at: 100,
    }
}

struct UnavailableReader;

#[async_trait::async_trait]
impl UnifiedPolicyRepository for UnavailableReader {
    async fn capture(
        &self,
        _: &UnifiedPolicyRequest,
        _: UnifiedCaptureNonce,
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        Err(UnifiedPolicyRepositoryError)
    }

    async fn persist_deny(
        &self,
        _: &UnifiedDenyAuditIntent,
    ) -> Result<UnifiedDenyAuditReceipt, UnifiedPolicyRepositoryError> {
        panic!("the audited repository must use its checked audit owner")
    }
}

async fn audit_count(pool: &MySqlPool, audit: AuthorizationId) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_deny_audit WHERE audit_id=?")
        .bind(audit.as_bytes().as_slice())
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn engine_intent_is_persisted_and_reconciled_only_on_checked_writer() {
    let pool = isolated_pool().await;
    let authority = authority();
    let store = UnifiedPolicyDenyAuditStore::new(&pool, &authority, DEADLINE).unwrap();
    let input = intent();
    assert!(matches!(
        store.reconcile(&input).await,
        Err(DenyAuditError::Unknown)
    ));
    let wrong =
        UnifiedDatabaseAuthority::new(id(), env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap())
            .unwrap();
    let wrong_store = UnifiedPolicyDenyAuditStore::new(&pool, &wrong, DEADLINE).unwrap();
    assert!(matches!(
        wrong_store.persist(&input).await,
        Err(DenyAuditError::Unknown)
    ));
    assert_eq!(audit_count(&pool, input.audit_id).await, 0);
    let receipt = store.persist(&input).await.unwrap();
    assert_eq!(receipt.audit_id, input.audit_id);
    assert_eq!(receipt.request_digest, input.request_digest);
    assert_eq!(receipt.evidence_digest, input.evidence_digest);
    assert_eq!(store.reconcile(&input).await.unwrap(), receipt);
    assert_eq!(store.persist(&input).await.unwrap(), receipt);
    let audited =
        UnifiedPolicyAuditedRepository::new(&UnavailableReader, &pool, &authority, DEADLINE)
            .unwrap();
    assert_eq!(audited.persist_deny(&input).await.unwrap(), receipt);
    assert_eq!(audited.reconcile_pending(&input).await.unwrap(), receipt);
    let wrong_audited =
        UnifiedPolicyAuditedRepository::new(&UnavailableReader, &pool, &wrong, DEADLINE).unwrap();
    assert!(wrong_audited.persist_deny(&input).await.is_err());
    assert!(matches!(
        wrong_store.reconcile(&input).await,
        Err(DenyAuditError::Unknown)
    ));

    let mut changes = Vec::new();
    let mut changed = input.clone();
    changed.request_digest[0] ^= 1;
    assert!(audited.persist_deny(&changed).await.is_err());
    changes.push(changed);
    let mut changed = input.clone();
    changed.evidence_digest[0] ^= 1;
    changes.push(changed);
    let mut changed = input.clone();
    changed.actor.user_card_id = id();
    changes.push(changed);
    let mut changed = input.clone();
    changed.session_id = id();
    changes.push(changed);
    let mut changed = input.clone();
    changed.action = "write".into();
    changes.push(changed);
    let mut changed = input.clone();
    changed.reason = UnifiedDenyReason::NoMatchingAllow;
    changes.push(changed);
    let mut changed = input.clone();
    changed.decided_at += 1;
    changes.push(changed);
    for changed in changes {
        assert!(matches!(
            store.reconcile(&changed).await,
            Err(DenyAuditError::Conflict)
        ));
    }
    let mut changed = input.clone();
    changed.request_digest = [0; 32];
    assert!(matches!(
        store.persist(&changed).await,
        Err(DenyAuditError::InvalidInput)
    ));
    let mut changed = input.clone();
    changed.evidence_digest = [0; 32];
    assert!(matches!(
        store.persist(&changed).await,
        Err(DenyAuditError::InvalidInput)
    ));
    assert_eq!(audit_count(&pool, input.audit_id).await, 1);
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn blocked_audit_is_unknown_and_reconciles_without_replay() {
    let pool = isolated_pool().await;
    let authority = authority();
    let store = UnifiedPolicyDenyAuditStore::new(&pool, &authority, DEADLINE).unwrap();
    let input = intent();
    let receipt = store.persist(&input).await.unwrap();
    let mut blocker = pool.begin().await.unwrap();
    sqlx::query("SELECT audit_id FROM unified_auth_deny_audit WHERE audit_id=? FOR UPDATE")
        .bind(input.audit_id.as_bytes().as_slice())
        .fetch_one(&mut *blocker)
        .await
        .unwrap();
    let short =
        UnifiedPolicyDenyAuditStore::new(&pool, &authority, Duration::from_secs(5)).unwrap();
    let observe = async {
        tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM information_schema.innodb_trx WHERE trx_state='LOCK WAIT' AND trx_query LIKE 'INSERT INTO unified_auth_deny_audit%'")
                    .fetch_one(&pool).await.unwrap();
                if count > 0 { break; }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }).await.is_ok()
    };
    let (result, waited) = tokio::join!(short.persist(&input), observe);
    blocker.rollback().await.unwrap();
    assert!(waited, "audit write did not reach the held row lock");
    assert!(matches!(result, Err(DenyAuditError::Unknown)));
    assert_eq!(store.reconcile(&input).await.unwrap(), receipt);
    assert_eq!(audit_count(&pool, input.audit_id).await, 1);
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn legacy_audit_cannot_impersonate_engine_decision() {
    let pool = isolated_pool().await;
    let authority = authority();
    let store = UnifiedPolicyDenyAuditStore::new(&pool, &authority, DEADLINE).unwrap();
    let input = intent();
    let legacy = DenyAuditIntent::prepare(DenyAuditInput {
        audit_id: input.audit_id,
        actor: input.actor,
        session_id: input.session_id,
        resource: input.resource.clone(),
        action: input.action.clone(),
        reason: DenyReason::MatchingDeny,
        target_digest: input.request_digest,
        dependencies_digest: input.evidence_digest,
        decided_at: input.decided_at,
    })
    .unwrap();
    persist_deny_audit(&pool, &legacy, DEADLINE).await.unwrap();
    assert!(matches!(
        store.persist(&input).await,
        Err(DenyAuditError::Conflict)
    ));
    assert!(matches!(
        store.reconcile(&input).await,
        Err(DenyAuditError::Conflict)
    ));
    assert_eq!(audit_count(&pool, input.audit_id).await, 1);
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn lost_commit_response_stays_unknown_and_reconciles_original_intent() {
    commit_fault_reconciles(false).await;
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn lost_post_commit_verification_stays_unknown_and_reconciles_original_intent() {
    commit_fault_reconciles(true).await;
}

async fn commit_fault_reconciles(forward_commit_response: bool) {
    let pool = isolated_pool().await;
    let authority = authority();
    let input = intent();
    let options = (*pool.connect_options()).clone();
    let upstream = format!("127.0.0.1:{}", options.get_port()).parse().unwrap();
    let (address, proxy) = commit_fault_proxy::start(upstream, forward_commit_response)
        .await
        .unwrap();
    let proxy_pool = MySqlPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(DEADLINE)
        .connect_with(
            options
                .host("127.0.0.1")
                .port(address.port())
                .ssl_mode(MySqlSslMode::Disabled),
        )
        .await
        .unwrap();
    let store =
        UnifiedPolicyDenyAuditStore::new(&proxy_pool, &authority, Duration::from_secs(8)).unwrap();
    let result = store.persist(&input).await;
    let observed_ok = tokio::time::timeout(DEADLINE, proxy)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        observed_ok,
        "proxy did not observe a successful COMMIT response"
    );
    assert!(matches!(result, Err(DenyAuditError::Unknown)));
    let independent = UnifiedPolicyDenyAuditStore::new(&pool, &authority, DEADLINE).unwrap();
    let receipt = independent.reconcile(&input).await.unwrap();
    assert_eq!(receipt.audit_id, input.audit_id);
    assert_eq!(receipt.request_digest, input.request_digest);
    assert_eq!(receipt.evidence_digest, input.evidence_digest);
    assert_eq!(audit_count(&pool, input.audit_id).await, 1);
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn lost_audit_commit_reply_is_reconciled_once_without_another_insert() {
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

    async fn packet(reader: &mut (impl AsyncRead + Unpin)) -> std::io::Result<Vec<u8>> {
        let mut header = [0_u8; 4];
        reader.read_exact(&mut header).await?;
        let len =
            usize::from(header[0]) | (usize::from(header[1]) << 8) | (usize::from(header[2]) << 16);
        let mut bytes = Vec::from(header);
        bytes.resize(len + 4, 0);
        reader.read_exact(&mut bytes[4..]).await?;
        Ok(bytes)
    }

    let pool = isolated_pool().await;
    let owner = authority();
    let input = intent();
    let options = (*pool.connect_options()).clone();
    let upstream = std::net::SocketAddr::from(([127, 0, 0, 1], options.get_port()));
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let proxy = tokio::spawn(async move {
        let (client, _) = listener.accept().await?;
        let server = tokio::net::TcpStream::connect(upstream).await?;
        let (mut client_read, mut client_write) = client.into_split();
        let (mut server_read, mut server_write) = server.into_split();
        let commit = Arc::new(AtomicBool::new(false));
        let client_commit = Arc::clone(&commit);
        let to_server = async move {
            loop {
                let bytes = match packet(&mut client_read).await {
                    Ok(value) => value,
                    Err(error) => return Err::<(), std::io::Error>(error),
                };
                if bytes.get(4..) == Some(b"\x03COMMIT".as_slice()) {
                    client_commit.store(true, Ordering::SeqCst);
                }
                server_write.write_all(&bytes).await?;
            }
        };
        let to_client = async move {
            loop {
                let bytes = packet(&mut server_read).await?;
                if commit.load(Ordering::SeqCst) {
                    if bytes.get(4) != Some(&0) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::Other,
                            "COMMIT did not succeed",
                        ));
                    }
                    return Ok::<(), std::io::Error>(());
                }
                client_write.write_all(&bytes).await?;
            }
        };
        tokio::select! { result = to_server => result?, result = to_client => result? };
        let (mut client, _) = listener.accept().await?;
        let mut server = tokio::net::TcpStream::connect(upstream).await?;
        tokio::io::copy_bidirectional(&mut client, &mut server).await?;
        Ok::<(), std::io::Error>(())
    });
    let proxy_pool = MySqlPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(DEADLINE)
        .connect_with(
            options
                .host("127.0.0.1")
                .port(address.port())
                .ssl_mode(MySqlSslMode::Disabled),
        )
        .await
        .unwrap();
    let store = UnifiedPolicyDenyAuditStore::new(&proxy_pool, &owner, DEADLINE).unwrap();
    let receipt = store.persist(&input).await.unwrap();
    assert_eq!(receipt.audit_id, input.audit_id);
    assert_eq!(receipt.request_digest, input.request_digest);
    assert_eq!(receipt.evidence_digest, input.evidence_digest);
    assert_eq!(audit_count(&pool, input.audit_id).await, 1);
    proxy_pool.close().await;
    tokio::time::timeout(DEADLINE, proxy)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
