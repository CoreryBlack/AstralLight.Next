//! MySQL concurrency and recovery checks for the publication lease protocol.

use std::time::Duration;

use astral_db::unified_publication_lease::{
    claim_publication_lease, lock_publication_lease, reconcile_publication_lease,
    reconcile_publication_lease_release, release_publication_lease, PublicationLeaseError,
    PublicationLeaseRequest,
};
use astral_types::unified_authorization::{
    AuthorizationId, PublicationScope, PublicationScopeKind,
};
use sqlx::{Connection, MySqlPool};

use super::{id, isolated_pool, CAPTURE_DEADLINE};

async fn publication_head(pool: &MySqlPool) -> PublicationScope {
    let scope = PublicationScope {
        tenant_id: id(),
        aggregate_id: id(),
        kind: PublicationScopeKind::CardBindings,
    };
    let bootstrap = id();
    let artifact = [21u8; 32];
    let commitment = [22u8; 32];
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_publication_bootstrap \
        (bootstrap_id,tenant_id,event_kind,aggregate_id,initial_source_generation,artifact_hash,approval_digest,evidence_reference,created_at) \
        VALUES (?,?,'CARD_BINDING_CHANGED',?,1,?,?,?,CAST(UNIX_TIMESTAMP() AS SIGNED))")
        .bind(bootstrap.as_bytes().as_slice()).bind(scope.tenant_id.as_bytes().as_slice())
        .bind(scope.aggregate_id.as_bytes().as_slice()).bind(artifact.as_slice())
        .bind([23u8;32].as_slice()).bind(b"isolated-test-only".as_slice())
        .execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_publication_record \
        (tenant_id,event_kind,aggregate_id,publication_revision,previous_source_generation,source_generation,event_count,previous_commitment_hash,artifact_hash,events_hash,commitment_hash,bootstrap_id,committed_at) \
        VALUES (?,'CARD_BINDING_CHANGED',?,1,0,1,0,?,?,?,?,?,CAST(UNIX_TIMESTAMP() AS SIGNED))")
        .bind(scope.tenant_id.as_bytes().as_slice()).bind(scope.aggregate_id.as_bytes().as_slice())
        .bind([0u8;32].as_slice()).bind(artifact.as_slice()).bind([0u8;32].as_slice())
        .bind(commitment.as_slice()).bind(bootstrap.as_bytes().as_slice())
        .execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_publication_head \
        (tenant_id,event_kind,aggregate_id,publication_revision,source_generation,artifact_hash,commitment_hash) \
        VALUES (?,'CARD_BINDING_CHANGED',?,1,1,?,?)")
        .bind(scope.tenant_id.as_bytes().as_slice()).bind(scope.aggregate_id.as_bytes().as_slice())
        .bind(artifact.as_slice()).bind(commitment.as_slice())
        .execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    scope
}

fn request(scope: PublicationScope, owner: &[u8], ttl: u64) -> PublicationLeaseRequest {
    PublicationLeaseRequest::new(
        scope,
        authority(),
        database(),
        owner.to_vec(),
        id(),
        Duration::from_secs(ttl),
    )
    .unwrap()
}

fn authority() -> AuthorizationId {
    std::env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID")
        .unwrap()
        .parse()
        .unwrap()
}

fn database() -> String {
    std::env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap()
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn one_owner_wins_and_stale_owner_cannot_release_successor() {
    let pool = isolated_pool().await;
    let scope = publication_head(&pool).await;
    let first = request(scope, b"worker-a", 60);
    let second = request(scope, b"worker-b", 60);
    let (left, right) = tokio::join!(
        claim_publication_lease(&pool, &first, CAPTURE_DEADLINE),
        claim_publication_lease(&pool, &second, CAPTURE_DEADLINE),
    );
    let (winner, winner_request, other_request) = match (left, right) {
        (Ok(grant), Err(PublicationLeaseError::Busy)) => (grant, &first, &second),
        (Err(PublicationLeaseError::Busy), Ok(grant)) => (grant, &second, &first),
        _ => panic!("concurrent claims did not produce exactly one owner"),
    };
    assert_eq!(winner.scope(), scope);
    assert_eq!(winner.generation().get(), 1);
    let duplicate = claim_publication_lease(&pool, winner_request, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(duplicate.generation(), winner.generation());
    assert_eq!(duplicate.expires_at(), winner.expires_at());
    let reconciled = reconcile_publication_lease(&pool, winner_request, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(reconciled.generation(), winner.generation());
    assert!(matches!(
        reconcile_publication_lease_release(&pool, &winner, CAPTURE_DEADLINE).await,
        Err(PublicationLeaseError::Unknown)
    ));
    release_publication_lease(&pool, &winner, CAPTURE_DEADLINE)
        .await
        .unwrap();
    reconcile_publication_lease_release(&pool, &winner, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let released_at: Option<i64> = sqlx::query_scalar("SELECT released_at FROM unified_auth_publication_lease_claim \
        WHERE tenant_id=? AND event_kind='CARD_BINDING_CHANGED' AND aggregate_id=? AND lease_generation=1")
        .bind(scope.tenant_id.as_bytes().as_slice()).bind(scope.aggregate_id.as_bytes().as_slice())
        .fetch_one(&pool).await.unwrap();
    assert!(released_at.is_some());
    release_publication_lease(&pool, &winner, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let repeated_at: Option<i64> = sqlx::query_scalar("SELECT released_at FROM unified_auth_publication_lease_claim \
        WHERE tenant_id=? AND event_kind='CARD_BINDING_CHANGED' AND aggregate_id=? AND lease_generation=1")
        .bind(scope.tenant_id.as_bytes().as_slice()).bind(scope.aggregate_id.as_bytes().as_slice())
        .fetch_one(&pool).await.unwrap();
    assert_eq!(released_at, repeated_at);
    assert!(matches!(
        claim_publication_lease(&pool, winner_request, CAPTURE_DEADLINE).await,
        Err(PublicationLeaseError::Stale)
    ));
    let successor = claim_publication_lease(&pool, other_request, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(successor.generation().get(), 2);
    let mut stale_connection = pool.acquire().await.unwrap();
    stale_connection.close_on_drop();
    let mut stale_tx = stale_connection.begin().await.unwrap();
    assert!(matches!(
        lock_publication_lease(&mut stale_tx, &winner, CAPTURE_DEADLINE).await,
        Err(PublicationLeaseError::Stale)
    ));
    stale_tx.rollback().await.unwrap();
    drop(stale_connection);
    assert!(matches!(
        release_publication_lease(&pool, &winner, CAPTURE_DEADLINE).await,
        Err(PublicationLeaseError::Stale)
    ));
    assert!(matches!(
        reconcile_publication_lease(&pool, winner_request, CAPTURE_DEADLINE).await,
        Err(PublicationLeaseError::Stale)
    ));
    release_publication_lease(&pool, &successor, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_publication_lease_claim \
        WHERE tenant_id=? AND event_kind='CARD_BINDING_CHANGED' AND aggregate_id=?",
    )
    .bind(scope.tenant_id.as_bytes().as_slice())
    .bind(scope.aggregate_id.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 2);
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn missing_claim_or_release_evidence_never_allows_takeover() {
    let pool = isolated_pool().await;
    let missing_claim_scope = publication_head(&pool).await;
    sqlx::query(
        "INSERT INTO unified_auth_publication_lease \
        (tenant_id,event_kind,aggregate_id,lease_generation,lease_owner,lease_token,lease_until) \
        VALUES (?,'CARD_BINDING_CHANGED',?,1,NULL,NULL,NULL)",
    )
    .bind(missing_claim_scope.tenant_id.as_bytes().as_slice())
    .bind(missing_claim_scope.aggregate_id.as_bytes().as_slice())
    .execute(&pool)
    .await
    .unwrap();
    let attempted = request(missing_claim_scope, b"worker", 60);
    assert!(matches!(
        claim_publication_lease(&pool, &attempted, CAPTURE_DEADLINE).await,
        Err(PublicationLeaseError::Unknown)
    ));

    let missing_release_scope = publication_head(&pool).await;
    let first = request(missing_release_scope, b"first-worker", 60);
    let grant = claim_publication_lease(&pool, &first, CAPTURE_DEADLINE)
        .await
        .unwrap();
    // Simulate a corrupt or out-of-protocol clear on this disposable database.
    sqlx::query("UPDATE unified_auth_publication_lease SET lease_owner=NULL, lease_token=NULL, lease_until=NULL \
        WHERE tenant_id=? AND event_kind='CARD_BINDING_CHANGED' AND aggregate_id=?")
        .bind(missing_release_scope.tenant_id.as_bytes().as_slice())
        .bind(missing_release_scope.aggregate_id.as_bytes().as_slice())
        .execute(&pool).await.unwrap();
    assert!(matches!(
        reconcile_publication_lease_release(&pool, &grant, CAPTURE_DEADLINE).await,
        Err(PublicationLeaseError::Unknown)
    ));
    let next = request(missing_release_scope, b"second-worker", 60);
    assert!(matches!(
        claim_publication_lease(&pool, &next, CAPTURE_DEADLINE).await,
        Err(PublicationLeaseError::Unknown)
    ));

    let mismatched_scope = publication_head(&pool).await;
    let original = request(mismatched_scope, b"original-worker", 60);
    let released = claim_publication_lease(&pool, &original, CAPTURE_DEADLINE)
        .await
        .unwrap();
    release_publication_lease(&pool, &released, CAPTURE_DEADLINE)
        .await
        .unwrap();
    // Model a copied or corrupted claim from another database. Production
    // permissions must prevent mutation of immutable claim identity fields.
    sqlx::query("UPDATE unified_auth_publication_lease_claim SET authority_database=? \
        WHERE tenant_id=? AND event_kind='CARD_BINDING_CHANGED' AND aggregate_id=? AND lease_generation=1")
        .bind(b"other_database".as_slice())
        .bind(mismatched_scope.tenant_id.as_bytes().as_slice())
        .bind(mismatched_scope.aggregate_id.as_bytes().as_slice())
        .execute(&pool).await.unwrap();
    let replacement = request(mismatched_scope, b"replacement-worker", 60);
    assert!(matches!(
        claim_publication_lease(&pool, &replacement, CAPTURE_DEADLINE).await,
        Err(PublicationLeaseError::Unknown)
    ));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn fenced_transaction_blocks_release_until_it_ends() {
    let pool = isolated_pool().await;
    let scope = publication_head(&pool).await;
    let requested = request(scope, b"fenced-worker", 60);
    let grant = claim_publication_lease(&pool, &requested, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let duplicate = reconcile_publication_lease(&pool, &requested, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let mut connection = pool.acquire().await.unwrap();
    connection.close_on_drop();
    let mut tx = connection.begin().await.unwrap();
    let (worker, observed_wait) = {
        let mut locked = lock_publication_lease(&mut tx, &grant, CAPTURE_DEADLINE)
            .await
            .unwrap();
        let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
            .fetch_one(&mut **locked.transaction())
            .await
            .unwrap();
        assert!(now < grant.expires_at());
        locked.recheck().await.unwrap();
        let worker_pool = pool.clone();
        let worker = tokio::spawn(async move {
            release_publication_lease(&worker_pool, &duplicate, CAPTURE_DEADLINE).await
        });
        let observed_wait = tokio::time::timeout(Duration::from_secs(12), async {
            loop {
                let waiters: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM information_schema.innodb_trx \
                    WHERE trx_state='LOCK WAIT' AND trx_query LIKE 'SELECT publication_revision FROM unified_auth_publication_head%'")
                    .fetch_one(&pool).await.unwrap();
                if waiters > 0 { break; }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }).await.is_ok();
        (worker, observed_wait)
    };
    assert!(observed_wait, "release did not wait on the guarded head");
    assert!(
        !worker.is_finished(),
        "dropping the guard must not end its transaction"
    );
    tx.rollback().await.unwrap();
    drop(connection);
    worker.await.unwrap().unwrap();
    reconcile_publication_lease_release(&pool, &grant, CAPTURE_DEADLINE)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn expired_lease_reconciles_stale_before_takeover() {
    let pool = isolated_pool().await;
    let scope = publication_head(&pool).await;
    let first = request(scope, b"worker-before-restart", 20);
    let second = request(scope, b"worker-after-restart", 60);
    let old = claim_publication_lease(&pool, &first, CAPTURE_DEADLINE)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(35), async {
        loop {
            let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
                .fetch_one(&pool)
                .await
                .unwrap();
            if now >= old.expires_at() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("database time did not reach lease expiry");
    assert!(matches!(
        reconcile_publication_lease(&pool, &first, CAPTURE_DEADLINE).await,
        Err(PublicationLeaseError::Stale)
    ));
    let next = claim_publication_lease(&pool, &second, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(next.generation().get(), old.generation().get() + 1);
    assert!(matches!(
        release_publication_lease(&pool, &old, CAPTURE_DEADLINE).await,
        Err(PublicationLeaseError::Stale)
    ));
    release_publication_lease(&pool, &next, CAPTURE_DEADLINE)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn token_reuse_with_other_owner_or_scope_is_a_conflict() {
    let pool = isolated_pool().await;
    let first_scope = publication_head(&pool).await;
    let other_scope = publication_head(&pool).await;
    let missing_scope = PublicationScope {
        tenant_id: id(),
        aggregate_id: id(),
        kind: PublicationScopeKind::CardBindings,
    };
    let missing = request(missing_scope, b"worker-missing", 60);
    assert!(matches!(
        claim_publication_lease(&pool, &missing, CAPTURE_DEADLINE).await,
        Err(PublicationLeaseError::MissingHead)
    ));
    assert!(sqlx::query(
        "INSERT INTO unified_auth_publication_lease \
        (tenant_id,event_kind,aggregate_id,lease_generation,lease_owner,lease_token,lease_until) \
        VALUES (?,'CARD_BINDING_CHANGED',?,1,?,?,CAST(UNIX_TIMESTAMP() AS SIGNED)+60)"
    )
    .bind(missing_scope.tenant_id.as_bytes().as_slice())
    .bind(missing_scope.aggregate_id.as_bytes().as_slice())
    .bind(b"worker-missing".as_slice())
    .bind(id().into_bytes().to_vec())
    .execute(&pool)
    .await
    .is_err());
    let token = id();
    let first = PublicationLeaseRequest::new(
        first_scope,
        authority(),
        database(),
        b"worker-a".to_vec(),
        token,
        Duration::from_secs(60),
    )
    .unwrap();
    let wrong_owner = PublicationLeaseRequest::new(
        first_scope,
        authority(),
        database(),
        b"worker-b".to_vec(),
        token,
        Duration::from_secs(60),
    )
    .unwrap();
    let wrong_scope = PublicationLeaseRequest::new(
        other_scope,
        authority(),
        database(),
        b"worker-a".to_vec(),
        token,
        Duration::from_secs(60),
    )
    .unwrap();
    let wrong_ttl = PublicationLeaseRequest::new(
        first_scope,
        authority(),
        database(),
        b"worker-a".to_vec(),
        token,
        Duration::from_secs(59),
    )
    .unwrap();
    let grant = claim_publication_lease(&pool, &first, CAPTURE_DEADLINE)
        .await
        .unwrap();
    for invalid in [&wrong_owner, &wrong_scope, &wrong_ttl] {
        assert!(matches!(
            claim_publication_lease(&pool, invalid, CAPTURE_DEADLINE).await,
            Err(PublicationLeaseError::Conflict)
        ));
    }
    release_publication_lease(&pool, &grant, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert!(matches!(
        claim_publication_lease(&pool, &first, CAPTURE_DEADLINE).await,
        Err(PublicationLeaseError::Stale)
    ));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn blocked_claim_returns_unknown_without_manufacturing_a_receipt() {
    let pool = isolated_pool().await;
    let scope = publication_head(&pool).await;
    let requested = request(scope, b"blocked-worker", 60);
    let mut blocker = pool.begin().await.unwrap();
    sqlx::query(
        "SELECT publication_revision FROM unified_auth_publication_head \
        WHERE tenant_id=? AND event_kind='CARD_BINDING_CHANGED' AND aggregate_id=? FOR UPDATE",
    )
    .bind(scope.tenant_id.as_bytes().as_slice())
    .bind(scope.aggregate_id.as_bytes().as_slice())
    .fetch_one(&mut *blocker)
    .await
    .unwrap();
    let worker_pool = pool.clone();
    let worker_request = requested.clone();
    let worker = tokio::spawn(async move {
        claim_publication_lease(&worker_pool, &worker_request, Duration::from_secs(10)).await
    });
    let observed_wait = tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            let waiters: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM information_schema.innodb_trx \
                WHERE trx_state='LOCK WAIT' AND trx_query LIKE 'SELECT publication_revision FROM unified_auth_publication_head%'")
                .fetch_one(&pool).await.unwrap();
            if waiters > 0 { break; }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }).await.is_ok();
    let result = worker.await.unwrap();
    blocker.rollback().await.unwrap();
    assert!(observed_wait, "claim did not reach the database lock wait");
    assert!(matches!(result, Err(PublicationLeaseError::Unknown)));
    assert!(matches!(
        reconcile_publication_lease(&pool, &requested, CAPTURE_DEADLINE).await,
        Err(PublicationLeaseError::Unknown)
    ));
    let next = request(scope, b"fresh-worker", 60);
    let grant = claim_publication_lease(&pool, &next, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(grant.generation().get(), 1);
    release_publication_lease(&pool, &grant, CAPTURE_DEADLINE)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn database_time_before_claim_stays_unknown() {
    let pool = isolated_pool().await;
    let scope = publication_head(&pool).await;
    let token = id();
    let original = PublicationLeaseRequest::new(
        scope,
        authority(),
        database(),
        b"clock-owner".to_vec(),
        token,
        Duration::from_secs(60),
    )
    .unwrap();
    let replacement = request(scope, b"replacement", 60);
    // Seed a future claim directly in the isolated fixture to model an
    // authoritative clock moving behind the already committed claim.
    let mut tx = pool.begin().await.unwrap();
    let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    let claimed_at = now + 3600;
    let until = claimed_at + 60;
    sqlx::query(
        "INSERT INTO unified_auth_publication_lease \
        (tenant_id,event_kind,aggregate_id,lease_generation,lease_owner,lease_token,lease_until) \
        VALUES (?,'CARD_BINDING_CHANGED',?,1,?,?,?)",
    )
    .bind(scope.tenant_id.as_bytes().as_slice())
    .bind(scope.aggregate_id.as_bytes().as_slice())
    .bind(b"clock-owner".as_slice())
    .bind(token.as_bytes().as_slice())
    .bind(until)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query("INSERT INTO unified_auth_publication_lease_claim \
        (lease_token,authority_id,authority_database,tenant_id,event_kind,aggregate_id,lease_owner,lease_generation,lease_seconds,claimed_at,lease_until) \
        VALUES (?,?,?,?,'CARD_BINDING_CHANGED',?,?,1,60,?,?)")
        .bind(token.as_bytes().as_slice()).bind(authority().into_bytes().to_vec())
        .bind(database().into_bytes())
        .bind(scope.tenant_id.as_bytes().as_slice())
        .bind(scope.aggregate_id.as_bytes().as_slice()).bind(b"clock-owner".as_slice())
        .bind(claimed_at).bind(until).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    assert!(matches!(
        reconcile_publication_lease(&pool, &original, CAPTURE_DEADLINE).await,
        Err(PublicationLeaseError::Unknown)
    ));
    assert!(matches!(
        claim_publication_lease(&pool, &replacement, CAPTURE_DEADLINE).await,
        Err(PublicationLeaseError::Unknown)
    ));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn wrong_authority_and_read_only_server_never_issue_a_lease() {
    let pool = isolated_pool().await;
    let scope = publication_head(&pool).await;
    let token = id();
    let wrong = PublicationLeaseRequest::new(
        scope,
        id(),
        database(),
        b"authority-check".to_vec(),
        token,
        Duration::from_secs(60),
    )
    .unwrap();
    assert!(matches!(
        claim_publication_lease(&pool, &wrong, CAPTURE_DEADLINE).await,
        Err(PublicationLeaseError::Unknown)
    ));
    let wrong_database = PublicationLeaseRequest::new(
        scope,
        authority(),
        "astral_rehearsal_another".into(),
        b"authority-check".to_vec(),
        token,
        Duration::from_secs(60),
    )
    .unwrap();
    assert!(matches!(
        claim_publication_lease(&pool, &wrong_database, CAPTURE_DEADLINE).await,
        Err(PublicationLeaseError::Unknown)
    ));
    let correct = PublicationLeaseRequest::new(
        scope,
        authority(),
        database(),
        b"authority-check".to_vec(),
        token,
        Duration::from_secs(60),
    )
    .unwrap();
    let mut control = pool.acquire().await.unwrap();
    control.close_on_drop();
    sqlx::query("SET GLOBAL super_read_only=ON")
        .execute(&mut *control)
        .await
        .unwrap();
    let result = claim_publication_lease(&pool, &correct, CAPTURE_DEADLINE).await;
    let restore_super = sqlx::query("SET GLOBAL super_read_only=OFF")
        .execute(&mut *control)
        .await;
    let restore_read_only = sqlx::query("SET GLOBAL read_only=OFF")
        .execute(&mut *control)
        .await;
    assert!(
        restore_super.is_ok() && restore_read_only.is_ok(),
        "isolated server flags were not restored"
    );
    assert!(matches!(result, Err(PublicationLeaseError::Unknown)));
    drop(control);
    let grant = claim_publication_lease(&pool, &correct, CAPTURE_DEADLINE)
        .await
        .unwrap();
    release_publication_lease(&pool, &grant, CAPTURE_DEADLINE)
        .await
        .unwrap();
}
