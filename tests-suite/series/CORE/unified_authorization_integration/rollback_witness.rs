//! Isolated, two-MySQL candidate checks; neither database may be production.

use std::{env, net::IpAddr, num::NonZeroU64, str::FromStr, sync::Arc};

use astral_db::{
    unified_governance_keys::{
        governance_key_signature_message, GovernanceKeyRecord, GovernanceKeySet,
        GovernanceKeyStatus,
    },
    unified_rollback_roots::RootKeySchedule,
    unified_rollback_source::{compare_rollback_observations, RollbackSourceWriter},
    unified_rollback_transaction::{RollbackOutcome, RollbackProtectedWriteCoordinator},
    unified_rollback_witness::{
        completion_signature_message, genesis_signature_message, IndependentRollbackWitness,
        MySqlSingleNodeRollbackMaintenanceFence, RollbackGenesisRequest, RollbackRotationFence,
        RootRotationPlan, WitnessError, WitnessOperationObservation,
    },
    UnifiedDatabaseAuthority,
};
use astral_types::unified_authorization::{
    AuthorizationId, RollbackCheckpoint, RollbackTransition, SignedRollbackTransition,
};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use sqlx::{
    mysql::{MySqlConnectOptions, MySqlPoolOptions},
    MySqlPool, Row,
};

use super::{id, isolated_pool, CAPTURE_DEADLINE};

pub(crate) async fn witness_pool() -> (MySqlPool, UnifiedDatabaseAuthority) {
    let database =
        env::var("ASTRAL_WITNESS_TEST_DATABASE").expect("isolated witness database required");
    assert!(database.starts_with("astral_witness_test") && database.len() <= 64);
    let uuid = env::var("ASTRAL_WITNESS_TEST_SERVER_UUID").expect("witness UUID required");
    let url = env::var("ASTRAL_WITNESS_TEST_DATABASE_URL").expect("isolated witness URL required");
    assert!(!url.contains('?') && !url.contains('#'));
    let options = MySqlConnectOptions::from_str(&url).unwrap();
    assert!(
        options.get_host() == "localhost"
            || options
                .get_host()
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    );
    assert!(options.get_socket().is_none());
    assert_eq!(options.get_database(), Some(database.as_str()));
    let pool = MySqlPoolOptions::new()
        .max_connections(4)
        .connect_with(options)
        .await
        .unwrap();
    let row = sqlx::query(
        "SELECT CAST(@@server_uuid AS CHAR) AS server_uuid, DATABASE() AS database_name",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(row.try_get::<String, _>("server_uuid").unwrap(), uuid);
    assert_eq!(row.try_get::<String, _>("database_name").unwrap(), database);
    let authority = UnifiedDatabaseAuthority::new(uuid.parse().unwrap(), database).unwrap();
    (pool, authority)
}

fn n(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).unwrap()
}

fn source_digest(value: u64) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"rollback-witness-isolated-fixture\0");
    digest.update(value.to_be_bytes());
    digest.finalize().into()
}

fn signed(root: &SigningKey, transition: RollbackTransition) -> SignedRollbackTransition {
    SignedRollbackTransition {
        signature: root.sign(&transition.signature_message()).to_bytes(),
        transition,
    }
}

#[tokio::test]
#[ignore = "requires the isolated source MySQL instance used by unified authorization integration"]
async fn mysql_rotation_fence_shares_the_single_node_writer_lease() {
    let pool = isolated_pool().await;
    let source_authority = UnifiedDatabaseAuthority::new(
        env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID")
            .unwrap()
            .parse()
            .unwrap(),
        env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
    )
    .unwrap();
    let operation_id = id();
    let schedule_commitment = source_digest(120);
    let lease_name = astral_db::memory_projection_hub::SINGLE_NODE_WRITER_LEASE_NAME;

    let mut active_writer = pool.acquire().await.unwrap();
    let writer_lock: Option<i64> = sqlx::query_scalar("SELECT GET_LOCK(?, 0)")
        .bind(lease_name)
        .fetch_one(&mut *active_writer)
        .await
        .unwrap();
    assert_eq!(writer_lock, Some(1));
    assert!(MySqlSingleNodeRollbackMaintenanceFence::acquire(
        &pool,
        source_authority.clone(),
        operation_id,
        schedule_commitment,
    )
    .await
    .is_err());
    let writer_release: Option<i64> = sqlx::query_scalar("SELECT RELEASE_LOCK(?)")
        .bind(lease_name)
        .fetch_one(&mut *active_writer)
        .await
        .unwrap();
    assert_eq!(writer_release, Some(1));
    drop(active_writer);

    let mut fence = MySqlSingleNodeRollbackMaintenanceFence::acquire(
        &pool,
        source_authority,
        operation_id,
        schedule_commitment,
    )
    .await
    .unwrap();
    fence.revalidate(&schedule_commitment).await.unwrap();
    assert!(fence.revalidate(&source_digest(121)).await.is_err());

    let mut competing_writer = pool.acquire().await.unwrap();
    let competing_lock: Option<i64> = sqlx::query_scalar("SELECT GET_LOCK(?, 0)")
        .bind(lease_name)
        .fetch_one(&mut *competing_writer)
        .await
        .unwrap();
    assert_eq!(competing_lock, Some(0));

    fence.release().await.unwrap();
    let acquired_after_release: Option<i64> = sqlx::query_scalar("SELECT GET_LOCK(?, 0)")
        .bind(lease_name)
        .fetch_one(&mut *competing_writer)
        .await
        .unwrap();
    assert_eq!(acquired_after_release, Some(1));
    let released_after_test: Option<i64> = sqlx::query_scalar("SELECT RELEASE_LOCK(?)")
        .bind(lease_name)
        .fetch_one(&mut *competing_writer)
        .await
        .unwrap();
    assert_eq!(released_after_test, Some(1));
}

struct TestRollbackRotationFence {
    source: [u8; 32],
    operation: AuthorizationId,
    schedule: [u8; 32],
}

#[async_trait::async_trait]
impl RollbackRotationFence for TestRollbackRotationFence {
    fn source_authority(&self) -> [u8; 32] {
        self.source
    }

    fn operation_id(&self) -> AuthorizationId {
        self.operation
    }

    async fn revalidate(&mut self, schedule_commitment: &[u8; 32]) -> Result<(), WitnessError> {
        if schedule_commitment == &self.schedule {
            Ok(())
        } else {
            Err(WitnessError::Conflict)
        }
    }
}

pub(crate) struct GovernanceRotationFixture<'a> {
    pub pool: &'a MySqlPool,
    pub authority: &'a UnifiedDatabaseAuthority,
    pub source: &'a RollbackSourceWriter,
    pub witness: &'a IndependentRollbackWitness,
    pub root: &'a SigningKey,
    pub signer: &'a SigningKey,
    pub initial_intent: &'a SignedRollbackTransition,
}

/// Check actual staged governance with a separate witness; test keys and
/// manually signed intents do not establish a production policy or fence.
pub(crate) async fn assert_governance_rotation(f: GovernanceRotationFixture<'_>) {
    let completion = f
        .root
        .sign(&completion_signature_message(&f.initial_intent.transition))
        .to_bytes();
    f.witness
        .finalize(f.initial_intent, &completion)
        .await
        .unwrap();
    verify_governance_rotation(&f, true).await;
    // The head binds the root schedule before a key observation is issued.
    let (other_pool, witness_authority) = witness_pool().await;
    let other_root = SigningKey::from_bytes(&[75; 32]);
    let wrong_root = IndependentRollbackWitness::new(
        other_pool,
        witness_authority.clone(),
        f.authority,
        other_root.verifying_key().to_bytes(),
        CAPTURE_DEADLINE,
    )
    .unwrap();
    assert!(matches!(
        wrong_root.observe_current_keyset().await,
        Err(astral_db::unified_rollback_witness::WitnessError::Unknown)
    ));
    assert!(wrong_root
        .recover_operation(f.initial_intent.transition.operation_id())
        .await
        .is_err());
    let previous = f.initial_intent.transition.previous();
    let committed = f.initial_intent.transition.next();
    sqlx::query("UPDATE unified_auth_rollback_head SET generation=?,source_commitment=?,keyset_commitment=?,operation_id=NULL WHERE source_authority=?")
        .bind(previous.generation.get()).bind(previous.source_commitment.as_slice())
        .bind(previous.keyset_commitment.as_slice()).bind(f.authority.fingerprint().as_slice())
        .execute(f.pool).await.unwrap();
    verify_governance_rotation(&f, false).await;
    sqlx::query("UPDATE unified_auth_rollback_head SET generation=?,source_commitment=?,keyset_commitment=?,operation_id=? WHERE source_authority=?")
        .bind(committed.generation.get()).bind(committed.source_commitment.as_slice())
        .bind(committed.keyset_commitment.as_slice()).bind(f.initial_intent.transition.operation_id().as_bytes().as_slice())
        .bind(f.authority.fingerprint().as_slice()).execute(f.pool).await.unwrap();
    let signature: Vec<u8> = sqlx::query_scalar(
        "SELECT signature FROM unified_auth_witnessed_governance WHERE batch_id=?",
    )
    .bind(
        f.initial_intent
            .transition
            .operation_id()
            .as_bytes()
            .as_slice(),
    )
    .fetch_one(f.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE unified_auth_witnessed_governance SET signature=? WHERE batch_id=?")
        .bind([0u8; 64].as_slice())
        .bind(
            f.initial_intent
                .transition
                .operation_id()
                .as_bytes()
                .as_slice(),
        )
        .execute(f.pool)
        .await
        .unwrap();
    verify_governance_rotation(&f, false).await;
    sqlx::query("UPDATE unified_auth_witnessed_governance SET signature=? WHERE batch_id=?")
        .bind(signature)
        .bind(
            f.initial_intent
                .transition
                .operation_id()
                .as_bytes()
                .as_slice(),
        )
        .execute(f.pool)
        .await
        .unwrap();
    verify_governance_rotation(&f, true).await;
    let old = GovernanceKeyRecord::new(
        f.signer.verifying_key().to_bytes(),
        GovernanceKeyStatus::Retired {
            first: n(1),
            last: n(2),
        },
    )
    .unwrap();
    let next_signer = SigningKey::from_bytes(&[79; 32]);
    let next = GovernanceKeyRecord::new(
        next_signer.verifying_key().to_bytes(),
        GovernanceKeyStatus::Active { first: n(3) },
    )
    .unwrap();
    let rotated =
        GovernanceKeySet::prepare(f.authority.fingerprint(), [old.clone(), next.clone()]).unwrap();
    let rotation = signed(
        f.root,
        RollbackTransition::prepare(
            f.authority.fingerprint(),
            id(),
            *f.initial_intent.transition.next(),
            [80; 32],
            *rotated.commitment(),
        )
        .unwrap(),
    );
    f.witness.reserve(&rotation, &rotated).await.unwrap();
    let mut tx = f.pool.begin().await.unwrap();
    f.source.stage_transition(&mut tx, &rotation).await.unwrap();
    tx.commit().await.unwrap();
    f.witness
        .finalize(
            &rotation,
            &f.root
                .sign(&completion_signature_message(&rotation.transition))
                .to_bytes(),
        )
        .await
        .unwrap();
    verify_governance_rotation(&f, true).await;

    let compromised = GovernanceKeyRecord::new(
        f.signer.verifying_key().to_bytes(),
        GovernanceKeyStatus::Compromised,
    )
    .unwrap();
    let quarantined =
        GovernanceKeySet::prepare(f.authority.fingerprint(), [compromised, next]).unwrap();
    let quarantine = signed(
        f.root,
        RollbackTransition::prepare(
            f.authority.fingerprint(),
            id(),
            *rotation.transition.next(),
            [81; 32],
            *quarantined.commitment(),
        )
        .unwrap(),
    );
    f.witness.reserve(&quarantine, &quarantined).await.unwrap();
    let mut tx = f.pool.begin().await.unwrap();
    f.source
        .stage_transition(&mut tx, &quarantine)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    f.witness
        .finalize(
            &quarantine,
            &f.root
                .sign(&completion_signature_message(&quarantine.transition))
                .to_bytes(),
        )
        .await
        .unwrap();
    verify_governance_rotation(&f, false).await;
}

async fn verify_governance_rotation(f: &GovernanceRotationFixture<'_>, expect_ok: bool) {
    let recovered = f
        .witness
        .recover_operation(f.initial_intent.transition.operation_id())
        .await
        .unwrap();
    let keys = f.witness.observe_current_keyset().await.unwrap();
    let mut tx = f.pool.begin().await.unwrap();
    let result =
        astral_db::unified_atomic_commit::observe_witnessed_atomic_governance_in_transaction(
            &mut tx,
            f.authority,
            &recovered,
            &keys,
            64,
            CAPTURE_DEADLINE,
        )
        .await;
    tx.rollback().await.unwrap();
    assert_eq!(result.is_ok(), expect_ok);
}

#[tokio::test]
#[ignore = "requires two distinct guarded MySQL instances with isolated fresh schemas"]
async fn witness_detects_source_snapshot_rollback_and_key_rotation_is_epoch_bound() {
    let source_pool = isolated_pool().await;
    let (witness_pool, witness_authority) = witness_pool().await;
    let source_authority = UnifiedDatabaseAuthority::new(
        env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID")
            .unwrap()
            .parse()
            .unwrap(),
        env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
    )
    .unwrap();
    assert_ne!(source_authority.server_id(), witness_authority.server_id());
    let root = SigningKey::from_bytes(&[71; 32]);
    let old = SigningKey::from_bytes(&[72; 32]);
    let new = SigningKey::from_bytes(&[73; 32]);
    let old_active = GovernanceKeyRecord::new(
        old.verifying_key().to_bytes(),
        GovernanceKeyStatus::Active { first: n(1) },
    )
    .unwrap();
    let old_retired = GovernanceKeyRecord::new(
        old.verifying_key().to_bytes(),
        GovernanceKeyStatus::Retired {
            first: n(1),
            last: n(1),
        },
    )
    .unwrap();
    let new_active = GovernanceKeyRecord::new(
        new.verifying_key().to_bytes(),
        GovernanceKeyStatus::Active { first: n(2) },
    )
    .unwrap();
    let first_keys =
        GovernanceKeySet::prepare(source_authority.fingerprint(), [old_active.clone()]).unwrap();
    let next_keys = GovernanceKeySet::prepare(
        source_authority.fingerprint(),
        [old_retired.clone(), new_active.clone()],
    )
    .unwrap();
    let first = RollbackCheckpoint {
        generation: n(1),
        source_commitment: source_digest(10),
        keyset_commitment: *first_keys.commitment(),
    };
    let planned = RollbackTransition::prepare(
        source_authority.fingerprint(),
        id(),
        first,
        source_digest(11),
        *next_keys.commitment(),
    )
    .unwrap();
    let next = *planned.next();
    let source = RollbackSourceWriter::new(
        source_authority.clone(),
        root.verifying_key().to_bytes(),
        CAPTURE_DEADLINE,
    )
    .unwrap();
    let witness = IndependentRollbackWitness::new(
        witness_pool.clone(),
        witness_authority.clone(),
        &source_authority,
        root.verifying_key().to_bytes(),
        CAPTURE_DEADLINE,
    )
    .unwrap();
    let initial_roots = RootKeySchedule::single_root(
        source_authority.fingerprint(),
        witness_authority.fingerprint(),
        root.verifying_key().to_bytes(),
    )
    .unwrap();
    let genesis_schedule_pin = initial_roots.commitment_at(first.generation.get());
    let request_guard =
        astral_db::unified_rollback_request_guard::UnifiedRollbackRequestGuard::new(
            source_pool.clone(),
            source_authority.clone(),
            witness_pool.clone(),
            witness_authority.clone(),
            initial_roots.clone(),
            CAPTURE_DEADLINE,
        )
        .unwrap();
    assert!(IndependentRollbackWitness::new(
        witness_pool.clone(),
        source_authority.clone(),
        &source_authority,
        root.verifying_key().to_bytes(),
        CAPTURE_DEADLINE
    )
    .is_err());
    sqlx::query(
        "CREATE TABLE rollback_test_value (id INT PRIMARY KEY,value BIGINT NOT NULL) ENGINE=InnoDB",
    )
    .execute(&source_pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO rollback_test_value (id,value) VALUES (1,10)")
        .execute(&source_pool)
        .await
        .unwrap();
    let genesis_operation = id();
    let mut genesis_fence = TestRollbackRotationFence {
        source: source_authority.fingerprint(),
        operation: genesis_operation,
        schedule: genesis_schedule_pin,
    };
    witness
        .provision_rollback_genesis(
            &source_pool,
            &source_authority,
            RollbackGenesisRequest {
                checkpoint: first,
                keys: &first_keys,
                operation_id: genesis_operation,
                signer: &root,
            },
            &mut genesis_fence,
        )
        .await
        .unwrap();
    let mut tx = source_pool.begin().await.unwrap();
    let genesis = source.observe_in_transaction(&mut tx).await.unwrap();
    tx.rollback().await.unwrap();
    compare_rollback_observations(&genesis, &witness.observe_head().await.unwrap()).unwrap();
    request_guard.check().await.unwrap();

    let transition = signed(&root, planned);
    let mut forged = transition.clone();
    forged.signature[0] ^= 1;
    assert!(witness.reserve(&forged, &next_keys).await.is_err());
    witness.reserve(&transition, &next_keys).await.unwrap();
    let reservation = witness
        .observe_reserved(transition.transition.operation_id())
        .await
        .unwrap();
    assert_eq!(reservation.signed(), &transition);
    assert_eq!(reservation.keys().commitment(), next_keys.commitment());
    assert!(reservation.is_live());
    assert_eq!(
        witness
            .reobserve_reserved(&reservation)
            .await
            .unwrap()
            .signed(),
        &transition
    );
    assert_eq!(
        witness.observe_operation(&transition).await.unwrap(),
        WitnessOperationObservation::Pending
    );
    assert!(
        compare_rollback_observations(&genesis, &witness.observe_head().await.unwrap()).is_err()
    );
    assert!(witness.observe_current_keyset().await.is_err());
    assert!(witness
        .finalize(&transition, &transition.signature)
        .await
        .is_err());
    let mut tx = source_pool.begin().await.unwrap();
    sqlx::query("UPDATE rollback_test_value SET value=11 WHERE id=1")
        .execute(&mut *tx)
        .await
        .unwrap();
    source.stage_transition(&mut tx, &transition).await.unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(
        witness.observe_operation(&transition).await.unwrap(),
        WitnessOperationObservation::Pending
    );

    // The previous transaction is known rolled back; retain the same reserved
    // operation while staging a fresh source transaction in this fixture.
    let mut tx = source_pool.begin().await.unwrap();
    sqlx::query("UPDATE rollback_test_value SET value=11 WHERE id=1")
        .execute(&mut *tx)
        .await
        .unwrap();
    source.stage_transition(&mut tx, &transition).await.unwrap();
    tx.commit().await.unwrap();
    let stale_reservation = witness
        .observe_reserved(transition.transition.operation_id())
        .await
        .unwrap();
    let completion = root
        .sign(&completion_signature_message(&transition.transition))
        .to_bytes();
    witness.finalize(&transition, &completion).await.unwrap();
    assert!(stale_reservation.is_live());
    assert!(witness
        .reobserve_reserved(&stale_reservation)
        .await
        .is_err());
    assert!(witness
        .observe_reserved(transition.transition.operation_id())
        .await
        .is_err());
    let persisted = witness.observe_current_keyset().await.unwrap();
    assert_eq!(persisted.keys().commitment(), next_keys.commitment());
    assert_eq!(
        witness.observe_operation(&transition).await.unwrap(),
        WitnessOperationObservation::Current
    );
    let mut tx = source_pool.begin().await.unwrap();
    let current = source.observe_in_transaction(&mut tx).await.unwrap();
    tx.rollback().await.unwrap();
    compare_rollback_observations(&current, &witness.observe_head().await.unwrap()).unwrap();
    let payload = [42; 32];
    let old_signature = old
        .sign(
            &governance_key_signature_message(
                &source_authority.fingerprint(),
                old_retired.id(),
                n(1),
                &payload,
            )
            .unwrap(),
        )
        .to_bytes();
    let new_signature = new
        .sign(
            &governance_key_signature_message(
                &source_authority.fingerprint(),
                new_active.id(),
                n(2),
                &payload,
            )
            .unwrap(),
        )
        .to_bytes();
    assert!(persisted
        .keys()
        .verify_at(old_retired.id(), n(1), &payload, &old_signature)
        .is_ok());
    assert!(persisted
        .keys()
        .verify_at(old_retired.id(), n(2), &payload, &old_signature)
        .is_err());
    assert!(persisted
        .keys()
        .verify_at(new_active.id(), n(2), &payload, &new_signature)
        .is_ok());
    sqlx::query("UPDATE unified_witness_key SET public_key=? WHERE source_authority=? AND keyset_commitment=? AND key_id=?")
        .bind([8u8; 32].as_slice()).bind(source_authority.fingerprint().as_slice())
        .bind(next.keyset_commitment.as_slice()).bind(old_retired.id().as_slice())
        .execute(&witness_pool).await.unwrap();
    assert!(witness.observe_current_keyset().await.is_err());
    sqlx::query("UPDATE unified_witness_key SET public_key=? WHERE source_authority=? AND keyset_commitment=? AND key_id=?")
        .bind(old_retired.public_key().as_slice()).bind(source_authority.fingerprint().as_slice())
        .bind(next.keyset_commitment.as_slice()).bind(old_retired.id().as_slice())
        .execute(&witness_pool).await.unwrap();
    assert!(witness.observe_current_keyset().await.is_ok());
    let compromised = GovernanceKeyRecord::new(
        old.verifying_key().to_bytes(),
        GovernanceKeyStatus::Compromised,
    )
    .unwrap();
    let quarantine = GovernanceKeySet::prepare(
        source_authority.fingerprint(),
        [compromised, new_active.clone()],
    )
    .unwrap();
    assert!(quarantine
        .verify_at(old_retired.id(), n(1), &payload, &old_signature)
        .is_err());

    // Model restoring the entire protected source to its earlier valid state:
    // data and marker both rewind, while the separate witness remains at 2.
    let mut tx = source_pool.begin().await.unwrap();
    sqlx::query("UPDATE rollback_test_value SET value=10 WHERE id=1")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE unified_auth_rollback_head SET generation=1,source_commitment=?,keyset_commitment=?,operation_id=NULL WHERE source_authority=?")
        .bind(first.source_commitment.as_slice()).bind(first.keyset_commitment.as_slice())
        .bind(source_authority.fingerprint().as_slice()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let mut tx = source_pool.begin().await.unwrap();
    let rolled_back = source.observe_in_transaction(&mut tx).await.unwrap();
    tx.rollback().await.unwrap();
    assert!(
        compare_rollback_observations(&rolled_back, &witness.observe_head().await.unwrap())
            .is_err()
    );
    assert!(request_guard.check().await.is_err());
    assert_eq!(
        witness.observe_operation(&transition).await.unwrap(),
        WitnessOperationObservation::Current
    );

    // Restore the fixture's committed source state before racing two distinct
    // signed successors. Only one may own the durable pending slot.
    let mut tx = source_pool.begin().await.unwrap();
    sqlx::query("UPDATE rollback_test_value SET value=11 WHERE id=1")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE unified_auth_rollback_head SET generation=2,source_commitment=?,keyset_commitment=?,operation_id=? WHERE source_authority=?")
        .bind(next.source_commitment.as_slice()).bind(next.keyset_commitment.as_slice())
        .bind(transition.transition.operation_id().as_bytes().as_slice())
        .bind(source_authority.fingerprint().as_slice()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let a = signed(
        &root,
        RollbackTransition::prepare(
            source_authority.fingerprint(),
            id(),
            next,
            source_digest(12),
            next.keyset_commitment,
        )
        .unwrap(),
    );
    let b = signed(
        &root,
        RollbackTransition::prepare(
            source_authority.fingerprint(),
            id(),
            next,
            source_digest(13),
            next.keyset_commitment,
        )
        .unwrap(),
    );
    let (result_a, result_b) = tokio::join!(
        witness.reserve(&a, &next_keys),
        witness.reserve(&b, &next_keys)
    );
    assert_ne!(result_a.is_ok(), result_b.is_ok());
    let (selected, selected_value) = if result_a.is_ok() {
        (&a, 12_i64)
    } else {
        (&b, 13_i64)
    };
    assert_eq!(
        witness.observe_operation(selected).await.unwrap(),
        WitnessOperationObservation::Pending
    );
    drop(witness);
    let witness = IndependentRollbackWitness::new(
        witness_pool.clone(),
        witness_authority.clone(),
        &source_authority,
        root.verifying_key().to_bytes(),
        CAPTURE_DEADLINE,
    )
    .unwrap();
    assert_eq!(
        witness.observe_operation(selected).await.unwrap(),
        WitnessOperationObservation::Pending
    );
    let recovered = witness
        .recover_operation(selected.transition.operation_id())
        .await
        .unwrap();
    assert_eq!(recovered.signed(), selected);
    assert_eq!(
        recovered.observation(),
        WitnessOperationObservation::Pending
    );
    assert!(
        compare_rollback_observations(&current, &witness.observe_head().await.unwrap()).is_err()
    );
    let mut tx = source_pool.begin().await.unwrap();
    sqlx::query("UPDATE rollback_test_value SET value=? WHERE id=1")
        .bind(selected_value)
        .execute(&mut *tx)
        .await
        .unwrap();
    source.stage_transition(&mut tx, selected).await.unwrap();
    tx.commit().await.unwrap();
    let completion = root
        .sign(&completion_signature_message(&selected.transition))
        .to_bytes();
    witness.finalize(selected, &completion).await.unwrap();
    assert_eq!(
        witness.observe_operation(selected).await.unwrap(),
        WitnessOperationObservation::Current
    );
    assert_eq!(
        witness.observe_operation(&transition).await.unwrap(),
        WitnessOperationObservation::Historical
    );
    let historical = witness
        .recover_operation(transition.transition.operation_id())
        .await
        .unwrap();
    assert_eq!(historical.signed(), &transition);
    assert_eq!(
        historical.observation(),
        WitnessOperationObservation::Historical
    );
    sqlx::query("UPDATE unified_witness_transition SET mutation_digest=? WHERE source_authority=? AND operation_id=?")
        .bind([77u8; 32].as_slice()).bind(source_authority.fingerprint().as_slice())
        .bind(selected.transition.operation_id().as_bytes().as_slice()).execute(&witness_pool).await.unwrap();
    assert!(witness
        .recover_operation(transition.transition.operation_id())
        .await
        .is_err());
    sqlx::query("UPDATE unified_witness_transition SET mutation_digest=? WHERE source_authority=? AND operation_id=?")
        .bind(selected.transition.mutation_digest().as_slice()).bind(source_authority.fingerprint().as_slice())
        .bind(selected.transition.operation_id().as_bytes().as_slice()).execute(&witness_pool).await.unwrap();
    assert!(witness
        .recover_operation(transition.transition.operation_id())
        .await
        .is_ok());
    let mut tx = source_pool.begin().await.unwrap();
    let after_race = source.observe_in_transaction(&mut tx).await.unwrap();
    tx.rollback().await.unwrap();
    compare_rollback_observations(&after_race, &witness.observe_head().await.unwrap()).unwrap();

    // Root rotation advances the independent witness pin and the source marker
    // in their respective transaction owners. Both roots sign the exact slot.
    let next_root = SigningKey::from_bytes(&[74; 32]);
    let handover_operation = id();
    let old_root_bytes = root.verifying_key().to_bytes();
    let prepared_rotation = witness
        .prepare_root_rotation(
            &source_pool,
            &source_authority,
            &next_keys,
            handover_operation,
            &root,
            &next_root,
        )
        .await
        .unwrap();
    let encoded_roots = prepared_rotation.encode_schedule();
    let prepared_rotation = RootRotationPlan::decode(
        source_authority.fingerprint(),
        witness_authority.fingerprint(),
        old_root_bytes,
        handover_operation,
        &encoded_roots,
    )
    .unwrap();
    let schedule_commitment = prepared_rotation
        .schedule()
        .commitment_at(prepared_rotation.transition().next().generation.get());
    let mut rotation_fence = TestRollbackRotationFence {
        source: source_authority.fingerprint(),
        operation: handover_operation,
        schedule: schedule_commitment,
    };
    let rotation_receipt = witness
        .commit_root_rotation(
            &source_pool,
            &source_authority,
            &next_keys,
            &prepared_rotation,
            &next_root,
            &mut rotation_fence,
        )
        .await
        .unwrap();
    let resumed_rotation = witness
        .commit_root_rotation(
            &source_pool,
            &source_authority,
            &next_keys,
            &prepared_rotation,
            &next_root,
            &mut rotation_fence,
        )
        .await
        .unwrap();
    assert_eq!(resumed_rotation.checkpoint(), rotation_receipt.checkpoint());
    let rotated_roots = rotation_receipt.plan().schedule().clone();
    let rotated_source = RollbackSourceWriter::new_with_root_schedule(
        source_authority.clone(),
        rotated_roots.clone(),
        CAPTURE_DEADLINE,
    )
    .unwrap();
    let rotated_witness = IndependentRollbackWitness::new_with_root_schedule(
        witness_pool.clone(),
        witness_authority.clone(),
        &source_authority,
        rotated_roots.clone(),
        CAPTURE_DEADLINE,
    )
    .unwrap();
    assert!(witness.observe_head().await.is_err());
    let mut stale_source_tx = source_pool.begin().await.unwrap();
    assert!(source
        .observe_in_transaction(&mut stale_source_tx)
        .await
        .is_err());
    stale_source_tx.rollback().await.unwrap();
    let mut tx = source_pool.begin().await.unwrap();
    let rotated_source_head = rotated_source
        .observe_in_transaction(&mut tx)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    compare_rollback_observations(
        &rotated_source_head,
        &rotated_witness.observe_head().await.unwrap(),
    )
    .unwrap();
    assert!(request_guard.check().await.is_err());
    let rotated_request_guard =
        astral_db::unified_rollback_request_guard::UnifiedRollbackRequestGuard::new(
            source_pool.clone(),
            source_authority.clone(),
            witness_pool.clone(),
            witness_authority.clone(),
            rotated_roots,
            CAPTURE_DEADLINE,
        )
        .unwrap();
    rotated_request_guard.check().await.unwrap();

    let after_handover = rotated_source_head.checkpoint;
    let stale_signed = signed(
        &root,
        RollbackTransition::prepare(
            source_authority.fingerprint(),
            id(),
            after_handover,
            source_digest(91),
            *next_keys.commitment(),
        )
        .unwrap(),
    );
    assert!(rotated_witness
        .reserve(&stale_signed, &next_keys)
        .await
        .is_err());
    let mut stale_source_tx = source_pool.begin().await.unwrap();
    assert!(source
        .stage_transition(&mut stale_source_tx, &stale_signed)
        .await
        .is_err());
    stale_source_tx.rollback().await.unwrap();

    let next_transition = signed(
        &next_root,
        RollbackTransition::prepare(
            source_authority.fingerprint(),
            id(),
            after_handover,
            source_digest(92),
            *next_keys.commitment(),
        )
        .unwrap(),
    );
    rotated_witness
        .reserve(&next_transition, &next_keys)
        .await
        .unwrap();
    let mut tx = source_pool.begin().await.unwrap();
    rotated_source
        .stage_transition(&mut tx, &next_transition)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    rotated_witness
        .finalize(
            &next_transition,
            &next_root
                .sign(&completion_signature_message(&next_transition.transition))
                .to_bytes(),
        )
        .await
        .unwrap();
    assert_eq!(
        rotated_witness
            .recover_operation(handover_operation)
            .await
            .unwrap()
            .observation(),
        WitnessOperationObservation::Historical
    );

    // An unavailable independent witness can never yield a matching check.
    witness_pool.close().await;
    assert!(witness.observe_head().await.is_err());
}

/// Run the phases in separate processes. Between `prepare` and `advance`, the
/// harness takes an actual full database dump; between `advance` and `verify`,
/// it replaces the isolated source database from that dump. The independent
/// witness database must never be included in the dump or restore.
#[tokio::test]
#[ignore = "requires two isolated MySQL instances and an externally orchestrated full database restore"]
async fn real_source_database_restore_is_detected_by_independent_witness() {
    let source_pool = isolated_pool().await;
    let (witness_pool, witness_authority) = witness_pool().await;
    let source_authority = UnifiedDatabaseAuthority::new(
        env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID")
            .unwrap()
            .parse()
            .unwrap(),
        env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
    )
    .unwrap();
    assert_ne!(source_authority.server_id(), witness_authority.server_id());
    let root = SigningKey::from_bytes(&[81; 32]);
    let governance = SigningKey::from_bytes(&[82; 32]);
    let record = GovernanceKeyRecord::new(
        governance.verifying_key().to_bytes(),
        GovernanceKeyStatus::Active { first: n(1) },
    )
    .unwrap();
    let keys = GovernanceKeySet::prepare(source_authority.fingerprint(), [record]).unwrap();
    let first = RollbackCheckpoint {
        generation: n(1),
        source_commitment: source_digest(10),
        keyset_commitment: *keys.commitment(),
    };
    let roots = RootKeySchedule::single_root(
        source_authority.fingerprint(),
        witness_authority.fingerprint(),
        root.verifying_key().to_bytes(),
    )
    .unwrap();
    let source = RollbackSourceWriter::new(
        source_authority.clone(),
        root.verifying_key().to_bytes(),
        CAPTURE_DEADLINE,
    )
    .unwrap();
    let witness = IndependentRollbackWitness::new_with_root_schedule(
        witness_pool.clone(),
        witness_authority.clone(),
        &source_authority,
        roots.clone(),
        CAPTURE_DEADLINE,
    )
    .unwrap();
    match env::var("ASTRAL_WITNESS_RESTORE_PHASE").unwrap().as_str() {
        "prepare" => {
            sqlx::query("CREATE TABLE rollback_real_backup_value (id INT PRIMARY KEY,value BIGINT NOT NULL) ENGINE=InnoDB")
                .execute(&source_pool).await.unwrap();
            sqlx::query("INSERT INTO rollback_real_backup_value (id,value) VALUES (1,10)")
                .execute(&source_pool)
                .await
                .unwrap();
            let signature = root
                .sign(&genesis_signature_message(&source_authority.fingerprint(), &first).unwrap())
                .to_bytes();
            let mut tx = source_pool.begin().await.unwrap();
            source
                .stage_genesis(&mut tx, first, &signature)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            witness
                .provision_genesis(first, &keys, signature)
                .await
                .unwrap();
            let mut tx = source_pool.begin().await.unwrap();
            let observed = source.observe_in_transaction(&mut tx).await.unwrap();
            tx.rollback().await.unwrap();
            compare_rollback_observations(&observed, &witness.observe_head().await.unwrap())
                .unwrap();
        }
        "advance" => {
            let mut tx = source_pool.begin().await.unwrap();
            let observed = source.observe_in_transaction(&mut tx).await.unwrap();
            tx.rollback().await.unwrap();
            compare_rollback_observations(&observed, &witness.observe_head().await.unwrap())
                .unwrap();
            let writer_witness = IndependentRollbackWitness::new(
                witness_pool.clone(),
                witness_authority.clone(),
                &source_authority,
                root.verifying_key().to_bytes(),
                CAPTURE_DEADLINE,
            )
            .unwrap();
            let coordinator = RollbackProtectedWriteCoordinator::new(
                source_pool.clone(),
                source_authority.clone(),
                writer_witness,
                roots,
                Arc::new(root.clone()),
                CAPTURE_DEADLINE,
            )
            .unwrap();

            // Read-only lazy transactions do not consume a witness generation.
            let before_read = witness.observe_head().await.unwrap();
            let mut lazy_read = coordinator
                .begin_lazy(id(), source_digest(90))
                .await
                .unwrap();
            let value: i64 =
                sqlx::query_scalar("SELECT value FROM rollback_real_backup_value WHERE id=1")
                    .fetch_one(&mut lazy_read)
                    .await
                    .unwrap();
            assert_eq!(value, 10);
            lazy_read.commit().await.unwrap();
            let after_read = witness.observe_head().await.unwrap();
            assert_eq!(after_read.checkpoint, before_read.checkpoint);
            assert_eq!(
                after_read.committed_operation,
                before_read.committed_operation
            );

            // The first DML in a lazy transaction reserves and stages its
            // witness transition before the SQL reaches MySQL.
            let mut lazy_write = coordinator
                .begin_lazy(id(), source_digest(94))
                .await
                .unwrap();
            sqlx::query("UPDATE rollback_real_backup_value SET value=12 WHERE id=1")
                .execute(&mut lazy_write)
                .await
                .unwrap();
            assert_eq!(
                lazy_write.rollback().await.unwrap(),
                RollbackOutcome::RolledBack
            );

            // A dropped transaction is reconciled from the exact pending
            // witness operation. Business SQL is not replayed; only its
            // source marker is committed to close the reservation.
            let mut abandoned = coordinator.begin(id(), source_digest(91)).await.unwrap();
            sqlx::query("UPDATE rollback_real_backup_value SET value=99 WHERE id=1")
                .execute(&mut abandoned)
                .await
                .unwrap();
            drop(abandoned);
            coordinator.recover_pending().await.unwrap();
            let value: i64 =
                sqlx::query_scalar("SELECT value FROM rollback_real_backup_value WHERE id=1")
                    .fetch_one(&source_pool)
                    .await
                    .unwrap();
            assert_eq!(value, 10);

            // An explicit business rollback also closes its witness
            // reservation by advancing the marker alone.
            let mut rolled_back = coordinator.begin(id(), source_digest(92)).await.unwrap();
            sqlx::query("UPDATE rollback_real_backup_value SET value=98 WHERE id=1")
                .execute(&mut rolled_back)
                .await
                .unwrap();
            assert_eq!(
                rolled_back.rollback().await.unwrap(),
                RollbackOutcome::RolledBack
            );
            let value: i64 =
                sqlx::query_scalar("SELECT value FROM rollback_real_backup_value WHERE id=1")
                    .fetch_one(&source_pool)
                    .await
                    .unwrap();
            assert_eq!(value, 10);

            let mut committed = coordinator.begin(id(), source_digest(93)).await.unwrap();
            sqlx::query("UPDATE rollback_real_backup_value SET value=11 WHERE id=1")
                .execute(&mut committed)
                .await
                .unwrap();
            committed.commit().await.unwrap();
            let head = witness.observe_head().await.unwrap();
            assert_eq!(head.checkpoint.generation.get(), 5);
            assert!(head.pending_operation.is_none());
        }
        "verify" => {
            let value: i64 =
                sqlx::query_scalar("SELECT value FROM rollback_real_backup_value WHERE id=1")
                    .fetch_one(&source_pool)
                    .await
                    .unwrap();
            assert_eq!(value, 10);
            let mut tx = source_pool.begin().await.unwrap();
            let restored = source.observe_in_transaction(&mut tx).await.unwrap();
            tx.rollback().await.unwrap();
            assert_eq!(restored.checkpoint, first);
            let head = witness.observe_head().await.unwrap();
            assert_eq!(head.checkpoint.generation.get(), 5);
            assert!(compare_rollback_observations(&restored, &head).is_err());
            assert_eq!(
                witness
                    .recover_operation(head.committed_operation.unwrap())
                    .await
                    .unwrap()
                    .observation(),
                WitnessOperationObservation::Current
            );
        }
        _ => panic!("unsupported restore-test phase"),
    }
}

pub(crate) async fn provision_process_witness(
    witness_target: (MySqlPool, UnifiedDatabaseAuthority),
    source_pool: &MySqlPool,
    source_authority: &UnifiedDatabaseAuthority,
    root: SigningKey,
    governance: SigningKey,
    commitment: [u8; 32],
) -> Vec<u8> {
    let (witness_pool, witness_authority) = witness_target;
    assert_ne!(source_authority.server_id(), witness_authority.server_id());
    sqlx::raw_sql(include_str!(
        "../../../../astral-db/fresh-schema/unified_authorization_witness.sql"
    ))
    .execute(&witness_pool)
    .await
    .unwrap();
    let record = GovernanceKeyRecord::new(
        governance.verifying_key().to_bytes(),
        GovernanceKeyStatus::Active { first: n(1) },
    )
    .unwrap();
    let keys = GovernanceKeySet::prepare(source_authority.fingerprint(), [record]).unwrap();
    let first = RollbackCheckpoint {
        generation: n(1),
        source_commitment: commitment,
        keyset_commitment: *keys.commitment(),
    };
    let roots = RootKeySchedule::single_root(
        source_authority.fingerprint(),
        witness_authority.fingerprint(),
        root.verifying_key().to_bytes(),
    )
    .unwrap();
    let source = RollbackSourceWriter::new(
        source_authority.clone(),
        root.verifying_key().to_bytes(),
        CAPTURE_DEADLINE,
    )
    .unwrap();
    let witness = IndependentRollbackWitness::new_with_root_schedule(
        witness_pool.clone(),
        witness_authority.clone(),
        source_authority,
        roots.clone(),
        CAPTURE_DEADLINE,
    )
    .unwrap();
    let signature = root
        .sign(&genesis_signature_message(&source_authority.fingerprint(), &first).unwrap())
        .to_bytes();
    let mut tx = source_pool.begin().await.unwrap();
    source
        .stage_genesis(&mut tx, first, &signature)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    witness
        .provision_genesis(first, &keys, signature)
        .await
        .unwrap();
    let mut tx = source_pool.begin().await.unwrap();
    let observed = source.observe_in_transaction(&mut tx).await.unwrap();
    tx.rollback().await.unwrap();
    compare_rollback_observations(&observed, &witness.observe_head().await.unwrap()).unwrap();

    roots.encode()
}
