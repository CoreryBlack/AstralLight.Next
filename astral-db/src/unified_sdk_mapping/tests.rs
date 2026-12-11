use super::*;

use std::{env, net::IpAddr, num::NonZeroU64, str::FromStr, time::Duration};

use astral_sdk_contracts::ExternalSubject;
use astral_types::unified_authorization::CandidateIdentity;
use ed25519_dalek::{Signer, SigningKey};
use policy_engine::unified_rules::TenantRelation;
use sha2::{Digest, Sha256};
use sqlx::{mysql::MySqlConnectOptions, mysql::MySqlPoolOptions, Connection, MySqlPool, Row};
use uuid::Uuid;

use crate::{
    unified_sdk_test_support::{envelope_fixture, id, now_ms, random32},
    UnifiedDatabaseAuthority,
};

async fn isolated_pool() -> (MySqlPool, UnifiedDatabaseAuthority) {
    assert_eq!(env::var("RUST_INTEGRATION_REQUIRED").as_deref(), Ok("1"));
    let database = env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap();
    let run = env::var("ASTRAL_UNIFIED_TEST_RUN_ID").unwrap();
    let server = env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID").unwrap();
    let url = env::var("ASTRAL_UNIFIED_TEST_DATABASE_URL").unwrap();
    assert!(database.starts_with("astral_rehearsal_") && database.len() <= 64);
    assert!((8..=64).contains(&run.len()));
    assert!(!url.contains('?') && !url.contains('#'));
    let options = MySqlConnectOptions::from_str(&url).unwrap();
    let host = options.get_host();
    assert!(host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()));
    assert!(options.get_socket().is_none());
    assert_eq!(options.get_database(), Some(database.as_str()));
    let pool = MySqlPoolOptions::new()
        .max_connections(8)
        .acquire_timeout(Duration::from_secs(25))
        .connect_with(options)
        .await
        .unwrap();
    let authority = UnifiedDatabaseAuthority::new(server.parse().unwrap(), database).unwrap();
    let row = sqlx::query("SELECT CAST(@@server_uuid AS CHAR) AS server_uuid,run_id,artifact_sha256,run_state FROM unified_auth_sdk_mapping_schema_run WHERE run_id=?")
        .bind(run.as_bytes()).fetch_one(&pool).await.unwrap();
    let found_server: String = row.try_get("server_uuid").unwrap();
    let found_run: Vec<u8> = row.try_get("run_id").unwrap();
    let found_hash: Vec<u8> = row.try_get("artifact_sha256").unwrap();
    let found_state: Vec<u8> = row.try_get("run_state").unwrap();
    let expected_hash = Sha256::digest(include_bytes!(
        "../../unified-migrations/20261209000006_unified_sdk_mapping.sql"
    ));
    assert_eq!(found_server, server);
    assert_eq!(found_run, run.as_bytes());
    assert_eq!(found_hash.as_slice(), expected_hash.as_slice());
    assert_eq!(found_state, b"APPLIED");
    (pool, authority)
}

fn record(app: &str, value: SdkMappingValue) -> SdkMappingRecord {
    SdkMappingRecord {
        app_id: app.into(),
        generation: NonZeroU64::new(1).unwrap(),
        state: SdkMappingState::Active,
        valid_until: (now_ms() / 1000 + 600) as i64,
        operation_id: Uuid::new_v4().to_string().parse().unwrap(),
        value,
    }
}

/// Shape-valid but synthetic scope for read-side tests only; this is not a
/// PolicyEngine decision or a production management operation.
fn fixture_scope(material: &SdkMappingAdmission) -> Vec<u8> {
    let mut scope = b"astrallight/unified-sdk/mapping-locked-scope/1\0".to_vec();
    scope.extend_from_slice(material.scope_id.as_bytes());
    scope.extend_from_slice(&material.database_fingerprint);
    scope.extend_from_slice(&material.request_digest);
    for value in [
        material.actor.user_id,
        material.actor.identity_card_id,
        material.actor.user_card_id,
        material.actor.tenant_id,
        id(31),
        id(32),
        id(33),
    ] {
        scope.extend_from_slice(value.as_bytes());
    }
    scope.extend_from_slice(&1_u64.to_be_bytes());
    scope.extend_from_slice(&1_u64.to_be_bytes());
    scope.extend_from_slice(&(material.issued_at * 1_000).to_be_bytes());
    scope.extend_from_slice(&material.record.key_digest().unwrap());
    scope.extend_from_slice(&material.record.digest().unwrap());
    let expected = material.record.generation.get() - 1;
    scope.extend_from_slice(&expected.to_be_bytes());
    scope.push(if material.record.state == SdkMappingState::Active {
        1
    } else {
        3
    });
    scope.extend_from_slice(&1_u64.to_be_bytes());
    scope.extend_from_slice(&0_i64.to_be_bytes());
    scope.push(1);
    scope.extend_from_slice(material.target_tenant_id.as_bytes());
    scope.extend_from_slice(&1_u64.to_be_bytes());
    scope.extend_from_slice(&[34; 32]);
    scope.push(u8::from(expected != 0));
    if expected != 0 {
        scope.extend_from_slice(&[35; 32]);
    }
    scope
}

#[test]
fn retained_scope_must_match_the_signed_actor_request_and_mapping() {
    let record = record(
        "application",
        SdkMappingValue::Subject {
            scope_tenant_id: id(4),
            issuer: "issuer.example".into(),
            subject: "subject-1".into(),
            user_id: id(1),
            identity_card_id: id(2),
        },
    );
    let mut material = SdkMappingAdmission {
        record,
        actor: CandidateIdentity {
            user_id: id(1),
            identity_card_id: id(2),
            user_card_id: id(3),
            tenant_id: id(4),
        },
        target_tenant_id: id(4),
        scope_id: id(20),
        database_fingerprint: [21; 32],
        scope_digest: [22; 32],
        request_digest: [23; 32],
        decisions_digest: [24; 32],
        issued_at: 100,
        valid_until: 110,
        recorded_at: 101,
    };
    let scope = fixture_scope(&material);
    material.scope_digest = Sha256::digest(&scope).into();
    assert!(locked::scope_matches_admission(&scope, &material));
    let mut changed = material.clone();
    changed.actor.user_id = id(42);
    assert!(!locked::scope_matches_admission(&scope, &changed));
    changed = material.clone();
    changed.request_digest[0] ^= 1;
    assert!(!locked::scope_matches_admission(&scope, &changed));
    changed = material.clone();
    changed.target_tenant_id = id(43);
    assert!(!locked::scope_matches_admission(&scope, &changed));
    let mut damaged = scope.clone();
    damaged[0] ^= 1;
    changed = material;
    changed.scope_digest = Sha256::digest(&damaged).into();
    assert!(!locked::scope_matches_admission(&damaged, &changed));
}

/// Synthetic fixture only: this is not the authorized production writer.
async fn write_fixture(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    key: &SigningKey,
    record: &SdkMappingRecord,
) {
    let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(pool)
        .await
        .unwrap();
    let target_tenant_id = match &record.value {
        SdkMappingValue::Application { .. } => id(4),
        SdkMappingValue::Subject {
            scope_tenant_id, ..
        } => *scope_tenant_id,
        SdkMappingValue::Tenant { tenant_id, .. } => *tenant_id,
    };
    let mut material = SdkMappingAdmission {
        record: record.clone(),
        actor: CandidateIdentity {
            user_id: id(1),
            identity_card_id: id(2),
            user_card_id: id(3),
            tenant_id: id(4),
        },
        target_tenant_id,
        scope_id: id(20),
        database_fingerprint: authority.fingerprint(),
        scope_digest: [21; 32],
        request_digest: [22; 32],
        decisions_digest: [23; 32],
        issued_at: now - 1,
        valid_until: now + 60,
        recorded_at: now,
    };
    let mut scope_bytes = fixture_scope(&material);
    if record.generation.get() > 1 {
        let previous: Vec<u8> = sqlx::query_scalar("SELECT record_digest FROM unified_auth_sdk_mapping_history WHERE key_digest=? AND generation=?")
            .bind(record.key_digest().unwrap().as_slice()).bind(record.generation.get() - 1)
            .fetch_one(pool).await.unwrap();
        let start = scope_bytes.len() - 32;
        scope_bytes[start..].copy_from_slice(&previous);
    }
    material.scope_digest = Sha256::digest(&scope_bytes).into();
    let signature = key.sign(&material.signature_message().unwrap()).to_bytes();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_sdk_mapping_change (operation_id,app_id,kind,record_bytes,record_digest,actor_user_id,actor_identity_card_id,actor_user_card_id,actor_tenant_id,target_tenant_id,scope_id,database_fingerprint,scope_digest,request_digest,decisions_digest,issued_at,valid_until,recorded_at,signature) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
        .bind(record.operation_id.as_bytes().as_slice()).bind(record.app_id.as_bytes())
        .bind(record.value.kind().as_str()).bind(record.canonical_bytes().unwrap()).bind(record.digest().unwrap().as_slice())
        .bind(material.actor.user_id.as_bytes().as_slice()).bind(material.actor.identity_card_id.as_bytes().as_slice())
        .bind(material.actor.user_card_id.as_bytes().as_slice()).bind(material.actor.tenant_id.as_bytes().as_slice())
        .bind(material.target_tenant_id.as_bytes().as_slice()).bind(material.scope_id.as_bytes().as_slice())
        .bind(material.database_fingerprint.as_slice()).bind(material.scope_digest.as_slice())
        .bind(material.request_digest.as_slice()).bind(material.decisions_digest.as_slice())
        .bind(material.issued_at).bind(material.valid_until).bind(material.recorded_at).bind(signature.as_slice())
        .execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_sdk_mapping_history (key_digest,generation,operation_id,record_digest,scope_bytes) VALUES (?,?,?,?,?)")
        .bind(record.key_digest().unwrap().as_slice()).bind(record.generation.get())
        .bind(record.operation_id.as_bytes().as_slice()).bind(record.digest().unwrap().as_slice())
        .bind(scope_bytes)
        .execute(&mut *tx).await.unwrap();
    match &record.value {
        SdkMappingValue::Application {
            registration_digest,
        } => {
            sqlx::query("INSERT INTO unified_auth_sdk_mapping_application (app_id,registration_digest,generation,mapping_state,valid_until,operation_id) VALUES (?,?,?,?,?,?) ON DUPLICATE KEY UPDATE registration_digest=VALUES(registration_digest),generation=VALUES(generation),mapping_state=VALUES(mapping_state),valid_until=VALUES(valid_until),operation_id=VALUES(operation_id)")
                .bind(record.app_id.as_bytes()).bind(registration_digest.as_slice()).bind(record.generation.get())
                .bind(record.state.as_str()).bind(record.valid_until).bind(record.operation_id.as_bytes().as_slice())
                .execute(&mut *tx).await.unwrap();
        }
        SdkMappingValue::Subject {
            scope_tenant_id,
            issuer,
            subject,
            user_id,
            identity_card_id,
        } => {
            sqlx::query("INSERT INTO unified_auth_sdk_mapping_subject (app_id,scope_tenant_id,issuer,subject,user_id,identity_card_id,generation,mapping_state,valid_until,operation_id) VALUES (?,?,?,?,?,?,?,?,?,?) ON DUPLICATE KEY UPDATE user_id=VALUES(user_id),identity_card_id=VALUES(identity_card_id),generation=VALUES(generation),mapping_state=VALUES(mapping_state),valid_until=VALUES(valid_until),operation_id=VALUES(operation_id)")
                .bind(record.app_id.as_bytes()).bind(scope_tenant_id.as_bytes().as_slice())
                .bind(issuer.as_bytes()).bind(subject.as_bytes()).bind(user_id.as_bytes().as_slice())
                .bind(identity_card_id.as_bytes().as_slice()).bind(record.generation.get())
                .bind(record.state.as_str()).bind(record.valid_until).bind(record.operation_id.as_bytes().as_slice())
                .execute(&mut *tx).await.unwrap();
        }
        SdkMappingValue::Tenant {
            external_tenant_id,
            tenant_id,
        } => {
            sqlx::query("INSERT INTO unified_auth_sdk_mapping_tenant (app_id,external_tenant_id,tenant_id,generation,mapping_state,valid_until,operation_id) VALUES (?,?,?,?,?,?,?) ON DUPLICATE KEY UPDATE tenant_id=VALUES(tenant_id),generation=VALUES(generation),mapping_state=VALUES(mapping_state),valid_until=VALUES(valid_until),operation_id=VALUES(operation_id)")
                .bind(record.app_id.as_bytes()).bind(external_tenant_id.as_bytes()).bind(tenant_id.as_bytes().as_slice())
                .bind(record.generation.get()).bind(record.state.as_str()).bind(record.valid_until)
                .bind(record.operation_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        }
    }
    tx.commit().await.unwrap();
}

fn next(record: &mut SdkMappingRecord, state: SdkMappingState) {
    record.generation = NonZeroU64::new(record.generation.get() + 1).unwrap();
    record.operation_id = Uuid::new_v4().to_string().parse().unwrap();
    record.state = state;
}

async fn capture(
    pool: &MySqlPool,
    verifier: &SdkMappingAdmissionVerifier,
    app: &str,
    registration_digest: [u8; 32],
) -> Result<SdkMappingCapture, SdkMappingCaptureError> {
    let owner = ExternalSubject {
        issuer: "issuer.example".into(),
        subject: "owner-1".into(),
    };
    let envelope = envelope_fixture(app, "mapping-test", Some(owner)).0;
    capture_unified_sdk_mappings(
        pool,
        verifier,
        SdkMappingCaptureInput {
            envelope: &envelope,
            registration_digest,
        },
        Duration::from_secs(25),
    )
    .await
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema with SDK mapping migration"]
async fn isolated_mysql_mapping_capture_rejects_tampering_and_keeps_snapshot_consistent() {
    let (pool, authority) = isolated_pool().await;
    let key = SigningKey::from_bytes(&random32());
    let schema =
        verify_unified_sdk_mapping_schema(&pool, &authority, Duration::from_secs(25)).await;
    if schema.is_err() {
        let checks = sqlx::query("SELECT CAST(t.CONSTRAINT_NAME AS CHAR) AS name,CAST(c.CHECK_CLAUSE AS CHAR) AS clause FROM information_schema.TABLE_CONSTRAINTS t JOIN information_schema.CHECK_CONSTRAINTS c ON c.CONSTRAINT_SCHEMA=t.CONSTRAINT_SCHEMA AND c.CONSTRAINT_NAME=t.CONSTRAINT_NAME WHERE t.TABLE_SCHEMA=DATABASE() AND t.TABLE_NAME LIKE 'unified_auth_sdk_mapping_%' AND t.CONSTRAINT_TYPE='CHECK' ORDER BY 1")
            .fetch_all(&pool).await.unwrap();
        for row in checks {
            eprintln!(
                "isolated mapping check: {} {}",
                row.try_get::<String, _>("name").unwrap(),
                row.try_get::<String, _>("clause").unwrap()
            );
        }
    }
    assert_eq!(schema, Ok(()));
    sqlx::query("ALTER TABLE unified_auth_sdk_mapping_subject DROP PRIMARY KEY")
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        SdkMappingStore::open(
            &pool,
            &authority,
            key.verifying_key().to_bytes(),
            Duration::from_secs(25)
        )
        .await,
        Err(SdkMappingStoreError::SchemaUnavailable)
    ));
    assert_eq!(
        verify_unified_sdk_mapping_schema(&pool, &authority, Duration::from_secs(25)).await,
        Err(UnifiedSdkMappingSchemaError::Mismatch)
    );
    sqlx::query("ALTER TABLE unified_auth_sdk_mapping_subject ADD PRIMARY KEY (app_id,scope_tenant_id,issuer,subject)")
        .execute(&pool).await.unwrap();
    sqlx::query("ALTER TABLE unified_auth_sdk_mapping_tenant DROP CHECK ck_unified_sdk_mapping_tenant_state")
        .execute(&pool).await.unwrap();
    assert_eq!(
        verify_unified_sdk_mapping_schema(&pool, &authority, Duration::from_secs(25)).await,
        Err(UnifiedSdkMappingSchemaError::Mismatch)
    );
    sqlx::query("ALTER TABLE unified_auth_sdk_mapping_tenant ADD CONSTRAINT ck_unified_sdk_mapping_tenant_state CHECK (mapping_state IN ('ACTIVE','DISABLED','REVOKED'))")
        .execute(&pool).await.unwrap();
    sqlx::raw_sql("CREATE TRIGGER unified_rehearsal_sdk_mapping BEFORE INSERT ON unified_auth_sdk_mapping_tenant FOR EACH ROW SET NEW.generation=NEW.generation")
        .execute(&pool).await.unwrap();
    assert_eq!(
        verify_unified_sdk_mapping_schema(&pool, &authority, Duration::from_secs(25)).await,
        Err(UnifiedSdkMappingSchemaError::Mismatch)
    );
    sqlx::raw_sql("DROP TRIGGER unified_rehearsal_sdk_mapping")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "ALTER TABLE unified_auth_sdk_mapping_history DROP INDEX ux_unified_sdk_history_operation",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        verify_unified_sdk_mapping_schema(&pool, &authority, Duration::from_secs(25)).await,
        Err(UnifiedSdkMappingSchemaError::Mismatch)
    );
    sqlx::query("ALTER TABLE unified_auth_sdk_mapping_history ADD UNIQUE KEY ux_unified_sdk_history_operation (operation_id)")
        .execute(&pool).await.unwrap();
    sqlx::query(
        "ALTER TABLE unified_auth_sdk_mapping_history DROP CHECK ck_unified_sdk_history_scope",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        verify_unified_sdk_mapping_schema(&pool, &authority, Duration::from_secs(25)).await,
        Err(UnifiedSdkMappingSchemaError::Mismatch)
    );
    sqlx::query("ALTER TABLE unified_auth_sdk_mapping_history ADD CONSTRAINT ck_unified_sdk_history_scope CHECK (OCTET_LENGTH(scope_bytes) BETWEEN 1 AND 1024)")
        .execute(&pool).await.unwrap();
    assert_eq!(
        verify_unified_sdk_mapping_schema(&pool, &authority, Duration::from_secs(25)).await,
        Ok(())
    );
    let store = SdkMappingStore::open(
        &pool,
        &authority,
        key.verifying_key().to_bytes(),
        Duration::from_secs(25),
    )
    .await
    .unwrap();
    assert_eq!(store.database_fingerprint(), authority.fingerprint());
    let verifier =
        SdkMappingAdmissionVerifier::new(authority.clone(), key.verifying_key().to_bytes())
            .unwrap();
    let app = format!("mapping_{}", Uuid::new_v4().simple());
    let registration = [41; 32];
    for (user, card) in [(id(1), id(2)), (id(10), id(11))] {
        sqlx::query("INSERT INTO unified_auth_user (user_id,user_state) VALUES (?, 'ACTIVE')")
            .bind(user.as_bytes().as_slice())
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO unified_auth_identity_card (identity_card_id,user_id,generation,identity_state) VALUES (?,?,1,'ACTIVE')")
            .bind(card.as_bytes().as_slice()).bind(user.as_bytes().as_slice()).execute(&pool).await.unwrap();
    }
    sqlx::query("INSERT INTO unified_auth_tenant (tenant_id,parent_tenant_id,tenant_state) VALUES (?,NULL,'ACTIVE'),(?,?,'ACTIVE')")
        .bind(id(4).as_bytes().as_slice()).bind(id(12).as_bytes().as_slice()).bind(id(4).as_bytes().as_slice())
        .execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_tenant_tree_head (singleton_id,generation) VALUES (1,1)")
        .execute(&pool)
        .await
        .unwrap();
    let application = record(
        &app,
        SdkMappingValue::Application {
            registration_digest: registration,
        },
    );
    let mut actor = record(
        &app,
        SdkMappingValue::Subject {
            scope_tenant_id: id(4),
            issuer: "issuer.example".into(),
            subject: "subject-1".into(),
            user_id: id(1),
            identity_card_id: id(2),
        },
    );
    let tenant = record(
        &app,
        SdkMappingValue::Tenant {
            external_tenant_id: "tenant-1".into(),
            tenant_id: id(12),
        },
    );
    let mut owner = record(
        &app,
        SdkMappingValue::Subject {
            scope_tenant_id: id(12),
            issuer: "issuer.example".into(),
            subject: "owner-1".into(),
            user_id: id(10),
            identity_card_id: id(11),
        },
    );
    for value in [&application, &actor, &tenant, &owner] {
        write_fixture(&pool, &authority, &key, value).await;
    }
    {
        // This disposable fixture has four current signed mappings and one
        // history row per mapping. The proof never authorizes their use.
        let mut tx = pool.begin().await.unwrap();
        let observed = crate::unified_authority::database_time(&mut tx)
            .await
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(25);
        let proof = recovery_proof::verify_sdk_mapping_recovery_snapshot;
        assert_eq!(
            proof(
                &mut tx,
                &authority,
                key.verifying_key().to_bytes(),
                observed,
                recovery_proof::MappingRecoveryCounts {
                    source: 4,
                    history: 4,
                    changes: 4
                },
                deadline
            )
            .await,
            Ok(4)
        );
        assert!(proof(
            &mut tx,
            &authority,
            SigningKey::from_bytes(&[99; 32]).verifying_key().to_bytes(),
            observed,
            recovery_proof::MappingRecoveryCounts {
                source: 4,
                history: 4,
                changes: 4
            },
            deadline
        )
        .await
        .is_err());
        sqlx::query("UPDATE unified_auth_sdk_mapping_change SET signature=? WHERE operation_id=?")
            .bind([77u8; 64].as_slice())
            .bind(actor.operation_id.as_bytes().as_slice())
            .execute(&mut *tx)
            .await
            .unwrap();
        assert!(proof(
            &mut tx,
            &authority,
            key.verifying_key().to_bytes(),
            observed,
            recovery_proof::MappingRecoveryCounts {
                source: 4,
                history: 4,
                changes: 4
            },
            deadline
        )
        .await
        .is_err());
        tx.rollback().await.unwrap();

        let mut tx = pool.begin().await.unwrap();
        let observed = crate::unified_authority::database_time(&mut tx)
            .await
            .unwrap();
        sqlx::query("DELETE FROM unified_auth_sdk_mapping_history WHERE operation_id=?")
            .bind(actor.operation_id.as_bytes().as_slice())
            .execute(&mut *tx)
            .await
            .unwrap();
        assert!(proof(
            &mut tx,
            &authority,
            key.verifying_key().to_bytes(),
            observed,
            recovery_proof::MappingRecoveryCounts {
                source: 4,
                history: 4,
                changes: 4
            },
            std::time::Instant::now() + Duration::from_secs(25)
        )
        .await
        .is_err());
        tx.rollback().await.unwrap();
    }
    let first = capture(&pool, &verifier, &app, registration)
        .await
        .unwrap()
        .candidate();
    let external_owner = Some(ExternalSubject {
        issuer: "issuer.example".into(),
        subject: "owner-1".into(),
    });
    let envelope = envelope_fixture(&app, "mapping-test", external_owner).0;
    let via_store = store
        .capture(SdkMappingCaptureInput {
            envelope: &envelope,
            registration_digest: registration,
        })
        .await
        .unwrap()
        .candidate();
    assert_eq!(first, via_store);
    assert_eq!(first.subject_user, id(1));
    assert_eq!(first.subject_identity_card, id(2));
    assert_eq!(first.tenant, id(12));
    assert_eq!(first.owner, Some(id(10)));
    assert_eq!(first.relation, TenantRelation::Descendant);

    let mut connection = pool.acquire().await.unwrap();
    connection.close_on_drop();
    let mut source_tx = connection.begin().await.unwrap();
    let mut guard = store
        .lock_sources_in_transaction(
            &mut source_tx,
            SdkMappingCaptureInput {
                envelope: &envelope,
                registration_digest: registration,
            },
            first,
        )
        .await
        .unwrap();
    assert_eq!(guard.candidate(), first);
    assert!(guard.matches_envelope(&envelope));
    let other_envelope = envelope_fixture(
        &app,
        "other-operation",
        Some(ExternalSubject {
            issuer: "issuer.example".into(),
            subject: "owner-1".into(),
        }),
    )
    .0;
    let other_mapping = store
        .capture(SdkMappingCaptureInput {
            envelope: &other_envelope,
            registration_digest: registration,
        })
        .await
        .unwrap()
        .candidate();
    assert_eq!(other_mapping, first);
    assert!(!guard.matches_envelope(&other_envelope));
    assert!(matches!(
        store
            .recheck_locked_sources(
                &mut guard,
                SdkMappingCaptureInput {
                    envelope: &other_envelope,
                    registration_digest: registration,
                },
            )
            .await,
        Err(SdkMappingCaptureError::Conflict)
    ));
    store
        .recheck_locked_sources(
            &mut guard,
            SdkMappingCaptureInput {
                envelope: &envelope,
                registration_digest: registration,
            },
        )
        .await
        .unwrap();
    let mut competitor = pool.acquire().await.unwrap();
    competitor.close_on_drop();
    sqlx::query("SET SESSION innodb_lock_wait_timeout = 1")
        .execute(&mut *competitor)
        .await
        .unwrap();
    let mut competing_tx = competitor.begin().await.unwrap();
    let actor_scope = *id(4).as_bytes();
    let owner_scope = *id(12).as_bytes();
    for selector in 0..7 {
        let query = match selector {
            0 => sqlx::query("SELECT generation FROM unified_auth_sdk_mapping_application WHERE app_id=? FOR UPDATE")
                .bind(app.as_bytes()),
            1 => sqlx::query("SELECT generation FROM unified_auth_sdk_mapping_subject WHERE app_id=? AND scope_tenant_id=? AND issuer=? AND subject=? FOR UPDATE")
                .bind(app.as_bytes()).bind(actor_scope.as_slice()).bind(b"issuer.example".as_slice()).bind(b"subject-1".as_slice()),
            2 => sqlx::query("SELECT generation FROM unified_auth_sdk_mapping_subject WHERE app_id=? AND scope_tenant_id=? AND issuer=? AND subject=? FOR UPDATE")
                .bind(app.as_bytes()).bind(owner_scope.as_slice()).bind(b"issuer.example".as_slice()).bind(b"owner-1".as_slice()),
            3 => sqlx::query("SELECT generation FROM unified_auth_sdk_mapping_tenant WHERE app_id=? AND external_tenant_id=? FOR UPDATE")
                .bind(app.as_bytes()).bind(b"tenant-1".as_slice()),
            4 => sqlx::query("SELECT generation FROM unified_auth_tenant_tree_head WHERE singleton_id=1 FOR UPDATE"),
            5 => sqlx::query("SELECT user_state FROM unified_auth_user WHERE user_id=? FOR UPDATE")
                .bind(id(10).as_bytes().to_vec()),
            _ => sqlx::query("SELECT generation FROM unified_auth_identity_card WHERE identity_card_id=? AND user_id=? FOR UPDATE")
                .bind(id(11).as_bytes().to_vec()).bind(id(10).as_bytes().to_vec()),
        };
        let blocked = tokio::time::timeout(
            Duration::from_secs(10),
            query.fetch_optional(&mut *competing_tx),
        )
        .await
        .expect("competing mapping lock must have a bounded wait")
        .unwrap_err();
        assert!(matches!(
            blocked,
            sqlx::Error::Database(ref error) if error
                .try_downcast_ref::<sqlx::mysql::MySqlDatabaseError>()
                .is_some_and(|database| database.number() == 1205)
        ));
    }
    drop(guard);
    source_tx.rollback().await.unwrap();
    let after_release = sqlx::query(
        "SELECT generation FROM unified_auth_sdk_mapping_application WHERE app_id=? FOR UPDATE",
    )
    .bind(app.as_bytes())
    .fetch_optional(&mut *competing_tx)
    .await
    .unwrap();
    assert!(after_release.is_some());
    competing_tx.rollback().await.unwrap();
    drop(competitor);
    drop(connection);

    let ownerless_envelope = envelope_fixture(&app, "mapping-test", None).0;
    let mut ownerless_connection = pool.acquire().await.unwrap();
    ownerless_connection.close_on_drop();
    let mut ownerless_tx = ownerless_connection.begin().await.unwrap();
    let ownerless = store
        .capture_in_transaction(
            &mut ownerless_tx,
            SdkMappingCaptureInput {
                envelope: &ownerless_envelope,
                registration_digest: registration,
            },
        )
        .await
        .unwrap()
        .candidate();
    assert_eq!(ownerless.owner, None);
    let ownerless_guard = store
        .lock_sources_in_transaction(
            &mut ownerless_tx,
            SdkMappingCaptureInput {
                envelope: &ownerless_envelope,
                registration_digest: registration,
            },
            ownerless,
        )
        .await
        .unwrap();
    assert_eq!(ownerless_guard.candidate(), ownerless);
    drop(ownerless_guard);
    ownerless_tx.rollback().await.unwrap();
    drop(ownerless_connection);

    let envelope = envelope_fixture(
        &app,
        "mapping-test",
        Some(ExternalSubject {
            issuer: "issuer.example".into(),
            subject: "owner-1".into(),
        }),
    )
    .0;
    let mut identity_connection = pool.acquire().await.unwrap();
    identity_connection.close_on_drop();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *identity_connection)
        .await
        .unwrap();
    let mut identity_tx = identity_connection
        .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT")
        .await
        .unwrap();
    let snapshot = capture_unified_sdk_mappings_in_transaction(
        &mut identity_tx,
        &verifier,
        SdkMappingCaptureInput {
            envelope: &envelope,
            registration_digest: registration,
        },
    )
    .await
    .unwrap();
    assert_eq!(snapshot.candidate(), first);
    sqlx::query("UPDATE unified_auth_user SET user_state='DISABLED' WHERE user_id=?")
        .bind(id(10).as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        store
            .lock_sources_in_transaction(
                &mut identity_tx,
                SdkMappingCaptureInput {
                    envelope: &envelope,
                    registration_digest: registration,
                },
                first,
            )
            .await,
        Err(SdkMappingCaptureError::Conflict)
    ));
    identity_tx.rollback().await.unwrap();
    drop(identity_connection);
    sqlx::query("UPDATE unified_auth_user SET user_state='ACTIVE' WHERE user_id=?")
        .bind(id(10).as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();

    let envelope = envelope_fixture(
        &app,
        "mapping-test",
        Some(ExternalSubject {
            issuer: "issuer.example".into(),
            subject: "owner-1".into(),
        }),
    )
    .0;
    let mut tree_connection = pool.acquire().await.unwrap();
    tree_connection.close_on_drop();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tree_connection)
        .await
        .unwrap();
    let mut tree_tx = tree_connection
        .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT")
        .await
        .unwrap();
    let snapshot = capture_unified_sdk_mappings_in_transaction(
        &mut tree_tx,
        &verifier,
        SdkMappingCaptureInput {
            envelope: &envelope,
            registration_digest: registration,
        },
    )
    .await
    .unwrap();
    assert_eq!(snapshot.candidate(), first);
    sqlx::query("UPDATE unified_auth_tenant_tree_head SET generation=2 WHERE singleton_id=1")
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        store
            .lock_sources_in_transaction(
                &mut tree_tx,
                SdkMappingCaptureInput {
                    envelope: &envelope,
                    registration_digest: registration,
                },
                first,
            )
            .await,
        Err(SdkMappingCaptureError::Conflict)
    ));
    tree_tx.rollback().await.unwrap();
    drop(tree_connection);
    sqlx::query("UPDATE unified_auth_tenant_tree_head SET generation=1 WHERE singleton_id=1")
        .execute(&pool)
        .await
        .unwrap();
    let expectation = SdkMappingReconcileExpectation {
        record: actor.clone(),
        actor: CandidateIdentity {
            user_id: id(1),
            identity_card_id: id(2),
            user_card_id: id(3),
            tenant_id: id(4),
        },
        request_digest: [22; 32],
    };
    let receipt = reconcile_sdk_mapping(
        &pool,
        &authority,
        &verifier,
        &expectation,
        Duration::from_secs(25),
    )
    .await
    .unwrap();
    assert_eq!(receipt.operation_id(), actor.operation_id);
    assert_eq!(receipt.record_digest(), actor.digest().unwrap());
    let mut wrong = SdkMappingReconcileExpectation {
        record: actor.clone(),
        actor: expectation.actor,
        request_digest: [23; 32],
    };
    assert!(matches!(
        reconcile_sdk_mapping(
            &pool,
            &authority,
            &verifier,
            &wrong,
            Duration::from_secs(25)
        )
        .await,
        Err(SdkMappingWriteError::Conflict)
    ));
    wrong.request_digest = expectation.request_digest;
    wrong.record.operation_id = Uuid::new_v4().to_string().parse().unwrap();
    assert!(matches!(
        reconcile_sdk_mapping(
            &pool,
            &authority,
            &verifier,
            &wrong,
            Duration::from_secs(25)
        )
        .await,
        Err(SdkMappingWriteError::Unknown)
    ));
    assert!(matches!(
        capture(&pool, &verifier, &app, [42; 32]).await,
        Err(SdkMappingCaptureError::Conflict)
    ));

    let stored_scope: Vec<u8> = sqlx::query_scalar(
        "SELECT scope_bytes FROM unified_auth_sdk_mapping_history WHERE operation_id=?",
    )
    .bind(actor.operation_id.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    let mut damaged_scope = stored_scope.clone();
    damaged_scope[0] ^= 1;
    sqlx::query("UPDATE unified_auth_sdk_mapping_history SET scope_bytes=? WHERE operation_id=?")
        .bind(&damaged_scope)
        .bind(actor.operation_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        capture(&pool, &verifier, &app, registration).await,
        Err(SdkMappingCaptureError::Conflict)
    ));
    sqlx::query("UPDATE unified_auth_sdk_mapping_history SET scope_bytes=? WHERE operation_id=?")
        .bind(stored_scope)
        .bind(actor.operation_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();

    sqlx::query("UPDATE unified_auth_sdk_mapping_subject SET user_id=? WHERE operation_id=?")
        .bind(id(10).as_bytes().as_slice())
        .bind(actor.operation_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        capture(&pool, &verifier, &app, registration).await,
        Err(SdkMappingCaptureError::Conflict)
    ));
    sqlx::query("UPDATE unified_auth_sdk_mapping_subject SET user_id=? WHERE operation_id=?")
        .bind(id(1).as_bytes().as_slice())
        .bind(actor.operation_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let old_actor = actor.clone();
    next(&mut actor, SdkMappingState::Disabled);
    write_fixture(&pool, &authority, &key, &actor).await;
    {
        // The latest signed mapping remains intact while an older generation
        // is altered. Recovery must still reject the damaged historical chain.
        let mut tx = pool.begin().await.unwrap();
        let observed = crate::unified_authority::database_time(&mut tx)
            .await
            .unwrap();
        let counts: (u64, u64, u64) = sqlx::query_as("SELECT CAST((SELECT COUNT(*) FROM unified_auth_sdk_mapping_application)+(SELECT COUNT(*) FROM unified_auth_sdk_mapping_subject)+(SELECT COUNT(*) FROM unified_auth_sdk_mapping_tenant) AS UNSIGNED),CAST((SELECT COUNT(*) FROM unified_auth_sdk_mapping_history) AS UNSIGNED),CAST((SELECT COUNT(*) FROM unified_auth_sdk_mapping_change) AS UNSIGNED)")
            .fetch_one(&mut *tx).await.unwrap();
        let proof = recovery_proof::verify_sdk_mapping_recovery_snapshot;
        let deadline = std::time::Instant::now() + Duration::from_secs(25);
        assert!(proof(
            &mut tx,
            &authority,
            key.verifying_key().to_bytes(),
            observed,
            recovery_proof::MappingRecoveryCounts {
                source: counts.0 as usize,
                history: counts.1 as usize,
                changes: counts.2 as usize,
            },
            deadline
        )
        .await
        .is_ok());
        sqlx::query("UPDATE unified_auth_sdk_mapping_change SET signature=? WHERE operation_id=?")
            .bind([88u8; 64].as_slice())
            .bind(old_actor.operation_id.as_bytes().as_slice())
            .execute(&mut *tx)
            .await
            .unwrap();
        assert!(proof(
            &mut tx,
            &authority,
            key.verifying_key().to_bytes(),
            observed,
            recovery_proof::MappingRecoveryCounts {
                source: counts.0 as usize,
                history: counts.1 as usize,
                changes: counts.2 as usize,
            },
            deadline
        )
        .await
        .is_err());
        tx.rollback().await.unwrap();
    }
    {
        // Even a correctly signed latest record must not name a different
        // previous digest from the actual preceding history entry.
        let mut tx = pool.begin().await.unwrap();
        let observed = crate::unified_authority::database_time(&mut tx)
            .await
            .unwrap();
        let counts: (u64, u64, u64) = sqlx::query_as("SELECT CAST((SELECT COUNT(*) FROM unified_auth_sdk_mapping_application)+(SELECT COUNT(*) FROM unified_auth_sdk_mapping_subject)+(SELECT COUNT(*) FROM unified_auth_sdk_mapping_tenant) AS UNSIGNED),CAST((SELECT COUNT(*) FROM unified_auth_sdk_mapping_history) AS UNSIGNED),CAST((SELECT COUNT(*) FROM unified_auth_sdk_mapping_change) AS UNSIGNED)")
            .fetch_one(&mut *tx).await.unwrap();
        let times: (i64, i64, i64) = sqlx::query_as("SELECT issued_at,valid_until,recorded_at FROM unified_auth_sdk_mapping_change WHERE operation_id=?")
            .bind(actor.operation_id.as_bytes().as_slice()).fetch_one(&mut *tx).await.unwrap();
        let mut material = SdkMappingAdmission {
            record: actor.clone(),
            actor: CandidateIdentity {
                user_id: id(1),
                identity_card_id: id(2),
                user_card_id: id(3),
                tenant_id: id(4),
            },
            target_tenant_id: id(4),
            scope_id: id(20),
            database_fingerprint: authority.fingerprint(),
            scope_digest: [21; 32],
            request_digest: [22; 32],
            decisions_digest: [23; 32],
            issued_at: times.0,
            valid_until: times.1,
            recorded_at: times.2,
        };
        let false_scope = fixture_scope(&material);
        assert_ne!(
            &false_scope[false_scope.len() - 32..],
            old_actor.digest().unwrap().as_slice()
        );
        material.scope_digest = Sha256::digest(&false_scope).into();
        let signature = key.sign(&material.signature_message().unwrap()).to_bytes();
        sqlx::query(
            "UPDATE unified_auth_sdk_mapping_history SET scope_bytes=? WHERE operation_id=?",
        )
        .bind(false_scope)
        .bind(actor.operation_id.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query("UPDATE unified_auth_sdk_mapping_change SET scope_digest=?,signature=? WHERE operation_id=?")
            .bind(material.scope_digest.as_slice()).bind(signature.as_slice())
            .bind(actor.operation_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        assert!(
            rows::committed_in_snapshot(&mut tx, &verifier, actor.clone(), observed)
                .await
                .is_ok()
        );
        assert!(recovery_proof::verify_sdk_mapping_recovery_snapshot(
            &mut tx,
            &authority,
            key.verifying_key().to_bytes(),
            observed,
            recovery_proof::MappingRecoveryCounts {
                source: counts.0 as usize,
                history: counts.1 as usize,
                changes: counts.2 as usize,
            },
            std::time::Instant::now() + Duration::from_secs(25)
        )
        .await
        .is_err());
        tx.rollback().await.unwrap();
    }
    assert!(matches!(
        capture(&pool, &verifier, &app, registration).await,
        Err(SdkMappingCaptureError::Incomplete)
    ));
    // The old signed source and audit still exist, but the latest committed
    // generation is disabled. Replaying only the source must not revive it.
    let reverted = sqlx::query("UPDATE unified_auth_sdk_mapping_subject SET generation=?,mapping_state=?,valid_until=?,operation_id=? WHERE app_id=? AND scope_tenant_id=? AND issuer=? AND subject=?")
        .bind(old_actor.generation.get()).bind(old_actor.state.as_str()).bind(old_actor.valid_until)
        .bind(old_actor.operation_id.as_bytes().as_slice()).bind(app.as_bytes())
        .bind(id(4).as_bytes().as_slice()).bind(b"issuer.example".as_slice()).bind(b"subject-1".as_slice())
        .execute(&pool).await.unwrap();
    assert_eq!(reverted.rows_affected(), 1);
    assert!(matches!(
        capture(&pool, &verifier, &app, registration).await,
        Err(SdkMappingCaptureError::Conflict)
    ));
    let restored = sqlx::query("UPDATE unified_auth_sdk_mapping_subject SET generation=?,mapping_state=?,valid_until=?,operation_id=? WHERE app_id=? AND scope_tenant_id=? AND issuer=? AND subject=?")
        .bind(actor.generation.get()).bind(actor.state.as_str()).bind(actor.valid_until)
        .bind(actor.operation_id.as_bytes().as_slice()).bind(app.as_bytes())
        .bind(id(4).as_bytes().as_slice()).bind(b"issuer.example".as_slice()).bind(b"subject-1".as_slice())
        .execute(&pool).await.unwrap();
    assert_eq!(restored.rows_affected(), 1);
    next(&mut actor, SdkMappingState::Active);
    write_fixture(&pool, &authority, &key, &actor).await;
    next(&mut owner, SdkMappingState::Revoked);
    write_fixture(&pool, &authority, &key, &owner).await;
    assert!(matches!(
        capture(&pool, &verifier, &app, registration).await,
        Err(SdkMappingCaptureError::Incomplete)
    ));
    next(&mut owner, SdkMappingState::Active);
    write_fixture(&pool, &authority, &key, &owner).await;
    let signature: Vec<u8> = sqlx::query_scalar(
        "SELECT signature FROM unified_auth_sdk_mapping_change WHERE operation_id=?",
    )
    .bind(owner.operation_id.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE unified_auth_sdk_mapping_change SET signature=? WHERE operation_id=?")
        .bind([0u8; 64].as_slice())
        .bind(owner.operation_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        capture(&pool, &verifier, &app, registration).await,
        Err(SdkMappingCaptureError::Conflict)
    ));
    sqlx::query("UPDATE unified_auth_sdk_mapping_change SET signature=? WHERE operation_id=?")
        .bind(signature)
        .bind(owner.operation_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();

    let mut conn = pool.acquire().await.unwrap();
    conn.close_on_drop();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *conn)
        .await
        .unwrap();
    let mut tx = conn
        .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT")
        .await
        .unwrap();
    let external_owner = || {
        Some(ExternalSubject {
            issuer: "issuer.example".into(),
            subject: "owner-1".into(),
        })
    };
    let envelope = envelope_fixture(&app, "mapping-test", external_owner()).0;
    let before = capture_unified_sdk_mappings_in_transaction(
        &mut tx,
        &verifier,
        SdkMappingCaptureInput {
            envelope: &envelope,
            registration_digest: registration,
        },
    )
    .await
    .unwrap()
    .candidate();
    next(&mut owner, SdkMappingState::Active);
    write_fixture(&pool, &authority, &key, &owner).await;
    let envelope = envelope_fixture(&app, "mapping-test", external_owner()).0;
    let same = capture_unified_sdk_mappings_in_transaction(
        &mut tx,
        &verifier,
        SdkMappingCaptureInput {
            envelope: &envelope,
            registration_digest: registration,
        },
    )
    .await
    .unwrap()
    .candidate();
    assert_eq!(before.mapping_digest, same.mapping_digest);
    assert!(matches!(
        lock_unified_sdk_mapping_sources_in_transaction(
            &mut tx,
            &verifier,
            SdkMappingCaptureInput {
                envelope: &envelope,
                registration_digest: registration,
            },
            before,
            Duration::from_secs(25),
        )
        .await,
        Err(SdkMappingCaptureError::Conflict)
    ));
    tx.rollback().await.unwrap();
    let after = capture(&pool, &verifier, &app, registration)
        .await
        .unwrap()
        .candidate();
    assert_ne!(before.mapping_digest, after.mapping_digest);
    sqlx::query("UPDATE unified_auth_user SET user_state='DISABLED' WHERE user_id=?")
        .bind(id(1).as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        capture(&pool, &verifier, &app, registration).await,
        Err(SdkMappingCaptureError::Incomplete)
    ));
}
