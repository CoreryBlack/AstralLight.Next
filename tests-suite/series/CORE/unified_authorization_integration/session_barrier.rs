//! Real source-set checks on an isolated fresh schema.
use super::*;
use astral_db::{
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
    unified_governance_fence::{
        lock_fence_membership_in_transaction, GovernanceFenceVerifier, SessionFenceVerifier,
    },
    unified_session_barrier::{
        lock_active_session_barriers, lock_all_session_fenced, lock_combined_recovery_fences,
        lock_session_barrier_state, lock_unaffected_session_writer, reconcile_session_fenced_ack,
        stage_session_fenced_ack, ActiveSessionSnapshotError, AllSessionFencedError,
        SessionFencedAckError, SessionWriterGuardError, SessionWriterScopeSet,
    },
    UnifiedDatabaseAuthority,
};
use astral_types::unified_authorization::{
    session_fence_plan_signature_message, FenceMember, FenceMembership, SessionFenceAckMaterial,
    SessionFenceAckPhase, SessionFenceAdmissionMaterial, SessionFenceKind, SessionFenceMaterial,
    SignedSessionFenceAck, SignedSessionFenceAdmission, SignedSessionFencePlan,
};
use ed25519_dalek::{Signer, SigningKey};

#[tokio::test]
#[ignore = "requires an isolated MySQL database initialized with the unified schema"]
async fn active_session_snapshot_requires_exact_signed_scopes_and_count() {
    let pool = isolated_pool().await;
    let authority = UnifiedDatabaseAuthority::new(
        env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID")
            .unwrap()
            .parse()
            .unwrap(),
        env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
    )
    .unwrap();
    let node_key = SigningKey::from_bytes(&[41; 32]);
    let identity_key = SigningKey::from_bytes(&[42; 32]);
    let node = FenceMember::new(id(), node_key.verifying_key().to_bytes()).unwrap();
    let membership =
        FenceMembership::prepare(id(), authority.fingerprint(), NonZeroU64::MIN, [node]).unwrap();
    let verifier = SessionFenceVerifier::new(
        authority.fingerprint(),
        membership.clone(),
        identity_key.verifying_key().to_bytes(),
    )
    .unwrap();
    let governance_fence =
        GovernanceFenceVerifier::new(authority.fingerprint(), membership.clone()).unwrap();
    let governance_admission = UnifiedGovernanceAdmissionVerifier::new(
        authority.clone(),
        SigningKey::from_bytes(&[43; 32]).verifying_key().to_bytes(),
    )
    .unwrap();
    let one = NonZeroU64::MIN;
    let two = NonZeroU64::new(2).unwrap();
    let card = id();
    let tenant = id();
    let material = SessionFenceMaterial::prepare(
        id(),
        authority.fingerprint(),
        SessionFenceKind::Refresh,
        id(),
        id(),
        id(),
        id(),
        card,
        tenant,
        card,
        tenant,
        one,
        two,
        one,
        two,
        None,
        None,
        None,
        vec![],
    )
    .unwrap();
    let signature = identity_key
        .sign(&session_fence_plan_signature_message(&material).unwrap())
        .to_bytes();
    let plan = SignedSessionFencePlan {
        material,
        signature,
    };
    let wire = plan.encode().unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET timestamp=DEFAULT")
        .execute(&mut *tx)
        .await
        .unwrap();
    let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    let admission_material = SessionFenceAdmissionMaterial {
        operation_id: plan.material.operation_id(),
        plan_digest: plan.material.digest().unwrap(),
        request_digest: [44; 32],
        source_facts_digest: [47; 32],
        observed_at: now,
        issued_at: now,
        valid_until: now + 300,
    };
    let admission_signature = identity_key
        .sign(
            &admission_material
                .signature_message(&plan.material)
                .unwrap(),
        )
        .to_bytes();
    let admission = SignedSessionFenceAdmission {
        material: admission_material,
        signature: admission_signature,
    };
    let admission_wire = admission.encode(&plan.material).unwrap();
    let credential = id();
    sqlx::query("INSERT INTO unified_auth_user (user_id,user_state) VALUES (?,'ACTIVE')")
        .bind(plan.material.user_id().as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO unified_auth_identity_card (identity_card_id,user_id,generation,identity_state) VALUES (?,?,1,'ACTIVE')")
        .bind(plan.material.identity_card_id().as_bytes().as_slice()).bind(plan.material.user_id().as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_tenant (tenant_id,tenant_state) VALUES (?,'ACTIVE')")
        .bind(tenant.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO unified_auth_user_card (user_card_id,user_id,tenant_id,card_state,binding_set_generation) VALUES (?,?,?,'ACTIVE',1)")
        .bind(card.as_bytes().as_slice()).bind(plan.material.user_id().as_bytes().as_slice()).bind(tenant.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_credential (credential_id,user_id,login_name,password_hash,credential_state,generation,mfa_required) VALUES (?,?,?,?,'ACTIVE',1,0)")
        .bind(credential.as_bytes().as_slice()).bind(plan.material.user_id().as_bytes().as_slice())
        .bind(format!("fixture-{}", credential)).bind(b"fixture".as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_session_family (family_id,user_id,generation,family_state,expires_at) VALUES (?,?,1,'ACTIVE',2000000000)")
        .bind(plan.material.family_id().as_bytes().as_slice()).bind(plan.material.user_id().as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_session (session_id,user_id,identity_card_id,user_card_id,tenant_id,family_id,credential_id,credential_generation,session_version,session_epoch,session_state,expires_at) VALUES (?,?,?,?,?,?,?,1,1,1,'ACTIVE',2000000000)")
        .bind(plan.material.session_id().as_bytes().as_slice()).bind(plan.material.user_id().as_bytes().as_slice())
        .bind(plan.material.identity_card_id().as_bytes().as_slice()).bind(card.as_bytes().as_slice())
        .bind(tenant.as_bytes().as_slice()).bind(plan.material.family_id().as_bytes().as_slice())
        .bind(credential.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_gf_cluster (cluster_id,database_fingerprint,membership_generation,membership_digest,member_count,barrier_count,revision) VALUES (?,?,1,?,1,0,1)")
        .bind(membership.cluster_id().as_bytes().as_slice()).bind(authority.fingerprint().as_slice())
        .bind(membership.digest().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_gf_member (cluster_id,node_id,verification_key,incarnation_id,node_generation,membership_generation,node_state,reconciled_digest) VALUES (?,?,?,NULL,0,1,'ISOLATED',NULL)")
        .bind(membership.cluster_id().as_bytes().as_slice()).bind(node.node_id().as_bytes().as_slice())
        .bind(node.verification_key().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_sf_cluster_state (cluster_id,barrier_count,revision) VALUES (?,1,1)")
        .bind(membership.cluster_id().as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_sf_barrier (operation_id,cluster_id,plan_digest,signed_plan,signed_admission,request_digest,membership_generation,membership_digest,cluster_revision,expected_nodes,scope_count,barrier_state,transition_generation,created_at,updated_at) VALUES (?,?,?,?,?,?,1,?,1,1,1,'PREPARING',1,?,?)")
        .bind(plan.material.operation_id().as_bytes().as_slice()).bind(membership.cluster_id().as_bytes().as_slice())
        .bind(plan.material.digest().unwrap().as_slice()).bind(&wire).bind(&admission_wire).bind([44_u8; 32].as_slice())
        .bind(membership.digest().as_slice()).bind(now).bind(now).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_sf_scope (operation_id,scope_ordinal,scope_kind,aggregate_id,session_family_id) VALUES (?,0,'SESSION',?,?)")
        .bind(plan.material.operation_id().as_bytes().as_slice()).bind(plan.material.session_id().as_bytes().as_slice())
        .bind(plan.material.family_id().as_bytes().as_slice())
        .execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_sf_participant (cluster_id,operation_id,node_id,participant_state,row_generation,updated_at) VALUES (?,?,?,'WAITING',1,100)")
        .bind(membership.cluster_id().as_bytes().as_slice())
        .bind(plan.material.operation_id().as_bytes().as_slice())
        .bind(node.node_id().as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    {
        let member = lock_fence_membership_in_transaction(
            &mut tx,
            &authority,
            &membership,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        let state = lock_session_barrier_state(member, &authority, CAPTURE_DEADLINE)
            .await
            .unwrap();
        let snapshot = lock_active_session_barriers(state, &authority, &verifier, CAPTURE_DEADLINE)
            .await
            .unwrap();
        assert_eq!(snapshot.plans().len(), 1);
        assert_eq!(snapshot.plans()[0].signed_plan(), &plan);
    }
    {
        let combined = lock_combined_recovery_fences(
            &mut tx,
            &authority,
            &membership,
            &governance_fence,
            &governance_admission,
            &verifier,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        assert!(combined.governance().is_empty());
        assert_eq!(combined.sessions().plans().len(), 1);
        assert_eq!(combined.sessions().plans()[0].signed_plan(), &plan);
    }
    let affected = SessionWriterScopeSet::for_session(
        plan.material.session_id(),
        plan.material.family_id(),
        credential,
    )
    .unwrap();
    let unaffected =
        SessionWriterScopeSet::for_session(id(), plan.material.family_id(), credential).unwrap();
    let logout =
        SessionWriterScopeSet::for_logout(id(), plan.material.family_id(), credential).unwrap();
    let revoke =
        SessionWriterScopeSet::for_credential(credential, &[plan.material.family_id()]).unwrap();
    let member =
        lock_fence_membership_in_transaction(&mut tx, &authority, &membership, CAPTURE_DEADLINE)
            .await
            .unwrap();
    let state = lock_session_barrier_state(member, &authority, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let state = lock_active_session_barriers(state, &authority, &verifier, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert!(matches!(
        lock_unaffected_session_writer(state, &authority, &affected, CAPTURE_DEADLINE).await,
        Err(SessionWriterGuardError::Blocked)
    ));
    let member =
        lock_fence_membership_in_transaction(&mut tx, &authority, &membership, CAPTURE_DEADLINE)
            .await
            .unwrap();
    let state = lock_session_barrier_state(member, &authority, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let state = lock_active_session_barriers(state, &authority, &verifier, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let unaffected_guard =
        lock_unaffected_session_writer(state, &authority, &unaffected, CAPTURE_DEADLINE)
            .await
            .unwrap();
    drop(unaffected_guard);
    for family_writer in [&logout, &revoke] {
        let member = lock_fence_membership_in_transaction(
            &mut tx,
            &authority,
            &membership,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        let state = lock_session_barrier_state(member, &authority, CAPTURE_DEADLINE)
            .await
            .unwrap();
        let state = lock_active_session_barriers(state, &authority, &verifier, CAPTURE_DEADLINE)
            .await
            .unwrap();
        assert!(matches!(
            lock_unaffected_session_writer(state, &authority, family_writer, CAPTURE_DEADLINE)
                .await,
            Err(SessionWriterGuardError::Blocked)
        ));
    }
    sqlx::query("UPDATE unified_auth_sf_barrier SET request_digest=? WHERE operation_id=?")
        .bind([48_u8; 32].as_slice())
        .bind(plan.material.operation_id().as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    let member =
        lock_fence_membership_in_transaction(&mut tx, &authority, &membership, CAPTURE_DEADLINE)
            .await
            .unwrap();
    let state = lock_session_barrier_state(member, &authority, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert!(matches!(
        lock_active_session_barriers(state, &authority, &verifier, CAPTURE_DEADLINE).await,
        Err(ActiveSessionSnapshotError::Conflict)
    ));
    sqlx::query("UPDATE unified_auth_sf_barrier SET request_digest=? WHERE operation_id=?")
        .bind([44_u8; 32].as_slice())
        .bind(plan.material.operation_id().as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE unified_auth_sf_scope SET aggregate_id=? WHERE operation_id=?")
        .bind(id().as_bytes().as_slice())
        .bind(plan.material.operation_id().as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    let member =
        lock_fence_membership_in_transaction(&mut tx, &authority, &membership, CAPTURE_DEADLINE)
            .await
            .unwrap();
    let state = lock_session_barrier_state(member, &authority, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert!(matches!(
        lock_active_session_barriers(state, &authority, &verifier, CAPTURE_DEADLINE).await,
        Err(ActiveSessionSnapshotError::Conflict)
    ));
    sqlx::query("UPDATE unified_auth_sf_scope SET aggregate_id=? WHERE operation_id=?")
        .bind(plan.material.session_id().as_bytes().as_slice())
        .bind(plan.material.operation_id().as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE unified_auth_sf_scope SET session_family_id=? WHERE operation_id=?")
        .bind(id().as_bytes().as_slice())
        .bind(plan.material.operation_id().as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    let member =
        lock_fence_membership_in_transaction(&mut tx, &authority, &membership, CAPTURE_DEADLINE)
            .await
            .unwrap();
    let state = lock_session_barrier_state(member, &authority, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert!(matches!(
        lock_active_session_barriers(state, &authority, &verifier, CAPTURE_DEADLINE).await,
        Err(ActiveSessionSnapshotError::Conflict)
    ));
    sqlx::query("UPDATE unified_auth_sf_scope SET session_family_id=? WHERE operation_id=?")
        .bind(plan.material.family_id().as_bytes().as_slice())
        .bind(plan.material.operation_id().as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE unified_auth_sf_cluster_state SET barrier_count=2 WHERE cluster_id=?")
        .bind(membership.cluster_id().as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    let member =
        lock_fence_membership_in_transaction(&mut tx, &authority, &membership, CAPTURE_DEADLINE)
            .await
            .unwrap();
    let state = lock_session_barrier_state(member, &authority, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert!(matches!(
        lock_active_session_barriers(state, &authority, &verifier, CAPTURE_DEADLINE).await,
        Err(ActiveSessionSnapshotError::Conflict)
    ));
    sqlx::query("UPDATE unified_auth_sf_cluster_state SET barrier_count=1 WHERE cluster_id=?")
        .bind(membership.cluster_id().as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("DELETE FROM unified_auth_sf_participant WHERE operation_id=?")
        .bind(plan.material.operation_id().as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    let member =
        lock_fence_membership_in_transaction(&mut tx, &authority, &membership, CAPTURE_DEADLINE)
            .await
            .unwrap();
    let state = lock_session_barrier_state(member, &authority, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert!(matches!(
        lock_active_session_barriers(state, &authority, &verifier, CAPTURE_DEADLINE).await,
        Err(ActiveSessionSnapshotError::Conflict)
    ));
    sqlx::query("INSERT INTO unified_auth_sf_participant (cluster_id,operation_id,node_id,participant_state,row_generation,updated_at) VALUES (?,?,?,'WAITING',1,100)")
        .bind(membership.cluster_id().as_bytes().as_slice())
        .bind(plan.material.operation_id().as_bytes().as_slice())
        .bind(node.node_id().as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    let mut forged = wire.clone();
    *forged.last_mut().unwrap() ^= 1;
    sqlx::query("UPDATE unified_auth_sf_barrier SET signed_plan=? WHERE operation_id=?")
        .bind(&forged)
        .bind(plan.material.operation_id().as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    let member =
        lock_fence_membership_in_transaction(&mut tx, &authority, &membership, CAPTURE_DEADLINE)
            .await
            .unwrap();
    let state = lock_session_barrier_state(member, &authority, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert!(matches!(
        lock_active_session_barriers(state, &authority, &verifier, CAPTURE_DEADLINE).await,
        Err(ActiveSessionSnapshotError::Conflict)
    ));
    sqlx::query("UPDATE unified_auth_sf_barrier SET signed_plan=?,barrier_state='COMPLETE' WHERE operation_id=?")
        .bind(&wire).bind(plan.material.operation_id().as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE unified_auth_sf_cluster_state SET barrier_count=0 WHERE cluster_id=?")
        .bind(membership.cluster_id().as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    let member =
        lock_fence_membership_in_transaction(&mut tx, &authority, &membership, CAPTURE_DEADLINE)
            .await
            .unwrap();
    let state = lock_session_barrier_state(member, &authority, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert!(matches!(
        lock_active_session_barriers(state, &authority, &verifier, CAPTURE_DEADLINE).await,
        Err(ActiveSessionSnapshotError::Conflict)
    ));
    // Synthetic READY is limited to this isolated fixture; it is not a
    // production recovery or content-reconciliation proof.
    sqlx::query(
        "UPDATE unified_auth_sf_barrier SET barrier_state='PREPARING' WHERE operation_id=?",
    )
    .bind(plan.material.operation_id().as_bytes().as_slice())
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query("UPDATE unified_auth_sf_cluster_state SET barrier_count=1 WHERE cluster_id=?")
        .bind(membership.cluster_id().as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    let incarnation = id();
    sqlx::query("UPDATE unified_auth_gf_member SET incarnation_id=?,node_generation=1,node_state='READY',reconciled_digest=? WHERE cluster_id=? AND node_id=?")
        .bind(incarnation.as_bytes().as_slice()).bind([45_u8; 32].as_slice())
        .bind(membership.cluster_id().as_bytes().as_slice()).bind(node.node_id().as_bytes().as_slice())
        .execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE unified_auth_gf_cluster SET revision=2 WHERE cluster_id=?")
        .bind(membership.cluster_id().as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    let ack_material = SessionFenceAckMaterial {
        cluster_id: membership.cluster_id(),
        membership_generation: membership.generation(),
        membership_digest: *membership.digest(),
        cluster_revision: two,
        node_id: node.node_id(),
        incarnation_id: incarnation,
        node_generation: one,
        operation_id: plan.material.operation_id(),
        plan_digest: plan.material.digest().unwrap(),
        phase: SessionFenceAckPhase::Fenced,
        evidence_digest: [46; 32],
    };
    let message = ack_material
        .signature_message(
            &plan.material,
            membership.cluster_id(),
            membership.generation(),
            membership.digest(),
            two,
            node.node_id(),
        )
        .unwrap();
    let ack = SignedSessionFenceAck {
        material: ack_material,
        signature: node_key.sign(&message).to_bytes(),
    };
    let member =
        lock_fence_membership_in_transaction(&mut tx, &authority, &membership, CAPTURE_DEADLINE)
            .await
            .unwrap();
    let state = lock_session_barrier_state(member, &authority, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let snapshot = lock_active_session_barriers(state, &authority, &verifier, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let staged = stage_session_fenced_ack(snapshot, &authority, &verifier, &ack, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(staged.operation_id(), plan.material.operation_id());
    assert_eq!(staged.cluster_revision(), two);
    let stored: (String, i64, u64) = sqlx::query_as("SELECT CAST(p.participant_state AS CHAR), (SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_sf_ack_history h WHERE h.operation_id=p.operation_id AND h.node_id=p.node_id), c.revision FROM unified_auth_sf_participant p JOIN unified_auth_sf_cluster_state c ON c.cluster_id=p.cluster_id WHERE p.operation_id=? AND p.node_id=?")
        .bind(plan.material.operation_id().as_bytes().as_slice()).bind(node.node_id().as_bytes().as_slice())
        .fetch_one(&mut *tx).await.unwrap();
    assert_eq!(stored, ("FENCED".to_string(), 1, 2));
    tx.commit().await.unwrap();
    let receipt = reconcile_session_fenced_ack(
        &pool,
        &authority,
        &membership,
        &verifier,
        &ack,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert_eq!(receipt.operation_id(), plan.material.operation_id());
    assert_eq!(receipt.node_id(), node.node_id());
    assert_eq!(receipt.signed_revision(), two);
    assert_eq!(receipt.evidence_digest(), &[46; 32]);
    assert_eq!(receipt.plan_digest(), &plan.material.digest().unwrap());
    let mut verify_tx = pool.begin().await.unwrap();
    let member = lock_fence_membership_in_transaction(
        &mut verify_tx,
        &authority,
        &membership,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    let state = lock_session_barrier_state(member, &authority, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let snapshot = lock_active_session_barriers(state, &authority, &verifier, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert!(matches!(
        lock_all_session_fenced(
            snapshot,
            &authority,
            &verifier,
            plan.material.operation_id(),
            &[44; 32],
            &[],
            CAPTURE_DEADLINE
        )
        .await,
        Err(AllSessionFencedError::Pending)
    ));
    verify_tx.rollback().await.unwrap();
    let mut verify_tx = pool.begin().await.unwrap();
    let member = lock_fence_membership_in_transaction(
        &mut verify_tx,
        &authority,
        &membership,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    let state = lock_session_barrier_state(member, &authority, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let snapshot = lock_active_session_barriers(state, &authority, &verifier, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let all = lock_all_session_fenced(
        snapshot,
        &authority,
        &verifier,
        plan.material.operation_id(),
        &[44; 32],
        std::slice::from_ref(&receipt),
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert_eq!(all.plan(), &plan);
    drop(all);
    verify_tx.rollback().await.unwrap();
    let mut forged_ack = ack.clone();
    forged_ack.signature[0] ^= 1;
    assert!(matches!(
        reconcile_session_fenced_ack(
            &pool,
            &authority,
            &membership,
            &verifier,
            &forged_ack,
            CAPTURE_DEADLINE
        )
        .await,
        Err(SessionFencedAckError::Conflict)
    ));
    // Every row was created by this run in a guarded disposable schema.
    let mut cleanup = pool.begin().await.unwrap();
    for statement in [
        "DELETE FROM unified_auth_sf_ack_history WHERE operation_id=?",
        "DELETE FROM unified_auth_sf_participant WHERE operation_id=?",
        "DELETE FROM unified_auth_sf_scope WHERE operation_id=?",
        "DELETE FROM unified_auth_sf_barrier WHERE operation_id=?",
    ] {
        sqlx::query(statement)
            .bind(plan.material.operation_id().as_bytes().as_slice())
            .execute(&mut *cleanup)
            .await
            .unwrap();
    }
    for statement in [
        "DELETE FROM unified_auth_sf_cluster_state WHERE cluster_id=?",
        "DELETE FROM unified_auth_gf_member WHERE cluster_id=?",
        "DELETE FROM unified_auth_gf_cluster WHERE cluster_id=?",
    ] {
        sqlx::query(statement)
            .bind(membership.cluster_id().as_bytes().as_slice())
            .execute(&mut *cleanup)
            .await
            .unwrap();
    }
    for (statement, identity) in [
        (
            "DELETE FROM unified_auth_session WHERE session_id=?",
            plan.material.session_id(),
        ),
        (
            "DELETE FROM unified_auth_session_family WHERE family_id=?",
            plan.material.family_id(),
        ),
        (
            "DELETE FROM unified_auth_credential WHERE credential_id=?",
            credential,
        ),
        (
            "DELETE FROM unified_auth_user_card WHERE user_card_id=?",
            card,
        ),
        ("DELETE FROM unified_auth_tenant WHERE tenant_id=?", tenant),
        (
            "DELETE FROM unified_auth_identity_card WHERE identity_card_id=?",
            plan.material.identity_card_id(),
        ),
        (
            "DELETE FROM unified_auth_user WHERE user_id=?",
            plan.material.user_id(),
        ),
    ] {
        sqlx::query(statement)
            .bind(identity.as_bytes().as_slice())
            .execute(&mut *cleanup)
            .await
            .unwrap();
    }
    cleanup.commit().await.unwrap();
}
