//! A replacement signs its own verified READY snapshot for a specific
//! publication. This never populates or changes a participant's APPLIED ACK.
use super::*;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sqlx::{MySql, Row, Transaction};

fn message(plan: &FencePlan, request: &[u8; 32], node: &LockedFenceNode) -> Option<Vec<u8>> {
    if node.state() != FenceNodeState::Ready {
        return None;
    }
    let mut bytes = b"astrallight/governance/replacement-receipt/v1\0".to_vec();
    bytes.extend_from_slice(plan.membership().database_fingerprint());
    bytes.extend_from_slice(plan.membership().digest());
    bytes.extend_from_slice(plan.batch_id().as_bytes());
    bytes.extend_from_slice(plan.batch_digest());
    bytes.extend_from_slice(plan.digest());
    bytes.extend_from_slice(request);
    bytes.extend_from_slice(node.node_id().as_bytes());
    bytes.extend_from_slice(node.incarnation_id()?.as_bytes());
    bytes.extend_from_slice(&node.generation().to_be_bytes());
    bytes.extend_from_slice(node.reconciled_digest()?);
    Some(bytes)
}

async fn stored(
    tx: &mut Transaction<'_, MySql>,
    plan: &FencePlan,
    node: &LockedFenceNode,
) -> Result<Option<[u8; 64]>, AllAppliedError> {
    let err = AllAppliedError::Unknown;
    let row=sqlx::query("SELECT incarnation_id,reconciled_digest,signature FROM unified_auth_gf_replacement_receipt WHERE batch_id=? AND node_id=? AND node_generation=? FOR UPDATE")
        .bind(plan.batch_id().as_bytes().as_slice()).bind(node.node_id().as_bytes().as_slice())
        .bind(node.generation()).fetch_optional(&mut **tx).await.map_err(|_|err)?;
    let Some(row) = row else { return Ok(None) };
    let id: Vec<u8> = row.try_get("incarnation_id").map_err(|_| err)?;
    let digest: Vec<u8> = row.try_get("reconciled_digest").map_err(|_| err)?;
    if id.as_slice() != node.incarnation_id().ok_or(err)?.as_bytes()
        || digest.as_slice() != node.reconciled_digest().ok_or(err)?
    {
        return Err(err);
    }
    let signature: Vec<u8> = row.try_get("signature").map_err(|_| err)?;
    Ok(Some(signature.try_into().map_err(|_| err)?))
}

/// Caller holds current membership, has verified the signed publication and
/// installed its exact recovery snapshot. A conflicting receipt is never replaced.
pub async fn stage_replacement_receipt(
    membership: &mut LockedFenceMembership<'_, '_>,
    plan: &FencePlan,
    request: &[u8; 32],
    node: &LockedFenceNode,
    key: &SigningKey,
) -> Result<(), AllAppliedError> {
    let err = AllAppliedError::Unknown;
    if !membership.matches_membership(plan.membership())
        || !membership.nodes().contains(node)
        || !plan.membership().members().iter().any(|m| {
            m.node_id() == node.node_id() && m.verification_key() == key.verifying_key().as_bytes()
        })
    {
        return Err(err);
    }
    let signature = key
        .sign(&message(plan, request, node).ok_or(err)?)
        .to_bytes();
    let tx = membership.transaction();
    if let Some(existing) = stored(tx, plan, node).await? {
        return if existing == signature {
            Ok(())
        } else {
            Err(err)
        };
    }
    sqlx::query("INSERT INTO unified_auth_gf_replacement_receipt(batch_id,node_id,node_generation,incarnation_id,reconciled_digest,signature,recorded_at) VALUES(?,?,?,?,?,?,UNIX_TIMESTAMP())")
        .bind(plan.batch_id().as_bytes().as_slice()).bind(node.node_id().as_bytes().as_slice())
        .bind(node.generation()).bind(node.incarnation_id().ok_or(err)?.as_bytes().as_slice())
        .bind(node.reconciled_digest().ok_or(err)?.as_slice()).bind(signature.as_slice())
        .execute(&mut **tx).await.map_err(|_|err)?;
    Ok(())
}

/// Only for releasing a current peer's drain. Verify the original signed
/// ledger first, then require every current member to have its own evidence.
pub async fn lock_replacement_coverage(
    tx: &mut Transaction<'_, MySql>,
    db: &crate::UnifiedDatabaseAuthority,
    plan: &FencePlan,
    request: &[u8; 32],
    verifier: &GovernanceFenceVerifier,
    governance: &crate::unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
    timeout: std::time::Duration,
) -> Result<RecoveredPublishedFenceLedger, AllAppliedError> {
    let err = AllAppliedError::Unknown;
    let mut locked = lock_fence_membership_in_transaction(tx, db, plan.membership(), timeout)
        .await
        .map_err(|_| err)?;
    let nodes = locked.nodes().to_vec();
    let tx = locked.transaction();
    let ledger = recover_published_fence_ledger_in_transaction(
        tx, db, plan, request, verifier, governance, timeout,
    )
    .await
    .map_err(|_| err)?;
    let rows=sqlx::query("SELECT node_id,incarnation_id,node_generation,CAST(participant_state AS CHAR) AS state FROM unified_auth_gf_participant WHERE batch_id=? ORDER BY node_id FOR UPDATE")
        .bind(plan.batch_id().as_bytes().as_slice()).fetch_all(&mut **tx).await.map_err(|_|err)?;
    if rows.len() != nodes.len() || rows.len() != plan.membership().members().len() {
        return Err(err);
    }
    let mut replaced = false;
    for ((row, node), pin) in rows.iter().zip(&nodes).zip(plan.membership().members()) {
        let id: Vec<u8> = row.try_get("node_id").map_err(|_| err)?;
        let old: Vec<u8> = row.try_get("incarnation_id").map_err(|_| err)?;
        let generation: u64 = row.try_get("node_generation").map_err(|_| err)?;
        let state: String = row.try_get("state").map_err(|_| err)?;
        if id.as_slice() != node.node_id().as_bytes()
            || node.node_id() != pin.node_id()
            || node.state() != FenceNodeState::Ready
        {
            return Err(err);
        }
        if old.as_slice() == node.incarnation_id().ok_or(err)?.as_bytes() {
            if generation != node.generation() || state != "APPLIED" {
                return Err(err);
            }
        } else {
            if generation >= node.generation() {
                return Err(err);
            }
            let sig = stored(tx, plan, node).await?.ok_or(err)?;
            VerifyingKey::from_bytes(pin.verification_key())
                .map_err(|_| err)?
                .verify_strict(
                    &message(plan, request, node).ok_or(err)?,
                    &Signature::from_bytes(&sig),
                )
                .map_err(|_| err)?;
            replaced = true;
        }
    }
    if !replaced {
        return Err(err);
    }
    db.verify_in_tx(tx).await.map_err(|_| err)?;
    Ok(ledger)
}

#[test]
fn replacement_receipt_is_specific_to_ready_snapshot_and_request() {
    use super::membership::replacement_member;
    use astral_types::unified_authorization::{AuthorizationId, FenceMember};
    use std::num::NonZeroU64;
    let id = |n| AuthorizationId::from_bytes([n; 16]);
    let key = SigningKey::from_bytes(&[11; 32]);
    let membership = FenceMembership::prepare(
        id(40),
        [50; 32],
        NonZeroU64::MIN,
        [FenceMember::new(id(1), key.verifying_key().to_bytes()).unwrap()],
    )
    .unwrap();
    let plan = FencePlan::prepare(&super::tests::batch(), membership).unwrap();
    let ready = FenceNodeState::Ready;
    let original = replacement_member(id(5), 5, [8; 32], ready);
    let signature = key.sign(&message(&plan, &[7; 32], &original).unwrap());
    let accepts = |node, request| {
        message(&plan, &request, &node).is_some_and(|bytes| {
            key.verifying_key()
                .verify_strict(&bytes, &signature)
                .is_ok()
        })
    };
    assert!(accepts(original.clone(), [7; 32]));
    assert!(!accepts(original, [6; 32]));
    assert!(!accepts(
        replacement_member(id(6), 5, [8; 32], ready),
        [7; 32]
    ));
    assert!(!accepts(
        replacement_member(id(5), 6, [8; 32], ready),
        [7; 32]
    ));
    assert!(!accepts(
        replacement_member(id(5), 5, [9; 32], ready),
        [7; 32]
    ));
    assert!(!accepts(
        replacement_member(id(5), 5, [8; 32], FenceNodeState::Recovering),
        [7; 32]
    ));
}
