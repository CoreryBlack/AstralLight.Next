//! Independently reread an exact initialization and its publication roots.

use std::time::Duration;

use astral_types::unified_authorization::CandidateIdentity;
use sqlx::{Connection, MySqlPool};

use crate::{
    unified_candidate::{capture_card_candidates_in_tx, CaptureBudget},
    unified_publication::{read_committed_publication_chain_in_tx, PublicationReadBudget},
};

use super::{checked_time, Error, UnifiedInitialPlan, UnifiedInitialReceipt};

pub(super) async fn reconcile(
    pool: &MySqlPool,
    plan: &UnifiedInitialPlan,
    timeout: Duration,
) -> Result<UnifiedInitialReceipt, Error> {
    let mut connection = pool.acquire().await.map_err(|_| Error::Unknown)?;
    connection.close_on_drop();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *connection)
        .await
        .map_err(|_| Error::Unknown)?;
    let mut tx = connection
        .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
        .await
        .map_err(|_| Error::Unknown)?;
    plan.authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let now = checked_time(&mut tx).await?;
    if now < plan.spec.confirmed_at {
        return Err(Error::Unknown);
    }
    let spec = &plan.spec;
    let identity_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_user a \
         JOIN unified_auth_identity_card i ON i.user_id=a.user_id \
         JOIN unified_auth_credential k ON k.user_id=a.user_id \
         JOIN unified_auth_user c ON c.user_id=? \
         JOIN unified_auth_identity_card j ON j.user_id=c.user_id \
         JOIN unified_auth_tenant t ON t.tenant_id=? \
         WHERE a.user_id=? AND a.user_state='ACTIVE' AND i.identity_card_id=? \
           AND i.identity_state='ACTIVE' AND i.generation=1 AND i.valid_from IS NULL AND i.valid_until IS NULL \
           AND k.credential_id=? AND k.login_name=? AND k.password_hash=? \
           AND k.credential_state='ACTIVE' AND k.generation=1 AND k.mfa_required=0 \
           AND c.user_state='ACTIVE' AND j.identity_card_id=? AND j.identity_state='ACTIVE' \
           AND j.generation=1 AND j.valid_from IS NULL AND j.valid_until IS NULL \
           AND t.tenant_state='ACTIVE' AND t.parent_tenant_id IS NULL"
    )
    .bind(spec.confirmer_user_id.as_bytes().as_slice()).bind(spec.tenant_id.as_bytes().as_slice())
    .bind(spec.admin_user_id.as_bytes().as_slice()).bind(spec.admin_identity_card_id.as_bytes().as_slice())
    .bind(spec.credential_id.as_bytes().as_slice()).bind(spec.login_name.as_bytes()).bind(spec.password_hash.as_bytes())
    .bind(spec.confirmer_identity_card_id.as_bytes().as_slice())
    .fetch_one(&mut *tx).await.map_err(|_| Error::Unknown)?;
    if identity_count != 1 {
        return Err(Error::Unknown);
    }
    let identity = CandidateIdentity {
        user_id: spec.admin_user_id,
        identity_card_id: spec.admin_identity_card_id,
        user_card_id: spec.admin_user_card_id,
        tenant_id: spec.tenant_id,
    };
    let per_read = timeout.min(Duration::from_secs(30));
    let capture = capture_card_candidates_in_tx(
        &mut tx,
        identity,
        CaptureBudget::new(64, per_read).map_err(|_| Error::Invalid)?,
        now,
    )
    .await
    .map_err(|_| Error::Unknown)?;
    let registry = capture.registry.as_ref().ok_or(Error::Unknown)?;
    if registry.generation().get() != 1
        || registry.content_hash() != &plan.registry_hash
        || capture.generations.identity.map(|v| v.get()) != Some(1)
        || capture.generations.binding_set.map(|v| v.get()) != Some(1)
        || capture.generations.tenant_tree.map(|v| v.get()) != Some(1)
    {
        return Err(Error::Unknown);
    }
    let projection = capture
        .projection_candidate(now)
        .map_err(|_| Error::Unknown)?;
    if projection.relation_hash != plan.card_anchor.boundary().artifact_hash
        || projection.shared_rule_sets.len() != 1
        || projection.shared_rule_sets[0].rule_set_id != spec.rule_set_id
        || projection.shared_rule_sets[0].facts_hash != plan.rule_anchor.boundary().artifact_hash
    {
        return Err(Error::Unknown);
    }
    let budget = PublicationReadBudget::new(8, 8, 8, 16, per_read).map_err(|_| Error::Invalid)?;
    for anchor in [&plan.card_anchor, &plan.rule_anchor] {
        let chain = read_committed_publication_chain_in_tx(&mut tx, anchor, budget)
            .await
            .map_err(|_| Error::Unknown)?;
        if chain.head() != &anchor.boundary() {
            return Err(Error::Unknown);
        }
        let initial = anchor.boundary();
        let kind = match initial.scope.kind {
            astral_types::unified_authorization::PublicationScopeKind::CardBindings => {
                "CARD_BINDING_CHANGED"
            }
            astral_types::unified_authorization::PublicationScopeKind::SharedRuleSet => {
                "RULE_SET_VERSION_CHANGED"
            }
        };
        let row: Option<(u64, Vec<u8>, Vec<u8>)> = sqlx::query_as(
            "SELECT source_generation,artifact_hash,commitment_hash FROM unified_auth_atomic_scope_head WHERE tenant_id=? AND event_kind=? AND aggregate_id=?",
        )
        .bind(initial.scope.tenant_id.as_bytes().as_slice()).bind(kind)
        .bind(initial.scope.aggregate_id.as_bytes().as_slice())
        .fetch_optional(&mut *tx).await.map_err(|_| Error::Unknown)?;
        if !row.is_some_and(|(generation, artifact, commitment)| {
            generation == initial.source_generation.get()
                && artifact == initial.artifact_hash
                && commitment == initial.commitment_hash
        }) {
            return Err(Error::Unknown);
        }
    }
    let later = checked_time(&mut tx).await?;
    if later < now {
        return Err(Error::Unknown);
    }
    plan.authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    tx.rollback().await.map_err(|_| Error::Unknown)?;
    Ok(UnifiedInitialReceipt {
        operation_id: spec.operation_id,
        plan_digest: plan.digest,
    })
}
