//! Signed governance and session fixtures, used only by isolated tests.

use std::num::NonZeroU64;

use astral_common::unified_gateway::{
    bind_unified_governance_request, sign_unified_gateway_context, unified_gateway_body_digest,
    verify_unified_gateway_context, BoundUnifiedGovernanceRequest, ObservedGatewayRequest,
    UnifiedGatewayContext, MAX_UNIFIED_GOVERNANCE_BODY_BYTES,
};
use astral_types::unified_authorization::{BindingRecord, GovernanceAction, GovernanceBatch};
use serde_json::{json, Value};
use sqlx::MySqlPool;

use super::id;

fn bytes_text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap()
}

fn wire_binding(binding: &BindingRecord) -> Value {
    assert!(binding.removal.is_none());
    json!({
        "bindingId": binding.binding_id, "userCardId": binding.user_card_id,
        "ruleSetId": binding.rule_set_id, "layer": binding.layer,
        "validity": binding.validity, "ownerScope": binding.owner_scope,
        "tenantScope": binding.tenant_scope,
    })
}

/// Create an exact signed-body round trip and a matching active DB session.
/// The HMAC key and policy digests in these fixtures are not deployment proof.
fn wire_change(change: &astral_types::unified_authorization::PreparedGovernanceChange) -> Value {
    let draft = change.draft();
    let head = |h: &astral_types::unified_authorization::ExpectedRuleSet| {
        json!({
            "ruleSetId": h.rule_set_id,
            "generation": h.generation,
            "currentVersion": bytes_text(&h.current_version),
            "currentHash": hex::encode(h.current_hash)})
    };
    let action = match &draft.action {
        GovernanceAction::RetireRuleSet => json!({
            "kind": "RETIRE_RULE_SET"
        }),
        GovernanceAction::SetUserCardState {
            user_card_id,
            beneficiary_user_id,
            enable,
            rule_sets,
        } => json!({
            "kind": "SET_USER_CARD_STATE",
            "userCardId": user_card_id,
            "beneficiaryUserId": beneficiary_user_id,
            "enable": enable,
            "ruleSets": rule_sets.iter().map(head).collect::<Vec<_>>()
        }),
        GovernanceAction::RevokeConfirmation {
            binding_before,
            confirmation_id,
            confirmation_set_digest,
            revoked_at: _,
            beneficiary_user_id,
        } => json!({
            "kind": "REVOKE_CONFIRMATION",
            "bindingBefore": wire_binding(binding_before),
            "confirmationId": confirmation_id,
            "confirmationSetDigest": hex::encode(confirmation_set_digest),
            "beneficiaryUserId": beneficiary_user_id
        }),
        GovernanceAction::ConfirmBinding {
            binding,
            confirmation,
            confirmation_set_digest,
            beneficiary_user_id,
        } => json!({
            "kind": "CONFIRM_BINDING",
            "binding": wire_binding(binding),
            "confirmationSetDigest": hex::encode(confirmation_set_digest),
            "beneficiaryUserId": beneficiary_user_id,
            "confirmation": {
                "confirmationId": confirmation.confirmation_id,
                "observedVersion": bytes_text(&confirmation.observed_version),
                "scope": bytes_text(&confirmation.scope)
            }
        }),
        GovernanceAction::BindRuleSet {
            beneficiary_user_id,
            binding,
            confirmation,
        } => json!({
            "kind": "BIND_RULE_SET", "beneficiaryUserId": beneficiary_user_id,
            "binding": wire_binding(binding),
            "confirmation": {"confirmationId": confirmation.confirmation_id,
                "observedVersion": bytes_text(&confirmation.observed_version),
                "scope": bytes_text(&confirmation.scope)},
        }),
        GovernanceAction::UnbindRuleSet {
            beneficiary_user_id,
            binding_before,
            confirmation_set_digest,
            affected_scope,
            removed_at: _,
        } => json!({
            "kind": "UNBIND_RULE_SET", "beneficiaryUserId": beneficiary_user_id,
            "bindingBefore": wire_binding(binding_before),
            "confirmationSetDigest": hex::encode(confirmation_set_digest),
            "affectedScope": bytes_text(affected_scope),
        }),
        GovernanceAction::ReplaceRuleSetVersion {
            rule_set_id,
            version,
            confirmation,
        } => json!({
            "kind": "REPLACE_RULE_SET_VERSION", "ruleSetId": rule_set_id,
            "version": bytes_text(version.version()), "content": bytes_text(version.content()),
            "confirmation": {"confirmationId": confirmation.confirmation_id,
                "affectedScope": bytes_text(&confirmation.affected_scope)},
        }),
    };
    json!({
        "operationId": draft.operation_id, "messageId": draft.message_id,
        "expectedRuleSet":draft.expected_rule_set.as_ref().map(head),
        "expectedBindingSet": draft.expected_binding_set.map(|set| json!({
            "userCardId": set.user_card_id, "generation": set.generation,
        })),
        "action": action,
    })
}

pub(super) async fn signed_request(
    pool: &MySqlPool,
    batch: &GovernanceBatch,
) -> BoundUnifiedGovernanceRequest {
    let changes: Vec<_> = batch.changes().iter().map(wire_change).collect();

    let body = serde_json::to_vec(&json!({
        "schemaVersion": 1, "batchId": batch.batch_id(),
        "targetTenantId": batch.target_tenant_id(), "changes": changes,
    }))
    .unwrap();
    let family = id();
    let session = id();
    let token = id();
    let mut token_digest = [0; 32];
    token_digest[..16].copy_from_slice(id().as_bytes());
    token_digest[16..].copy_from_slice(id().as_bytes());
    let actor = batch.actor();
    let credential = id();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_credential (credential_id,user_id,login_name,password_hash,credential_state,generation,mfa_required) VALUES (?,?,?,?,'ACTIVE',1,0)")
        .bind(credential.as_bytes().as_slice()).bind(actor.user_id.as_bytes().as_slice())
        .bind(credential.as_bytes().as_slice()).bind(b"isolated-fixture".as_slice())
        .execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_session_family (family_id,user_id,generation,family_state,expires_at) VALUES (?,?,1,'ACTIVE',500)")
        .bind(family.as_bytes().as_slice()).bind(actor.user_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_session (session_id,user_id,identity_card_id,user_card_id,tenant_id,family_id,credential_id,credential_generation,session_version,session_epoch,session_state,expires_at) VALUES (?,?,?,?,?,?,?,1,1,1,'ACTIVE',500)")
        .bind(session.as_bytes().as_slice()).bind(actor.user_id.as_bytes().as_slice()).bind(actor.identity_card_id.as_bytes().as_slice())
        .bind(actor.user_card_id.as_bytes().as_slice()).bind(actor.tenant_id.as_bytes().as_slice()).bind(family.as_bytes().as_slice()).bind(credential.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_access_token (token_id,session_id,family_id,token_digest,generation,token_state,expires_at) VALUES (?,?,?,?,1,'ACTIVE',500)")
        .bind(token.as_bytes().as_slice()).bind(session.as_bytes().as_slice()).bind(family.as_bytes().as_slice()).bind(token_digest.as_slice()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let context = UnifiedGatewayContext {
        identity: actor,
        session_id: session,
        session_generation: NonZeroU64::MIN,
        session_epoch: NonZeroU64::MIN,
        token_id: token,
        family_id: family,
        token_expires_at: 500,
        token_digest,
        audience: "trustgraph".into(),
        method: "POST".into(),
        path_and_query: astral_common::unified_gateway::UNIFIED_GOVERNANCE_BATCH_PATH.into(),
        body_digest: unified_gateway_body_digest(&body),
        operation_id: Some(batch.batch_id()),
        issued_at_ms: 200_000,
    };
    let signature = sign_unified_gateway_context(&[42; 32], &context).unwrap();
    let observed = ObservedGatewayRequest {
        audience: &context.audience,
        method: &context.method,
        path_and_query: &context.path_and_query,
        body: &body,
        operation_id: context.operation_id,
    };
    let gateway = verify_unified_gateway_context(
        &[42; 32],
        context.clone(),
        &signature,
        &observed,
        200_000,
        30_000,
        MAX_UNIFIED_GOVERNANCE_BODY_BYTES,
    )
    .unwrap();
    let request = bind_unified_governance_request(&gateway, &body).unwrap();
    assert_eq!(request.batch(), batch);
    request
}
