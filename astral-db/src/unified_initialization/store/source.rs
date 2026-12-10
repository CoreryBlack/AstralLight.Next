//! Initial source rows; all writes share the caller's bootstrap transaction.

use astral_types::unified_authorization::{
    canonical_rule_set_version_bytes, rule_set_version_digest, OwnerScope, TenantScope,
};
use sqlx::{MySql, QueryBuilder, Transaction};

use super::super::{
    plan::{binding_scope, change_scope},
    UnifiedInitialError as Error, UnifiedInitialPlan,
};

pub(super) async fn insert(
    tx: &mut Transaction<'_, MySql>,
    plan: &UnifiedInitialPlan,
) -> Result<(), Error> {
    let spec = &plan.spec;
    sqlx::query(
        "INSERT INTO unified_auth_user (user_id,user_state) VALUES (?,'ACTIVE'),(?,'ACTIVE')",
    )
    .bind(spec.admin_user_id.as_bytes().as_slice())
    .bind(spec.confirmer_user_id.as_bytes().as_slice())
    .execute(&mut **tx)
    .await
    .map_err(|_| Error::Unknown)?;
    sqlx::query("INSERT INTO unified_auth_identity_card (identity_card_id,user_id,generation,identity_state) VALUES (?,?,1,'ACTIVE'),(?,?,1,'ACTIVE')")
        .bind(spec.admin_identity_card_id.as_bytes().as_slice()).bind(spec.admin_user_id.as_bytes().as_slice())
        .bind(spec.confirmer_identity_card_id.as_bytes().as_slice()).bind(spec.confirmer_user_id.as_bytes().as_slice())
        .execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
    sqlx::query("INSERT INTO unified_auth_credential (credential_id,user_id,login_name,password_hash,credential_state,generation,mfa_required) VALUES (?,?,?,?,'ACTIVE',1,0)")
        .bind(spec.credential_id.as_bytes().as_slice()).bind(spec.admin_user_id.as_bytes().as_slice())
        .bind(spec.login_name.as_bytes()).bind(spec.password_hash.as_bytes())
        .execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
    sqlx::query("INSERT INTO unified_auth_tenant (tenant_id,parent_tenant_id,tenant_state) VALUES (?,NULL,'ACTIVE')")
        .bind(spec.tenant_id.as_bytes().as_slice()).execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
    sqlx::query("INSERT INTO unified_auth_user_card (user_card_id,user_id,tenant_id,card_state,binding_set_generation) VALUES (?,?,?,'ACTIVE',1)")
        .bind(spec.admin_user_card_id.as_bytes().as_slice()).bind(spec.admin_user_id.as_bytes().as_slice())
        .bind(spec.tenant_id.as_bytes().as_slice()).execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
    sqlx::query("INSERT INTO unified_auth_tenant_tree_head (singleton_id,generation) VALUES (1,1)")
        .execute(&mut **tx)
        .await
        .map_err(|_| Error::Unknown)?;
    sqlx::query("INSERT INTO unified_auth_registry_head (singleton_id,generation) VALUES (1,1)")
        .execute(&mut **tx)
        .await
        .map_err(|_| Error::Unknown)?;

    let mut resource_query = QueryBuilder::<MySql>::new(
        "INSERT INTO unified_auth_resource (resource_type,registration_state) ",
    );
    resource_query.push_values(&spec.resources, |mut row, entry| {
        row.push_bind(&entry.resource).push_bind("ACTIVE");
    });
    resource_query
        .build()
        .execute(&mut **tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let actions: Vec<_> = spec
        .resources
        .iter()
        .flat_map(|entry| {
            entry
                .actions
                .iter()
                .map(move |action| (entry.resource.as_str(), action.as_str()))
        })
        .collect();
    let mut action_query = QueryBuilder::<MySql>::new(
        "INSERT INTO unified_auth_resource_action (resource_type,action_code) ",
    );
    action_query.push_values(actions, |mut row, (resource, action)| {
        row.push_bind(resource).push_bind(action);
    });
    action_query
        .build()
        .execute(&mut **tx)
        .await
        .map_err(|_| Error::Unknown)?;

    let version = spec.rule_version.as_bytes();
    let content = spec.rule_content.as_bytes();
    let timestamp = spec.confirmed_at.to_string();
    let hash_input = canonical_rule_set_version_bytes(version, content, timestamp.as_bytes());
    let hash = rule_set_version_digest(version, content, timestamp.as_bytes());
    sqlx::query("INSERT INTO unified_auth_rule_set (rule_set_id,owner_tenant_id,current_version,rule_set_state,generation) VALUES (?,?,?,'ACTIVE',1)")
        .bind(spec.rule_set_id.as_bytes().as_slice()).bind(spec.tenant_id.as_bytes().as_slice()).bind(version)
        .execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
    sqlx::query("INSERT INTO unified_auth_rule_set_version (rule_set_id,version_bytes,content_bytes,timestamp_bytes,hash_input_bytes,hash_bytes) VALUES (?,?,?,?,?,?)")
        .bind(spec.rule_set_id.as_bytes().as_slice()).bind(version).bind(content).bind(timestamp.as_bytes())
        .bind(hash_input).bind(hash.as_slice()).execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
    sqlx::query("INSERT INTO unified_auth_card_rule_set_binding (binding_id,user_card_id,rule_set_id,binding_layer,owner_scope,tenant_scope) VALUES (?,?,?,'BASE',?,?)")
        .bind(spec.binding_id.as_bytes().as_slice()).bind(spec.admin_user_card_id.as_bytes().as_slice()).bind(spec.rule_set_id.as_bytes().as_slice())
        .bind(match spec.binding_owner_scope { OwnerScope::SelfUser => "self", OwnerScope::AllUsers => "all" })
        .bind(match spec.binding_tenant_scope { TenantScope::SelfTenant => "self", TenantScope::SelfAndDescendants => "self+descendants" })
        .execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
    sqlx::query("INSERT INTO unified_auth_binding_confirmation (confirmation_id,binding_id,rule_set_id,observed_version,confirmer_user_id,scope_bytes,operation_id,confirmed_at_bytes) VALUES (?,?,?,?,?,?,?,?)")
        .bind(spec.binding_confirmation_id.as_bytes().as_slice()).bind(spec.binding_id.as_bytes().as_slice()).bind(spec.rule_set_id.as_bytes().as_slice())
        .bind(version).bind(spec.confirmer_user_id.as_bytes().as_slice()).bind(binding_scope(spec))
        .bind(spec.operation_id.as_bytes().as_slice()).bind(timestamp.as_bytes())
        .execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
    sqlx::query("INSERT INTO unified_auth_rule_set_change_confirmation (confirmation_id,rule_set_id,version_bytes,confirmer_user_id,affected_scope_bytes,operation_id,confirmed_at_bytes) VALUES (?,?,?,?,?,?,?)")
        .bind(spec.change_confirmation_id.as_bytes().as_slice()).bind(spec.rule_set_id.as_bytes().as_slice()).bind(version)
        .bind(spec.confirmer_user_id.as_bytes().as_slice()).bind(change_scope(spec))
        .bind(spec.operation_id.as_bytes().as_slice()).bind(timestamp.as_bytes())
        .execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
    Ok(())
}
