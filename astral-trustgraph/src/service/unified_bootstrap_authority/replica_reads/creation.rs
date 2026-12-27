//! One admission owner for principal, card and rule-set creation.
use super::Authority;
use astral_authorization_root::memory_v1_root::ManagementMutationV2 as M;
use astral_common::unified_gateway::{
    prepare_unified_authorization_request, UnifiedTargetCandidate as Target,
};
use astral_db::unified_rollback_request_guard::replica::{
    AuthorityAccess, Creation, CreationError as Error, PublishedReplica, RelationChange,
};
use policy_engine::{
    unified_rules::TenantRelation, UnifiedMutationCandidate, UnifiedPolicyDecision,
};
use std::sync::Arc;

#[async_trait::async_trait]
impl AuthorityAccess for Authority {
    fn current(&self) -> Option<Arc<PublishedReplica>> {
        let stage = self.replica_stage.get()?;
        stage.control.admitted().ok()?;
        Some(stage.reads.current.load().serving.image.root.clone())
    }
    async fn create(&self, input: Creation<'_>) -> Result<Vec<UnifiedMutationCandidate>, Error> {
        use Error::{Conflict, Unknown};
        let stage = self.replica_stage.get().ok_or(Unknown)?;
        let Creation {
            gateway,
            operation,
            change,
            actions,
            deadline,
            reconcile,
        } = input;
        let ctx = gateway.context();
        let digest = super::operation_digest(ctx);
        let read = stage.reads.acquire(gateway).ok_or(Unknown)?;
        let tenant = ctx.identity.tenant_id;
        let scopes =
            super::transition::required_scopes(tenant, std::slice::from_ref(&change), false)
                .ok_or(Conflict)?;
        let relation = TenantRelation::Unknown;
        let target = |id: &super::Id| Target::TenantObject {
            object_key: id.as_bytes().to_vec(),
            tenant,
            relation,
            revision: read.image.root.root().tree_generation(),
            valid_until: None,
        };
        let (resource, target) = match &change {
            RelationChange::Principal { .. } => ("identity_users", target(&operation)),
            RelationChange::Object {
                aggregate,
                mutation,
                ..
            } => match mutation.as_ref() {
                M::RuleSetCreate { .. } => ("rule_set", target(aggregate)),
                M::UserCardCreate { row } => {
                    let owner = super::Id::from_bytes(row.user_id);
                    let (revision, valid_until) = read
                        .image
                        .root
                        .identity_generation(owner, read.window.now().ok_or(Unknown)?)
                        .ok_or(Conflict)?;
                    (
                        "user_card",
                        Target::Object {
                            object_key: aggregate.as_bytes().to_vec(),
                            owner,
                            tenant,
                            relation,
                            revision,
                            valid_until,
                        },
                    )
                }
                _ => return Err(Conflict),
            },
        };
        if actions.first().map(|v| v.0) != Some("create")
            || if resource == "rule_set" {
                actions.len() != 2 || actions[1].0 != "confirm-change"
            } else {
                actions.len() != 1
            }
        {
            return Err(Conflict);
        }
        let mut bounds = Vec::new();
        let mut requests = Vec::new();
        for (action, audit) in actions {
            let bound =
                prepare_unified_authorization_request(gateway, resource, action, target.clone())
                    .map_err(|_| Conflict)?;
            requests.push(
                bound
                    .policy_request(audit, self.limits.timeout)
                    .map_err(|_| Unknown)?,
            );
            bounds.push(bound);
        }
        let candidates = stage
            .reads
            .nominate(self, &read, &bounds, requests)
            .await
            .map_err(|_| Unknown)?
            .map_err(|e| match *e {
                UnifiedPolicyDecision::Deny { .. } | UnifiedPolicyDecision::WithheldDeny { .. } => {
                    Error::Denied(e)
                }
                _ => Unknown,
            })?;
        let book = stage.control.admitted().map_err(|_| Unknown)?;
        if let Some(r) = book.receipt(operation) {
            if r.kind != astral_generation::Change::Creation
                || r.actor != ctx.identity.user_id
                || r.digest != digest
            {
                return Err(Conflict);
            }
        } else {
            if reconcile {
                return Err(Unknown);
            }
            let d = read
                .relation_delta(operation, digest, &candidates, &scopes, vec![change], None)
                .map_err(|_| Unknown)?;
            let body = read.validate_delta(&d, false).map_err(|e| {
                tracing::warn!(%e,"creation precondition rejected");
                Conflict
            })?;
            stage
                .control
                .decide_mutation(
                    astral_generation::mutation::ChangeRequest {
                        id: operation,
                        digest,
                        actor: ctx.identity.user_id,
                        deadline,
                        material: &body,
                        scopes,
                        kind: astral_generation::Change::Creation,
                    },
                    candidates.clone(),
                )
                .await
                .map_err(|e| {
                    tracing::warn!(?e, "generation creation pending");
                    Unknown
                })?;
        }
        stage
            .control
            .await_visible(operation, deadline)
            .await
            .map_err(|_| Unknown)?;
        Ok(candidates)
    }
}
