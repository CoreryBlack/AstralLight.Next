//! A protected control view, not a consumable business rule set. The viewer
//! needs a current rule_set.read decision independent of the disputed R.
//! Never expose another tenant's draft, admission, confirmation or credentials.
use super::{
    Bytes, ReadError, UnifiedBootstrapSelfAuthority, UnifiedDecisionValidity,
    VerifiedUnifiedGatewayContext,
};
use astral_db::unified_sensitive_read_audit::SensitiveReadAuditInput;
use astral_generation::{EntryStatus, Id, Object, Scope};
use astral_types::unified_authorization::RuleSetContent;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

fn differences(old: &str, new: &str) -> Option<Value> {
    let current = RuleSetContent::parse(old.as_bytes()).ok()?;
    let after = RuleSetContent::parse(new.as_bytes()).ok()?;
    let index = |content: &RuleSetContent| {
        content
            .rules()
            .iter()
            .enumerate()
            .map(|(ordinal, row)| (row.rule_id.clone(), (ordinal, row.clone())))
            .collect::<BTreeMap<_, _>>()
    };
    let before = index(&current);
    let next = index(&after);
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    for id in before.keys().chain(next.keys()).collect::<BTreeSet<_>>() {
        match (before.get(id), next.get(id)) {
            (Some(_), None) => removed.push(id),
            (None, Some(_)) => added.push(id),
            (Some(a), Some(b)) if a != b => changed.push(id),
            _ => {}
        }
    }
    Some(json!({"added":added,"removed":removed,"changedOrMoved":changed}))
}

impl UnifiedBootstrapSelfAuthority {
    pub(super) async fn review_rule_set(
        &self,
        gateway: &VerifiedUnifiedGatewayContext,
        view: (Id, Option<Id>),
        current: Bytes,
        mut validity: UnifiedDecisionValidity,
        request_digest: [u8; 32],
        audit_id: Id,
    ) -> Result<(Bytes, UnifiedDecisionValidity), ReadError> {
        let (rule_set, selected) = view;
        let context = gateway.context();
        let control = &self.replica_stage.get().ok_or(ReadError::Unknown)?.control;
        let book = control.admitted().map_err(|_| ReadError::Unknown)?;
        let key = Object::scope(Scope::GlobalRuleSet { rule_set });
        let review = book.review(key).map_err(|_| ReadError::Unknown)?;
        if review.ids.is_empty()
            || selected.is_some_and(|id| review.ids.binary_search(&id).is_err())
        {
            return Err(ReadError::Unknown);
        }
        let mut submissions = Vec::with_capacity(review.ids.len());
        let mut expected = Vec::with_capacity(review.ids.len());
        let base: Value = serde_json::from_slice(&current).map_err(|_| ReadError::Unknown)?;
        let source_hash = base["hash"]
            .as_str()
            .and_then(|s| hex::decode(s).ok())
            .and_then(|v| <[u8; 32]>::try_from(v).ok())
            .ok_or(ReadError::Unknown)?;
        let mut candidate = Value::Null;
        for &id in &review.ids {
            let receipt = book.receipt(id).ok_or(ReadError::Unknown)?;
            if book.material(id).is_none()
                || receipt.blocked_position().is_none()
                || receipt.divergence.is_some()
                || !matches!(
                    receipt.status,
                    EntryStatus::Drained | EntryStatus::Conditional(_)
                )
            {
                return Err(ReadError::Unknown);
            }
            let plan = book.plan(id).ok_or(ReadError::Unknown)?;
            let edit = plan.edit.as_ref().ok_or(ReadError::Unknown)?;
            // Tenant and predecessor are checked even when returning only
            // the small summary. Only the requested candidate is materialized.
            if edit.tenant != context.identity.tenant_id
                || edit.object != key
                || edit.source_hash != source_hash
            {
                return Err(ReadError::Unknown);
            }
            expected.push((id, receipt.digest));
            submissions.push(json!({"operationId":id,"submittedBy":plan.actor,
                "chosenDigest":hex::encode(edit.chosen),"scopeDigest":hex::encode(edit.scope),
                "supersedesOperationId":edit.supersedes,"globallyBlocked":true}));
            if selected == Some(id) {
                let delta: astral_db::unified_rollback_request_guard::replica::RelationDelta =
                    serde_json::from_slice(book.material(id).ok_or(ReadError::Unknown)?)
                        .map_err(|_| ReadError::Unknown)?;
                let body: Value =
                    serde_json::from_str(delta.review.as_deref().ok_or(ReadError::Unknown)?)
                        .map_err(|_| ReadError::Unknown)?;
                let change = &body["changes"][0];
                let action = &change["action"];
                if body["targetTenantId"] != base["tenantId"]
                    || action["ruleSetId"] != base["ruleSetId"]
                    || change["expectedRuleSet"]["generation"] != base["generation"]
                    || change["expectedRuleSet"]["currentVersion"] != base["version"]
                {
                    return Err(ReadError::Unknown);
                }
                let content = action["content"].as_str().ok_or(ReadError::Unknown)?;
                candidate = json!({"operationId":id,"content":content,"version":action["version"],
                    "affectedScope":action["confirmation"]["affectedScope"],
                    "diff":differences(base["content"].as_str().ok_or(ReadError::Unknown)?,content).ok_or(ReadError::Unknown)?});
            }
        }
        validity
            .protect_rule_set_review(control.owner(), rule_set, &expected)
            .ok_or(ReadError::Unknown)?;
        let output=serde_json::to_vec(&json!({"view":"WHOLE_SET_REVIEW","auditId":audit_id,
            "conflictEpoch":review.epoch,"candidateSetDigest":hex::encode(review.candidates),
            "current":base,"submissions":submissions,"releaseIds":review.ids,"candidate":candidate}))
            .map_err(|_|ReadError::Unknown)?;
        if output.len() > 4 * 1024 * 1024 {
            return Err(ReadError::Unknown);
        }
        self.audit_read(
            SensitiveReadAuditInput {
                audit_id,
                actor: context.identity,
                session_id: context.session_id,
                target_id: rule_set,
                resource: "rule_set".to_owned(),
                action: "read".to_owned(),
                request_digest,
                output_digest: Sha256::digest(&output).into(),
            },
            &validity,
        )
        .await?;
        Ok((Bytes::from(output), validity))
    }
}
