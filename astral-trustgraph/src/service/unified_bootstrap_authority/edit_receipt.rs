//! Candidate receipts never need a source row. Verify the current viewer
//! through the serving root and keep its observation at the HTTP terminal.
//! Submission retries and explicit reconciliation both read the decision book.
use super::{
    guarded_response,
    rule_set_read::{read_error_response, ReadError},
    TrustedUnifiedGovernanceRequest, UnifiedBootstrapSelfAuthority, UnifiedBootstrapSelfRequest,
};
use astral_db::unified_sensitive_read_audit::SensitiveReadAuditInput;
use astral_generation::{EntryStatus, Id, Object, Scope};
use axum::{
    http::{
        header::{CACHE_CONTROL, CONTENT_TYPE},
        StatusCode,
    },
    response::{IntoResponse, Response},
};
use policy_engine::UnifiedPolicyDecision;
use serde_json::json;
use sha2::{Digest, Sha256};
use uuid::Uuid;

impl UnifiedBootstrapSelfAuthority {
    pub(super) async fn existing_edit(
        &self,
        trusted: &mut TrustedUnifiedGovernanceRequest,
    ) -> Option<Response> {
        let stage = self.replica_stage.get()?;
        let id = trusted.request().batch().batch_id();
        let checkpoint = stage.control.cluster().book();
        let receipt = checkpoint.receipt(id)?;
        if receipt.submission.is_none() && trusted.request().edit().is_none() {
            return None;
        }
        drop(checkpoint);
        // Repeated POSTs carry a fresh gateway timestamp. Rebind only the
        // read-only receipt, never a new authorization or commit attempt.
        if let Some(submission) = receipt.submission {
            let request = trusted.request();
            let ctx = request.gateway().context();
            if submission.actor == ctx.identity.user_id
                && submission.request == ctx.body_digest
                && request.batch().digest() != &receipt.digest
            {
                if let Some(old) = request.original_edit_receipt(
                    &trusted.material,
                    submission.action_at,
                    &receipt.digest,
                ) {
                    trusted.request = old;
                }
            }
        }
        let result =
            tokio::time::timeout_at(trusted.gateway_deadline.into(), self.edit_outcome(trusted))
                .await
                .unwrap_or(Err(ReadError::Unknown));
        Some(result.unwrap_or_else(|error| {
            read_error_response(error.bind_decision_deadline(trusted.gateway_deadline))
        }))
    }

    async fn edit_outcome(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
    ) -> Result<Response, ReadError> {
        let stage = self.replica_stage.get().ok_or(ReadError::Unknown)?;
        let control = &stage.control;
        let request = trusted.request();
        let gateway = request.gateway();
        let context = gateway.context();
        let id = request.batch().batch_id();
        let rule_set = request.edit().ok_or(ReadError::BadRequest)?.rule_set;
        let book = control.admitted().map_err(|_| ReadError::Unknown)?;
        let r = book.receipt(id).ok_or(ReadError::Unknown)?;
        let slot = stage.reads.acquire(gateway).ok_or(ReadError::Unknown)?;
        let detail = slot
            .detail(context.identity.tenant_id, rule_set)
            .ok_or(ReadError::Unknown)?;
        let bound = request
            .receipt_read(detail.target)
            .map_err(|_| ReadError::Unauthenticated)?;
        let actor = UnifiedBootstrapSelfRequest {
            authority: self,
            bound,
        };
        let audit = Id::from_bytes(*Uuid::new_v4().as_bytes());
        let mut policy = actor
            .policy_request(audit, self.limits.timeout)
            .map_err(|_| ReadError::Unknown)?;
        let key = Object::scope(Scope::GlobalRuleSet { rule_set });
        let review = book.review(key).map_err(|_| ReadError::Unknown)?;
        let mut expected = Vec::with_capacity(review.ids.len());
        for &candidate in &review.ids {
            let other = book.receipt(candidate).ok_or(ReadError::Unknown)?;
            if other.divergence.is_some() {
                return Err(ReadError::Unknown);
            }
            expected.push((candidate, other.digest));
        }
        if expected.is_empty() {
            policy = policy
                .with_rule_set_read_fence(rule_set)
                .map_err(|_| ReadError::Unknown)?;
        }
        let mut validity = match slot.evaluate(&stage.reads, &policy, &actor).await {
            UnifiedPolicyDecision::Allow { validity, .. } => validity,
            other => return Err(ReadError::Decision(Box::new(other))),
        };
        if !expected.is_empty() {
            validity
                .protect_rule_set_review(control.owner(), rule_set, &expected)
                .ok_or(ReadError::Unknown)?;
        }

        let matches = r.submission.is_some_and(|s| {
            s.actor == context.identity.user_id
                && s.request == context.body_digest
                && request.batch().digest() == &r.digest
        });
        let (status, output) = if !matches {
            tracing::warn!(operation=%id,audit_id=%audit, "whole edit receipt does not match original signed operation");
            (
                StatusCode::CONFLICT,
                json!({"batchId":id,"state":"CONFLICT","auditId":audit}),
            )
        } else {
            if r.divergence.is_some() {
                return Err(ReadError::Unknown);
            }
            let visible = match r.status {
                EntryStatus::Activated(_) => control
                    .activated(id, r.digest)
                    .map_err(|_| ReadError::Unknown)?,
                EntryStatus::Satisfied(_) | EntryStatus::Superseded(_) => {
                    let winner = r.publication.ok_or(ReadError::Unknown)?;
                    let publication = book.receipt(winner).ok_or(ReadError::Unknown)?;
                    control
                        .activated(winner, publication.digest)
                        .map_err(|_| ReadError::Unknown)?
                }
                _ => None,
            };
            let state = match r.status {
                EntryStatus::Preparing => "LOCAL_BLOCKED",
                EntryStatus::Drained if expected.len() > 1 => "REVIEW_REQUIRED",
                EntryStatus::Drained if r.blocked_position().is_some() => "GLOBALLY_BLOCKED",
                EntryStatus::Drained => "PUBLICATION_BARRIER",
                EntryStatus::Conditional(_) => "CONDITIONAL",
                EntryStatus::Decided(_) if r.installation.is_none() => {
                    "DECIDED_PENDING_INSTALLATION"
                }
                EntryStatus::Decided(_) => "COMMITTED_PENDING_APPLICATION",
                EntryStatus::Activated(_) if visible.is_some() => "COMPLETED",
                EntryStatus::Satisfied(_) if visible.is_some() => "SATISFIED",
                EntryStatus::Superseded(_) if visible.is_some() => "SUPERSEDED",
                EntryStatus::Aborted(_) => "ABORTED",
                _ => "COMMITTED_PENDING_APPLICATION",
            };
            let mut data = json!({"batchId":id,"state":state,"auditId":audit,
                "proposalDigest":hex::encode(r.proposal),"batchDigest":hex::encode(r.digest),
                "effectDrainDigest":r.drain_commitment.map(hex::encode),"openedPosition":r.opened,"barrierPosition":r.barrier_position(),"blockedPosition":r.blocked_position(),
                "conditionalPosition":r.conditional,"attemptStoppedAt":r.stopped,
                "decisionIndex":r.decided.and(r.conditional),"finalizedPosition":r.decided,"installationProof":r.installation.map(hex::encode),
                "activatedPosition":visible,"publicationId":r.publication,
                "globallyBlocked":r.blocked_position().is_some()&&!r.status.terminal(),
                "reconciliationRequired":visible.is_none()&&!matches!(r.status,EntryStatus::Aborted(_))
            });
            if matches!(r.status, EntryStatus::Activated(_)) && visible.is_some() {
                // T3 requires identical verified admission headers from all
                // holders. A replay must not re-read a later SQL projection.
                let outcome = r.edit_outcome.ok_or(ReadError::Unknown)?;
                if usize::from(outcome.operation_count) != request.batch().changes().len() {
                    return Err(ReadError::Unknown);
                }
                data["committedAt"] = json!(outcome.committed_at);
                data["operationCount"] = json!(outcome.operation_count);
                data["admissionDigest"] = json!(hex::encode(outcome.admission_digest));
                data["scopeDigest"] = json!(hex::encode(outcome.scope_digest));
            }
            (StatusCode::OK, data)
        };
        let bytes = serde_json::to_vec(&output).map_err(|_| ReadError::Unknown)?;
        self.audit_read(
            SensitiveReadAuditInput {
                audit_id: audit,
                actor: context.identity,
                session_id: context.session_id,
                target_id: rule_set,
                resource: "rule_set".to_owned(),
                action: "read".to_owned(),
                request_digest: *actor.bound.digest(),
                output_digest: Sha256::digest(&bytes).into(),
            },
            &validity,
        )
        .await?;
        let response = (
            status,
            [
                (CONTENT_TYPE, "application/json"),
                (CACHE_CONTROL, "no-store"),
            ],
            bytes,
        )
            .into_response();
        guarded_response::hold_buffered_response(response, validity, trusted.gateway_deadline)
            .map_err(|_| ReadError::Unknown)
    }
}
