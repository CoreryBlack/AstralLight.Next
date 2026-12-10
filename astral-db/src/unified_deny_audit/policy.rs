//! Persist and reconcile the exact denial intent emitted by PolicyEngine.
//!
//! A receipt proves the correlated audit record on one checked writer, not
//! the correctness, completeness or freshness of the authorization decision.
//! Callers must keep the original intent and reconcile an UNKNOWN outcome.

use std::time::{Duration, Instant};

use policy_engine::{
    UnifiedCaptureNonce, UnifiedDenyAuditIntent, UnifiedDenyAuditReceipt, UnifiedDenyReason,
    UnifiedPolicyEvidence, UnifiedPolicyRepository, UnifiedPolicyRepositoryError,
    UnifiedPolicyRequest,
};
use sqlx::MySqlPool;

use super::{
    persist_inner, reconcile_inner, unknown, DenyAuditError, DenyAuditInput, DenyAuditIntent,
    DenyAuditReceipt, DenyReason, MAX_TIMEOUT,
};
use crate::UnifiedDatabaseAuthority;

/// Database audit owner for the unified PolicyEngine repository. The selected
/// endpoint must come from deployment configuration, not a request. Checking
/// its UUID, schema and read-only flags does not prove topology, time or policy
/// authority; those are separate prerequisites for returning a real 403.
pub struct UnifiedPolicyDenyAuditStore<'a> {
    pool: &'a MySqlPool,
    authority: &'a UnifiedDatabaseAuthority,
    timeout: Duration,
}

/// Compose a policy fact reader with the checked audit owner. This adapter
/// cannot upgrade unverified facts: the wrapped reader must independently
/// establish every authority and freshness property required by the engine.
pub struct UnifiedPolicyAuditedRepository<'a, R: ?Sized> {
    reader: &'a R,
    audit: UnifiedPolicyDenyAuditStore<'a>,
}

impl<'a, R: UnifiedPolicyRepository + ?Sized> UnifiedPolicyAuditedRepository<'a, R> {
    pub fn new(
        reader: &'a R,
        pool: &'a MySqlPool,
        authority: &'a UnifiedDatabaseAuthority,
        timeout: Duration,
    ) -> Result<Self, DenyAuditError> {
        Ok(Self {
            reader,
            audit: UnifiedPolicyDenyAuditStore::new(pool, authority, timeout)?,
        })
    }

    /// Reconcile the exact audit intent retained in a PENDING decision.
    pub async fn reconcile_pending(
        &self,
        intent: &UnifiedDenyAuditIntent,
    ) -> Result<UnifiedDenyAuditReceipt, DenyAuditError> {
        self.audit.reconcile(intent).await
    }
}

#[async_trait::async_trait]
impl<R: UnifiedPolicyRepository + ?Sized> UnifiedPolicyRepository
    for UnifiedPolicyAuditedRepository<'_, R>
{
    async fn capture(
        &self,
        request: &UnifiedPolicyRequest,
        nonce: UnifiedCaptureNonce,
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        self.reader.capture(request, nonce).await
    }

    async fn persist_deny(
        &self,
        intent: &UnifiedDenyAuditIntent,
    ) -> Result<UnifiedDenyAuditReceipt, UnifiedPolicyRepositoryError> {
        self.audit
            .persist(intent)
            .await
            .map_err(|_| UnifiedPolicyRepositoryError)
    }
}

impl<'a> UnifiedPolicyDenyAuditStore<'a> {
    pub fn new(
        pool: &'a MySqlPool,
        authority: &'a UnifiedDatabaseAuthority,
        timeout: Duration,
    ) -> Result<Self, DenyAuditError> {
        if timeout.is_zero() || timeout > MAX_TIMEOUT {
            return Err(DenyAuditError::InvalidInput);
        }
        Ok(Self {
            pool,
            authority,
            timeout,
        })
    }

    /// Write once, then independently read and verify the committed audit on
    /// the checked writer. After an UNKNOWN write, attempt the same read once
    /// within the original timeout; never issue another write.
    pub async fn persist(
        &self,
        intent: &UnifiedDenyAuditIntent,
    ) -> Result<UnifiedDenyAuditReceipt, DenyAuditError> {
        self.execute(intent, true).await
    }

    /// Read the exact original audit after an uncertain attempt. Missing or
    /// inaccessible rows remain UNKNOWN because a writer may still be active.
    pub async fn reconcile(
        &self,
        intent: &UnifiedDenyAuditIntent,
    ) -> Result<UnifiedDenyAuditReceipt, DenyAuditError> {
        self.execute(intent, false).await
    }

    async fn execute(
        &self,
        input: &UnifiedDenyAuditIntent,
        write: bool,
    ) -> Result<UnifiedDenyAuditReceipt, DenyAuditError> {
        let intent = prepare_policy_intent(input)?;
        let started = Instant::now();
        let result = tokio::time::timeout(self.timeout, async {
            if write {
                match persist_inner(self.pool, &intent, Some(self.authority)).await {
                    Ok(written) => verify_receipt(&written, &intent)?,
                    Err(DenyAuditError::Unknown) => {
                        // COMMIT may have succeeded. The following independent
                        // read locks and compares the original complete record;
                        // absence or another unknown cannot authorize replay.
                        metrics::counter!(
                            "astral_unified_policy_deny_audit_inline_reconcile_total"
                        )
                        .increment(1);
                    }
                    Err(error) => return Err(error),
                }
            }
            let observed = reconcile_inner(self.pool, &intent, Some(self.authority)).await?;
            verify_receipt(&observed, &intent)?;
            Ok(UnifiedDenyAuditReceipt {
                audit_id: input.audit_id,
                request_digest: input.request_digest,
                evidence_digest: input.evidence_digest,
            })
        })
        .await
        .unwrap_or_else(|_| Err(unknown(&intent, "policy_timeout")));
        let outcome = match &result {
            Ok(_) => "verified",
            Err(DenyAuditError::InvalidInput) => "invalid",
            Err(DenyAuditError::Conflict) => "conflict",
            Err(DenyAuditError::Unknown) => "unknown",
        };
        let operation = if write { "persist" } else { "reconcile" };
        metrics::histogram!("astral_unified_policy_deny_audit_seconds", "operation" => operation)
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_policy_deny_audit_total", "operation" => operation, "outcome" => outcome)
            .increment(1);
        result
    }
}

fn prepare_policy_intent(
    input: &UnifiedDenyAuditIntent,
) -> Result<DenyAuditIntent, DenyAuditError> {
    if input.request_digest == [0; 32] || input.evidence_digest == [0; 32] {
        return Err(DenyAuditError::InvalidInput);
    }
    DenyAuditIntent::prepare_policy(DenyAuditInput {
        audit_id: input.audit_id,
        actor: input.actor,
        session_id: input.session_id,
        resource: input.resource.clone(),
        action: input.action.clone(),
        reason: match input.reason {
            UnifiedDenyReason::MatchingDeny => DenyReason::MatchingDeny,
            UnifiedDenyReason::NoMatchingAllow => DenyReason::NoMatchingAllow,
        },
        // The bound request digest includes the target; the engine evidence
        // digest commits to the evaluated facts, dependencies and outcome.
        target_digest: input.request_digest,
        dependencies_digest: input.evidence_digest,
        decided_at: input.decided_at,
    })
}

fn verify_receipt(
    receipt: &DenyAuditReceipt,
    intent: &DenyAuditIntent,
) -> Result<(), DenyAuditError> {
    if receipt.audit_id() != intent.input.audit_id || receipt.payload_digest() != &intent.digest {
        return Err(unknown(intent, "policy_receipt_mismatch"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity};

    fn id(value: u8) -> AuthorizationId {
        AuthorizationId::from_bytes([value; 16])
    }

    fn intent() -> UnifiedDenyAuditIntent {
        UnifiedDenyAuditIntent {
            audit_id: id(1),
            actor: CandidateIdentity {
                user_id: id(2),
                identity_card_id: id(3),
                user_card_id: id(4),
                tenant_id: id(5),
            },
            session_id: id(6),
            resource: "invoice".into(),
            action: "read".into(),
            reason: UnifiedDenyReason::MatchingDeny,
            request_digest: [7; 32],
            evidence_digest: [8; 32],
            decided_at: 100,
        }
    }

    #[test]
    fn engine_intent_binding_rejects_missing_proofs_and_changes_digest() {
        let input = intent();
        let first = prepare_policy_intent(&input).unwrap();
        let legacy = DenyAuditIntent::prepare(first.input.clone()).unwrap();
        assert_ne!(first.digest, legacy.digest);
        assert!(first
            .payload
            .starts_with(b"astrallight/unified-policy-deny-audit/1\0"));
        let mut changed = input.clone();
        changed.evidence_digest[0] ^= 1;
        assert_ne!(
            first.digest,
            prepare_policy_intent(&changed).unwrap().digest
        );
        changed = input.clone();
        changed.request_digest = [0; 32];
        assert!(matches!(
            prepare_policy_intent(&changed),
            Err(DenyAuditError::InvalidInput)
        ));
        changed = input;
        changed.evidence_digest = [0; 32];
        assert!(matches!(
            prepare_policy_intent(&changed),
            Err(DenyAuditError::InvalidInput)
        ));
    }
}
