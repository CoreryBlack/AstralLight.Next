//! Compound mutation preflight from one already-published serving view.
//! The caller supplies ordered, server-bound actions. It cannot use this
//! repository for an arbitrary action or as a transaction recheck.
use super::{Authority, Error, Read, Reads};
use astral_common::unified_gateway::BoundUnifiedRequest;
use ed25519_dalek::Signer;
use policy_engine::{
    UnifiedAuthorityProof, UnifiedCaptureNonce, UnifiedDenyAuditIntent, UnifiedDenyAuditReceipt,
    UnifiedGroupEvidence, UnifiedGroupRepository, UnifiedMutationCandidate, UnifiedMutationPlan,
    UnifiedPolicyDecision, UnifiedPolicyEvidence, UnifiedPolicyRepository, UnifiedPolicyRequest,
};
use std::sync::Arc;

struct Plan<'a> {
    a: &'a Authority,
    read: &'a Read,
    bounds: &'a [BoundUnifiedRequest],
}
#[async_trait::async_trait]
impl UnifiedPolicyRepository for Plan<'_> {
    async fn capture(
        &self,
        _: &UnifiedPolicyRequest,
        _: UnifiedCaptureNonce,
    ) -> Result<UnifiedPolicyEvidence, Error> {
        Err(Error)
    }
    async fn persist_deny(
        &self,
        intent: &UnifiedDenyAuditIntent,
    ) -> Result<UnifiedDenyAuditReceipt, Error> {
        astral_generation::request_control()
            .ok_or(Error)?
            .record_denial(intent)
            .await
            .map_err(|_| Error)
    }
}
#[async_trait::async_trait]
impl UnifiedGroupRepository for Plan<'_> {
    async fn capture_group(
        &self,
        requests: &[UnifiedPolicyRequest],
        nonce: UnifiedCaptureNonce,
    ) -> Result<(UnifiedGroupEvidence, UnifiedAuthorityProof), Error> {
        let first = self.bounds.first().ok_or(Error)?;
        let now = self.read.window.now().ok_or(Error)?;
        if self.bounds.len() != requests.len()
            || now < first.gateway().context().issued_at_ms / 1000
            || now >= self.read.session.facts.dependency.valid_until
        {
            return Err(Error);
        }
        let actor = self.read.image.root.nomination_evidence(
            first,
            &requests[0],
            &self.read.session.facts,
            self.a.authority_digest,
            now,
            self.a.limits.max_scopes,
        )?;
        let path = actor.tenant_path_hash().ok_or(Error)?;
        for (bound, request) in self.bounds.iter().zip(requests) {
            astral_db::unified_snapshot::validate_bound_policy_request(bound, request, now)?;
            if bound.gateway().context() != first.gateway().context()
                || bound.token() != first.token()
                || request.target() != requests[0].target()
                || request.target_dependency() != requests[0].target_dependency()
                || request.requires_fresh_target_observation()
            {
                return Err(Error);
            }
        }
        let evidence = UnifiedGroupEvidence::new(actor, vec![Some(Some(path)); requests.len()]);
        let message = evidence.signature_message(requests, nonce)?;
        Ok((
            evidence,
            UnifiedAuthorityProof::from_signature(self.a.signer.sign(&message).to_bytes()),
        ))
    }
}

impl Reads {
    pub(in super::super) async fn nominate(
        &self,
        a: &Authority,
        read: &Read,
        bounds: &[BoundUnifiedRequest],
        requests: Vec<UnifiedPolicyRequest>,
    ) -> Result<Result<Vec<UnifiedMutationCandidate>, Box<UnifiedPolicyDecision>>, Error> {
        let plan = match UnifiedMutationPlan::new(requests) {
            Ok(v) => v,
            Err(e) => return Ok(Err(e)),
        };
        let engine = a.policy_engine().map_err(|_| Error)?;
        let repo = Plan { a, read, bounds };
        let group = match engine.evaluate(&plan, &repo).await {
            Ok(v) => v,
            Err(e) => return Ok(Err(e)),
        };
        let now = read.window.now().ok_or(Error)?;
        let current = self.current.load();
        let session = current
            .session(&bounds.first().ok_or(Error)?.gateway().context().token_id)
            .ok_or(Error)?;
        if !Arc::ptr_eq(&session, &read.session)
            || !Arc::ptr_eq(&current.serving.image.root, &read.image.root)
            || !UnifiedMutationCandidate::all_current_at(
                group.iter().map(|(r, c)| (r, c.as_ref())),
                now,
            )
        {
            return Err(Error);
        }
        let fence = a.local_request_fence.as_ref().ok_or(Error)?;
        for (_, candidate) in &group {
            let observation = candidate.local_fence_observation().ok_or(Error)?;
            fence.recheck(observation).map_err(|_| Error)?;
            let session_scopes = observation
                .dependencies()
                .iter()
                .filter_map(|(s, _)| {
                    matches!(
                        s,
                        super::LocalFenceScope::Session { .. }
                            | super::LocalFenceScope::SessionFamily { .. }
                            | super::LocalFenceScope::PrincipalSessions { .. }
                    )
                    .then_some(*s)
                })
                .collect::<Vec<_>>();
            if session_scopes.len() != 3
                || !fence.stamp_current(&session.checkpoint, &session_scopes)
            {
                return Err(Error);
            }
        }
        Ok(Ok(group.into_iter().map(|(_, c)| *c).collect()))
    }
}
