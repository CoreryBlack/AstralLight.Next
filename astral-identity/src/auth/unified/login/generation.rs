//! Identity's original credential stays on its issuer. These control records
//! contain only the signed scope plan and non-secret source commitments.
use super::{
    session_fence_reconcile::RefreshFencePrepareReceipt, UnifiedLoginError as Error,
    UnifiedLoginService,
};
use astral_generation::Lifecycle;
use astral_generation::{request_control, Intent, Scope};
use policy_engine::unified_request_fence::LocalSessionFencePlan;
use std::time::Instant;

pub(super) struct Registered {
    pub(super) deadline: Instant,
    evidence: Option<[u8; 32]>,
}

impl UnifiedLoginService {
    pub(super) async fn register_lifecycle(
        &self,
        prepare: &RefreshFencePrepareReceipt,
        intake: Option<Issuance>,
    ) -> Result<Registered, Error> {
        let deadline = Instant::now() + self.timeout;
        let evidence = if let Some(control) = request_control() {
            let signed = prepare.signed_plan();
            let material = &signed.material;
            let auth = prepare.signed_admission();
            let local =
                LocalSessionFencePlan::from_material(material).map_err(|_| Error::Conflict)?;
            let lifecycle = Lifecycle::signed(signed, auth, &local).map_err(|_| Error::Conflict)?;
            let scopes = local.scopes().to_vec();
            let mut depends = scopes.clone();
            depends.extend([
                Scope::PrincipalSessions {
                    user: material.user_id(),
                },
                Scope::Session {
                    session: material.session_id(),
                },
                Scope::SessionFamily {
                    family: material.family_id(),
                },
                Scope::Card {
                    tenant: material.previous_tenant_id(),
                    card: material.previous_user_card_id(),
                },
                Scope::Card {
                    tenant: material.target_tenant_id(),
                    card: material.target_user_card_id(),
                },
            ]);
            let admission = intake.ok_or(Error::Unknown)?;
            let observation = control
                .owner()
                .fence()
                .observe_since(&admission.checkpoint, &depends)
                .ok_or(Error::Unknown)?;
            let registration = control
                .restrict(Intent {
                    id: local.operation(),
                    digest: *local.digest(),
                    actor: material.user_id(),
                    kind: lifecycle.kind,
                    scopes,
                    observations: vec![&observation],
                    material: lifecycle.bytes,
                    restriction: true,
                    deadline,
                    valid_until: auth
                        .material
                        .valid_until
                        .min(auth.material.issued_at.saturating_add(60)),
                })
                .map_err(|_| Error::Unknown)?;
            drop(observation);
            registration.replicate().await.map_err(|error| {
                tracing::warn!(?error, "Identity generation not registered");
                Error::Unknown
            })?;
            Some(lifecycle.evidence)
        } else {
            self.relay_ready.notify_one();
            None
        };
        Ok(Registered { deadline, evidence })
    }
    pub(super) async fn decide_lifecycle(
        &self,
        prepare: &RefreshFencePrepareReceipt,
        refresh: &str,
        deadline: Instant,
    ) -> Result<(), Error> {
        if let Some(control) = request_control() {
            let plan = &prepare.signed_plan().material;
            let proof = prepare.signed_admission().material.source_facts_digest;
            control
                .decide(plan.operation_id(), deadline, || {
                    let claims = self.refresh_verifier.verify(refresh).ok()?;
                    let c = claims.claims();
                    (c.user_id == plan.user_id()
                        && c.session_id == plan.session_id()
                        && c.family_id == plan.family_id()
                        && !self.revoked.contains(plan.session_id()))
                    .then_some(proof)
                })
                .await
                .map_err(|error| {
                    tracing::warn!(?error, "Identity conditional decision rejected");
                    Error::Unknown
                })?;
        }
        Ok(())
    }
    pub(super) async fn complete_lifecycle(
        &self,
        prepare: &RefreshFencePrepareReceipt,
        registration: Registered,
    ) -> Result<(), Error> {
        if let Some(control) = request_control() {
            // On success the replicated event wakes each local relay.
            // Cancellation or an uncertain persistence result must still
            // leave the issuer's durable outbox eligible for inspection.
            let wake = super::CommitWake::new(&self.relay_ready);
            let material = &prepare.signed_admission().material;
            let proof = registration.evidence.ok_or(Error::Unknown)?;
            control
                .persisted(material.operation_id, proof)
                .await
                .map_err(|_| Error::Unknown)?;
            wake.disarm();
            // The write is already durable. The observation cannot create a
            // new decision or renew a signature. A late ACK never releases a
            // credential outside the original signed admission window.
            let end = material
                .valid_until
                .min(material.issued_at.saturating_add(60));
            let deadline = control
                .clock()
                .now()
                .and_then(|t| t.before(end))
                .ok_or(Error::Unknown)?
                .min(registration.deadline);
            control
                .await_visible(material.operation_id, deadline)
                .await
                .map_err(|_| Error::Unknown)?;
            if Instant::now() >= deadline
                || !control
                    .clock()
                    .now()
                    .is_some_and(|t| t.valid(material.issued_at, end))
            {
                return Err(Error::Unknown);
            }
        } else {
            self.relay_ready.notify_one();
        }
        Ok(())
    }
}

// Capture S0 before password verification. Only an authenticated identity
// supplies the scopes for the final observation. Registration remains live
// during COMMIT, readback, installation and delivery by this exact issuer.
pub(super) struct Issuance {
    control: std::sync::Arc<astral_generation::Control>,
    checkpoint: policy_engine::unified_request_fence::MemoryCheckpoint,
}
impl Issuance {
    pub(super) fn start() -> Result<Option<Self>, Error> {
        let Some(control) = request_control() else {
            return Ok(None);
        };
        control.admitted().map_err(|_| Error::Unknown)?;
        let checkpoint = control
            .owner()
            .fence()
            .memory_checkpoint()
            .ok_or(Error::Unknown)?;
        Ok(Some(Self {
            control,
            checkpoint,
        }))
    }
    pub(super) fn register(
        self,
        issue: &super::Issue,
    ) -> Result<policy_engine::unified_request_fence::LocalFenceObservation, Error> {
        self.control.admitted().map_err(|_| Error::Unknown)?;
        let identity = issue.identity;
        let scopes = [
            Scope::Session {
                session: issue.session,
            },
            Scope::SessionFamily {
                family: issue.family,
            },
            Scope::PrincipalSessions {
                user: identity.user_id,
            },
            Scope::Tenant {
                tenant: identity.tenant_id,
            },
            Scope::Card {
                tenant: identity.tenant_id,
                card: identity.user_card_id,
            },
        ];
        let fence = self.control.owner().fence();
        let retained = fence
            .observe_since(&self.checkpoint, &scopes)
            .ok_or(Error::Unknown)?;
        let (_, upper) = self
            .control
            .clock()
            .now()
            .and_then(|sample| sample.seconds())
            .ok_or(Error::Unknown)?;
        if upper >= issue.access_expires || upper >= issue.refresh_expires {
            return Err(Error::Unknown);
        }
        fence.recheck(&retained).map_err(|_| Error::Unknown)?;
        Ok(retained)
    }
}
