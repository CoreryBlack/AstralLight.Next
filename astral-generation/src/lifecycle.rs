//! The session consumer has already verified both signatures, membership,
//! the exact durable notice and the participant. Bind those same bytes to
//! the replicated cut without another signature check or a second SQL read.
use crate::{Change, Error, Fingerprint, Id, Object, Proposal, Scope};
use astral_types::unified_authorization::{
    SessionFenceKind, SignedSessionFenceAdmission, SignedSessionFencePlan,
};
use policy_engine::unified_request_fence::LocalSessionFencePlan;
use sha2::{Digest, Sha256};

pub struct Lifecycle {
    pub kind: Change,
    pub bytes: Vec<u8>,
    pub evidence: Fingerprint,
}
impl Lifecycle {
    pub fn signed(
        plan: &SignedSessionFencePlan,
        admission: &SignedSessionFenceAdmission,
        local: &LocalSessionFencePlan,
    ) -> Result<Self, Error> {
        if plan.material.operation_id() != local.operation()
            || admission.material.plan_digest != *local.digest()
        {
            return Err(Error::Conflict);
        }
        let kind = match plan.material.kind() {
            SessionFenceKind::CredentialRevoke | SessionFenceKind::UserFactorChange => {
                Change::Credential
            }
            _ => Change::Session,
        };
        let mut bytes = plan.encode().map_err(|_| Error::Invalid)?;
        bytes.extend_from_slice(
            &admission
                .encode(&plan.material)
                .map_err(|_| Error::Invalid)?,
        );
        let evidence = binding(
            kind,
            local.operation(),
            plan.material.user_id(),
            *local.digest(),
            local.scopes(),
            &bytes,
        )?;
        Ok(Self {
            kind,
            bytes,
            evidence,
        })
    }
    /// This is a comparison against the independent PREPARE observation.
    /// It cannot produce a verified receipt from a proposal alone.
    pub fn check(p: &Proposal, bytes: &[u8], prepared: Fingerprint) -> Result<(), Error> {
        if !p.restriction
            || p.edit.is_some()
            || binding(p.kind, p.id, p.actor, p.digest, &p.scopes, bytes)? != prepared
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}
fn binding(
    kind: Change,
    op: Id,
    actor: Id,
    digest: Fingerprint,
    scopes: &[Scope],
    bytes: &[u8],
) -> Result<Fingerprint, Error> {
    let domain = match kind {
        Change::Session => 1,
        Change::Credential => 2,
        _ => return Err(Error::Invalid),
    };
    let mut hash = Sha256::new()
        .chain_update(b"astral/generation/session/v2\0")
        .chain_update([domain])
        .chain_update(op.as_bytes())
        .chain_update(actor.as_bytes())
        .chain_update(digest)
        .chain_update((scopes.len() as u64).to_be_bytes());
    for scope in scopes {
        hash.update(Object::scope(*scope).bytes());
    }
    Ok(hash.chain_update(bytes).finalize().into())
}

impl crate::Receipt {
    pub(crate) fn check_issuer(
        &self,
        issuer: crate::Instance,
        actor: Id,
        kind: Change,
    ) -> Result<(), Error> {
        if self.origin != issuer
            || self.actor != actor
            || self.kind != kind
            || self.divergence.is_some()
        {
            return Err(Error::Conflict);
        }
        if !self.status.decided() {
            return Err(Error::Pending);
        }
        Ok(())
    }
}
impl crate::Control {
    /// Reconciliation only observes an activated outcome on the exact
    /// issuing boot. It cannot publish a proof or advance a decision.
    pub fn confirm_issuer(
        &self,
        op: Id,
        actor: Id,
        kind: Change,
        proof: Fingerprint,
    ) -> Result<(), Error> {
        let receipt = self.admitted()?.receipt(op).ok_or(Error::Pending)?;
        receipt.check_issuer(self.cluster().instance(), actor, kind)?;
        if !matches!(
            kind,
            Change::Rotation | Change::Session | Change::Credential
        ) || receipt.digest != proof
            || receipt.authorization != Some(proof)
        {
            return Err(Error::Conflict);
        }
        self.activated(op, proof)?.ok_or(Error::Pending)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Instance, Object, Scope, Stamp, Writer};
    use astral_types::unified_authorization::{
        SessionFenceAdmissionMaterial, SessionFenceMaterial,
    };
    use std::{collections::BTreeMap, num::NonZeroU64};

    fn id(n: u8) -> Id {
        Id::from_bytes([n; 16])
    }

    #[test]
    fn signed_lifecycle_cannot_be_rebound_to_another_actor_scope_or_source() {
        let one = NonZeroU64::new(1).unwrap();
        let two = NonZeroU64::new(2).unwrap();
        let material = SessionFenceMaterial::prepare(
            id(10),
            [11; 32],
            SessionFenceKind::Logout,
            id(2),
            id(3),
            id(4),
            id(5),
            id(6),
            id(7),
            id(6),
            id(7),
            one,
            two,
            one,
            two,
            None,
            None,
            None,
            Vec::new(),
        )
        .unwrap();
        let local = LocalSessionFencePlan::from_material(&material).unwrap();
        let plan = SignedSessionFencePlan {
            material,
            signature: [19; 64],
        };
        let mut admission = SignedSessionFenceAdmission {
            material: SessionFenceAdmissionMaterial {
                operation_id: id(10),
                plan_digest: *local.digest(),
                request_digest: [31; 32],
                source_facts_digest: [41; 32],
                observed_at: 10,
                issued_at: 11,
                valid_until: 71,
            },
            signature: [29; 64],
        };
        let proof = Lifecycle::signed(&plan, &admission, &local).unwrap();
        let origin = Instance::fresh(1);
        let p = Proposal {
            id: id(10),
            digest: *local.digest(),
            kind: proof.kind,
            origin,
            actor: plan.material.user_id(),
            restriction: true,
            material: proof.bytes,
            scopes: local.scopes().to_vec(),
            qualification: Vec::new(),
            reads: BTreeMap::new(),
            edit: None,
            expires_ms: 50000,
            writes: local
                .scopes()
                .iter()
                .map(|scope| {
                    (
                        Object::scope(*scope),
                        (
                            Stamp {
                                generation: 0,
                                digest: [0; 32],
                            },
                            Writer {
                                instance: origin,
                                epoch: 1,
                                sealed: false,
                            },
                        ),
                    )
                })
                .collect(),
        };
        Lifecycle::check(&p, &p.material, proof.evidence).unwrap();
        for change in [
            Proposal {
                actor: id(99),
                ..p.clone()
            },
            Proposal {
                id: id(98),
                ..p.clone()
            },
            Proposal {
                kind: Change::Credential,
                ..p.clone()
            },
            Proposal {
                restriction: false,
                ..p.clone()
            },
            Proposal {
                scopes: vec![Scope::Session { session: id(97) }],
                ..p.clone()
            },
        ] {
            assert!(Lifecycle::check(&change, &change.material, proof.evidence).is_err());
        }
        admission.material.source_facts_digest[0] ^= 1;
        let other = Lifecycle::signed(&plan, &admission, &local).unwrap();
        assert_eq!(
            Lifecycle::check(&p, &p.material, other.evidence),
            Err(Error::Conflict)
        );
    }
}
