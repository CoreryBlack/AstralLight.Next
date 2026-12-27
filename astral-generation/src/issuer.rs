//! A session lives only at its issuer. Peers verify the exact retired
//! scopes and commit to the successor, never to bearer token bytes.
use super::{Change, Error, Fingerprint, Id, Proposal, Scope};
use sha2::{Digest, Sha256};
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionTransition {
    pub operation: Id,
    pub user: Id,
    pub credential: Id,
    pub session: Id,
    pub family: Id,
    pub predecessor: Fingerprint,
    pub successor: Option<Fingerprint>,
    pub kind: Change,
    pub target: Option<(Id, Id)>,
    pub expires: i64,
}
impl SessionTransition {
    pub fn revocation_scope(credential: Id) -> Scope {
        Scope::IdentityClaim {
            key: Sha256::new()
                .chain_update(b"astral/credential/revoked/v3\0")
                .chain_update(credential.as_bytes())
                .finalize()
                .into(),
        }
    }
    pub fn scopes(&self) -> Vec<Scope> {
        let mut scopes = vec![
            Scope::Session {
                session: self.session,
            },
            Scope::SessionFamily {
                family: self.family,
            },
        ];
        if self.kind == Change::Credential {
            scopes.extend([
                Scope::PrincipalSessions { user: self.user },
                Self::revocation_scope(self.credential),
            ])
        }
        scopes.sort_unstable();
        scopes
    }
    pub fn encode(&self) -> Result<(Vec<u8>, Fingerprint), Error> {
        if self.expires <= 0
            || self.predecessor == [0; 32]
            || [
                self.operation,
                self.user,
                self.session,
                self.family,
                self.credential,
            ]
            .iter()
            .any(|i| i.as_bytes() == &[0; 16])
            || !matches!(
                (self.kind, self.successor, self.target),
                (Change::Session | Change::Credential, None, None) | (Change::Rotation, Some(_), _)
            )
            || self
                .successor
                .is_some_and(|d| d == [0; 32] || d == self.predecessor)
        {
            return Err(Error::Invalid);
        }
        let bytes = serde_json::to_vec(self).map_err(|_| Error::Invalid)?;
        let digest = Sha256::new()
            .chain_update(b"astral/session-transition/v3\0")
            .chain_update(&bytes)
            .finalize()
            .into();
        Ok((bytes, digest))
    }
    pub fn verify(p: &Proposal, bytes: &[u8]) -> Result<(), Error> {
        let out: Self = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
        let (canonical, digest) = out.encode()?;
        if canonical != bytes
            || p.id != out.operation
            || p.actor != out.user
            || p.kind != out.kind
            || p.scopes != out.scopes()
            || !p.restriction
            || p.digest != digest
            || p.expires_ms > out.expires.saturating_mul(1000)
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn id(n: u8) -> Id {
        Id::from_bytes([n; 16])
    }
    fn rotation() -> SessionTransition {
        SessionTransition {
            operation: id(1),
            user: id(2),
            credential: id(3),
            session: id(4),
            family: id(5),
            predecessor: [6; 32],
            successor: Some([7; 32]),
            kind: Change::Rotation,
            target: Some((id(8), id(9))),
            expires: 2000,
        }
    }
    #[test]
    fn issuer_proof_covers_exact_scope_actor_deadline_and_transition() {
        let t = rotation();
        let (body, digest) = t.encode().unwrap();
        let p = Proposal {
            id: t.operation,
            digest,
            actor: t.user,
            kind: t.kind,
            origin: crate::Instance::fresh(1),
            scopes: t.scopes(),
            qualification: Vec::new(),
            reads: Default::default(),
            writes: Default::default(),
            material: Vec::new(),
            restriction: true,
            edit: None,
            expires_ms: 2_000_000,
        };
        SessionTransition::verify(&p, &body).unwrap();
        let mut changed = t.clone();
        changed.target = None;
        assert!(SessionTransition::verify(&p, &changed.encode().unwrap().0).is_err());
        for altered in [
            Proposal {
                actor: id(5),
                ..p.clone()
            },
            Proposal {
                expires_ms: p.expires_ms + 1,
                ..p.clone()
            },
            Proposal {
                restriction: false,
                ..p.clone()
            },
            Proposal {
                scopes: vec![p.scopes[0]],
                ..p.clone()
            },
        ] {
            assert!(SessionTransition::verify(&altered, &body).is_err());
        }
        let mut extra = body;
        extra.push(b' ');
        assert!(SessionTransition::verify(&p, &extra).is_err());
    }
    #[test]
    fn revocation_cannot_supply_a_successor_or_omit_principal_and_credential() {
        let mut t = rotation();
        t.kind = Change::Credential;
        t.target = None;
        assert!(t.encode().is_err());
        t.successor = None;
        assert!(t.encode().is_ok());
        assert_eq!(t.scopes().len(), 4);
        assert!(t
            .scopes()
            .contains(&Scope::PrincipalSessions { user: t.user }));
        assert!(t
            .scopes()
            .contains(&SessionTransition::revocation_scope(t.credential)));
    }
}
