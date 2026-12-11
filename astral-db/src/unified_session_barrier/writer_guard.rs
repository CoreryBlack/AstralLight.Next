//! Per-scope database exclusion for unaffected session source writers.
//!
//! All relevant writers must acquire the shared cluster locks before this
//! check and hold them until commit. This module does not establish that
//! coverage, authenticate a request, validate source rows, or authorize the
//! owner of a barrier to mutate its own fenced scopes.
use std::{collections::BTreeSet, time::Duration};

use astral_types::unified_authorization::{
    AuthorizationId, SessionFenceScopeKind, MAX_CREDENTIAL_FENCE_FAMILIES,
};
use sqlx::{MySql, Transaction};

use crate::{unified_session_barrier::LockedActiveSessionBarriers, UnifiedDatabaseAuthority};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum WriterScope {
    Session(AuthorizationId),
    Family(AuthorizationId),
    WholeFamily(AuthorizationId),
    Credential(AuthorizationId),
}

/// Claimed dependencies; the source owner must compare these to its locked
/// source rows before it mutates them. They do not establish identity.
pub struct SessionWriterScopeSet(Vec<WriterScope>);

impl SessionWriterScopeSet {
    pub fn for_session(
        session: AuthorizationId,
        family: AuthorizationId,
        credential: AuthorizationId,
    ) -> Result<Self, SessionWriterGuardError> {
        if [session, family, credential]
            .into_iter()
            .any(|id| id.as_bytes() == &[0; 16])
        {
            return Err(SessionWriterGuardError::Invalid);
        }
        Ok(Self(vec![
            WriterScope::Session(session),
            WriterScope::Family(family),
            WriterScope::Credential(credential),
        ]))
    }

    /// Logout changes the whole family and therefore intersects any active
    /// single-session fence for a source session belonging to that family.
    pub fn for_logout(
        session: AuthorizationId,
        family: AuthorizationId,
        credential: AuthorizationId,
    ) -> Result<Self, SessionWriterGuardError> {
        if [session, family, credential]
            .into_iter()
            .any(|id| id.as_bytes() == &[0; 16])
        {
            return Err(SessionWriterGuardError::Invalid);
        }
        Ok(Self(vec![
            WriterScope::Session(session),
            WriterScope::WholeFamily(family),
            WriterScope::Credential(credential),
        ]))
    }

    /// The complete family list must come from the locked credential source;
    /// it is not made complete by this constructor.
    pub fn for_credential(
        credential: AuthorizationId,
        families: &[AuthorizationId],
    ) -> Result<Self, SessionWriterGuardError> {
        if credential.as_bytes() == &[0; 16]
            || families.is_empty()
            || families.len() > MAX_CREDENTIAL_FENCE_FAMILIES
            || families.iter().any(|id| id.as_bytes() == &[0; 16])
            || !families.windows(2).all(|pair| pair[0] < pair[1])
        {
            return Err(SessionWriterGuardError::Invalid);
        }
        let mut scopes = families
            .iter()
            .copied()
            .map(WriterScope::WholeFamily)
            .collect::<Vec<_>>();
        scopes.push(WriterScope::Credential(credential));
        Ok(Self(scopes))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SessionWriterGuardError {
    #[error("session writer scope or deadline is invalid")]
    Invalid,
    #[error("a session barrier covers this writer's source scopes")]
    Blocked,
    #[error("session writer barrier or database authority is unavailable")]
    Unknown,
}

/// Scope observation while all shared DB locks remain held. This is neither
/// a policy ALLOW nor a waiver of source revalidation, audit or durability.
pub struct LockedUnaffectedSessionWriter<'a, 'db> {
    state: LockedActiveSessionBarriers<'a, 'db>,
}

impl<'db> LockedUnaffectedSessionWriter<'_, 'db> {
    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.state.transaction()
    }
}

/// Terminal rows are also blocking until their completion/abort history has
/// been independently proven and safely retired. This guard cannot be used
/// to exclude the owning operation; source commit needs an exact FENCED proof.
pub async fn lock_unaffected_session_writer<'a, 'db>(
    mut state: LockedActiveSessionBarriers<'a, 'db>,
    authority: &UnifiedDatabaseAuthority,
    scopes: &SessionWriterScopeSet,
    timeout: Duration,
) -> Result<LockedUnaffectedSessionWriter<'a, 'db>, SessionWriterGuardError> {
    use SessionWriterGuardError as Error;
    if timeout.is_zero()
        || timeout > Duration::from_secs(30)
        || scopes.0.is_empty()
        || scopes.0.iter().copied().collect::<BTreeSet<_>>().len() != scopes.0.len()
        || state
            .state()
            .membership()
            .membership()
            .database_fingerprint()
            != &authority.fingerprint()
    {
        return Err(Error::Invalid);
    }
    tokio::time::timeout(timeout, async {
        let dependencies: BTreeSet<_> = scopes.0.iter().copied().collect();
        for plan in state.plans() {
            let material = &plan.signed_plan().material;
            if material
                .credential_id()
                .is_some_and(|id| dependencies.contains(&WriterScope::Credential(id)))
            {
                return Err(Error::Blocked);
            }
            for scope in material.scopes().map_err(|_| Error::Unknown)? {
                let blocked = match scope.kind() {
                    SessionFenceScopeKind::Session => {
                        dependencies.contains(&WriterScope::Session(scope.id()))
                            || dependencies
                                .contains(&WriterScope::WholeFamily(material.family_id()))
                    }
                    SessionFenceScopeKind::SessionFamily => {
                        dependencies.contains(&WriterScope::Family(scope.id()))
                            || dependencies.contains(&WriterScope::WholeFamily(scope.id()))
                    }
                    SessionFenceScopeKind::PrincipalSessions => return Err(Error::Unknown),
                };
                if blocked {
                    return Err(Error::Blocked);
                }
            }
        }
        authority
            .verify_in_tx(state.transaction())
            .await
            .map_err(|_| Error::Unknown)?;
        Ok(())
    })
    .await
    .unwrap_or(Err(Error::Unknown))?;
    Ok(LockedUnaffectedSessionWriter { state })
}
