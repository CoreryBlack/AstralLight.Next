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

/// Overlapping publications block until every signed predecessor and applied
/// receipt has been independently verified. This guard cannot be used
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
        for index in 0..state.plans().len() {
            let plan = &state.plans()[index];
            let material = &plan.signed_plan().material;
            if material
                .credential_id()
                .is_some_and(|id| dependencies.contains(&WriterScope::Credential(id)))
            {
                verify_completed(&mut state, index).await?;
                continue;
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
                    verify_completed(&mut state, index).await?;
                    break;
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

// The historical pair only closes the old operation for a subsequent writer.
// It never substitutes for the new operation's current-incarnation FENCED set.
async fn verify_completed(
    state: &mut LockedActiveSessionBarriers<'_, '_>,
    index: usize,
) -> Result<(), SessionWriterGuardError> {
    use crate::unified_governance_fence::{ExpectedSessionFenceAck, FenceNodeState};
    use astral_types::unified_authorization::{
        SessionFenceAckMaterial, SessionFenceAckPhase, SignedSessionFenceAck,
    };
    use sqlx::Row;
    use std::num::NonZeroU64;
    use SessionWriterGuardError as Error;

    let item = &state.plans()[index];
    if item.phase() != super::ActiveSessionBarrierPhase::Published
        || item.transition_generation().get() != 3
    {
        return Err(Error::Blocked);
    }
    let plan = item.signed_plan().clone();
    let first_revision = item.cluster_revision();
    let operation = plan.material.operation_id();
    let plan_digest = plan.material.digest().map_err(|_| Error::Unknown)?;
    let membership = state.state().membership().membership().clone();
    let now = crate::unified_authority::database_time(state.transaction())
        .await
        .map_err(|_| Error::Unknown)?;
    let rows = sqlx::query(
        "SELECT p.node_id,p.incarnation_id,p.node_generation,p.fenced_revision,p.applied_revision,
                p.fenced_evidence,p.fenced_signature,p.applied_evidence,p.applied_signature
         FROM unified_auth_sf_participant p
         JOIN unified_auth_sf_barrier b ON b.operation_id=p.operation_id AND b.cluster_id=p.cluster_id
         JOIN unified_auth_sf_ack_history f ON f.operation_id=p.operation_id AND f.node_id=p.node_id
           AND f.node_generation=p.node_generation AND f.incarnation_id=p.incarnation_id
           AND f.ack_phase='FENCED' AND f.cluster_revision=p.fenced_revision
           AND f.evidence_digest=p.fenced_evidence AND f.signature=p.fenced_signature
         JOIN unified_auth_sf_ack_history a ON a.operation_id=p.operation_id AND a.node_id=p.node_id
           AND a.node_generation=p.node_generation AND a.incarnation_id=p.incarnation_id
           AND a.ack_phase='APPLIED' AND a.cluster_revision=p.applied_revision
           AND a.evidence_digest=p.applied_evidence AND a.signature=p.applied_signature
         WHERE p.cluster_id=? AND p.operation_id=? AND p.participant_state='APPLIED'
           AND b.created_at<=f.recorded_at AND f.recorded_at<=b.updated_at
           AND b.updated_at<=a.recorded_at AND a.recorded_at=p.updated_at AND p.updated_at<=?
           AND p.row_generation=3 AND p.fenced_revision<=p.applied_revision
         ORDER BY p.node_id LIMIT ? FOR UPDATE")
        .bind(membership.cluster_id().as_bytes().as_slice())
        .bind(operation.as_bytes().as_slice()).bind(now)
        .bind((membership.members().len()+1) as u64)
        .fetch_all(&mut **state.transaction()).await.map_err(|_| Error::Unknown)?;
    let locked = state.state().membership();
    if rows.len() != membership.members().len() || rows.len() != locked.nodes().len() {
        return Err(Error::Blocked);
    }
    for (row, member) in rows.iter().zip(locked.nodes()) {
        let id = |name: &str| -> Result<AuthorizationId, Error> {
            Ok(AuthorizationId::from_bytes(
                row.try_get::<Vec<u8>, _>(name)
                    .map_err(|_| Error::Unknown)?
                    .try_into()
                    .map_err(|_| Error::Unknown)?,
            ))
        };
        let number = |name: &str| {
            NonZeroU64::new(row.try_get::<u64, _>(name).map_err(|_| Error::Unknown)?)
                .ok_or(Error::Unknown)
        };
        let node_id = id("node_id")?;
        let incarnation_id = id("incarnation_id")?;
        let node_generation = number("node_generation")?;
        if member.node_id() != node_id
            || member.state() != FenceNodeState::Ready
            || node_generation.get() > member.generation()
            || (node_generation.get() == member.generation()
                && member.incarnation_id() != Some(incarnation_id))
        {
            return Err(Error::Blocked);
        }
        for (phase, revision, evidence, signature) in [
            (
                SessionFenceAckPhase::Fenced,
                "fenced_revision",
                "fenced_evidence",
                "fenced_signature",
            ),
            (
                SessionFenceAckPhase::Applied,
                "applied_revision",
                "applied_evidence",
                "applied_signature",
            ),
        ] {
            let cluster_revision = number(revision)?;
            if cluster_revision < first_revision || cluster_revision > locked.cluster_revision() {
                return Err(Error::Unknown);
            }
            let ack = SignedSessionFenceAck {
                material: SessionFenceAckMaterial {
                    cluster_id: membership.cluster_id(),
                    membership_generation: membership.generation(),
                    membership_digest: *membership.digest(),
                    cluster_revision,
                    node_id,
                    incarnation_id,
                    node_generation,
                    operation_id: operation,
                    plan_digest,
                    phase,
                    evidence_digest: row
                        .try_get::<Vec<u8>, _>(evidence)
                        .map_err(|_| Error::Unknown)?
                        .try_into()
                        .map_err(|_| Error::Unknown)?,
                },
                signature: row
                    .try_get::<Vec<u8>, _>(signature)
                    .map_err(|_| Error::Unknown)?
                    .try_into()
                    .map_err(|_| Error::Unknown)?,
            };
            state
                .verifier
                .verify_ack(
                    &plan,
                    &ack,
                    &ExpectedSessionFenceAck {
                        cluster_revision,
                        node_id,
                        incarnation_id,
                        node_generation,
                        phase,
                    },
                )
                .map_err(|_| Error::Unknown)?;
        }
    }
    Ok(())
}
