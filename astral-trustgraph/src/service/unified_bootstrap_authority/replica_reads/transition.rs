//! Every holder derives the same typed successor from the committed body.
//! A detached byte string, even from the archive, cannot authorize installation.
use super::{Id, Image, Read, Stage};
use astral_db::unified_rollback_request_guard::replica::{RelationChange, RelationDelta};
use astral_generation::{Change, EditOutcome, Proposal, Receipt, Scope};
use policy_engine::UnifiedMutationCandidate;
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// Derive keys from the typed payload. A valid envelope over a different
/// tenant, credential or set of objects must never fence the wrong holder.
pub(super) fn required_scopes(
    tenant: Id,
    changes: &[RelationChange],
    governance: bool,
) -> Option<Vec<Scope>> {
    use astral_authorization_root::memory_v1_root::ManagementMutationV2 as M;
    if changes.is_empty() || changes.len() > 64 || (!governance && changes.len() != 1) {
        return None;
    }
    let mut scopes = Vec::with_capacity(changes.len());
    for change in changes {
        match change {
            RelationChange::Principal { identity, account } if !governance => {
                let claim = |kind: u8, value: &[u8]| Scope::IdentityClaim {
                    key: Sha256::new()
                        .chain_update(b"astral/identity/reservation/v2\0")
                        .chain_update([kind])
                        .chain_update(value)
                        .finalize()
                        .into(),
                };
                scopes.extend([
                    Scope::PrincipalSessions { user: account.user },
                    Scope::identity_card_claim(identity.as_bytes()),
                    claim(2, account.id.as_bytes()),
                    claim(3, &account.login),
                ]);
            }
            RelationChange::Object {
                aggregate,
                before,
                mutation,
            } if governance == (*before != 0) => {
                let id = *aggregate;
                let key = match mutation.as_ref() {
                    M::RuleSetCreate { .. } if !governance => {
                        scopes.push(Scope::RuleSetDirectory { tenant });
                        Scope::GlobalRuleSet { rule_set: id }
                    }
                    M::UserCardCreate { .. } if !governance => Scope::Card { tenant, card: id },
                    M::VersionPublish { .. } | M::RuleSetRetire { .. } if governance => {
                        Scope::GlobalRuleSet { rule_set: id }
                    }
                    M::UserCardStatus { .. }
                    | M::BindingCreate { .. }
                    | M::BindingRemove { .. }
                    | M::ConfirmationCreate { .. }
                    | M::ConfirmationRevoke { .. }
                        if governance =>
                    {
                        Scope::Card { tenant, card: id }
                    }
                    _ => return None,
                };
                scopes.push(key);
            }
            _ => return None,
        }
    }
    scopes.sort_unstable();
    scopes.dedup();
    Some(scopes)
}

pub(in super::super) fn commitments(
    candidates: &[UnifiedMutationCandidate],
    scopes: &[Scope],
) -> ([u8; 32], [u8; 32]) {
    let mut decisions = Sha256::new().chain_update(b"astral/preflight/v2\0");
    for c in candidates {
        decisions.update(c.request_digest());
        decisions.update(c.evidence_digest());
    }
    let mut keys = Sha256::new().chain_update(b"astral/scopes/v3\0");
    let mut ordered = scopes.to_vec();
    ordered.sort_unstable();
    ordered.dedup();
    for key in ordered {
        keys.update(astral_generation::Object::scope(key).bytes());
    }
    (decisions.finalize().into(), keys.finalize().into())
}
impl Read {
    pub(in super::super) fn relation_delta(
        &self,
        op: Id,
        request: [u8; 32],
        candidates: &[UnifiedMutationCandidate],
        scopes: &[Scope],
        changes: Vec<RelationChange>,
        review: Option<String>,
    ) -> anyhow::Result<RelationDelta> {
        let (decisions, scope_digest) = commitments(candidates, scopes);
        let observed = self.window.now().ok_or(astral_generation::Error::Pending)?;
        let actor = self.session.facts.identity;
        anyhow::ensure!(!candidates.is_empty(), "missing mutation authorization");
        let delta = RelationDelta {
            operation: op,
            actor,
            tenant: actor.tenant_id,
            request,
            observed,
            decisions,
            scopes: scope_digest,
            changes,
            review,
        };
        Ok(delta)
    }
    pub(in super::super) fn validate_delta(
        &self,
        delta: &RelationDelta,
        governance: bool,
    ) -> anyhow::Result<Vec<u8>> {
        if governance {
            let keys = required_scopes(delta.tenant, &delta.changes, true)
                .ok_or(astral_generation::Error::Invalid)?;
            anyhow::ensure!(
                delta.scopes == commitments(&[], &keys).1,
                "incomplete governance fence"
            );
        }
        // Validate the complete transition before the irreversible decision.
        self.image.root.derive(delta, delta.decisions, governance)?;
        Ok(serde_json::to_vec(delta)?)
    }
}
impl Stage {
    pub(super) fn derive(
        &self,
        base: &Arc<Image>,
        p: &Proposal,
        r: Receipt,
        bytes: &[u8],
    ) -> anyhow::Result<(Arc<Image>, Option<EditOutcome>)> {
        let d: RelationDelta = serde_json::from_slice(bytes)?;
        anyhow::ensure!(
            d.operation == p.id
                && d.actor.user_id == p.actor
                && d.tenant == d.actor.tenant_id
                && d.request == p.digest
                && r.authorization == Some(d.decisions)
                && matches!(p.kind, Change::Governance | Change::Creation)
                && required_scopes(d.tenant, &d.changes, p.kind == Change::Governance).as_deref()
                    == Some(p.scopes.as_slice())
                && d.scopes == commitments(&[], &p.scopes).1
                && d.observed <= p.expires_ms / 1000,
            "misbound transition"
        );
        let proof = r.installation_from_decision()?;
        let root = Arc::new(base.root.derive(&d, proof, p.kind == Change::Governance)?);
        let outcome = if p.edit.is_some() {
            Some(EditOutcome {
                committed_at: d.observed,
                operation_count: u16::try_from(d.changes.len())?,
                admission_digest: d.decisions,
                scope_digest: d.scopes,
            })
        } else {
            None
        };
        Ok((
            Arc::new(Image {
                root,
                checkpoint: base.checkpoint.clone(),
            }),
            outcome,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use astral_db::unified_rollback_request_guard::replica::Account;
    fn id(n: u8) -> Id {
        Id::from_bytes([n; 16])
    }
    #[test]
    fn creation_reserves_the_exact_principal_identity_credential_and_login() {
        let create = |identity, credential, login| RelationChange::Principal {
            identity,
            account: Account {
                id: credential,
                user: id(2),
                login: vec![login],
                generation: std::num::NonZeroU64::MIN,
                active: true,
                mfa: false,
                verifier: String::new(),
            },
        };
        let scopes = |change| required_scopes(id(1), &[change], false).unwrap();
        let keys = scopes(create(id(3), id(4), 5));
        assert_eq!(keys.len(), 4);
        assert!(keys.contains(&Scope::PrincipalSessions { user: id(2) }));
        assert!(keys.contains(&Scope::identity_card_claim(id(3).as_bytes())));
        for other in [
            create(id(6), id(4), 5),
            create(id(3), id(6), 5),
            create(id(3), id(4), 6),
        ] {
            assert_ne!(keys, scopes(other));
        }
        assert!(required_scopes(id(1), &[create(id(3), id(4), 5)], true).is_none());
    }
    #[test]
    fn governance_cannot_omit_an_aggregate_or_change_a_tenant() {
        use astral_authorization_root::{
            memory_v1_db_rows::UserCardStatus, memory_v1_root::ManagementMutationV2 as M,
        };
        let card = || RelationChange::Object {
            aggregate: id(3),
            before: 1,
            mutation: Box::new(M::UserCardStatus {
                user_card_id: *id(3).as_bytes(),
                status: UserCardStatus::Disabled,
            }),
        };
        let retire = RelationChange::Object {
            aggregate: id(2),
            before: 2,
            mutation: Box::new(M::RuleSetRetire {
                rule_set_id: *id(2).as_bytes(),
            }),
        };
        let changes = [card(), retire];
        let keys = required_scopes(id(1), &changes, true).unwrap();
        assert_eq!(
            keys,
            vec![
                Scope::Card {
                    tenant: id(1),
                    card: id(3)
                },
                Scope::GlobalRuleSet { rule_set: id(2) }
            ]
        );
        assert_ne!(keys, required_scopes(id(1), &[card()], true).unwrap());
        assert_ne!(keys, required_scopes(id(4), &changes, true).unwrap());
        assert!(required_scopes(id(1), &changes, false).is_none());
        assert!(required_scopes(id(1), &[card()], false).is_none());
    }
}
