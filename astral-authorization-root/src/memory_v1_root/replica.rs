//! An immutable replica of the nine authorization relations. This is a
//! candidate until the distributed owner proves the publication and fences.
use super::{
    capacity, count_rows, digest_rows, prepare_root_digest, CandidateBudget, CandidateError,
    CandidateRows, ContentDigest, CurrentSelection, DigestIndex, HamtCandidate,
    ManagementMutationV2, MutationError, PublicationCandidate, RootError, RuntimeError,
};

/// A private successor never replaces a serving snapshot by itself.
pub struct ReplicaCandidate {
    pub(super) objects: HamtCandidate,
    pub(super) digest_index: DigestIndex,
}

impl ReplicaCandidate {
    /// Restore a peer candidate. The caller must verify the independent
    /// serving-root commitment before installation.
    pub fn from_transfer(
        mut rows: CandidateRows,
        archived: Vec<([u8; 16], Vec<u8>)>,
        budget: CandidateBudget,
        probe: fn() -> Option<usize>,
    ) -> Result<Self, RootError> {
        let selections = rows
            .current_version_selections()
            .map_err(|_| RootError::Runtime(RuntimeError::InconsistentCandidate))?;
        let count = count_rows(&rows, budget.max_table_rows).map_err(RootError::Candidate)?;
        capacity::admit(probe, count.saturating_add(archived.len()), 0)
            .map_err(RootError::Candidate)?;
        let confirmations = std::mem::take(&mut rows.binding_confirmations);
        let changes = std::mem::take(&mut rows.rule_set_change_confirmations);
        let mut objects = Self::build(rows, selections, budget, Some(probe), &mut |_| {})?.objects;
        objects
            .restore_refs(archived, confirmations, changes)
            .map_err(RootError::Candidate)?;
        let objects = objects.reindex().map_err(RootError::Candidate)?;
        let digest_index = objects
            .rebuild_source_digest()
            .map_err(RootError::Runtime)?;
        Ok(Self {
            objects,
            digest_index,
        })
    }

    /// Build from explicit current pointers. Missing versions cannot be inferred.
    pub fn from_snapshot(
        rows: CandidateRows,
        budget: CandidateBudget,
        probe: fn() -> Option<usize>,
    ) -> Result<Self, RootError> {
        let selections = rows
            .current_version_selections()
            .map_err(|_| RootError::Runtime(RuntimeError::InconsistentCandidate))?;
        let candidate = Self::build(rows, selections, budget, Some(probe), &mut |_| {})?;
        candidate
            .objects
            .validate_for_serving()
            .map_err(RootError::Candidate)?;
        Ok(candidate)
    }

    /// Recovery only. Reconstruct all relationship and digest indexes from
    /// the retained current rows, including compacted version identities.
    pub fn rebuild_checkpoint(&self, probe: fn() -> Option<usize>) -> Result<Self, RootError> {
        capacity::admit(probe, self.objects.budget_and_row_count().1, 0)
            .map_err(RootError::Candidate)?;
        let objects = self.objects.reindex().map_err(RootError::Candidate)?;
        let digest_index = objects
            .rebuild_source_digest()
            .map_err(RootError::Runtime)?;
        if digest_index.digest() != self.digest() {
            return Err(RootError::Runtime(RuntimeError::InconsistentCandidate));
        }
        Ok(Self {
            objects,
            digest_index,
        })
    }

    /// Derive the next immutable graph without mutating the serving predecessor.
    pub fn apply(&self, mutation: &ManagementMutationV2) -> Result<Self, MutationError> {
        let objects = Self::successor(&self.objects, mutation)?.into_candidate();
        let digest_index = prepare_root_digest(&self.digest_index, &objects, mutation)?;
        Ok(Self {
            objects,
            digest_index,
        })
    }

    /// Extend a verified replica with new user/identity pairs only.
    /// The caller still has to verify lifecycle and publication fences.
    pub fn append_principals(
        &self,
        users: Vec<crate::memory_v1_db_rows::UserRow>,
        identity_cards: Vec<crate::memory_v1_db_rows::IdentityCardRow>,
    ) -> Result<Self, MutationError> {
        if users.is_empty()
            || users.len() != identity_cards.len()
            || users
                .iter()
                .any(|row| self.objects.user(row.user_id).is_some())
            || identity_cards
                .iter()
                .any(|row| self.objects.identity_card(row.identity_card_id).is_some())
        {
            return Err(MutationError::Runtime(RuntimeError::InconsistentCandidate));
        }
        self.append_rows(CandidateRows {
            users,
            identity_cards,
            ..Default::default()
        })
    }

    /// Reconstruct a single unbound card in a *private* replica candidate.
    /// This also covers a principal's first card. Only the distributed owner
    /// can authenticate its issuance and publish it. Local management keeps
    /// its existing same-tenant membership requirement.
    pub fn append_unbound_card(
        &self,
        row: crate::memory_v1_db_rows::UserCardRow,
    ) -> Result<Self, MutationError> {
        use crate::memory_v1_db_rows::UserCardStatus;
        let graph = &self.objects;
        if row.status != UserCardStatus::Active
            || [row.user_card_id, row.user_id, row.tenant_id].contains(&[0; 16])
            || graph.user_card(row.user_card_id).is_some()
            || graph.user(row.user_id).is_none()
            || graph.tenant(row.tenant_id).is_none()
            || graph
                .identity_for_user(row.user_id)
                .is_none_or(|id| id.user_id != row.user_id || id.identity_card_id == [0; 16])
        {
            return Err(MutationError::Runtime(RuntimeError::InconsistentCandidate));
        }
        self.append_rows(CandidateRows {
            user_cards: vec![row],
            ..Default::default()
        })
    }

    fn append_rows(&self, rows: CandidateRows) -> Result<Self, MutationError> {
        use crate::memory_v1_hamt::{ContextDelta, ContextLoadError};
        use crate::memory_v1_root_digest::prepare_context_load_digest;
        if let Some(probe) = self.objects.headroom() {
            capacity::rows_fit(probe, &rows, &[]).map_err(MutationError::Candidate)?;
        }
        let delta = ContextDelta::prepare(&self.objects, &rows, &[]).map_err(|e| match e {
            ContextLoadError::Candidate(e) => MutationError::Candidate(e),
            ContextLoadError::Conflict(reason) => {
                MutationError::Runtime(RuntimeError::UnsafeMerge(reason))
            }
            ContextLoadError::Digest(e) => MutationError::Runtime(RuntimeError::Digest(e)),
        })?;
        let objects = delta
            .apply(&self.objects, true)
            .map_err(MutationError::Candidate)?;
        let digest_index = prepare_context_load_digest(&self.digest_index, &delta, &objects)?;
        Ok(Self {
            objects,
            digest_index,
        })
    }

    /// Logical content digest, independent of process identity.
    pub fn digest(&self) -> ContentDigest {
        self.digest_index.digest()
    }

    /// Shared relationships for the distributed verifier.
    pub fn objects(&self) -> &HamtCandidate {
        &self.objects
    }

    pub(super) fn build(
        rows: CandidateRows,
        selections: Vec<CurrentSelection>,
        budget: CandidateBudget,
        probe: Option<fn() -> Option<usize>>,
        phase: &mut impl FnMut(&'static str),
    ) -> Result<Self, RootError> {
        count_rows(&rows, budget.max_table_rows).map_err(RootError::Candidate)?;
        if let Some(probe) = probe {
            capacity::rows_fit(probe, &rows, &selections).map_err(RootError::Candidate)?;
        }
        phase("count");
        // Keep the non-authorizing, selection-free diagnostic preflight. With
        // live sources, validate every row before projecting the runtime digest.
        let diagnostic_digest = if selections.is_empty() {
            Some(digest_rows(&rows, &selections).map_err(RootError::Runtime)?)
        } else {
            if selections
                .iter()
                .any(|s| s.version_bytes.len() > crate::memory_v1_digest::MAX_VERSION_BYTES)
            {
                return Err(RootError::Runtime(RuntimeError::Digest(
                    crate::memory_v1_digest::DigestError::LimitExceeded,
                )));
            }
            HamtCandidate::check_source_capacity(&rows).map_err(RootError::Runtime)?;
            None
        };
        let mut objects =
            HamtCandidate::build(rows, selections, budget).map_err(RootError::Candidate)?;
        objects.set_headroom(probe);
        objects.project_sources().map_err(RootError::Candidate)?;
        phase("index");
        let digest_index = match diagnostic_digest {
            Some(index) => index,
            None => objects
                .rebuild_source_digest()
                .map_err(RootError::Runtime)?,
        };
        Ok(Self {
            objects,
            digest_index,
        })
    }

    pub(super) fn successor(
        candidate: &HamtCandidate,
        mutation: &ManagementMutationV2,
    ) -> Result<PublicationCandidate, MutationError> {
        capacity::mutation_fits(candidate, mutation).map_err(MutationError::Candidate)?;
        // The retirement result is sealed around its exact candidate after the
        // current binding indexes are checked. Other mutations still validate
        // both index families on their newly constructed candidate.
        let next = if let ManagementMutationV2::RuleSetRetire { rule_set_id } = mutation {
            PublicationCandidate::Retirement(
                candidate
                    .prepare_validated_retirement(*rule_set_id)
                    .and_then(|retirement| retirement.validate_confirmations())
                    .map_err(MutationError::Candidate)?,
            )
        } else {
            let mut next = match mutation {
                ManagementMutationV2::BindingCreate { row, confirmation } => {
                    if confirmation.binding_id != row.binding_id
                        || confirmation.rule_set_id != row.rule_set_id
                    {
                        return Err(MutationError::Candidate(CandidateError::Rows(
                            crate::memory_v1_db_rows::ValidationError::MissingBindingPair {
                                binding_id: row.binding_id,
                                rule_set_id: row.rule_set_id,
                            },
                        )));
                    }
                    if confirmation.revoked_at.is_some() || confirmation.revoked_by.is_some() {
                        return Err(MutationError::Candidate(CandidateError::Rows(
                            crate::memory_v1_db_rows::ValidationError::MissingReference {
                                table: crate::memory_v1_db_rows::Table::BindingConfirmation,
                                field: "active_confirmation",
                                id: confirmation.confirmation_id,
                            },
                        )));
                    }
                    candidate
                        .with_binding_insert(row.clone())
                        .and_then(|c| c.with_confirmation_insert(confirmation.clone()))
                        .map_err(MutationError::Candidate)?
                }
                ManagementMutationV2::BindingRemove {
                    binding_id,
                    removed_at,
                    removed_by,
                } => candidate
                    .with_binding_removed(*binding_id, *removed_at, *removed_by)
                    .map_err(MutationError::Candidate)?,
                ManagementMutationV2::ConfirmationCreate { row } => candidate
                    .with_confirmation_insert(row.clone())
                    .map_err(MutationError::Candidate)?,
                ManagementMutationV2::ConfirmationRevoke {
                    confirmation_id,
                    revoked_at,
                    revoked_by,
                } => candidate
                    .with_confirmation_revoked(*confirmation_id, *revoked_at, *revoked_by)
                    .map_err(MutationError::Candidate)?,
                ManagementMutationV2::RuleSetChangeConfirmationRevoke {
                    confirmation_id,
                    revoked_at,
                    revoked_by,
                } => candidate
                    .with_change_confirmation_revoked(*confirmation_id, *revoked_at, *revoked_by)
                    .map_err(MutationError::Candidate)?,
                // memory—v1 §4.11 N-10: one batch = one root CAS; all-or-nothing.
                ManagementMutationV2::ConfirmationBatch { rows } => candidate
                    .with_confirmations_batch(rows)
                    .map_err(MutationError::Candidate)?,
                ManagementMutationV2::UserCardCreate { row } => candidate
                    .with_user_card_create(row.clone())
                    .map_err(MutationError::Candidate)?,
                ManagementMutationV2::UserCardStatus {
                    user_card_id,
                    status,
                } => candidate
                    .with_user_card_status(*user_card_id, *status)
                    .map_err(MutationError::Candidate)?,
                // memory—v1 §4.11: 首版创建同事务携带变更确认（版本新鲜度不变式）。
                ManagementMutationV2::RuleSetCreate {
                    rule_set,
                    version,
                    change_confirmation,
                } => {
                    super::RootOwner::require_change_confirmation_for(
                        change_confirmation,
                        rule_set.rule_set_id,
                        &version.version_bytes,
                    )?;
                    candidate
                        .with_rule_set_create(rule_set.clone(), version.clone())
                        .and_then(|c| {
                            c.with_change_confirmation_insert(change_confirmation.clone())
                        })
                        .map_err(MutationError::Candidate)?
                }
                ManagementMutationV2::RuleSetRetire { .. } => {
                    unreachable!("retirement handled above")
                }
                // memory—v1 §4.11: 发布 + confirm-change 同事务（单阶段）。
                ManagementMutationV2::VersionPublish {
                    rule_set_id,
                    version_row,
                    new_current_version,
                    change_confirmation,
                } => {
                    if version_row.rule_set_id != *rule_set_id
                        || version_row.version_bytes != *new_current_version
                    {
                        return Err(MutationError::Candidate(CandidateError::Rows(
                            crate::memory_v1_db_rows::ValidationError::MissingVersionReference {
                                table: crate::memory_v1_db_rows::Table::RuleSetVersion,
                                rule_set_id: *rule_set_id,
                                version_bytes: version_row.version_bytes.clone(),
                            },
                        )));
                    }
                    super::RootOwner::require_change_confirmation_for(
                        change_confirmation,
                        *rule_set_id,
                        new_current_version,
                    )?;
                    candidate
                        .append_version(version_row.clone())
                        .and_then(|c| c.with_current_version(*rule_set_id, new_current_version))
                        .and_then(|mut c| {
                            c.compact_source(*rule_set_id)?;
                            c.with_change_confirmation_insert(change_confirmation.clone())
                        })
                        .map_err(MutationError::Candidate)?
                }
                ManagementMutationV2::ContextLoad { .. } => {
                    return Err(MutationError::ContextLoadNotGovernable)
                }
            };
            // Index coverage is verified independently of the content digest before CAS.
            next.check_publication_indexes(matches!(
                mutation,
                ManagementMutationV2::VersionPublish { .. }
            ))
            .map_err(MutationError::Candidate)?;
            PublicationCandidate::Checked(next)
        };
        Ok(next)
    }
}
