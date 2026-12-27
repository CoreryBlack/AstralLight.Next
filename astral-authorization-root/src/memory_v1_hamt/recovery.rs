//! Cold re-index of a locally retained checkpoint while service is closed.
//! Keep compacted version identities and generation lower bounds. No rows
//! from a second source, and no old derived binding proof, are imported.
use super::{add_member, index, Arc, CandidateError, ChangeConfirmationIndex, HamtCandidate};

impl HamtCandidate {
    pub(crate) fn reindex(&self) -> Result<Self, CandidateError> {
        if !self.has_valid_current_pointers() || self.table_counts().total() != Some(self.row_count)
        {
            return Err(CandidateError::InconsistentBinding);
        }
        let mut next = self.clone();
        next.checked_bindings = None;
        next.identity_by_user = Default::default();
        next.cards_by_user = Default::default();
        next.cards_by_tenant = Default::default();
        next.children_by_tenant = Default::default();
        next.bindings_by_card = Default::default();
        next.unremoved_bindings_by_card = Default::default();
        next.bindings_by_rule_set = Default::default();
        next.unremoved_bindings_by_rule_set = Default::default();
        next.confirmations_by_binding = Default::default();
        next.changes_by_rule_set = Default::default();
        next.binding_confirmation_states = Default::default();
        next.selections = Default::default();
        for r in self.identities.values() {
            if next
                .identity_by_user
                .insert(r.user_id, r.identity_card_id)
                .is_some()
                || !self.users.contains_key(&r.user_id)
            {
                return Err(CandidateError::InconsistentBinding);
            }
        }
        if next.identity_by_user.len() != self.users.len() {
            return Err(CandidateError::InconsistentBinding);
        }
        for r in self.tenants.values() {
            if let Some(parent) = r.parent_tenant_id {
                index(&mut next.children_by_tenant, parent, r.tenant_id);
            }
        }
        for r in self.cards.values() {
            index(&mut next.cards_by_user, r.user_id, r.user_card_id);
            index(&mut next.cards_by_tenant, r.tenant_id, r.user_card_id);
        }
        for r in self.rule_sets.values() {
            next.prepare_selection(r.rule_set_id, &r.current_version_bytes)?;
        }
        for r in self.bindings.values() {
            add_member(&mut next.bindings_by_card, r.user_card_id, r.binding_id);
            add_member(&mut next.bindings_by_rule_set, r.rule_set_id, r.binding_id);
            if r.removed_at.is_none() {
                add_member(
                    &mut next.unremoved_bindings_by_card,
                    r.user_card_id,
                    r.binding_id,
                );
                add_member(
                    &mut next.unremoved_bindings_by_rule_set,
                    r.rule_set_id,
                    r.binding_id,
                );
            }
        }
        for r in self.confirmations.values() {
            add_member(
                &mut next.confirmations_by_binding,
                r.binding_id,
                r.confirmation_id,
            );
        }
        for r in self.change_confirmations.values() {
            add_member(
                &mut next.changes_by_rule_set,
                r.rule_set_id,
                r.confirmation_id,
            );
        }
        next.change_confirmation_index =
            ChangeConfirmationIndex::from_rows(self.change_confirmations.values().map(Arc::as_ref))
                .map_err(|_| CandidateError::InconsistentBinding)?;
        for id in self.bindings.keys() {
            next.refresh_binding_confirmation_state(*id)?;
        }
        next.check_publication_indexes(false)?;
        next.validate_for_serving()?;
        Ok(next)
    }
}

impl HamtCandidate {
    /// Transfer current bodies and compact version identities only.
    pub fn transfer_rows(&self) -> (super::CandidateRows, Vec<(super::BinaryId, Vec<u8>)>) {
        let rows = super::CandidateRows {
            users: self.users.values().map(|r| (**r).clone()).collect(),
            identity_cards: self.identities.values().map(|r| (**r).clone()).collect(),
            tenants: self.tenants.values().map(|r| (**r).clone()).collect(),
            user_cards: self.cards.values().map(|r| (**r).clone()).collect(),
            rule_sets: self.rule_sets.values().map(|r| (**r).clone()).collect(),
            rule_set_versions: self
                .versions
                .values()
                .flat_map(|vs| vs.values())
                .map(|r| (**r).clone())
                .collect(),
            bindings: self.bindings.values().map(|r| (**r).clone()).collect(),
            binding_confirmations: self.confirmations.values().map(|r| (**r).clone()).collect(),
            rule_set_change_confirmations: self
                .change_confirmations
                .values()
                .map(|r| (**r).clone())
                .collect(),
        };
        (
            rows,
            self.archived_ids
                .iter()
                .flat_map(|(k, ids)| ids.iter().map(move |id| (*k, id.clone())))
                .collect(),
        )
    }
    pub(crate) fn restore_refs(
        &mut self,
        archived: Vec<(super::BinaryId, Vec<u8>)>,
        confirmations: Vec<crate::memory_v1_db_rows::BindingConfirmationRow>,
        changes: Vec<crate::memory_v1_db_rows::RuleSetChangeConfirmationRow>,
    ) -> Result<(), CandidateError> {
        let bad = CandidateError::InconsistentBinding;
        let count = archived.len() + confirmations.len() + changes.len();
        self.row_count = self
            .row_count
            .checked_add(count)
            .filter(|n| *n <= self.budget.max_table_rows)
            .ok_or(bad.clone())?;
        for (id, version) in archived {
            if !self.rule_sets.contains_key(&id)
                || version.is_empty()
                || self.knows_version_id(id, &version)
            {
                return Err(bad);
            }
            self.archived_ids.entry(id).or_default().insert(version);
        }
        for row in confirmations {
            if !self.knows_version_id(row.rule_set_id, &row.version_bytes)
                || self
                    .bindings
                    .get(&row.binding_id)
                    .is_none_or(|b| b.rule_set_id != row.rule_set_id)
                || self
                    .confirmations
                    .insert(row.confirmation_id, Arc::new(row))
                    .is_some()
            {
                return Err(bad);
            }
        }
        for row in changes {
            if !self.knows_version_id(row.rule_set_id, &row.version_bytes)
                || self
                    .change_confirmations
                    .insert(row.confirmation_id, Arc::new(row))
                    .is_some()
            {
                return Err(bad);
            }
        }
        Ok(())
    }
}
