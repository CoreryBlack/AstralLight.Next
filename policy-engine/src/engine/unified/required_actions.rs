//! Ordered collection for a locked batch or compound request. Only a complete
//! group of drafts can proceed to the owner's final evidence check.
pub(crate) struct RequiredActions<T, D, P> {
    expected: usize,
    drafts: Vec<T>,
    denial: Option<D>,
    pending: Option<P>,
}

pub(crate) enum GroupFailure<D, P> {
    Denied(D),
    Pending(P),
    Incomplete,
}

impl<T, D, P> RequiredActions<T, D, P> {
    pub(crate) fn new(expected: usize) -> Self {
        Self {
            expected,
            drafts: Vec::new(),
            denial: None,
            pending: None,
        }
    }

    pub(crate) fn candidate(&mut self, value: T) {
        self.drafts.push(value);
    }

    pub(crate) fn deny(&mut self, reason: D) {
        self.denial.get_or_insert(reason);
    }

    pub(crate) fn pending(&mut self, reason: P) {
        self.pending.get_or_insert(reason);
    }

    pub(crate) fn finish(self) -> Result<Vec<T>, GroupFailure<D, P>> {
        if let Some(denial) = self.denial {
            return Err(GroupFailure::Denied(denial));
        }
        if let Some(reason) = self.pending {
            return Err(GroupFailure::Pending(reason));
        }
        if self.expected == 0 || self.drafts.len() != self.expected {
            return Err(GroupFailure::Incomplete);
        }
        Ok(self.drafts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_exact_coverage_and_retains_first_denial_over_pending() {
        for (count, actual) in [(0, 0), (2, 1), (1, 2)] {
            let mut actions = RequiredActions::<_, (), ()>::new(count);
            for value in 0..actual {
                actions.candidate(value);
            }
            assert!(matches!(actions.finish(), Err(GroupFailure::Incomplete)));
        }
        let mut actions = RequiredActions::<(), _, _>::new(3);
        actions.pending(1);
        actions.deny(2);
        actions.deny(3);
        assert!(matches!(actions.finish(), Err(GroupFailure::Denied(2))));
    }
}
