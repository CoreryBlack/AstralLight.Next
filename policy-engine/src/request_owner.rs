//! The repository trait borrows &self across asynchronous captures. Transfer
//! the one owned transaction cursor to each capture, without a wait queue.
//! Cancellation or a failed capture leaves no cursor for a second observation.
use crate::UnifiedPolicyRepositoryError;
use crossbeam_utils::atomic::AtomicCell;

pub struct RequestOwner<T>(AtomicCell<Option<T>>);
impl<T> RequestOwner<T> {
    pub fn new(value: T) -> Self {
        const {
            assert!(AtomicCell::<Option<T>>::is_lock_free());
        }
        Self(AtomicCell::new(Some(value)))
    }
    pub fn take(&self) -> Result<T, UnifiedPolicyRepositoryError> {
        self.0.take().ok_or(UnifiedPolicyRepositoryError)
    }
    pub fn complete(&self, value: T) {
        self.0.store(Some(value));
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_success_returns_the_unique_cursor() {
        let owner = RequestOwner::new(Box::new(7));
        let cursor = owner.take().unwrap();
        assert!(owner.take().is_err());
        owner.complete(cursor);
        let cursor = owner.take().unwrap();
        assert_eq!(*cursor, 7);
        drop(cursor);
        assert!(owner.take().is_err());
    }
}
