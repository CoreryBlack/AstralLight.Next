//! Shared in-transaction candidate row accounting.
use super::{CandidateContentRow, ContentMirrorLimits, MAX_ROW_BYTES};

pub(super) struct CaptureBudget {
    pub(super) rows: usize,
    pub(super) bytes: usize,
    limits: ContentMirrorLimits,
}
impl CaptureBudget {
    pub(super) fn new(limits: ContentMirrorLimits) -> Self {
        Self {
            rows: 0,
            bytes: 0,
            limits,
        }
    }
    pub(super) fn sql_limit(&self) -> u64 {
        (self.limits.max_rows - self.rows + 1) as u64
    }
    pub(super) fn add(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<CandidateContentRow, ()> {
        if value.len() > MAX_ROW_BYTES {
            return Err(());
        }
        let rows = self.rows.checked_add(1).ok_or(())?;
        let bytes = self
            .bytes
            .checked_add(key.len())
            .and_then(|n| n.checked_add(value.len()))
            .ok_or(())?;
        if rows > self.limits.max_rows || bytes > self.limits.max_bytes {
            return Err(());
        }
        self.rows = rows;
        self.bytes = bytes;
        Ok(CandidateContentRow { key, value })
    }
}

// Keep cold and incremental row encoders identical, but give MySQL an
// equality predicate without a nullable OR or a correlated subquery.
macro_rules! target_query {
    ($target:expr, $select:literal, $all:literal, $one:literal $(, $param:expr)*) => {
        match $target {
            Some(id) => sqlx::query(concat!($select,$one," LIMIT ?"))$(.bind($param))*.bind(id),
            None => sqlx::query(concat!($select,$all," LIMIT ?"))$(.bind($param))*,
        }
    };
}
pub(super) use target_query;
