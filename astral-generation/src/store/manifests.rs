//! Reuse the Raft WAL for signed OPEN manifests. Compaction transfers
//! unconfirmed headers atomically, without pinning the voting log or
//! introducing an extra fsync in the admission path.
use super::{
    read, write, Config, Entry, EntryPayload, Error, LogStore, ReadableTable, Result,
    TableDefinition, LOG, META,
};
use crate::{signed::Record, Command};
pub(super) const PINS: TableDefinition<u64, &[u8]> = TableDefinition::new("archive_manifests");

pub(super) fn confirmed(t: &redb::Table<'_, &'static str, &'static [u8]>) -> Result<u64> {
    Ok(t.get("archived_prefix")
        .map_err(read)?
        .map(|v| serde_json::from_slice(v.value()).map_err(read))
        .transpose()?
        .unwrap_or(0))
}
pub(super) fn open(index: u64, raw: &[u8]) -> Result<Option<Record>> {
    let entry: Entry<Config> = serde_json::from_slice(raw).map_err(read)?;
    if entry.log_id.index != index {
        return Err(read("different manifest position"));
    }
    Ok(match entry.payload {
        EntryPayload::Normal(r) if matches!(r.command, Command::Open { .. }) => Some(r),
        _ => None,
    })
}
impl LogStore {
    pub(crate) async fn manifest(&self, index: u64) -> std::result::Result<Option<Record>, Error> {
        self.run(move |db| {
            let tx = db.begin_read().map_err(read)?;
            let logs = tx.open_table(LOG).map_err(read)?;
            let pins = tx.open_table(PINS).map_err(read)?;
            let row = logs
                .get(index)
                .map_err(read)?
                .or(pins.get(index).map_err(read)?);
            // A member bootstrapped from a snapshot may never have owned
            // this record. A truncated WAL is not authority for an OPEN.
            row.map(|v| open(index, v.value()))
                .transpose()
                .map(Option::flatten)
        })
        .await
        .map_err(|_| Error::Storage)
    }
    pub(super) async fn retire_manifests(&self, at: u64) -> std::result::Result<(), Error> {
        self.run(move |db| {
            let tx = db.begin_write().map_err(write)?;
            {
                let mut meta = tx.open_table(META).map_err(write)?;
                if at < confirmed(&meta)? {
                    return Err(write("archive prefix rollback"));
                }
                meta.insert(
                    "archived_prefix",
                    serde_json::to_vec(&at).map_err(write)?.as_slice(),
                )
                .map_err(write)?;
                tx.open_table(PINS)
                    .map_err(write)?
                    .retain_in(..=at, |_, _| false)
                    .map_err(write)?;
            }
            tx.commit().map_err(write)
        })
        .await
        .map_err(|_| Error::Storage)
    }
}
