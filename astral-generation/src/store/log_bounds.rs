//! Durable log invariants. The high-water mark changes in the same redb
//! transaction as its entries. Startup verifies the bounded suffix, never
//! the whole historical source. Only a verified snapshot can cover a purge.
use super::{
    read, write, Config, Entry, EntryPayload, Log, LogStore, Meta, Result, Roster, LOG, META,
};
use redb::{ReadableTable, ReadableTableMetadata};
use serde::{Deserialize, Serialize};

pub(super) const MARK: &str = "log_tail";
const MAX_BYTES: u64 = 512 * 1024 * 1024;
pub(super) const SOFT_BYTES: u64 = MAX_BYTES - 96 * 1024 * 1024;
#[derive(Serialize, Deserialize, Default, Debug)]
pub(super) struct Tail {
    last: Option<Log>,
    pub(super) bytes: u64,
    rows: u64,
}

type Table<'a> = redb::Table<'a, &'static str, &'static [u8]>;
fn purged(meta: &Table<'_>) -> Result<Option<Log>> {
    meta.get("purged")
        .map_err(read)?
        .map(|v| serde_json::from_slice(v.value()).map_err(read))
        .transpose()
}
fn committed(meta: &Table<'_>) -> Result<Option<Log>> {
    Ok(meta
        .get("committed")
        .map_err(read)?
        .map(|v| serde_json::from_slice(v.value()).map_err(read))
        .transpose()?
        .flatten())
}
impl Tail {
    fn get(meta: &Table<'_>) -> Result<Self> {
        let mark = meta
            .get(MARK)
            .map_err(read)?
            .ok_or_else(|| read("missing WAL bounds"))?;
        serde_json::from_slice(mark.value()).map_err(read)
    }
    pub(super) fn save(&self, meta: &mut Table<'_>) -> Result<()> {
        let encoded = serde_json::to_vec(self).map_err(write)?;
        meta.insert(MARK, encoded.as_slice()).map_err(write)?;
        Ok(())
    }
    fn append(&mut self, log: Log, size: u64) -> Result<()> {
        if self.last.map_or(Some(0), |l| l.index.checked_add(1)) != Some(log.index)
            || self.last.is_some_and(|l| l.leader_id > log.leader_id)
        {
            return Err(write("WAL append is discontinuous"));
        }
        self.bytes = self
            .bytes
            .checked_add(size)
            .filter(|n| *n <= MAX_BYTES)
            .ok_or_else(|| write("WAL capacity"))?;
        self.rows = self
            .rows
            .checked_add(1)
            .ok_or_else(|| write("WAL positions exhausted"))?;
        self.last = Some(log);
        Ok(())
    }
    pub(super) fn verify(tx: &redb::WriteTransaction, roster: &Roster) -> Result<u64> {
        let t = tx.open_table(META).map_err(read)?;
        let logs = tx.open_table(LOG).map_err(read)?;
        let recorded = Self::get(&t)?;
        if recorded.rows != logs.len().map_err(read)? || recorded.bytes > MAX_BYTES {
            return Err(read("WAL tail mismatch"));
        }
        let snapshot = t
            .get("snapshot_meta")
            .map_err(read)?
            .map(|b| serde_json::from_slice::<Meta>(b.value()).map_err(read))
            .transpose()?;
        if snapshot.is_some() != t.get("snapshot").map_err(read)?.is_some() {
            return Err(read("orphaned generation snapshot"));
        }
        let installed = snapshot.as_ref().and_then(|s| s.last_log_id);
        let floor = purged(&t)?;
        if let Some(minimum) = floor {
            if !installed.is_some_and(|s| s.index > minimum.index || s == minimum) {
                return Err(read("truncated log has no covering generation snapshot"));
            }
        }
        let known = committed(&t)?;
        let mut seen = Self {
            last: floor,
            ..Default::default()
        };
        let mut found = known
            .is_none_or(|commit| installed.is_some_and(|s| s.index > commit.index || s == commit));
        for row in logs.iter().map_err(read)? {
            let (position, payload) = row.map_err(read)?;
            let entry: Entry<Config> = serde_json::from_slice(payload.value()).map_err(read)?;
            if entry.log_id.index != position.value() {
                return Err(read("WAL position mismatch"));
            }
            if installed.is_some_and(|s| s.index == entry.log_id.index && s != entry.log_id) {
                return Err(read("snapshot and WAL conflict"));
            }
            match &entry.payload {
                EntryPayload::Normal(record) => record.verify(roster).map_err(read)?,
                EntryPayload::Membership(m) if m.voter_ids().ne(roster.members.keys().copied()) => {
                    return Err(read("different WAL voters"))
                }
                _ => {}
            }
            seen.append(entry.log_id, payload.value().len() as u64)?;
            found |= known == Some(entry.log_id);
        }
        if !found || seen.last != recorded.last || seen.bytes != recorded.bytes {
            return Err(read("WAL or committed prefix lost"));
        }
        Ok(recorded.bytes)
    }
}

impl LogStore {
    pub(super) async fn append_rows(&self, rows: Vec<Entry<Config>>) -> Result<()> {
        let bytes = self
            .run(move |db| {
                let tx = db.begin_write().map_err(write)?;
                let bytes = {
                    let mut t = tx.open_table(META).map_err(write)?;
                    let mut mark = Tail::get(&t)?;
                    let mut logs = tx.open_table(LOG).map_err(write)?;
                    for row in rows {
                        let data = serde_json::to_vec(&row).map_err(write)?;
                        if let Some(old) = logs.get(row.log_id.index).map_err(read)? {
                            if old.value() != data.as_slice() {
                                return Err(write(
                                    "conflicting append without an explicit truncate",
                                ));
                            }
                            continue;
                        }
                        mark.append(row.log_id, data.len() as u64)?;
                        logs.insert(row.log_id.index, data.as_slice())
                            .map_err(write)?;
                    }
                    mark.save(&mut t)?;
                    mark.bytes
                };
                tx.commit().map_err(write)?;
                Ok(bytes)
            })
            .await?;
        self.bytes
            .store(bytes, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    pub(super) async fn compact(&self, id: Log, purge: bool) -> Result<()> {
        let bytes = self
            .run(move |db| {
                let tx = db.begin_write().map_err(write)?;
                let bytes = {
                    let mut t = tx.open_table(META).map_err(write)?;
                    let mut logs = tx.open_table(LOG).map_err(write)?;
                    let mut mark = Tail::get(&t)?;
                    let floor = purged(&t)?;
                    if purge {
                        if floor
                            .is_some_and(|l| l.index > id.index || (l.index == id.index && l != id))
                        {
                            return Err(write("purge floor rollback"));
                        }
                        let meta: Meta = serde_json::from_slice(
                            t.get("snapshot_meta")
                                .map_err(read)?
                                .ok_or_else(|| write("no checkpoint for log purge"))?
                                .value(),
                        )
                        .map_err(read)?;
                        if !meta
                            .last_log_id
                            .is_some_and(|s| s.index > id.index || s == id)
                        {
                            return Err(write("uncovered log purge"));
                        }
                        let through = super::manifests::confirmed(&t)?;
                        if id.index > through {
                            let mut pins = tx.open_table(super::manifests::PINS).map_err(write)?;
                            for row in logs.range(through + 1..=id.index).map_err(read)? {
                                let (idx, v) = row.map_err(read)?;
                                if super::manifests::open(idx.value(), v.value())?.is_some() {
                                    pins.insert(idx.value(), v.value()).map_err(write)?;
                                }
                            }
                        }
                        logs.retain_in(..=id.index, |_, raw| {
                            mark.bytes = mark.bytes.saturating_sub(raw.len() as u64);
                            mark.rows = mark.rows.saturating_sub(1);
                            false
                        })
                        .map_err(write)?;
                        t.insert("purged", serde_json::to_vec(&id).map_err(write)?.as_slice())
                            .map_err(write)?;
                    } else {
                        if floor
                            .into_iter()
                            .chain(committed(&t)?)
                            .any(|l| l.index >= id.index)
                        {
                            return Err(write("refuse to truncate committed generation"));
                        }
                        logs.retain_in(id.index.., |_, raw| {
                            mark.bytes = mark.bytes.saturating_sub(raw.len() as u64);
                            mark.rows = mark.rows.saturating_sub(1);
                            false
                        })
                        .map_err(write)?;
                    }
                    if mark.rows != logs.len().map_err(read)? {
                        return Err(write("inconsistent log removal"));
                    }
                    mark.last = logs
                        .last()
                        .map_err(read)?
                        .map(|(_, v)| {
                            serde_json::from_slice::<Entry<Config>>(v.value())
                                .map(|e| e.log_id)
                                .map_err(read)
                        })
                        .transpose()?
                        .or(purged(&t)?);
                    mark.save(&mut t)?;
                    mark.bytes
                };
                tx.commit().map_err(write)?;
                Ok(bytes)
            })
            .await?;
        self.bytes
            .store(bytes, std::sync::atomic::Ordering::Release);
        Ok(())
    }
}
