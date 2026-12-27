//! The data WAL owns its queue references. A single ordered publisher per
//! volume can only advance the head. A stale confirmation cannot skip a hole.
use super::{body, ingress, read, write, ContentStore, Result, META};
use crate::{book::Address, Error, Id};
use redb::{ReadableTable, ReadableTableMetadata, TableDefinition, WriteTransaction};
use serde::{Deserialize, Serialize};

const PENDING: TableDefinition<u64, &[u8]> = TableDefinition::new("archive_pending");
const PINS: TableDefinition<&[u8], u64> = TableDefinition::new("archive_pins");
const KEY: &str = "archive_position";
#[derive(Debug, Default, Serialize, Deserialize)]
struct Position {
    appended: u64,
    confirmed: u64,
}
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) struct Ticket {
    pub(crate) sequence: u64,
    pub(crate) address: Address,
}

impl Position {
    fn get(tx: &WriteTransaction) -> Result<Self> {
        let meta = tx.open_table(META).map_err(read)?;
        let raw = meta.get(KEY).map_err(read)?;
        let p: Self = raw
            .map(|v| serde_json::from_slice(v.value()).map_err(read))
            .transpose()?
            .unwrap_or_default();
        if p.confirmed > p.appended {
            return Err(read("invalid archive watermark"));
        }
        Ok(p)
    }
    fn save(&self, tx: &WriteTransaction) -> Result<()> {
        tx.open_table(META)
            .map_err(write)?
            .insert(KEY, serde_json::to_vec(self).map_err(write)?.as_slice())
            .map_err(write)?;
        Ok(())
    }
}
pub(super) fn enqueue(tx: &WriteTransaction, key: Address) -> Result<()> {
    let mut pos = Position::get(tx)?;
    pos.appended = pos
        .appended
        .checked_add(1)
        .ok_or_else(|| write("archive sequence exhausted"))?;
    if tx
        .open_table(PENDING)
        .map_err(write)?
        .insert(
            pos.appended,
            serde_json::to_vec(&key).map_err(write)?.as_slice(),
        )
        .map_err(write)?
        .is_some()
        || tx
            .open_table(PINS)
            .map_err(write)?
            .insert(key.op.as_bytes().as_slice(), pos.appended)
            .map_err(write)?
            .is_some()
    {
        return Err(write("duplicate archive ticket"));
    }
    pos.save(tx)
}
pub(super) fn pending(tx: &WriteTransaction, id: Id) -> Result<bool> {
    Ok(tx
        .open_table(PINS)
        .map_err(read)?
        .get(id.as_bytes().as_slice())
        .map_err(read)?
        .is_some())
}
pub(super) fn verify(tx: &WriteTransaction) -> Result<()> {
    let pos = Position::get(tx)?;
    let q = tx.open_table(PENDING).map_err(read)?;
    let pins = tx.open_table(PINS).map_err(read)?;
    let bodies = tx.open_table(body::KEYS).map_err(read)?;
    if q.len().map_err(read)? != pos.appended - pos.confirmed
        || pins.len().map_err(read)? != q.len().map_err(read)?
    {
        return Err(read("incomplete archive tail"));
    }
    for (n, item) in q.iter().map_err(read)?.enumerate() {
        let (seq, v) = item.map_err(read)?;
        let address: Address = serde_json::from_slice(v.value()).map_err(read)?;
        let op = address.op.as_bytes().as_slice();
        if seq.value() != pos.confirmed + 1 + n as u64
            || pins
                .get(op)
                .map_err(read)?
                .is_none_or(|p| p.value() != seq.value())
            || bodies
                .get(op)
                .map_err(read)?
                .is_none_or(|raw| raw.value() != v.value())
        {
            return Err(read("unbound archive ticket"));
        }
    }
    Ok(())
}
impl ContentStore {
    pub(crate) async fn next_archive(&self) -> std::result::Result<Option<Ticket>, Error> {
        self.run(move |db| {
            let tx = db.begin_read().map_err(read)?;
            let q = tx.open_table(PENDING).map_err(read)?;
            let Some((seq, bytes)) = q.first().map_err(read)? else {
                return Ok(None);
            };
            Ok(Some(Ticket {
                sequence: seq.value(),
                address: serde_json::from_slice(bytes.value()).map_err(read)?,
            }))
        })
        .await
        .map_err(|_| Error::Storage)
    }
    /// Called only after all parts and their manifest are confirmed by the
    /// exact queue. The immutable ticket binds the attempt across reconnects.
    pub(crate) async fn confirm_archive(&self, ticket: Ticket) -> std::result::Result<(), Error> {
        self.run(move |db| {
            let tx = db.begin_write().map_err(write)?;
            let mut pos = Position::get(&tx)?;
            let key = ticket.address;
            {
                let mut queue = tx.open_table(PENDING).map_err(write)?;
                let mut pins = tx.open_table(PINS).map_err(write)?;
                let expected = serde_json::to_vec(&key).map_err(write)?;
                if pos.confirmed.checked_add(1) != Some(ticket.sequence)
                    || queue
                        .remove(ticket.sequence)
                        .map_err(write)?
                        .is_none_or(|e| e.value() != expected)
                    || pins
                        .remove(key.op.as_bytes().as_slice())
                        .map_err(write)?
                        .is_none_or(|e| e.value() != ticket.sequence)
                {
                    return Ok(Err(Error::Conflict));
                }
            }
            pos.confirmed = ticket.sequence;
            pos.save(&tx)?;
            if !ingress::retire(&tx, key.op, key.proposal, false)? {
                return Ok(Err(Error::Conflict));
            }
            tx.commit().map_err(write)?;
            Ok(Ok(()))
        })
        .await
        .map_err(|_| Error::Storage)?
    }
    pub(crate) async fn intent_header(
        &self,
        key: Address,
    ) -> std::result::Result<Option<Vec<u8>>, Error> {
        self.run(move |db| {
            let tx = db.begin_read().map_err(read)?;
            let contents = tx.open_table(ingress::CONTENTS).map_err(read)?;
            let Some(row) = contents.get(key.op.as_bytes().as_slice()).map_err(read)? else {
                return Ok(None);
            };
            let (addr, plan): (Address, crate::Proposal) =
                serde_json::from_slice(row.value()).map_err(read)?;
            if addr != key || !key.binds(&plan) {
                return Err(read("invalid intent header"));
            }
            Ok(Some(row.value().to_vec()))
        })
        .await
        .map_err(|_| Error::Storage)
    }
}
