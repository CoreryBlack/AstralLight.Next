//! Local intent journal. A committed boot in the book covers the gap
//! between the in-memory Cut and this first flush. An unclean boot cannot
//! leave the holder set by presenting an empty or rolled-back file.
use super::{read, write, ContentStore, StoredBody, META};
use crate::{Book, Error, Fingerprint, Id, Proposal};
use redb::{ReadableTable, ReadableTableMetadata, TableDefinition};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub(super) const ENTRIES: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("generation_ingress_v2");
pub(super) const CONTENTS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("generation_ingress_content_v2");
const MARK: &str = "admission";
const MAX: u64 = 152 * 1024 * 1024;
const RESERVE: u64 = 32 * 1024 * 1024;

#[derive(Debug, Default, Serialize, Deserialize)]
struct Usage {
    sequence: u64,
    open: u64,
    bytes: u64,
}
#[derive(Debug, Serialize, Deserialize)]
struct Pending {
    sequence: u64,
    proposal: Fingerprint,
    body: Fingerprint,
    bytes: u64,
    replicated: bool,
}

impl ContentStore {
    pub(crate) async fn persist_intent(
        &self,
        mut plan: Proposal,
    ) -> Result<(Proposal, StoredBody), Error> {
        let result = self
            .run(move |db| {
                if !(1..=crate::book::MAX_CONTENT).contains(&plan.material.len()) {
                    return Ok(Err(Error::Capacity));
                }
                let seal = plan.seal();
                let material = std::mem::take(&mut plan.material);
                let body = serde_json::to_vec(&(seal, &plan)).map_err(write)?;
                let size = (body.len() + material.len()) as u64;
                let key = plan.id.as_bytes().as_slice();
                let tx = db.begin_write().map_err(write)?;
                {
                    let mut entries = tx.open_table(ENTRIES).map_err(write)?;
                    let mut contents = tx.open_table(CONTENTS).map_err(write)?;
                    let mut meta = tx.open_table(META).map_err(write)?;
                    let mut usage: Usage = meta
                        .get(MARK)
                        .map_err(read)?
                        .map(|v| serde_json::from_slice(v.value()).map_err(read))
                        .transpose()?
                        .unwrap_or_default();
                    if entries.get(key).map_err(read)?.is_some()
                        || contents.get(key).map_err(read)?.is_some()
                    {
                        return Ok(Err(Error::Conflict));
                    }
                    let (capacity, slots) = if plan.restriction {
                        (MAX, 1024)
                    } else {
                        (MAX - RESERVE, 896)
                    };
                    if usage.bytes.saturating_add(size) > capacity
                        || usage.open >= slots
                        || usage.sequence == u64::MAX
                    {
                        return Ok(Err(Error::Capacity));
                    }
                    usage.sequence += 1;
                    usage.open += 1;
                    usage.bytes += size;
                    let entry = Pending {
                        sequence: usage.sequence,
                        proposal: seal.proposal,
                        body: Sha256::digest(&body).into(),
                        bytes: size,
                        replicated: false,
                    };
                    entries
                        .insert(key, serde_json::to_vec(&entry).map_err(write)?.as_slice())
                        .map_err(write)?;
                    contents.insert(key, body.as_slice()).map_err(write)?;
                    meta.insert(MARK, serde_json::to_vec(&usage).map_err(write)?.as_slice())
                        .map_err(write)?;
                }
                if let Err(e) = super::body::put(&tx, seal, &material)? {
                    return Ok(Err(e));
                }
                let flush = crate::Phase::start("wal_sync", plan.id);
                tx.commit().map_err(write)?;
                flush.finish();
                Ok(Ok((
                    plan,
                    StoredBody::committed(seal, std::sync::Arc::new(material)),
                )))
            })
            .await
            .map_err(|_| Error::Storage)?;
        if result.is_ok() {
            self.1.notify_one();
        }
        result
    }
    /// RPC state is deliberately independent of queue ownership.
    pub(crate) async fn replicated(&self, op: Id, proposal: Fingerprint) -> Result<(), Error> {
        self.run(move |db| {
            let tx = db.begin_write().map_err(write)?;
            if !retire(&tx, op, proposal, true)? {
                return Ok(Err(Error::Conflict));
            }
            tx.commit().map_err(write)?;
            Ok(Ok(()))
        })
        .await
        .map_err(|_| Error::Storage)?
    }
    /// Cold admission and clean depart only. Retain every local-only or
    /// ambiguous intent. No request is replayed by recovery.
    pub(crate) async fn verify_ingress(&self, book: std::sync::Arc<Book>) -> Result<(), Error> {
        let verified = book.clone();
        let pending = self
            .run(move |db| {
                let tx = db.begin_write().map_err(write)?;
                let entries = tx.open_table(ENTRIES).map_err(read)?;
                let contents = tx.open_table(CONTENTS).map_err(read)?;
                let meta = tx.open_table(META).map_err(read)?;
                let usage: Usage = meta
                    .get(MARK)
                    .map_err(read)?
                    .map(|v| serde_json::from_slice(v.value()).map_err(read))
                    .transpose()?
                    .unwrap_or_default();
                if entries.len().map_err(read)? != usage.open
                    || contents.len().map_err(read)? != usage.open
                    || usage.open > 1024
                    || usage.bytes > MAX
                {
                    return Err(read("journal count mismatch"));
                }
                let mut bytes = 0u64;
                let mut ids = Vec::new();
                for entry in entries.iter().map_err(read)? {
                    let (key, row) = entry.map_err(read)?;
                    let e: Pending = serde_json::from_slice(row.value()).map_err(read)?;
                    let payload = contents
                        .get(key.value())
                        .map_err(read)?
                        .ok_or_else(|| read("missing ingress body"))?;
                    let (address, plan): (crate::book::Address, Proposal) =
                        serde_json::from_slice(payload.value()).map_err(read)?;
                    if e.sequence == 0
                        || e.sequence > usage.sequence
                        || payload.value().len() as u64 + u64::from(address.size) != e.bytes
                        || Fingerprint::from(Sha256::digest(payload.value())) != e.body
                    {
                        return Err(read("bad journal entry"));
                    }
                    bytes = bytes
                        .checked_add(e.bytes)
                        .ok_or_else(|| read("journal size"))?;
                    if key.value() != plan.id.as_bytes()
                        || !address.binds(&plan)
                        || address.proposal != e.proposal
                    {
                        return Err(read("journal identity mismatch"));
                    }
                    let terminal = book.receipt(plan.id).is_some_and(|r| {
                        r.proposal == e.proposal
                            && r.origin == address.origin
                            && r.divergence.is_none()
                            && r.status.terminal()
                    });
                    if !terminal {
                        return Ok(Err(Error::Isolated));
                    }
                    ids.push((plan.id, e.proposal));
                }
                if bytes != usage.bytes {
                    return Err(read("partial ingress log"));
                }
                Ok(Ok(ids))
            })
            .await
            .map_err(|_| Error::Storage)??;
        if !pending.is_empty() {
            // The startup sweep may have observed the terminal record
            // before the local journal released its reference. There will
            // be no second terminal watch event for these operations.
            let mut released = Vec::with_capacity(pending.len());
            for (op, proposal) in pending {
                self.replicated(op, proposal).await?;
                released.push(op);
            }
            self.release_bodies(verified, Some(released)).await?;
        }
        Ok(())
    }
}

pub(super) fn retire(
    tx: &redb::WriteTransaction,
    op: Id,
    proposal: Fingerprint,
    replicated: bool,
) -> super::Result<bool> {
    let key = op.as_bytes().as_slice();
    let mut entries = tx.open_table(ENTRIES).map_err(write)?;
    let Some(raw) = entries.get(key).map_err(read)? else {
        return Ok(!replicated);
    };
    let mut entry: Pending = serde_json::from_slice(raw.value()).map_err(read)?;
    drop(raw);
    if entry.proposal != proposal {
        return Ok(false);
    }
    entry.replicated |= replicated;
    if !entry.replicated || super::outbox::pending(tx, op)? {
        entries
            .insert(key, serde_json::to_vec(&entry).map_err(write)?.as_slice())
            .map_err(write)?;
        return Ok(true);
    }
    let mut meta = tx.open_table(META).map_err(write)?;
    let mut usage: Usage = serde_json::from_slice(
        meta.get(MARK)
            .map_err(read)?
            .ok_or_else(|| read("no journal position"))?
            .value(),
    )
    .map_err(read)?;
    usage.open = usage
        .open
        .checked_sub(1)
        .ok_or_else(|| read("journal count"))?;
    usage.bytes = usage
        .bytes
        .checked_sub(entry.bytes)
        .ok_or_else(|| read("journal length"))?;
    if tx
        .open_table(CONTENTS)
        .map_err(write)?
        .remove(key)
        .map_err(write)?
        .is_none()
    {
        return Err(read("missing journal content"));
    }
    entries.remove(key).map_err(write)?;
    meta.insert(MARK, serde_json::to_vec(&usage).map_err(write)?.as_slice())
        .map_err(write)?;

    Ok(true)
}
