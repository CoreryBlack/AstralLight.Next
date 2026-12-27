//! Content custody is independent of the Raft log. Redb commits the exact
//! bytes and the quota ledger together. A signed receipt is issued only on
//! return from the transaction. A missing key, unlike a mismatch, can be
//! repaired using another certified custodian.
use super::{read, write, ContentStore, Result, META};
use crate::{book::Address, Book, Error, Id};
use redb::{ReadableTable, ReadableTableMetadata, TableDefinition, WriteTransaction};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub(super) const KEYS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("generation_body_addresses_v2");
const DATA: TableDefinition<&[u8], &[u8]> = TableDefinition::new("generation_bodies_v2");
const SLOT: &str = "body_usage";
const CAP: u64 = 128 * 1024 * 1024;
const SLOTS: u64 = 2048;

#[derive(Default, Serialize, Deserialize, PartialEq)]
struct Usage {
    count: u64,
    bytes: u64,
}
impl Usage {
    fn read(tx: &WriteTransaction) -> Result<Self> {
        let meta = tx.open_table(META).map_err(read)?;
        let value = meta.get(SLOT).map_err(read)?;
        value
            .map(|v| serde_json::from_slice(v.value()).map_err(read))
            .transpose()
            .map(Option::unwrap_or_default)
    }
    fn save(&self, tx: &WriteTransaction) -> Result<()> {
        let bytes = serde_json::to_vec(self).map_err(write)?;
        tx.open_table(META)
            .map_err(write)?
            .insert(SLOT, bytes.as_slice())
            .map_err(write)?;
        Ok(())
    }
    fn add(&mut self, address: Address) -> bool {
        self.count = self.count.saturating_add(1);
        self.bytes = self.bytes.saturating_add(u64::from(address.size));
        self.count <= SLOTS && self.bytes <= CAP
    }
}

/// The caller owns content hashing at ingress. Received data must pass
/// Address::matches before this helper can be called.
pub(super) fn put(
    tx: &WriteTransaction,
    key: Address,
    data: &[u8],
) -> Result<std::result::Result<(), Error>> {
    let index = key.op.as_bytes().as_slice();
    let mut addresses = tx.open_table(KEYS).map_err(write)?;
    let mut values = tx.open_table(DATA).map_err(write)?;
    let encoded = serde_json::to_vec(&key).map_err(write)?;
    match (
        addresses.get(index).map_err(read)?,
        values.get(index).map_err(read)?,
    ) {
        (Some(existing), Some(value)) => {
            return Ok(
                if existing.value() == encoded.as_slice() && value.value() == data {
                    Ok(())
                } else {
                    Err(Error::Conflict)
                },
            )
        }
        (None, None) => {}
        _ => return Err(read("partial data replica")),
    }
    let mut usage = Usage::read(tx)?;
    if !usage.add(key)
        || (!key.restriction && (usage.count > SLOTS - 256 || usage.bytes > CAP - 32 * 1024 * 1024))
    {
        return Ok(Err(Error::Capacity));
    }
    addresses.insert(index, encoded.as_slice()).map_err(write)?;
    values.insert(index, data).map_err(write)?;
    super::outbox::enqueue(tx, key)?;
    usage.save(tx)?;
    Ok(Ok(()))
}

/// Detect a damaged or partially restored custody volume before admission.
/// This scan is cold-start only. No online read enumerates the directory.
pub(super) fn verify(tx: &WriteTransaction) -> Result<()> {
    let keys = tx.open_table(KEYS).map_err(read)?;
    let values = tx.open_table(DATA).map_err(read)?;
    let mut usage = Usage::default();
    if keys.len().map_err(read)? != values.len().map_err(read)? {
        return Err(read("missing body index"));
    }
    for pair in keys.iter().map_err(read)? {
        let (index, entry) = pair.map_err(read)?;
        let key: Address = serde_json::from_slice(entry.value()).map_err(read)?;
        let body = values
            .get(index.value())
            .map_err(read)?
            .ok_or_else(|| read("missing body in custody"))?;
        if !key.valid()
            || key.op.as_bytes() != index.value()
            || !usage.add(key)
            || !key.matches(body.value())
        {
            return Err(read("damaged body replica"));
        }
    }
    if usage != Usage::read(tx)? {
        return Err(read("body quota mismatch"));
    }
    Ok(())
}

/// The signed promise lasts until an exact terminal disposition. Acquire
/// the read snapshot before observing the live prefix, so concurrent GC
/// either leaves our read intact or has a verifiable terminal successor.
/// An incoming snapshot has no local successor to justify missing data.
pub(super) fn verify_retention(
    db: &redb::Database,
    snapshot: &Book,
    node: u64,
    current: Option<&tokio::sync::watch::Receiver<Arc<Book>>>,
) -> Result<()> {
    let tx = db.begin_read().map_err(read)?;
    let live = current.map(|v| v.borrow().clone());
    if live
        .as_ref()
        .is_some_and(|b| b.cluster != snapshot.cluster || b.position() < snapshot.position())
    {
        return Err(read("checkpoint lost its committed prefix"));
    }
    let addresses = tx.open_table(KEYS).map_err(read)?;
    let bodies = tx.open_table(DATA).map_err(read)?;
    for (plan, _) in snapshot.active() {
        let proof = snapshot
            .custody(plan.id)
            .ok_or_else(|| read("unproved body"))?;
        if !proof.copies.iter().any(|c| c.holder.node == node) {
            continue;
        }
        let key = proof.key;
        let index = key.op.as_bytes().as_slice();
        match (
            addresses.get(index).map_err(read)?,
            bodies.get(index).map_err(read)?,
        ) {
            (Some(k), Some(v))
                if serde_json::from_slice::<Address>(k.value()).map_err(read)? == key
                    && key.matches(v.value()) => {}
            (None, None)
                if live
                    .as_ref()
                    .and_then(|b| b.receipt(key.op))
                    .is_some_and(|r| {
                        r.origin == key.origin
                            && r.proposal == key.proposal
                            && r.divergence.is_none()
                            && r.status.terminal()
                    }) => {}
            _ => return Err(read("checkpoint missing the promised replica")),
        }
    }
    Ok(())
}

/// A storage acknowledgement can be reissued from a freshly verified
/// transaction without copying a large value into a second allocation.
pub(crate) struct StoredAddress(Address);
impl StoredAddress {
    pub(crate) fn key(self) -> Address {
        self.0
    }
}

/// Issued only after committing the exact address and payload together, or
/// after verifying a durable local read. Custody and local materialization
/// consume the same immutable bytes without hashing them a second time.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct StoredBody {
    address: Address,
    bytes: Arc<Vec<u8>>,
}
impl StoredBody {
    pub(super) fn committed(address: Address, bytes: Arc<Vec<u8>>) -> Self {
        Self { address, bytes }
    }
    pub(crate) fn address(&self) -> Address {
        self.address
    }
    pub(crate) fn verified(&self) -> StoredAddress {
        StoredAddress(self.address)
    }
    pub(crate) fn bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }
    pub(crate) fn into_bytes(self) -> Arc<Vec<u8>> {
        self.bytes
    }
    #[cfg(test)]
    pub(crate) fn fixture(address: Address, bytes: Vec<u8>) -> std::result::Result<Self, Error> {
        if !address.valid() || !address.matches(&bytes) {
            return Err(Error::Conflict);
        }
        Ok(Self::committed(address, Arc::new(bytes)))
    }
}

impl ContentStore {
    pub(crate) async fn hold_body(
        &self,
        key: Address,
        body: Arc<Vec<u8>>,
    ) -> std::result::Result<StoredBody, Error> {
        let result = self
            .run(move |db| {
                if !key.valid() || !key.matches(&body) {
                    return Ok(Err(Error::Conflict));
                }
                let tx = db.begin_write().map_err(write)?;
                if let Err(e) = put(&tx, key, &body)? {
                    return Ok(Err(e));
                }
                tx.commit().map_err(write)?;
                Ok(Ok(StoredBody::committed(key, body)))
            })
            .await
            .map_err(|_| Error::Storage)?;
        if result.is_ok() {
            self.1.notify_one();
        }
        result
    }

    pub(crate) async fn load_body(
        &self,
        key: Address,
    ) -> std::result::Result<Option<StoredBody>, Error> {
        self.read_verified(key, move |bytes| {
            StoredBody::committed(key, Arc::new(bytes.to_vec()))
        })
        .await
    }

    pub(crate) async fn verify_body(
        &self,
        key: Address,
    ) -> std::result::Result<Option<StoredAddress>, Error> {
        self.read_verified(key, move |_| StoredAddress(key)).await
    }

    async fn read_verified<T: Send + 'static>(
        &self,
        key: Address,
        build: impl FnOnce(&[u8]) -> T + Send + 'static,
    ) -> std::result::Result<Option<T>, Error> {
        self.run(move |db| {
            let tx = db.begin_read().map_err(read)?;
            let keys = tx.open_table(KEYS).map_err(read)?;
            let values = tx.open_table(DATA).map_err(read)?;
            let index = key.op.as_bytes().as_slice();
            let item = match (
                keys.get(index).map_err(read)?,
                values.get(index).map_err(read)?,
            ) {
                (Some(k), Some(v)) => {
                    if serde_json::from_slice::<Address>(k.value()).map_err(read)? != key
                        || !key.matches(v.value())
                    {
                        return Err(read("body identity mismatch"));
                    }
                    Some(build(v.value()))
                }
                (None, None) => None,
                _ => return Err(read("partial data replica")),
            };
            Ok(item)
        })
        .await
        .map_err(|_| Error::Storage)
    }

    /// Never collect based on time, a broker confirm or just a newer head.
    /// Even an unconfirmed dispatch is retained until an exact terminal
    /// outcome is known and its local intent journal reference is gone.
    pub(crate) async fn release_bodies(
        &self,
        current: Arc<Book>,
        ids: Option<Vec<Id>>,
    ) -> std::result::Result<(), Error> {
        self.run(move |db| {
            let tx = db.begin_write().map_err(write)?;
            {
                let mut keys = tx.open_table(KEYS).map_err(write)?;
                let mut values = tx.open_table(DATA).map_err(write)?;
                let intents = tx.open_table(super::ingress::ENTRIES).map_err(read)?;
                let mut usage = Usage::read(&tx)?;
                let ids = match ids {
                    Some(keys) => keys,
                    None => {
                        let mut all = Vec::new();
                        for entry in keys.iter().map_err(read)? {
                            let (_, v) = entry.map_err(read)?;
                            let address: Address =
                                serde_json::from_slice(v.value()).map_err(read)?;
                            all.push(address.op);
                        }
                        all
                    }
                };
                for op in ids {
                    let Some(r) = current.receipt(op) else {
                        continue;
                    };
                    if !r.status.terminal() || r.divergence.is_some() {
                        continue;
                    }
                    let index = op.as_bytes().as_slice();
                    if intents.get(index).map_err(read)?.is_some()
                        || super::outbox::pending(&tx, op)?
                    {
                        continue;
                    }
                    let Some(formal) = keys.remove(index).map_err(write)? else {
                        continue;
                    };
                    let body: Address = serde_json::from_slice(formal.value()).map_err(read)?;
                    if body.op != op || body.proposal != r.proposal || body.origin != r.origin {
                        return Err(read("terminal body identity mismatch"));
                    }
                    let removed = values
                        .remove(index)
                        .map_err(write)?
                        .ok_or_else(|| read("body already absent"))?;
                    if removed.value().len() != body.size as usize {
                        return Err(read("body length mismatch"));
                    }
                    usage.count = usage
                        .count
                        .checked_sub(1)
                        .ok_or_else(|| read("replica count"))?;
                    usage.bytes = usage
                        .bytes
                        .checked_sub(u64::from(body.size))
                        .ok_or_else(|| read("replica bytes"))?;
                }
                usage.save(&tx)?;
            }
            tx.commit().map_err(write)?;
            Ok(())
        })
        .await
        .map_err(|_| Error::Storage)
    }
}
