//! A bounded lane in the existing content WAL. The head cannot move until
//! both destinations confirm the same immutable attempt. This lane cannot
//! consume the pending proposal quota, alter the book or grant access.
use super::{read, write, ContentStore, Error, Result, TableDefinition};
use crate::{archive::Fact, Fingerprint};
use redb::{ReadableTable, ReadableTableMetadata, WriteTransaction};

const ATTEMPTS: TableDefinition<u64, &[u8]> = TableDefinition::new("read_attempts");
const LIMIT: u64 = 16_384;
const FRAME: usize = 4096;

pub(super) fn verify(tx: &WriteTransaction, cluster: Fingerprint) -> Result<()> {
    let q = tx.open_table(ATTEMPTS).map_err(write)?;
    if q.len().map_err(read)? > LIMIT {
        return Err(read("read audit capacity"));
    }
    for row in q.iter().map_err(read)? {
        let (_, bytes) = row.map_err(read)?;
        if bytes.value().len() > FRAME
            || !serde_json::from_slice::<Fact>(bytes.value())
                .map_err(read)?
                .is_read_audit(cluster)
        {
            return Err(read("inconsistent read audit"));
        }
    }
    Ok(())
}

pub(crate) struct Head(u64, Vec<u8>);
impl Head {
    pub(crate) fn fact(&self, cluster: Fingerprint) -> std::result::Result<Fact, Error> {
        let fact: Fact = serde_json::from_slice(&self.1).map_err(|_| Error::Storage)?;
        if !fact.is_read_audit(cluster) {
            return Err(Error::Storage);
        }
        Ok(fact)
    }
}
impl ContentStore {
    pub(crate) async fn append_attempt(&self, fact: Fact) -> std::result::Result<(), Error> {
        let bytes = serde_json::to_vec(&fact).map_err(|_| Error::Invalid)?;
        if bytes.len() > FRAME {
            return Err(Error::Capacity);
        }
        self.run(move |db| {
            let tx = db.begin_write().map_err(write)?;
            {
                let mut q = tx.open_table(ATTEMPTS).map_err(write)?;
                if q.len().map_err(read)? >= LIMIT {
                    return Ok(Err(Error::Capacity));
                }
                let last = q.last().map_err(read)?.map_or(0, |(s, _)| s.value());
                let next = last
                    .checked_add(1)
                    .ok_or_else(|| write("audit index exhausted"))?;
                q.insert(next, bytes.as_slice()).map_err(write)?;
            }
            tx.commit().map_err(write)?;
            Ok(Ok(()))
        })
        .await
        .map_err(|_| Error::Storage)??;
        self.1.notify_one();
        Ok(())
    }
    pub(crate) async fn next_attempt(&self) -> std::result::Result<Option<Head>, Error> {
        self.run(move |db| {
            let tx = db.begin_read().map_err(read)?;
            let q = tx.open_table(ATTEMPTS).map_err(read)?;
            let first = q
                .first()
                .map_err(read)?
                .map(|(s, v)| Head(s.value(), v.value().to_vec()));
            Ok(first)
        })
        .await
        .map_err(|_| Error::Storage)
    }
    pub(crate) async fn confirm_attempt(&self, head: Head) -> std::result::Result<(), Error> {
        self.run(move |db| {
            let tx = db.begin_write().map_err(write)?;
            {
                let mut q = tx.open_table(ATTEMPTS).map_err(write)?;
                if !q
                    .first()
                    .map_err(read)?
                    .is_some_and(|(s, v)| s.value() == head.0 && v.value() == head.1)
                {
                    return Ok(Err(Error::Conflict));
                }
                q.remove(head.0).map_err(write)?;
            }
            tx.commit().map_err(write)?;
            Ok(Ok(()))
        })
        .await
        .map_err(|_| Error::Storage)?
    }
}
