//! A node owns one durable Raft log. Votes and append/truncate/purge share
//! the redb writer. The state machine replays the committed suffix after
//! restoring a verified snapshot. There is no database head election.
use crate::{Book, Config, Error, Roster};
use openraft::{
    storage::{LogFlushed, RaftLogStorage, RaftStateMachine},
    BasicNode, Entry, EntryPayload, ErrorSubject, ErrorVerb, LogId, LogState, RaftLogReader,
    RaftSnapshotBuilder, Snapshot, SnapshotMeta, StorageError, StoredMembership, Vote,
};
use redb::{Database, ReadableTable, TableDefinition};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fmt::Debug, io::Cursor, ops::RangeBounds, path::Path, sync::Arc};
use tokio::sync::watch;
mod body;
mod manifests;
mod outbox;
mod read_attempts;
pub(crate) use outbox::Ticket;
mod delivery;
mod ingress;
mod log_bounds;
pub(crate) use body::{StoredAddress, StoredBody};
pub(crate) use delivery::Delivery;

type Log = LogId<u64>;
type Meta = SnapshotMeta<u64, BasicNode>;
type RaftResult<T> = std::result::Result<T, StorageError<u64>>;
type Result<T> = std::result::Result<T, StoreFailure>;

// Keep the large OpenRaft error at the trait boundary. Redb transactions
// only need the operation and an owned diagnostic, including on blocking workers.
#[derive(Debug, thiserror::Error)]
#[error("{1}")]
pub(crate) struct StoreFailure(ErrorVerb, String);
impl From<StoreFailure> for StorageError<u64> {
    fn from(f: StoreFailure) -> Self {
        Self::from_io_error(ErrorSubject::Store, f.0, std::io::Error::other(f.1))
    }
}
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("generation_meta_v2");
const LOG: TableDefinition<u64, &[u8]> = TableDefinition::new("generation_log_v2");
pub(crate) const CHECKPOINT_LIMIT: usize = 256 * 1024 * 1024;
const APPEND_BUDGET: usize = 96 * 1024;
fn read(e: impl std::fmt::Display) -> StoreFailure {
    StoreFailure(ErrorVerb::Read, e.to_string())
}
fn write(e: impl std::fmt::Display) -> StoreFailure {
    StoreFailure(ErrorVerb::Write, e.to_string())
}

/// Control and content must never compete for the same redb writer permit.
/// The two independent files are pinned to this exact bootstrap, even when
/// two runs happen to use identical node keys. A partial genesis stays closed.
#[derive(Clone)]
pub(crate) struct LogStore {
    db: Arc<Database>,
    node: u64,
    bytes: Arc<std::sync::atomic::AtomicU64>,
    pub(crate) content: ContentStore,
}
#[derive(Clone)]
pub(crate) struct ContentStore(Arc<Database>, pub(crate) Arc<tokio::sync::Notify>);
impl ContentStore {
    async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Database) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        run_db(self.0.clone(), f).await
    }
}
async fn run_db<T: Send + 'static>(
    db: Arc<Database>,
    f: impl FnOnce(&Database) -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(move || f(&db))
        .await
        .map_err(write)?
}

impl LogStore {
    fn content_path(path: &Path) -> std::path::PathBuf {
        let mut paired = path.as_os_str().to_os_string();
        paired.push(".content");
        paired.into()
    }
    fn sync_directory(path: &Path) -> Result<()> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        std::fs::File::open(parent)
            .and_then(|f| f.sync_all())
            .map_err(write)
    }
    fn pair_marker(path: &Path, fresh: bool) -> Result<uuid::Uuid> {
        use std::io::{Read, Write};
        let marker = path.with_extension("initialized");
        if fresh {
            // Consume genesis before creating either database. A restart
            // must never manufacture a new electorate after losing both.
            let mut f = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&marker)
                .map_err(write)?;
            let id = uuid::Uuid::new_v4();
            f.write_all(id.as_bytes())
                .and_then(|_| f.sync_all())
                .map_err(write)?;
            Self::sync_directory(path)?;
            Ok(id)
        } else {
            let mut bytes = Vec::with_capacity(17);
            std::fs::File::open(&marker)
                .and_then(|f| f.take(17).read_to_end(&mut bytes))
                .map_err(read)?;
            uuid::Uuid::from_slice(&bytes).map_err(read)
        }
    }
    pub fn open(path: &Path, roster: &Roster, node: u64, genesis: bool) -> Result<Self> {
        let paired = Self::content_path(path);
        let fresh = !path.try_exists().map_err(read)?;
        if paired.try_exists().map_err(read)? == fresh || (fresh && !genesis) {
            return Err(read("incomplete control/content volume pair"));
        }
        let pair = Self::pair_marker(path, fresh)?;
        let open = |p: &Path| {
            if fresh {
                Database::create(p).map_err(write)
            } else {
                Database::open(p).map_err(read)
            }
        };
        let db = open(path)?;
        let data = open(&paired)?;
        let tx = db.begin_write().map_err(write)?;
        {
            let mut t = tx.open_table(META).map_err(write)?;
            let expected = serde_json::to_vec(&(roster, node)).map_err(write)?;
            if fresh {
                t.insert("genesis", expected.as_slice()).map_err(write)?;
                log_bounds::Tail::default().save(&mut t)?;
                t.insert("volume_pair", pair.as_bytes().as_slice())
                    .map_err(write)?;
            } else {
                if t.get("genesis").map_err(read)?.as_ref().map(|v| v.value())
                    != Some(expected.as_slice())
                {
                    return Err(read("control volume does not match member pins"));
                }
                let v = t
                    .get("volume_pair")
                    .map_err(read)?
                    .ok_or_else(|| read("missing volume pair"))?;
                if v.value() != pair.as_bytes() {
                    return Err(read("wrong volume marker"));
                }
            }
        };
        tx.open_table(LOG).map_err(write)?;
        let bytes = log_bounds::Tail::verify(&tx, roster)?;
        {
            let contents = data.begin_write().map_err(write)?;
            {
                let mut t = contents.open_table(META).map_err(write)?;
                let expected =
                    serde_json::to_vec(&("content", roster, node, pair)).map_err(write)?;
                if fresh {
                    t.insert("genesis", expected.as_slice()).map_err(write)?;
                } else if t.get("genesis").map_err(read)?.as_ref().map(|v| v.value())
                    != Some(expected.as_slice())
                {
                    return Err(read("content volume does not match control genesis"));
                }
            }
            body::verify(&contents)?;
            contents.open_table(ingress::CONTENTS).map_err(write)?;
            tx.open_table(manifests::PINS).map_err(write)?;
            outbox::verify(&contents)?;
            read_attempts::verify(&contents, roster.cluster)?;
            contents.commit().map_err(write)?;
        }
        tx.commit().map_err(write)?;
        if fresh {
            Self::sync_directory(path)?;
        }
        Ok(Self {
            db: Arc::new(db),
            node,
            bytes: Arc::new(std::sync::atomic::AtomicU64::new(bytes)),
            content: ContentStore(Arc::new(data), Arc::default()),
        })
    }
    pub(crate) async fn archive_cursor(&self) -> std::result::Result<u64, Error> {
        self.get::<u64>("archived_prefix")
            .await
            .map(|v| v.unwrap_or(0))
            .map_err(|_| Error::Storage)
    }
    pub(crate) async fn archive_advance(&self, at: u64) -> std::result::Result<(), Error> {
        self.retire_manifests(at).await
    }
    pub(crate) fn accepts_edit(&self) -> bool {
        self.bytes.load(std::sync::atomic::Ordering::Acquire) < log_bounds::SOFT_BYTES
    }
    async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Database) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        run_db(self.db.clone(), f).await
    }
    async fn put(&self, key: &'static str, value: &impl Serialize) -> Result<()> {
        let bytes = serde_json::to_vec(value).map_err(write)?;
        self.run(move |db| {
            let tx = db.begin_write().map_err(write)?;
            tx.open_table(META)
                .map_err(write)?
                .insert(key, bytes.as_slice())
                .map_err(write)?;
            tx.commit().map_err(write)
        })
        .await
    }
    async fn get<T: DeserializeOwned + Send + 'static>(
        &self,
        key: &'static str,
    ) -> Result<Option<T>> {
        self.run(move |db| {
            let tx = db.begin_read().map_err(read)?;
            let t = tx.open_table(META).map_err(read)?;
            t.get(key)
                .map_err(read)?
                .map(|v| serde_json::from_slice(v.value()).map_err(read))
                .transpose()
        })
        .await
    }
    async fn save_snapshot(&self, meta: Meta, data: Vec<u8>) -> Result<()> {
        self.run(move |db| {
            let encoded = serde_json::to_vec(&meta).map_err(write)?;
            let tx = db.begin_write().map_err(write)?;
            {
                let mut t = tx.open_table(META).map_err(write)?;
                if let Some(previous) = t.get("snapshot_meta").map_err(read)? {
                    let known: Meta = serde_json::from_slice(previous.value()).map_err(read)?;
                    if let Some(prior) = known.last_log_id {
                        let new = meta
                            .last_log_id
                            .ok_or_else(|| write("checkpoint has no position"))?;
                        if new.index < prior.index
                            || new.leader_id < prior.leader_id
                            || (new.index == prior.index && meta != known)
                        {
                            return Err(write("contradictory checkpoint"));
                        }
                    }
                }
                t.insert("snapshot", data.as_slice()).map_err(write)?;
                t.insert("snapshot_meta", encoded.as_slice())
                    .map_err(write)?;
            }
            tx.commit().map_err(write)
        })
        .await
    }
    async fn snapshot(&self) -> Result<Option<Snapshot<Config>>> {
        self.run(|db| {
            let tx = db.begin_read().map_err(read)?;
            let t = tx.open_table(META).map_err(read)?;
            let Some(bytes) = t.get("snapshot").map_err(read)? else {
                return Ok(None);
            };
            let meta: Meta = serde_json::from_slice(
                t.get("snapshot_meta")
                    .map_err(read)?
                    .ok_or_else(|| read("missing snapshot metadata"))?
                    .value(),
            )
            .map_err(read)?;
            verify_bytes(&meta, bytes.value())?;
            Ok(Some(Snapshot {
                meta,
                snapshot: Box::new(Cursor::new(bytes.value().to_vec())),
            }))
        })
        .await
    }
}

impl LogStore {
    async fn entries<RB: RangeBounds<u64> + Send>(
        &self,
        range: RB,
        budget: usize,
    ) -> Result<Vec<Entry<Config>>> {
        let bounds = (range.start_bound().cloned(), range.end_bound().cloned());
        self.run(move |db| {
            let tx = db.begin_read().map_err(read)?;
            let logs = tx.open_table(LOG).map_err(read)?;
            let mut result = Vec::new();
            let mut remaining = budget;
            for row in logs.range(bounds).map_err(read)? {
                let (id, bytes) = row.map_err(read)?;
                // Only replication may read a prefix. Always return its
                // first entry, even for a single larger control record.
                let size = bytes.value().len();
                if !result.is_empty() && size > remaining {
                    break;
                }
                remaining = remaining.saturating_sub(size);
                let entry: Entry<Config> = serde_json::from_slice(bytes.value()).map_err(read)?;
                if entry.log_id.index != id.value() {
                    return Err(read("log index mismatch"));
                }
                result.push(entry);
            }
            Ok(result)
        })
        .await
    }
}
impl RaftLogReader<Config> for LogStore {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + Debug + Send>(
        &mut self,
        range: RB,
    ) -> RaftResult<Vec<Entry<Config>>> {
        self.entries(range, usize::MAX).await.map_err(Into::into)
    }

    async fn limited_get_log_entries(
        &mut self,
        start: u64,
        end: u64,
    ) -> RaftResult<Vec<Entry<Config>>> {
        self.entries(start..end, APPEND_BUDGET)
            .await
            .map_err(Into::into)
    }
}
impl RaftLogStorage<Config> for LogStore {
    type LogReader = Self;
    async fn get_log_state(&mut self) -> RaftResult<LogState<Config>> {
        self.run(|db| {
            let tx = db.begin_read().map_err(read)?;
            let logs = tx.open_table(LOG).map_err(read)?;
            let meta = tx.open_table(META).map_err(read)?;
            let last_purged_log_id = meta
                .get("purged")
                .map_err(read)?
                .map(|v| serde_json::from_slice(v.value()).map_err(read))
                .transpose()?;
            let last_log_id = logs
                .last()
                .map_err(read)?
                .map(|(_, v)| {
                    serde_json::from_slice::<Entry<Config>>(v.value())
                        .map(|e| e.log_id)
                        .map_err(read)
                })
                .transpose()?
                .or(last_purged_log_id);
            Ok(LogState {
                last_purged_log_id,
                last_log_id,
            })
        })
        .await
        .map_err(Into::into)
    }
    async fn get_log_reader(&mut self) -> Self {
        self.clone()
    }
    async fn save_vote(&mut self, vote: &Vote<u64>) -> RaftResult<()> {
        self.put("vote", vote).await.map_err(Into::into)
    }
    async fn read_vote(&mut self) -> RaftResult<Option<Vote<u64>>> {
        self.get("vote").await.map_err(Into::into)
    }
    async fn save_committed(&mut self, id: Option<Log>) -> RaftResult<()> {
        self.put("committed", &id).await.map_err(Into::into)
    }
    async fn read_committed(&mut self) -> RaftResult<Option<Log>> {
        Ok(self.get("committed").await?.flatten())
    }
    async fn append<I>(&mut self, entries: I, callback: LogFlushed<Config>) -> RaftResult<()>
    where
        I: IntoIterator<Item = Entry<Config>> + Send,
        I::IntoIter: Send,
    {
        let result = self.append_rows(entries.into_iter().collect()).await;
        callback.log_io_completed(
            result
                .as_ref()
                .map(|_| ())
                .map_err(|e| std::io::Error::other(e.to_string())),
        );
        result.map_err(Into::into)
    }
    async fn truncate(&mut self, id: Log) -> RaftResult<()> {
        self.compact(id, false).await.map_err(Into::into)
    }
    async fn purge(&mut self, id: Log) -> RaftResult<()> {
        self.compact(id, true).await.map_err(Into::into)
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Image {
    last: Option<Log>,
    membership: StoredMembership<u64, BasicNode>,
    book: Option<Book>,
}
pub(crate) struct Machine {
    pub(crate) delivery: Delivery,
    store: LogStore,
    image: Image,
    roster: Arc<Roster>,
    published: watch::Sender<Arc<Book>>,
}
pub(crate) struct Builder {
    store: LogStore,
    image: Image,
    roster: Arc<Roster>,
    current: watch::Receiver<Arc<Book>>,
}
fn verify_bytes(meta: &Meta, bytes: &[u8]) -> Result<()> {
    if bytes.len() > CHECKPOINT_LIMIT || hex::encode(Sha256::digest(bytes)) != meta.snapshot_id {
        return Err(read("snapshot identity mismatch"));
    }
    Ok(())
}
fn decode(meta: &Meta, bytes: &[u8], roster: &Roster) -> Result<Image> {
    verify_bytes(meta, bytes)?;
    let image: Image = serde_json::from_slice(bytes).map_err(read)?;
    if image.last != meta.last_log_id
        || image.membership != meta.last_membership
        || image
            .membership
            .voter_ids()
            .ne(roster.members.keys().copied())
        || !image.book.as_ref().is_some_and(|b| {
            b.cluster == roster.cluster && image.last.is_some_and(|l| l.index == b.position())
        })
    {
        return Err(read("stale or unrelated snapshot"));
    }
    image
        .book
        .as_ref()
        .ok_or_else(|| read("missing body proofs"))?
        .verify_custody(roster)
        .map_err(read)?;
    Ok(image)
}
impl Machine {
    pub async fn load(
        store: LogStore,
        roster: Arc<Roster>,
    ) -> Result<(Self, watch::Receiver<Arc<Book>>)> {
        let image = match store.snapshot().await? {
            Some(s) => decode(&s.meta, s.snapshot.get_ref(), &roster)?,
            None => Image {
                book: Some(
                    Book::new(roster.cluster, roster.members.keys().copied().collect())
                        .map_err(read)?,
                ),
                ..Default::default()
            },
        };
        let (published, rx) = watch::channel(Arc::new(
            image
                .book
                .as_ref()
                .ok_or_else(|| read("empty image"))?
                .clone(),
        ));
        Ok((
            Self {
                store,
                image,
                roster,
                published,
                delivery: Delivery::default(),
            },
            rx,
        ))
    }
}

impl RaftSnapshotBuilder<Config> for Builder {
    async fn build_snapshot(&mut self) -> RaftResult<Snapshot<Config>> {
        let image = self.image.clone();
        let pins = self.roster.clone();
        let current = self.current.clone();
        let node = self.store.node;
        // Snapshot validation and content reads run off the Raft async
        // executor. No control database write permit is held here.
        let data = self
            .store
            .content
            .run(move |db| {
                let b = image
                    .book
                    .as_ref()
                    .ok_or_else(|| read("missing checkpoint book"))?;
                b.verify_custody(&pins).map_err(read)?;
                body::verify_retention(db, b, node, Some(&current))?;
                serde_json::to_vec(&image).map_err(write)
            })
            .await?;
        if data.len() > CHECKPOINT_LIMIT {
            return Err(write("control checkpoint capacity").into());
        }
        let meta = Meta {
            last_log_id: self.image.last,
            last_membership: self.image.membership.clone(),
            snapshot_id: hex::encode(Sha256::digest(&data)),
        };
        self.store.save_snapshot(meta.clone(), data.clone()).await?;
        Ok(Snapshot {
            meta,
            snapshot: Box::new(Cursor::new(data)),
        })
    }
}
impl RaftStateMachine<Config> for Machine {
    type SnapshotBuilder = Builder;
    async fn applied_state(
        &mut self,
    ) -> RaftResult<(Option<Log>, StoredMembership<u64, BasicNode>)> {
        Ok((self.image.last, self.image.membership.clone()))
    }
    async fn apply<I>(&mut self, entries: I) -> RaftResult<Vec<std::result::Result<(), Error>>>
    where
        I: IntoIterator<Item = Entry<Config>> + Send,
        I::IntoIter: Send,
    {
        let mut out = Vec::new();
        let book = self
            .image
            .book
            .as_mut()
            .ok_or_else(|| read("lost control state"))?;
        for e in entries {
            if e.log_id.index != self.image.last.map_or(0, |v| v.index.saturating_add(1)) {
                return Err(read("missing committed log entry").into());
            }
            self.image.last = Some(e.log_id);
            let result = match e.payload {
                EntryPayload::Blank => Ok(()),
                EntryPayload::Membership(m) => {
                    if m.voter_ids().ne(self.roster.members.keys().copied()) {
                        return Err(read("unpinned voters").into());
                    }
                    self.image.membership = StoredMembership::new(Some(e.log_id), m);
                    Ok(())
                }
                EntryPayload::Normal(record) => {
                    record.verify(&self.roster).map_err(read)?;
                    let target = Delivery::target(&record.command);
                    let result = book.apply(e.log_id.index, record.by, record.command);
                    if let Some(id) = target {
                        // This precedes the next entry, watch delivery and the
                        // commit response, even when the worker is stalled.
                        self.delivery.applied(book, id);
                    }
                    result
                }
            };
            book.position = e.log_id.index;
            out.push(result);
        }
        self.published.send_replace(Arc::new(book.clone()));
        Ok(out)
    }
    async fn get_snapshot_builder(&mut self) -> Builder {
        Builder {
            store: self.store.clone(),
            image: self.image.clone(),
            roster: self.roster.clone(),
            current: self.published.subscribe(),
        }
    }
    async fn begin_receiving_snapshot(&mut self) -> RaftResult<Box<Cursor<Vec<u8>>>> {
        Ok(Box::default())
    }
    async fn install_snapshot(
        &mut self,
        meta: &Meta,
        snapshot: Box<Cursor<Vec<u8>>>,
    ) -> RaftResult<()> {
        let image = decode(meta, snapshot.get_ref(), &self.roster)?;
        if let Some(current) = self.image.last {
            let candidate = image
                .last
                .ok_or_else(|| read("snapshot position missing"))?;
            if current.index > candidate.index || current.leader_id > candidate.leader_id {
                return Err(read("snapshot rollback").into());
            }
            if current.index == candidate.index
                && (current != candidate
                    || serde_json::to_vec(&self.image).map_err(read)? != *snapshot.get_ref())
            {
                return Err(read("same-position snapshot conflict").into());
            }
        }
        let book = image.book.as_ref().ok_or_else(|| read("missing book"))?;
        self.delivery.snapshot(book);
        // Fence first. A custody signature is a local storage obligation
        // even if this prefix arrived from another voter.
        if book.active().next().is_some() {
            let candidate = book.clone();
            let node = self.store.node;
            self.store
                .content
                .run(move |db| body::verify_retention(db, &candidate, node, None))
                .await?;
        }
        self.store
            .save_snapshot(meta.clone(), snapshot.into_inner())
            .await?;
        self.published.send_replace(Arc::new(book.clone()));
        self.image = image;
        Ok(())
    }
    async fn get_current_snapshot(&mut self) -> RaftResult<Option<Snapshot<Config>>> {
        self.store.snapshot().await.map_err(Into::into)
    }
}

#[cfg(test)]
mod tests;
