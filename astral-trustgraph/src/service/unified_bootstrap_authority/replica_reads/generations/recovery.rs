//! Requalification of a live process after a break in continuity. Raft
//! catches up while the delivery epoch is closed. A missing or mismatching
//! checkpoint is never repaired by adopting the last SQL writer.
use super::{root_id, Book, Control, Image, Reads};
use astral_generation::Error;
use std::{sync::Arc, time::Duration};

#[derive(Clone, Copy)]
pub(super) struct Budget {
    time: Duration,
    entries: u64,
}
impl Budget {
    pub(super) fn load() -> anyhow::Result<Self> {
        fn limit(key: &str) -> anyhow::Result<u64> {
            match std::env::var(key) {
                Ok(value) => Ok(value.parse::<u64>()?),
                Err(std::env::VarError::NotPresent) => Ok(0),
                Err(e) => Err(e.into()),
            }
        }
        // Unconfigured nodes conservatively rebuild after a loss, without a
        // hardcoded grace period or an unbounded incremental replay.
        Ok(Self {
            time: Duration::from_millis(limit("ASTRAL_GENERATION_REBUILD_AFTER_MS")?),
            entries: limit("ASTRAL_GENERATION_MAX_GAP_ENTRIES")?,
        })
    }
    fn incremental(self, lost: Duration, gap: u64) -> bool {
        lost < self.time && self.entries > 0 && gap <= self.entries
    }
}

pub(in super::super) async fn fetch(
    control: &Control,
    book: &Book,
    base: Arc<Image>,
) -> Result<Arc<Image>, Error> {
    let bytes = control.cluster().peer_authority(book).await?;
    let candidate = tokio::task::spawn_blocking(move || {
        let root = base
            .root
            .peer_candidate(
                &bytes,
                astral_db::memory_v1_candidate_loader::headroom::headroom,
            )
            .map_err(|_| Error::Isolated)?;
        Ok::<_, Error>(Arc::new(Image {
            root: Arc::new(root),
            checkpoint: base.checkpoint.clone(),
        }))
    })
    .await
    .map_err(|_| Error::Isolated)??;
    if book.root() != Some(root_id(&candidate)) {
        return Err(Error::Isolated);
    }
    super::await_initial_time(control, &candidate)
        .await
        .map_err(|_| Error::Isolated)?;
    Ok(candidate)
}
async fn verify(
    control: &Control,
    reads: &Reads,
    book: Arc<Book>,
    short: bool,
) -> Result<(Arc<Image>, Option<Arc<super::super::PublishedReplica>>), Error> {
    let base = reads.current.load().serving.image.clone();
    if short && book.root() == Some(root_id(&base)) {
        metrics::counter!("astral_replica_update_total","mode"=>"catchup").increment(1);
        return Ok((base, None));
    }
    let rebuilt = fetch(control, &book, base.clone()).await?.root.clone();
    metrics::counter!("astral_replica_update_total","mode"=>"rebuild").increment(1);
    Ok((base, Some(rebuilt)))
}

pub(super) async fn monitor(control: &Control, reads: &Reads, budget: Budget) -> Result<(), Error> {
    control
        .requalify(
            |book, lost, gap| verify(control, reads, book, budget.incremental(lost, gap)),
            |pause, (base, rebuilt)| {
                reads
                    .current
                    .readmit(pause, &base, rebuilt.as_ref())
                    .map_err(|_| Error::Isolated)
            },
        )
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn both_gap_and_outage_must_fit_to_reuse_indexes() {
        let b = Budget {
            time: Duration::from_secs(4),
            entries: 30,
        };
        assert!(b.incremental(Duration::from_secs(3), 30));
        assert!(!b.incremental(Duration::from_secs(4), 1));
        assert!(!b.incremental(Duration::ZERO, 31));
        assert!(!Budget {
            time: Duration::ZERO,
            entries: 30
        }
        .incremental(Duration::ZERO, 0));
    }
}
