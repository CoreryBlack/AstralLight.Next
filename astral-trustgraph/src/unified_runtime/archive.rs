//! Three independently reconnecting connections. No SQL transaction can block
//! the archive publisher, Raft traffic or a local authorization.
use astral_db::unified_rollback_request_guard::UnifiedRollbackRequestGuard;
use astral_db::{generation_archive::ArchiveRow, UnifiedDatabaseAuthority};
use astral_generation::{
    archive::{consumer, VerifiedFact},
    Cluster, Phase,
};
use futures_util::StreamExt;
use lapin::{Connection, ConnectionProperties};
use sqlx::MySqlPool;

#[derive(Clone, Copy)]
enum Lane<'a> {
    Publisher,
    Archive(&'a MySqlPool, &'a UnifiedDatabaseAuthority),
    Witness(&'a UnifiedRollbackRequestGuard),
}
use tokio::time::{sleep, timeout, Duration};

async fn quarantine(d: &lapin::message::Delivery) -> anyhow::Result<()> {
    // Reject only malformed envelopes. Writer unavailability and unknown
    // commits must retain their exact delivery on a reconnect.
    anyhow::ensure!(
        d.reject(lapin::options::BasicRejectOptions { requeue: false })
            .await?,
        "archive rejection channel was lost"
    );
    metrics::counter!("astral_archive_invalid_total").increment(1);
    tracing::error!("invalid signed archive frame rejected to quarantine");
    Ok(())
}

// SQL outages are not bad messages. Keep this delivery unacknowledged
// on its channel during backoff instead of consuming the broker's poison
// delivery budget for every prefetched frame on every node. Each commit
// reconciles a possible prior success under the same immutable message ID.
async fn persist<F, Fut>(mut commit: F) -> Result<(), astral_db::generation_archive::ArchiveError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<(), astral_db::generation_archive::ArchiveError>>,
{
    use astral_db::generation_archive::ArchiveError;
    for attempt in 0..10 {
        match timeout(Duration::from_secs(15), commit()).await {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(ArchiveError::Conflict)) => return Err(ArchiveError::Conflict),
            Ok(Err(ArchiveError::Unknown)) | Err(_) => {
                if attempt == 9 {
                    break;
                }
                metrics::counter!("astral_archive_commit_retry_total").increment(1);
                sleep(Duration::from_secs(1 << attempt.min(5))).await;
            }
        }
    }
    Err(ArchiveError::Unknown)
}

async fn consume(cluster: &Cluster, conn: &Connection, lane: Lane<'_>) -> anyhow::Result<()> {
    let roster = cluster.archive_roster();
    let (_ch, mut incoming) = consumer(conn, roster, matches!(lane, Lane::Witness(_))).await?;
    while let Some(delivery) = incoming.next().await {
        let d = delivery?;
        let Some(id) = d.properties.message_id().as_ref().map(|v| v.as_str()) else {
            quarantine(&d).await?;
            continue;
        };
        match lane {
            Lane::Publisher => anyhow::bail!("unexpected publisher"),
            Lane::Witness(guard) => {
                let Ok(f) =
                    astral_generation::archive::VerifiedAttestation::verify(roster, id, &d.data)
                else {
                    quarantine(&d).await?;
                    continue;
                };
                let phase = Phase::start("archive_witness_commit", f.operation);
                let row = astral_db::generation_archive::WitnessRow {
                    cluster: &f.cluster,
                    message: &f.message,
                    operation: f.operation.as_bytes(),
                    digest: &f.digest,
                };
                persist(|| guard.archive_commitment(&row)).await?;
                phase.finish();
            }
            Lane::Archive(pool, database) => {
                let Ok(f) = VerifiedFact::verify(roster, id, &d.data) else {
                    quarantine(&d).await?;
                    continue;
                };
                let phase = Phase::start("archive_db_commit", f.operation);
                let row = ArchiveRow {
                    cluster: &f.cluster,
                    message: &f.message,
                    operation: f.operation.as_bytes(),
                    proposal: &f.proposal,
                    phase: f.phase,
                    position: f.position,
                    part: f.part,
                    digest: &f.digest,
                    frame: &f.wire,
                    read_audit: f.read_audit.as_deref(),
                };
                persist(|| {
                    row.commit(pool, database, |wire| {
                        VerifiedFact::verify(roster, id, wire)
                            .is_ok_and(|prior| prior.digest == f.digest)
                    })
                })
                .await?;
                phase.finish();
            }
        }
        anyhow::ensure!(
            d.ack(Default::default()).await?,
            "cold commit succeeded but ACK channel was lost"
        );
        metrics::counter!("astral_archive_commit_total").increment(1);
    }
    anyhow::bail!("archive consumer disconnected")
}

pub(super) async fn run(
    cluster: &Cluster,
    url: &str,
    pool: &MySqlPool,
    database: &UnifiedDatabaseAuthority,
    guard: &UnifiedRollbackRequestGuard,
) {
    tokio::join!(
        worker(Lane::Publisher, cluster, url),
        worker(Lane::Archive(pool, database), cluster, url),
        worker(Lane::Witness(guard), cluster, url)
    );
}
async fn worker(lane: Lane<'_>, cluster: &Cluster, url: &str) {
    let publisher = matches!(lane, Lane::Publisher);
    let mut attempts = 0u32;
    loop {
        let start = std::time::Instant::now();
        if let Ok(Ok(connection)) = timeout(
            Duration::from_secs(10),
            Connection::connect(url, ConnectionProperties::default()),
        )
        .await
        {
            if publisher {
                if let Err(reason) = cluster.relay_archive(&connection).await {
                    tracing::warn!(?reason, "generation archive handoff retained");
                }
            } else if let Err(reason) = consume(cluster, &connection, lane).await {
                tracing::warn!(%reason,"archive delivery unacknowledged");
            }
            let _ = timeout(
                Duration::from_secs(2),
                connection.close(200, "retaining archive work".into()),
            )
            .await;
        }
        if start.elapsed() > Duration::from_secs(60) {
            attempts = 0
        }
        attempts += 1;
        metrics::counter!("astral_archive_disconnect_total","lane"=>if publisher{"sender"}else{"receiver"}).increment(1);
        if attempts >= 6 {
            tracing::error!(
                publisher,
                "archive reconnect budget exhausted; retaining work during cooldown"
            );
            // A new connection creates a new acknowledgement domain. The
            // broker bounds each delivery separately and parks poison frames.
            sleep(Duration::from_secs(60)).await;
            attempts = 0;
            continue;
        }
        sleep(Duration::from_millis(250 * (1 << attempts))).await;
    }
}
