//! Control records are delivered in Raft order. A wakeup can cover several
//! entries. Each outstanding operation is correlated by its exact receipt.

pub(super) mod recovery;
mod schedule;
mod verification_time;
use super::{Authority, Control, Id, Image, Reads};
use astral_generation::{Book, Change, EntryStatus, Fingerprint, Phase};

use policy_engine::unified_request_fence::LocalFenceError;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
pub(super) use verification_time::await_initial_time;

pub(super) fn root_id(image: &Image) -> Fingerprint {
    commitment(&image.root)
}
pub(super) fn commitment(published: &super::PublishedReplica) -> Fingerprint {
    let root = published.root();
    let head = root.head();
    Sha256::new()
        .chain_update(b"astral/serving-root/v2\0")
        .chain_update(root.digest())
        .chain_update(published.publications_digest())
        .chain_update(published.credentials().commitment())
        .chain_update(root.inventory_revision().to_be_bytes())
        .chain_update(head.checkpoint.generation.get().to_be_bytes())
        .chain_update(head.checkpoint.source_commitment)
        .chain_update(head.checkpoint.keyset_commitment)
        .chain_update(head.root_schedule_commitment)
        .chain_update(head.operation_id.map_or([0; 16], |v| *v.as_bytes()))
        .finalize()
        .into()
}

enum Installed {
    Relations(Arc<Image>),
    Effect(Fingerprint),
}

struct Held {
    digest: Fingerprint,
    staged: Option<Installed>,

    acknowledged: bool,
    drain: Option<Phase>,
    verification_wait: Option<Phase>,
    t1: Option<Phase>,
    t2: Option<Phase>,
}
impl Held {
    fn new(digest: Fingerprint) -> Self {
        Self {
            digest,
            staged: None,

            acknowledged: false,
            drain: None,
            verification_wait: None,
            t1: None,
            t2: None,
        }
    }
}
struct Isolation(Arc<Control>);
impl Drop for Isolation {
    fn drop(&mut self) {
        let _ = self.0.owner().fence().isolate();
    }
}

pub(super) async fn supervise(
    authority: Arc<Authority>,
    control: Arc<Control>,
    reads: Reads,
    start: Arc<Book>,
) -> anyhow::Result<()> {
    let _isolate = Isolation(control.clone());
    // Machine closes every generation synchronously before it publishes a
    // new book. Only persistence, drain proofs and activation may coalesce.
    let mut health = tokio::time::interval(Duration::from_millis(100));
    health.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let budget = recovery::Budget::load()?;
    let monitor_reads = reads.clone();
    let monitor = async {
        loop {
            health.tick().await;
            if let Err(error) = recovery::monitor(&control, &monitor_reads, budget).await {
                break error;
            }
        }
    };
    tokio::select! {
        biased;
        error=monitor=>Err(error.into()),
        result=apply(authority,control.clone(),reads,start)=>result,
    }
}

async fn apply(
    authority: Arc<Authority>,
    control: Arc<Control>,
    reads: Reads,
    start: Arc<Book>,
) -> anyhow::Result<()> {
    let stage = authority
        .replica_stage
        .get()
        .ok_or_else(|| anyhow::anyhow!("missing generation stage"))?;
    let cluster = control.cluster();
    let local = cluster.instance();
    let owner = control.owner();
    let mut held = BTreeMap::<Id, Held>::new();

    let mut events = cluster.subscribe();
    let mut visible = start.activation();
    let mut schedule = schedule::Schedule::default();
    // Seed once; subsequent iterations compare only changed branches of the
    // persistent receipt index. The previous watch value is not a serving root.
    schedule.dirty.extend(start.active().map(|(p, _)| p.id));
    let mut previous = start;
    let mut drain_tick = tokio::time::interval(Duration::from_millis(10));
    drain_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let book = events.borrow_and_update().clone();
        anyhow::ensure!(book.admitted(local), "generation qualification lost");
        let mut done = Vec::new();
        if !Arc::ptr_eq(&book, &previous) {
            for op in book.changes_since(&previous)? {
                let r = book
                    .receipt(op)
                    .ok_or_else(|| anyhow::anyhow!("missing generation receipt"))?;
                anyhow::ensure!(
                    r.divergence.is_none() && held.get(&op).is_none_or(|h| r.digest == h.digest),
                    "different install commitments"
                );
                let (at, activate) = match r.status {
                    EntryStatus::Activated(at) => (at, true),
                    EntryStatus::Aborted(at)
                    | EntryStatus::Satisfied(at)
                    | EntryStatus::Superseded(at) => (at, false),
                    _ => {
                        schedule.dirty.insert(op);
                        continue;
                    }
                };
                schedule.forget(op);
                // The watch may coalesce OPEN and a temporary disposition.
                // Only an exact local hold can be released. An activation
                // always requires a previously verified local installation.
                if !activate && !held.contains_key(&op) {
                    match owner.cut_time(op, r.digest) {
                        Ok(_) => {
                            held.insert(op, Held::new(r.digest));
                        }
                        Err(LocalFenceError::Changed) => continue,
                        Err(e) => return Err(e.into()),
                    }
                }
                done.push((at, op, activate));
            }
            previous = book.clone();
        }
        done.sort_unstable_by_key(|(at, _, activate)| (*at, *activate));
        for (at, op, activate) in done {
            let h = held
                .remove(&op)
                .ok_or_else(|| anyhow::anyhow!("missing generation hold"))?;
            let candidate = if activate {
                let receipt = book
                    .receipt(op)
                    .ok_or_else(|| anyhow::anyhow!("missing activation receipt"))?;
                anyhow::ensure!(at > visible, "non-monotonic activation");
                match (h.staged, receipt.kind.changes_relations()) {
                    (Some(Installed::Relations(image)), true) => {
                        anyhow::ensure!(
                            receipt.result == Some(root_id(&image)),
                            "unmatched relation root"
                        );
                        Some(image)
                    }
                    (Some(Installed::Effect(proof)), false) => {
                        anyhow::ensure!(
                            receipt.result == Some(proof) && receipt.installation == Some(proof),
                            "unmatched effect proof"
                        );
                        None
                    }
                    _ => anyhow::bail!("unverified local activation"),
                }
            } else {
                None
            };
            let release = Phase::start(if activate { "activate" } else { "disposition" }, op);
            reads
                .current
                .conclude(op, h.digest, activate, candidate.as_ref())?;
            release.finish();
            if let Some(t2) = h.t2 {
                t2.finish();
            }
            if activate {
                visible = at;
                control.visible(at);
            }
            reads.changed.notify_waiters();
            metrics::counter!("astral_generation_visible_total").increment(1);
        }
        anyhow::ensure!(visible == book.activation(), "activation gap");
        // Pending release of a verified, already staged root is safe while
        // delivery is paused. Initiating new work requires requalification.
        if !control.is_ready() {
            tokio::select! {
                next=events.changed()=>next?,
                _=tokio::time::sleep(Duration::from_millis(40))=>{}
            }
            continue;
        }
        let lower = || {
            control
                .clock()
                .now()
                .map(|now| now.lower_us)
                .ok_or(astral_generation::Error::Isolated)
        };
        schedule.fire(lower()?);
        for op in std::mem::take(&mut schedule.dirty) {
            schedule.forget(op);
            let p = book
                .plan(op)
                .ok_or_else(|| anyhow::anyhow!("missing active proposal"))?;
            let r = book
                .receipt(op)
                .ok_or_else(|| anyhow::anyhow!("missing active receipt"))?;
            anyhow::ensure!(
                r.divergence.is_none() && r.digest == p.digest,
                "quarantined activation"
            );
            let h = match held.entry(op) {
                std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::btree_map::Entry::Vacant(slot) => {
                    let mut h = Held::new(p.digest);
                    h.drain = Some(Phase::start("drain", op));
                    if p.restriction {
                        let phase = if p.origin == local {
                            "t0_to_t1"
                        } else {
                            "local_cut_to_t1"
                        };
                        h.t1 = Some(Phase::since(phase, op, owner.cut_time(op, p.digest)?));
                    }
                    slot.insert(h)
                }
            };
            let deadline = p.expires_ms.saturating_mul(1000);
            if p.origin == local && r.awaiting_disposition(p) {
                if lower()? >= deadline {
                    match control.close_expired(p.id, r.proposal).await {
                        Ok(()) => {}
                        Err(astral_generation::Error::Pending) => {
                            schedule.draining.insert(op);
                        }
                        Err(error) => return Err(error.into()),
                    }
                    continue;
                }
                schedule.at(op, deadline);
            }
            if r.blocked_position().is_some() {
                if let Some(timer) = h.t1.take() {
                    timer.finish();
                    h.t2 = Some(Phase::start("t1_to_t2", p.id))
                }
            }
            if book.material(p.id).is_none() {
                cluster.ensure_content(&book, p.id).await?;
            }
            if !book.drained_by(p.id, local) {
                if h.acknowledged {
                    continue;
                }
                if !control.acknowledge_drain(p.id).await? {
                    schedule.draining.insert(op);
                    continue;
                };
                if let Some(timer) = h.drain.take() {
                    timer.finish()
                }
                h.acknowledged = true;
                continue;
            }
            if book.installed_by(p.id, local) || h.staged.is_some() {
                continue;
            }
            if !matches!(r.status, EntryStatus::Decided(_)) {
                continue;
            }
            if !book.turn(op) {
                schedule.draining.insert(op);
                continue;
            }
            // Other voters never race a first origin vote. Their independent
            // calculation must match the same signed OPEN and FINALIZE.
            if p.origin != local && r.installation.is_none() {
                continue;
            }
            if matches!(
                p.kind,
                Change::Session | Change::Credential | Change::Rotation
            ) {
                anyhow::ensure!(
                    r.authorization == Some(p.digest),
                    "session commitment mismatch"
                );
                astral_generation::SessionTransition::verify(
                    p,
                    book.material(op).ok_or(astral_generation::Error::Pending)?,
                )?;
            }
            let proof = if p.kind == Change::Mapping {
                let Some(proof) = control.installation(op, r).installation else {
                    continue;
                };
                proof
            } else {
                r.installation_from_decision()?
            };
            if r.installation.is_some_and(|v| v != proof) {
                anyhow::bail!("installation commitment mismatch")
            }
            let mut edit_outcome = None;
            let result = if p.kind.changes_relations() {
                let install = Phase::start("apply", p.id);
                let base = reads.current.load().serving.image.clone();
                anyhow::ensure!(
                    Some(root_id(&base)) == book.root(),
                    "missing relation predecessor"
                );
                let (candidate, outcome) = stage.derive(
                    &base,
                    p,
                    r,
                    book.material(op).ok_or(astral_generation::Error::Pending)?,
                )?;
                if let Some(due) = verification_time::pending(&control, &candidate)? {
                    h.verification_wait
                        .get_or_insert_with(|| Phase::start("verification_wait", op));
                    schedule.at(op, due);
                    continue;
                }
                if let Some(timer) = h.verification_wait.take() {
                    timer.finish();
                }
                anyhow::ensure!(
                    reads.current.stage(op, &base, candidate.clone()),
                    "stale relation predecessor"
                );
                edit_outcome = outcome;
                let result = root_id(&candidate);
                anyhow::ensure!(
                    book.root() != Some(result),
                    "persisted change is missing from candidate root"
                );
                h.staged = Some(Installed::Relations(candidate));
                install.finish();
                result
            } else {
                let install = Phase::start("apply", p.id);
                // Never capture the relation root here. It can advance while
                // independent effects wait for the last holder's proof.
                h.staged = Some(Installed::Effect(proof));
                install.finish();
                proof
            };
            cluster
                .acknowledge_install(p.id, proof, result, edit_outcome)
                .await?;
        }
        let expiry = schedule.delay(lower()?);
        tokio::select! {
            next=events.changed()=>next?,
            changed=owner.source_changed()=>{
                // Notifications arriving before OPEN are harmless: the
                // committed OPEN will inspect the exact attempt again.
                schedule.dirty.extend(changed?.filter(|id| book.plan(*id).is_some()));
            },
            _=drain_tick.tick(),if !schedule.draining.is_empty()=>{
                schedule.dirty.append(&mut schedule.draining);
            },
            _=tokio::time::sleep(expiry.unwrap_or_default()),if expiry.is_some()=>{}
        }
    }
}
