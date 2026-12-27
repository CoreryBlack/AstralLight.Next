//! The coordinator owns the position between two issuer observations.
//! The business owner still proves authorization and performs persistence.
//! No callback holds a SQL transaction across a network round trip.
use crate::{
    Book, Change, Clock, Cluster, Command, EntryStatus, Error, Fingerprint, Id, Object, Phase,
    Proposal, Scope,
};
use policy_engine::unified_request_fence::{
    GenerationOwner, LocalFenceObservation, LocalRequestFence,
};
use std::{
    future::Future,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{
    sync::watch,
    task::JoinHandle,
    time::{timeout, timeout_at},
};

pub struct Intent<'a> {
    pub id: Id,
    pub digest: Fingerprint,
    pub actor: Id,
    pub kind: Change,
    pub scopes: Vec<Scope>,
    pub observations: Vec<&'a LocalFenceObservation>,
    pub material: Vec<u8>,
    pub restriction: bool,
    pub deadline: Instant,
    pub valid_until: i64,
}

pub struct Control {
    cluster: Arc<Cluster>,
    clock: Clock,
    owner: GenerationOwner,
    visible: watch::Sender<u64>,
    admission: AtomicU64,
    qualified_term: AtomicU64,
    driver: JoinHandle<()>,
    ingress: ingress::Ingress,
}

mod ingress;
pub use ingress::Registration;
impl Drop for Control {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

tokio::task_local! {
    static REQUEST:Arc<Control>;
}
/// The hosted Identity and TrustGraph routers share this same instance.
/// Never infer a control owner from HTTP headers or a database row.
pub fn request_control() -> Option<Arc<Control>> {
    REQUEST.try_with(Arc::clone).ok()
}

fn left(deadline: Instant) -> Result<Duration, Error> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|v| !v.is_zero())
        .ok_or(Error::Pending)
}

impl Control {
    pub fn attach(
        cluster: Arc<Cluster>,
        fence: &Arc<LocalRequestFence>,
    ) -> Result<Arc<Self>, Error> {
        let clock = Clock::new(500, Duration::from_secs(30)).ok_or(Error::Invalid)?;
        clock.refresh().ok_or_else(|| {
            tracing::error!("generation admission: trusted kernel sample unavailable");
            Error::Isolated
        })?;
        let timer = clock.clone();
        let stream = cluster.delivery_stream();
        let owner = fence
            .bind_generation(Arc::new(move || {
                if !stream.load(std::sync::atomic::Ordering::Acquire) {
                    return None;
                }
                timer.now().map(|w| w.until)
            }))
            .map_err(|error| {
                tracing::error!(
                    ?error,
                    "generation admission: recovery proof is not current"
                );
                Error::Isolated
            })?;
        if cluster.book().holds(cluster.instance())
            || cluster
                .delivery
                .bind(cluster.instance(), owner.clone())
                .is_err()
        {
            let _ = fence.isolate();
            return Err(Error::Isolated);
        }
        let check = clock.clone();
        let local = fence.clone();
        cluster.bind_clock(clock.clone())?;
        let peer = Arc::downgrade(&cluster);
        let driver = tokio::spawn(async move {
            let mut samples = 0u64;
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                if check.refresh().is_none() {
                    tracing::error!("generation admission closed after trusted time loss");
                    let _ = local.isolate();
                    return;
                }
                samples = samples.wrapping_add(1);
                if samples.is_multiple_of(5) {
                    let Some(peer) = peer.upgrade() else { return };
                    // This independent check can only veto the local clock.
                    // Unavailable peers never mint time or renew a lease.
                    if let Err(e) = peer.compare_time(&check, samples / 5).await {
                        if e == Error::Isolated {
                            let _ = local.isolate();
                            return;
                        }
                        tracing::warn!(?e, "peer time sample unavailable");
                    }
                }
            }
        });
        let (visible, _) = watch::channel(0);
        let this = Arc::new(Self {
            ingress: ingress::Ingress::start(cluster.clone()),
            cluster,
            clock,
            owner,
            driver,
            visible,
            admission: AtomicU64::new(0),
            qualified_term: AtomicU64::new(0),
        });
        #[cfg(feature = "test-support")]
        crate::recovery::probe::attached(&this);
        Ok(this)
    }
    pub async fn scope<F: Future>(self: &Arc<Self>, f: F) -> F::Output {
        REQUEST.scope(self.clone(), f).await
    }
    /// Record the authorized attempt only. A response still passes the
    /// original validity token and terminal generation check.
    pub async fn record_denial(
        &self,
        intent: &policy_engine::UnifiedDenyAuditIntent,
    ) -> Result<policy_engine::UnifiedDenyAuditReceipt, Error> {
        let position = self.admitted()?.position();
        let fact = crate::archive::Fact::denial(self.cluster.cluster_id(), position, intent)?;
        self.cluster.record_read_attempt(fact).await?;
        self.admitted()?;
        Ok(policy_engine::UnifiedDenyAuditReceipt {
            audit_id: intent.audit_id,
            request_digest: intent.request_digest,
            evidence_digest: intent.evidence_digest,
        })
    }
    /// Only the local owner can bind a closed, empty generation to this boot.
    pub async fn acknowledge_drain(&self, op: Id) -> Result<bool, Error> {
        let book = self.cluster.book();
        let receipt = book.receipt(op).ok_or(Error::Conflict)?;
        let Some(effects) = self
            .owner
            .fence()
            .effect_drain(op, receipt.digest)
            .map_err(|_| Error::Isolated)?
        else {
            return Ok(false);
        };
        let fact = crate::archive::Fact::new(
            self.cluster.cluster_id(),
            op,
            receipt.proposal,
            receipt.opened,
            crate::archive::Payload::Drain {
                instance: self.cluster.instance(),
                effects,
            },
        );
        self.cluster.record_read_attempt(fact).await?;
        self.cluster
            .acknowledge_drain(op, receipt.proposal, effects)
            .await?;
        Ok(true)
    }
    pub async fn record_effect(
        &self,
        key: Fingerprint,
        sequence: u64,
        dependencies: Fingerprint,
        outcome: crate::recovery::Effect,
    ) -> Result<(), Error> {
        use sha2::{Digest, Sha256};
        let (committed, dispatch) = match outcome {
            crate::recovery::Effect::Outcome(committed) => (Some(committed), None),
            crate::recovery::Effect::Intent(binding) => (None, Some(binding)),
        };
        if let Some(r) = self.cluster.book().settlement(&key) {
            if r.owner != self.cluster.instance()
                || r.sequence != sequence
                || committed != Some(r.committed)
            {
                return Err(Error::Conflict);
            }
        }
        let payload = crate::archive::Payload::Effect {
            dispatch,
            instance: self.cluster.instance(),
            key,
            sequence,
            dependencies,
            committed,
        };
        let proposal =
            Sha256::digest(serde_json::to_vec(&payload).map_err(|_| Error::Invalid)?).into();
        let id = Id::from_bytes(key[..16].try_into().map_err(|_| Error::Invalid)?);
        let fact = crate::archive::Fact::new(
            self.cluster.cluster_id(),
            id,
            proposal,
            self.cluster.book().position(),
            payload,
        );
        self.cluster.record_read_attempt(fact).await
    }
    pub async fn record_identity(
        &self,
        op: Id,
        user: Id,
        credential: Id,
        discovery: bool,
        commitment: Fingerprint,
    ) -> Result<(), Error> {
        let position = self.admitted()?.position();
        let now = self.clock().now().ok_or(Error::Pending)?.lower_us / 1_000_000;
        self.cluster
            .record_read_attempt(crate::archive::Fact::identity_audit(
                self.cluster.cluster_id(),
                position,
                op,
                (user, credential, discovery, commitment, now),
            )?)
            .await?;
        self.admitted()?;
        Ok(())
    }
    pub async fn record_read_attempt(
        &self,
        input: astral_types::unified_authorization::SensitiveReadAuditInput,
    ) -> Result<(), Error> {
        let book = self.admitted()?;
        let position = book.position();
        drop(book);
        let now = self.clock().now().ok_or(Error::Pending)?;
        let intent = astral_types::unified_authorization::SensitiveReadAuditIntent {
            input,
            created_at: now.lower_us / 1_000_000,
        };
        let phase = crate::Phase::start("read_audit_wal", intent.input.audit_id);
        self.cluster
            .record_read_attempt(crate::archive::Fact::read_audit(
                self.cluster.cluster_id(),
                position,
                intent,
            )?)
            .await?;
        phase.finish();
        self.admitted()?;
        Ok(())
    }
    pub fn cluster(&self) -> &Arc<Cluster> {
        &self.cluster
    }
    pub fn clock(&self) -> &Clock {
        &self.clock
    }
    pub fn owner(&self) -> &GenerationOwner {
        &self.owner
    }
    pub fn visible(&self, at: u64) {
        self.visible.send_if_modified(|v| {
            if at > *v {
                *v = at;
                true
            } else {
                false
            }
        });
    }
    /// No delivery may begin merely because a leader is known. Bind the
    /// initial serving epoch to the admitted root and its verified term.
    pub async fn join(&self, root: Fingerprint) -> Result<Arc<Book>, Error> {
        let (book, term) = self.cluster.join_in_term(root).await?;
        if term == 0 || !book.admitted(self.cluster.instance()) || book.root() != Some(root) {
            return Err(Error::Isolated);
        }
        self.cluster.compare_time(&self.clock, 0).await?;
        self.qualified_term
            .compare_exchange(0, term, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| Error::Conflict)?;
        self.admission.store(
            book.admission(self.cluster.instance())
                .ok_or(Error::Isolated)?,
            Ordering::Release,
        );
        self.visible(book.activation());
        self.admitted()?;
        Ok(book)
    }
    pub fn is_ready(&self) -> bool {
        if !self.owner.delivery_open() {
            return false;
        }
        let token = self.admission.load(Ordering::Acquire);
        let eligible = token != 0
            && self.ingress.healthy()
            && !self.driver.is_finished()
            && self.cluster.coordinator_term().is_some_and(|term| {
                term != 0 && term == self.qualified_term.load(Ordering::Acquire)
            })
            && self.cluster.book().admission(self.cluster.instance()) == Some(token)
            && self.clock.now().is_some()
            && self.owner.fence().is_isolated() == Ok(false);
        if !eligible {
            // Even a short, observed break is sticky. A late observer must
            // not revoke the new admission after a completed requalification.
            let _ = self
                .admission
                .compare_exchange(token, 0, Ordering::AcqRel, Ordering::Acquire);
        }
        eligible && self.admission.load(Ordering::Acquire) == token && self.owner.delivery_open()
    }
    /// Retain voting and both deny streams through a coordinator election.
    /// Losing the leader closes local output immediately on detection. Only a
    /// fresh quorum barrier, the very same admitted boot and an unchanged
    /// installed activation permit a *new* delivery epoch. Timing out, a
    /// stream disconnect or a lost clock never releases the pause.
    #[cfg(test)]
    pub(crate) async fn ensure_continuity(&self) -> Result<(), Error> {
        self.requalify(
            |_, _, _| async { Ok(()) },
            |pause, ()| pause.resume().map_err(|_| Error::Isolated),
        )
        .await
    }
    pub async fn requalify<T, F: Future<Output = Result<T, Error>>>(
        &self,
        verify: impl Fn(Arc<Book>, Duration, u64) -> F,
        reopen: impl FnOnce(policy_engine::unified_request_fence::DeliveryPause, T) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self.admitted().is_ok() {
            return Ok(());
        }
        let cluster = &self.cluster;
        let local = cluster.instance();
        let healthy = || {
            cluster.streaming()
                && !self.driver.is_finished()
                && self.clock.now().is_some()
                && self.owner.fence().is_isolated() == Ok(false)
                && cluster.book().admitted(local)
        };
        if !healthy() {
            return Err(Error::Isolated);
        }
        let timer = Phase::start("election_recheck", local.boot);
        let pause = self.owner.pause_delivery().map_err(|_| Error::Isolated)?;
        let lost = Instant::now();
        let from = cluster.book().position();
        let mut visible = self.visible.subscribe();
        let mut last_term = None;
        let mut attempts = 0;
        let mut retry_after = Instant::now();
        // Keep voting even throughout a long quorum outage. A failed round
        // never opens delivery or submits a mutation. Retry only a bounded
        // number of read proofs per interval. A leader can regain quorum
        // without changing term. Probe again after a cooldown, still closed.
        loop {
            if !healthy() {
                return Err(Error::Isolated);
            }
            let observed = cluster.coordinator_term();
            if observed != last_term || (attempts >= 3 && Instant::now() >= retry_after) {
                last_term = observed;
                attempts = 0;
            }
            if let Some(term) = observed.filter(|_| attempts < 3) {
                attempts += 1;
                if attempts == 3 {
                    retry_after = Instant::now() + Duration::from_secs(30);
                }
                if let Ok(Ok(prefix)) = timeout(Duration::from_secs(10), cluster.barrier()).await {
                    if !healthy()
                        || !prefix.admitted(local)
                        || prefix.active().any(|(_, r)| r.divergence.is_some())
                    {
                        return Err(Error::Isolated);
                    }
                    // An already staged activation can commit during an
                    // election. Only the local installer consumes it. Wait
                    // for its verified root before reopening delivery.
                    if *visible.borrow() < prefix.activation() {
                        timeout(
                            Duration::from_secs(10),
                            visible.wait_for(|&v| v >= prefix.activation()),
                        )
                        .await
                        .map_err(|_| Error::Isolated)?
                        .map_err(|_| Error::Isolated)?;
                    }
                    match cluster.compare_time(&self.clock, term).await {
                        Ok(()) => {}
                        Err(Error::Pending) => continue,
                        Err(e) => return Err(e),
                    }
                    let current = cluster.book();
                    if healthy()
                        && cluster.coordinator_term() == Some(term)
                        && current.activation() == *visible.borrow()
                        && !current.active().any(|(_, r)| r.divergence.is_some())
                    {
                        // Missing bodies or an uninstalled restriction make even
                        // a fresh majority proof insufficient for admission.
                        for (plan, _) in current.active() {
                            self.owner
                                .cut_time(plan.id, plan.digest)
                                .map_err(|_| Error::Isolated)?;
                            if current.material(plan.id).is_none() {
                                cluster.ensure_content(&current, plan.id).await?;
                            }
                        }
                        let gap = current
                            .position()
                            .checked_sub(from)
                            .ok_or(Error::Isolated)?;
                        let image = verify(current.clone(), lost.elapsed(), gap).await?;
                        if cluster.coordinator_term() != Some(term) {
                            continue;
                        }
                        let request = Command::Readmit {
                            previous: current.admission(local).ok_or(Error::Isolated)?,
                            through: current.position(),
                            activation: current.activation(),
                            root: current.root().ok_or(Error::Isolated)?,
                        };
                        let token = match cluster.propose(request).await {
                            Ok(index) => index,
                            Err(Error::Conflict | Error::Unknown | Error::Pending) => continue,
                            Err(error) => return Err(error),
                        };
                        let latest = cluster.book();
                        if !healthy()
                            || cluster.coordinator_term() != Some(term)
                            || latest.admission(local) != Some(token)
                            || latest.activation() != current.activation()
                            || latest.active().any(|(_, r)| r.divergence.is_some())
                        {
                            continue;
                        }
                        self.admission.store(token, Ordering::Release);
                        self.qualified_term.store(term, Ordering::Release);
                        reopen(pause, image)?;
                        self.admitted()?;
                        timer.finish();
                        return Ok(());
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    pub fn admitted(&self) -> Result<Arc<Book>, Error> {
        let state = self.cluster.book();
        if !self.is_ready() || !state.admitted(self.cluster.instance()) {
            return Err(Error::Isolated);
        }
        Ok(state)
    }
    pub fn restrict(&self, spec: Intent<'_>) -> Result<Registration<'_>, Error> {
        self.restrict_inner(spec, None)
    }
    pub fn restrict_edit(
        &self,
        spec: Intent<'_>,
        edit: crate::Edit,
    ) -> Result<Registration<'_>, Error> {
        self.restrict_inner(spec, Some(edit))
    }
    fn restrict_inner(
        &self,
        mut spec: Intent<'_>,
        edit: Option<crate::Edit>,
    ) -> Result<Registration<'_>, Error> {
        let timer = Phase::start("intake_to_close", spec.id);
        let state = self.admitted()?;
        if !spec.restriction && !self.cluster.accepts_edit() {
            return Err(Error::Capacity);
        }
        let time = self.clock.now().ok_or(Error::Isolated)?;
        let ms = i64::try_from(left(spec.deadline)?.as_millis()).map_err(|_| Error::Invalid)?;
        let expires_ms = spec
            .valid_until
            .checked_mul(1000)
            .ok_or(Error::Invalid)?
            .min(time.lower_us / 1000 + ms.min(60_000));
        if expires_ms <= time.upper_us / 1000 {
            return Err(Error::Pending);
        }
        spec.scopes.sort_unstable();
        spec.scopes.dedup();
        let mut writes = std::collections::BTreeMap::new();
        for &scope in &spec.scopes {
            let key = Object::scope(scope);
            writes.insert(key, (state.stamp(key), state.writer(key)?));
        }
        let mut dependencies = std::collections::BTreeMap::new();
        for observation in &spec.observations {
            for &(scope, generation) in observation.dependencies() {
                if dependencies
                    .insert(scope, generation)
                    .is_some_and(|g| g != generation)
                {
                    return Err(Error::Conflict);
                }
            }
        }
        if dependencies.is_empty() {
            return Err(Error::Invalid);
        }
        let mut qualification = Vec::with_capacity(dependencies.len());
        for (scope, mut generation) in dependencies {
            if spec.scopes.binary_search(&scope).is_ok() {
                generation = generation.checked_add(1).ok_or(Error::Capacity)?;
            }
            qualification.push((scope, generation));
        }
        let reads = qualification
            .iter()
            .map(|(scope, _)| *scope)
            .map(Object::scope)
            .filter(|key| !writes.contains_key(key))
            .map(|key| (key, state.stamp(key)))
            .collect();
        let plan = Proposal {
            id: spec.id,
            digest: spec.digest,
            kind: spec.kind,
            actor: spec.actor,
            origin: self.cluster.instance(),
            qualification,
            scopes: spec.scopes,
            writes,
            reads,
            material: spec.material,
            restriction: spec.restriction,
            edit,
            expires_ms,
        };
        state.validate_edit(&plan)?;
        if let Some(r) = state.receipt(plan.id) {
            if r.digest != plan.digest || matches!(r.status, EntryStatus::Aborted(_)) {
                return Err(Error::Conflict);
            }
            return Err(Error::Pending);
        }
        // Reserve work ownership before the synchronous cut. Exhausting
        // even the restriction reserve must close the entire local domain.
        let slot = state
            .check_ingress(&plan)
            .and_then(|()| self.ingress.reserve(&plan))
            .inspect_err(|error| {
                if plan.restriction && matches!(error, Error::Capacity | Error::Isolated) {
                    let _ = self.owner.fence().isolate();
                }
            })?;
        // The issuer stops intersecting output before the first external await.
        self.owner
            .hold_observed(plan.id, plan.digest, &plan.scopes, &spec.observations)
            .map_err(|error| {
                if plan.restriction
                    && error == policy_engine::unified_request_fence::LocalFenceError::Capacity
                {
                    let _ = self.owner.fence().isolate();
                    return Error::Capacity;
                }
                Error::Conflict
            })?;
        let registration = slot.cut(plan, spec.deadline);
        timer.finish();
        Ok(registration)
    }

    /// Called after the HTTP producer and terminal gates stop. Only a
    /// drained, durable ingress may be used in a clean Depart.
    pub async fn depart(&self) -> Result<(), Error> {
        if !self.owner.drained() {
            return Err(Error::Pending);
        }
        self.ingress.drain().await?;
        if !self.owner.drained() {
            return Err(Error::Pending);
        }
        self.cluster.depart().await
    }
    /// The same preflight and exact local generations must survive TRY.
    /// Each observation can only shorten the original deadline.
    pub async fn decide(
        &self,
        id: Id,
        deadline: Instant,
        observe: impl Fn() -> Option<Fingerprint>,
    ) -> Result<(), Error> {
        timeout_at(deadline.into(), async {
            let wait = Phase::start("wait_for_drain", id);
            let b = self
                .cluster
                .wait(left(deadline)?, |b| {
                    b.receipt(id)
                        .is_some_and(|r| r.barrier_position().is_some())
                })
                .await?;
            wait.finish();
            let receipt = b.receipt(id).ok_or(Error::Pending)?;
            if receipt.status != EntryStatus::Drained
                || b.plan(id)
                    .is_none_or(|p| p.origin != self.cluster.instance())
            {
                return Err(Error::Conflict);
            }
            let plan = b.plan(id).ok_or(Error::Conflict)?;
            let depends = plan
                .qualification
                .iter()
                .map(|(s, _)| *s)
                .collect::<Vec<_>>();
            let held = self
                .owner
                .observe(id, plan.digest, &depends)
                .map_err(|_| Error::Conflict)?;
            if held.dependencies() != plan.qualification {
                return Err(Error::Conflict);
            }
            let pre = self.clock.now().ok_or(Error::Isolated)?;
            let observation = observe().ok_or(Error::Conflict)?;
            let reserve = Phase::start("try_commit", id);
            let p = self
                .cluster
                .propose(Command::Try {
                    op: id,
                    proposal: receipt.proposal,
                    observation,
                    lower_ms: pre.lower_us / 1000,
                })
                .await?;
            reserve.finish();
            let recheck = Phase::start("owner_recheck", id);
            let again = observe();
            let continuous = self.owner.fence().recheck(&held).is_ok();
            let post = self.clock.now().filter(|window| pre.until > window.sampled);
            let upper = post.map(|w| w.upper_us.saturating_add(999) / 1000);
            let Some(upper_ms) = upper.filter(|ms| {
                *ms < plan.expires_ms && continuous && again == Some(observation) && self.is_ready()
            }) else {
                // No FINALIZE has been dispatched. Stop only this position,
                // never a separate restriction or any execution reservation.
                self.cluster
                    .propose(Command::CloseAttempt {
                        op: id,
                        proposal: receipt.proposal,
                        position: p,
                    })
                    .await?;
                return Err(Error::Conflict);
            };
            recheck.finish();
            let commit = Phase::start("finalize_commit", id);
            self.cluster
                .propose(Command::Finalize {
                    op: id,
                    position: p,
                    observation,
                    upper_ms,
                })
                .await?;
            commit.finish();
            if plan.kind.changes_relations()
                || matches!(
                    plan.kind,
                    Change::Session | Change::Credential | Change::Rotation
                )
            {
                // FINALIZE is durable. Installation now belongs to every member
                // even if this handler disappears before observing its reply.
                return Ok(());
            }
            if !self.cluster.book().turn(id) {
                let turn = Phase::start("writer_queue", id);
                self.cluster.wait(left(deadline)?, |b| b.turn(id)).await?;
                turn.finish();
            }
            self.check_write(id)
        })
        .await
        .map_err(|_| Error::Unknown)?
    }
    pub fn check_write(&self, id: Id) -> Result<(), Error> {
        let state = self.admitted()?;
        if state.turn(id)
            && state
                .plan(id)
                .is_some_and(|p| p.origin == self.cluster.instance())
            && state.receipt(id).is_some_and(|r| {
                matches!(r.status, EntryStatus::Decided(_))
                    && r.installation.is_none()
                    && self.owner.installation(id, r.proposal).is_none()
            })
        {
            Ok(())
        } else {
            Err(Error::Pending)
        }
    }
    /// Reconcile the original position after a caller left. Time may cause
    /// us to request closure, never to discard a hold. A concurrently
    /// committed FINALIZE wins and remains available for materialization.
    pub async fn close_expired(&self, op: Id, proposal: Fingerprint) -> Result<(), Error> {
        let timer = Phase::start("reconcile_position", op);
        let local = self.cluster.instance();
        for _ in 0..2 {
            self.admitted()?;
            let prefix = self.cluster.barrier().await?;
            let r = prefix.receipt(op).ok_or(Error::Isolated)?;
            if r.proposal != proposal || r.divergence.is_some() {
                return Err(Error::Conflict);
            }
            if r.status.terminal() || r.status.decided() {
                timer.finish();
                return Ok(());
            }
            let p = prefix.plan(op).ok_or(Error::Isolated)?;
            if p.origin != local {
                return Err(Error::Conflict);
            }
            if !r.awaiting_disposition(p) {
                timer.finish();
                return Ok(());
            }
            let now = self.clock.now().ok_or(Error::Isolated)?;
            if now.lower_us / 1000 < p.expires_ms {
                return Err(Error::Pending);
            }
            let command = if p.restriction {
                Command::CloseAttempt {
                    op,
                    proposal,
                    position: r.conditional.ok_or(Error::Isolated)?,
                }
            } else {
                Command::Abort { op, proposal }
            };
            match self.cluster.propose(command).await {
                Ok(_) => {
                    timer.finish();
                    return Ok(());
                }
                Err(Error::Conflict | Error::Unknown | Error::Pending) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(Error::Unknown)
    }
    /// The proof must come from the independently reconciled record and
    /// match the same request. A different node can verify a prior result,
    /// but cannot take over execution from a lost owner.
    pub async fn confirm_persistence(
        &self,
        id: Id,
        digest: Fingerprint,
        evidence: Fingerprint,
    ) -> Result<(), Error> {
        let receipt = self.admitted()?.receipt(id).ok_or(Error::Pending)?;
        if receipt.digest != digest || receipt.divergence.is_some() {
            return Err(Error::Conflict);
        }
        self.persisted(id, evidence).await
    }
    /// The caller supplies an independently reconciled, witnessed source proof.
    pub async fn persisted(&self, id: Id, evidence: Fingerprint) -> Result<(), Error> {
        let state = self.admitted()?;
        let r = state.receipt(id).ok_or(Error::Pending)?;
        if r.divergence.is_some() {
            return Err(Error::Isolated);
        }
        let proof = r.persistence_proof(evidence)?;
        if let Some(previous) = self.installation(id, r).installation {
            return if previous == proof {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        self.check_write(id)?;
        self.owner
            .stage_installation(id, r.proposal, proof)
            .map_err(|_| Error::Isolated)
    }
    /// A local hint is scoped to the origin. Other voters see the first
    /// installation only after its APPLIED record has been committed.
    pub fn installation(&self, id: Id, mut receipt: crate::Receipt) -> crate::Receipt {
        if receipt.origin == self.cluster.instance() && receipt.installation.is_none() {
            receipt.installation = self.owner.installation(id, receipt.proposal);
        }
        receipt
    }
    pub fn activated(&self, id: Id, digest: Fingerprint) -> Result<Option<u64>, Error> {
        let state = self.admitted()?;
        let receipt = state.receipt(id).ok_or(Error::Pending)?;
        if receipt.digest != digest || receipt.divergence.is_some() {
            return Err(Error::Conflict);
        }
        Ok(match receipt.status {
            EntryStatus::Activated(at) if *self.visible.borrow() >= at => Some(at),
            EntryStatus::Aborted(_) | EntryStatus::Superseded(_) => return Err(Error::Conflict),
            _ => None,
        })
    }
    pub async fn await_visible(&self, id: Id, deadline: Instant) -> Result<(), Error> {
        let activated = self
            .cluster
            .wait(left(deadline)?, |b| {
                b.receipt(id)
                    .is_some_and(|r| matches!(r.status, EntryStatus::Activated(_)))
            })
            .await?;
        let Some(EntryStatus::Activated(at)) = activated.receipt(id).map(|r| r.status) else {
            return Err(Error::Pending);
        };
        let mut visible = self.visible.subscribe();
        timeout(left(deadline)?, visible.wait_for(|seen| *seen >= at))
            .await
            .map_err(|_| Error::Pending)?
            .map_err(|_| Error::Isolated)?;
        if !self.is_ready() {
            return Err(Error::Isolated);
        }
        Ok(())
    }
}
