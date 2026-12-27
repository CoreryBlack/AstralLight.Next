//! One immutable authorization graph per process. No lookup can start I/O.
//! A committed activation alone can publish a verified incremental successor.
mod creation;
mod current;
mod generations;
mod nomination;
mod rule_set_governance;
mod transition;
use super::rule_set_read::PreparedDetail;
use super::{
    PublicationScopeKind, UnifiedBootstrapSelfAuthority as Authority,
    UnifiedBootstrapSelfRequest as Actor, UnifiedCaptureNonce, UnifiedDenyAuditIntent,
    UnifiedDenyAuditReceipt, UnifiedPolicyEvidence, UnifiedPolicyRepository,
    UnifiedPolicyRepositoryError as Error, UnifiedPolicyRequest,
};
use crate::service::unified_governance_fence_node::GovernanceFenceNode;
use astral_common::unified_gateway::{UnifiedGatewayContext, VerifiedUnifiedGatewayContext};
use astral_generation::Control;
use astral_types::unified_authorization::AuthorizationId as Id;
use current::Current;

use astral_common::unified_gateway::LocalSessionNotice;
use astral_db::{
    unified_rollback_request_guard::{replica::PublishedReplica, UnifiedRollbackRequestGuard},
    unified_session_candidate::SessionDependencyCandidate,
};
use axum::{extract::Request, middleware::Next, Router};
use policy_engine::{
    unified_request_fence::{LocalFenceScope, MemoryCheckpoint, MemoryStamp},
    PolicyEngine, UnifiedPendingReason, UnifiedPolicyDecision, UnifiedRequestKind,
};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

/// Reconciliation may arrive with a different Gateway timestamp or token.
/// Its tenant, effective identity and exact request bytes must still match.
pub(super) fn operation_digest(ctx: &UnifiedGatewayContext) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let actor = ctx.identity;
    Sha256::new()
        .chain_update(b"astral/actor-body/v3\0")
        .chain_update(actor.tenant_id.as_bytes())
        .chain_update(actor.user_id.as_bytes())
        .chain_update(actor.identity_card_id.as_bytes())
        .chain_update(actor.user_card_id.as_bytes())
        .chain_update(ctx.body_digest)
        .finalize()
        .into()
}

struct Session {
    checkpoint: MemoryStamp,
    facts: SessionDependencyCandidate,
}
struct Image {
    root: Arc<PublishedReplica>,
    checkpoint: Arc<MemoryCheckpoint>,
}
#[derive(Clone)]
pub(super) struct Reads {
    engine: Arc<PolicyEngine>,
    issuer: Arc<policy_engine::LocalReplicaIssuer>,
    current: Arc<Current>,
    clock: TimeSource,
    changed: Arc<tokio::sync::Notify>,
}
struct Serving {
    image: Arc<Image>,
}
#[derive(Clone)]
enum TimeSource {
    Live(astral_generation::Clock),
    #[cfg(feature = "test-support")]
    Fixture(ReadWindow),
}
impl TimeSource {
    fn capture(&self) -> Option<ReadWindow> {
        match self {
            Self::Live(c) => policy_engine::trusted_time::request_time().unwrap_or_else(|| c.now()),
            #[cfg(feature = "test-support")]
            Self::Fixture(v) => Some(*v),
        }
    }
}
use policy_engine::trusted_time::TimeWindow as ReadWindow;

#[derive(Clone)]
pub(super) struct Read {
    image: Arc<Image>,
    session: Arc<Session>,
    window: ReadWindow,
}

struct RequestRead {
    directory: Arc<Current>,
    gateway: UnifiedGatewayContext,
    read: Read,
}

struct Repository<'a> {
    read: &'a Read,
    actor: &'a Actor<'a>,
    issuer: &'a policy_engine::LocalReplicaIssuer,
}

impl Repository<'_> {
    async fn evidence(
        &self,
        request: &UnifiedPolicyRequest,
    ) -> Result<UnifiedPolicyEvidence, Error> {
        let r = self.read;
        let a = self.actor.authority;
        let bound = &self.actor.bound;
        let issued = bound.gateway().context().issued_at_ms;
        let mut now = r.window.now().ok_or(Error)?;
        if now < issued / 1000 {
            let target = r.window.gateway_floor(issued).ok_or(Error)?;
            tokio::time::sleep_until(target.into()).await;
            now = r
                .window
                .now()
                .filter(|t| *t >= issued / 1000)
                .ok_or(Error)?;
        }
        if !self.actor.transport_is_current()
            || now
                .saturating_mul(1000)
                .abs_diff(bound.gateway().context().issued_at_ms)
                > a.max_gateway_skew_ms.saturating_add(999)
        {
            return Err(Error);
        }
        let evidence = r.image.root.unverified_read_evidence(
            bound,
            request,
            &r.session.facts,
            a.authority_digest,
            now,
        )?;
        let fence = a.local_request_fence.as_ref().ok_or(Error)?;
        evidence.with_replica_registration(
            request,
            fence,
            &r.image.checkpoint,
            &r.session.checkpoint,
        )
    }
}

#[async_trait::async_trait]
impl UnifiedPolicyRepository for Repository<'_> {
    async fn capture_local(
        &self,
        request: &UnifiedPolicyRequest,
        nonce: UnifiedCaptureNonce,
    ) -> Result<Option<policy_engine::LocalReplicaEvidence>, Error> {
        if request.kind() != UnifiedRequestKind::Read || request.requires_fresh_target_observation()
        {
            return Ok(None);
        }
        let evidence = self.evidence(request).await?;
        self.issuer.bind(request, nonce, evidence).map(Some)
    }

    async fn capture(
        &self,
        _: &UnifiedPolicyRequest,
        _: UnifiedCaptureNonce,
    ) -> Result<UnifiedPolicyEvidence, Error> {
        // No signed fallback for a mismatched issuer or unsupported target.
        Err(Error)
    }
    async fn persist_deny(
        &self,
        intent: &UnifiedDenyAuditIntent,
    ) -> Result<UnifiedDenyAuditReceipt, Error> {
        if let Some(control) = astral_generation::request_control() {
            return control.record_denial(intent).await.map_err(|_| Error);
        }
        #[cfg(feature = "test-support")]
        if !self.actor.authority.distributed_governance_required
            && self.actor.authority.replica_stage.get().is_none()
        {
            return self.actor.persist_deny(intent).await;
        }
        Err(Error)
    }
}
impl Read {
    pub(super) async fn evaluate(
        &self,
        reads: &Reads,
        request: &UnifiedPolicyRequest,
        actor: &Actor<'_>,
    ) -> UnifiedPolicyDecision {
        let mut decision = reads
            .engine
            .evaluate(
                request,
                &Repository {
                    read: self,
                    actor,
                    issuer: &reads.issuer,
                },
            )
            .await;
        match &mut decision {
            UnifiedPolicyDecision::Allow { validity, .. }
            | UnifiedPolicyDecision::Deny { validity, .. } => {
                validity.limit_to_trusted_time(
                    self.window
                        .before(validity.valid_until())
                        .unwrap_or(self.window.sampled),
                );
                if self.window.now().is_none() {
                    validity.limit_to_trusted_time(self.window.sampled);
                }
                if validity.remaining().is_none() && !decision.is_denial() {
                    return UnifiedPolicyDecision::Pending {
                        reason: UnifiedPendingReason::Changed,
                    };
                }
            }
            _ => {}
        }
        decision
    }
    pub(super) fn page(
        &self,
        after: Option<Id>,
        validity: &mut policy_engine::UnifiedDecisionValidity,
    ) -> Option<Vec<astral_db::unified_candidate::RuleSetDetailCandidate>> {
        let tenant = self.session.facts.identity.tenant_id;
        let ids = self.image.root.page_ids(tenant, after);
        validity.protect_page(&self.image.checkpoint, tenant, &ids)?;
        let now = self.window.now()?;
        ids.into_iter()
            .map(|id| Some(self.image.root.detail(tenant, id, now).ok()?.into_detail()))
            .collect()
    }
    pub(super) fn tree(&self) -> std::num::NonZeroU64 {
        self.image.root.root().tree_generation()
    }
    pub(super) fn detail(&self, tenant: Id, set: Id) -> Option<PreparedDetail> {
        let detail = self
            .image
            .root
            .detail(tenant, set, self.window.now()?)
            .ok()?;
        PreparedDetail::from_parts(detail.boundary().clone(), detail.into_detail()).ok()
    }
}
impl Reads {
    // A request arriving on a peer may precede its local activation.
    pub(super) async fn acquire_card(
        &self,
        gateway: &VerifiedUnifiedGatewayContext,
        card: Id,
        budget: Duration,
    ) -> Option<(Read, astral_db::unified_candidate::UserCardDetailCandidate)> {
        let ready = async {
            loop {
                let changed = self.changed.notified();
                let Some(read) = self.capture_read(gateway) else {
                    // An absent issuer session cannot be recovered from a peer.
                    self.current.load().session(&gateway.context().token_id)?;
                    changed.await;
                    continue;
                };
                if let Some(detail) = read
                    .image
                    .root
                    .card_detail(read.session.facts.identity.tenant_id, card)
                {
                    let expected = read.image.clone();
                    let pinned = self.bind(gateway, || Some(read))?;
                    return Arc::ptr_eq(&pinned.image, &expected).then_some((pinned, detail));
                }
                drop(read);
                changed.await;
            }
        };
        tokio::time::timeout(budget, ready).await.ok()?
    }

    /// Queue a newly arrived detail request only before its first root
    /// capture. Already issued observations are never refreshed. The
    /// caller owns the original transport deadline and cancels this wait.
    pub(super) async fn await_detail(
        &self,
        fence: &policy_engine::unified_request_fence::LocalRequestFence,
        tenant: Id,
        rule_set: Id,
    ) -> Option<()> {
        loop {
            // notify_waiters remembers notifications after future creation,
            // even when publication finishes before the first poll.
            let changed = self.changed.notified();
            if !fence.rule_set_publication_pending(tenant, rule_set).ok()? {
                return Some(());
            }
            changed.await;
        }
    }

    pub(super) fn acquire(&self, gateway: &VerifiedUnifiedGatewayContext) -> Option<Read> {
        self.bind(gateway, || self.capture_read(gateway))
    }
    fn bind(
        &self,
        gateway: &VerifiedUnifiedGatewayContext,
        capture: impl FnOnce() -> Option<Read>,
    ) -> Option<Read> {
        let pinned =
            astral_common::unified_runtime::request_replica(
                || {
                    let read = capture()?;
                    let deadline = read.window.until;
                    Some((
                        RequestRead {
                            directory: self.current.clone(),
                            gateway: gateway.context().clone(),
                            read,
                        },
                        deadline,
                    ))
                },
                |bound| {
                    Arc::ptr_eq(&bound.directory, &self.current)
                        && &bound.gateway == gateway.context()
                        && bound.read.window.now().is_some_and(|now| {
                            now < bound.read.session.facts.dependency.valid_until
                        })
                },
            )?;
        Some(pinned.read.clone())
    }

    fn capture_read(&self, gateway: &VerifiedUnifiedGatewayContext) -> Option<Read> {
        let c = gateway.context();
        let snapshot = self.current.load();
        let session = snapshot.session(&c.token_id)?;
        let serving = &snapshot.serving;
        let mut window = self.clock.capture()?;
        window.until = window.before(session.facts.dependency.valid_until)?;
        if session.facts.identity != c.identity
            || session.facts.dependency.token != gateway.candidate_token_session()
            || session.facts.dependency.valid_until <= window.now()?
        {
            return None;
        }
        #[cfg(feature = "test-support")]
        tracing::event!(name:"replica",target:"astral::read_phase",tracing::Level::TRACE,boundary=true);
        Some(Read {
            image: serving.image.clone(),
            session,
            window,
        })
    }
    async fn register(
        &self,
        a: &Authority,
        LocalSessionNotice(id, token, issuance): LocalSessionNotice,
        response: axum::response::Response,
    ) -> Result<axum::response::Response, Error> {
        let fence = a.local_request_fence.as_ref().ok_or(Error)?;
        let window = self.clock.capture().ok_or(Error)?;
        let now = window.now().ok_or(Error)?;
        if self
            .current
            .load()
            .serving
            .image
            .root
            .identify(id.user_id, id.user_card_id, now)
            != Some(id)
            || token.token_expires_at <= now
        {
            return Err(Error);
        }
        use sha2::{Digest, Sha256};
        let facts = SessionDependencyCandidate {
            identity: id,
            coverage: astral_db::unified_candidate::CaptureCoverage::Unknown,
            dependency: policy_engine::unified_rules::CandidateSessionDependency {
                token,
                valid_until: token.token_expires_at,
                source_facts_hash: Sha256::new()
                    .chain_update(b"astral/local-issued-session/v3\0")
                    .chain_update(token.token_digest)
                    .chain_update(id.user_id.as_bytes())
                    .chain_update(id.user_card_id.as_bytes())
                    .chain_update(id.tenant_id.as_bytes())
                    .finalize()
                    .into(),
            },
        };
        let expires = window.before(facts.dependency.valid_until).ok_or(Error)?;
        let binding = token.binding;
        let scopes = [
            LocalFenceScope::Session {
                session: binding.session_id,
            },
            LocalFenceScope::SessionFamily {
                family: binding.family_id,
            },
            LocalFenceScope::PrincipalSessions { user: id.user_id },
        ];
        // Compare against the original generation while holding a
        // registration through sealing. Isolation,
        // owner replacement or any intervening scope change rejects the login.
        let current = fence.memory_checkpoint().ok_or(Error)?;
        let mut output = scopes.to_vec();
        output.push(LocalFenceScope::Card {
            tenant: id.tenant_id,
            card: id.user_card_id,
        });
        let original = issuance.ok_or(Error)?;
        output.push(LocalFenceScope::Tenant {
            tenant: id.tenant_id,
        });
        output.sort_unstable();
        if !original
            .dependencies()
            .iter()
            .map(|(key, _)| *key)
            .eq(output)
        {
            return Err(Error);
        }
        fence.recheck(&original).map_err(|_| Error)?;
        let checkpoint = fence.seal_memory(current, &scopes).ok_or(Error)?;
        if !self
            .current
            .register(now, Arc::new(Session { checkpoint, facts }), || {
                fence.recheck(&original).is_ok()
            })
        {
            return Err(Error);
        }
        astral_common::unified_gateway::guarded_response::hold_session_response(
            response,
            fence.clone(),
            original,
            expires,
        )
        .map_err(|_| Error)
    }
    fn transactions(
        &self,
        node: Arc<GovernanceFenceNode>,
        database: [u8; 32],
        control: Arc<Control>,
        router: Router,
    ) -> Router {
        use astral_db::unified_policy_snapshot::{scope_replica, TransactionReplica};
        let reads = self.clone();
        router.layer(axum::middleware::from_fn(
            move |req: Request, next: Next| {
                let reads = reads.clone();
                let node = node.clone();
                let control = control.clone();
                let fence = control.owner().fence().clone();
                async move {
                    if node.check_replica_owner().is_err() {
                        return astral_common::unified_runtime::retired_request().await;
                    }
                    let Some(time) = reads.clock.capture() else {
                        return astral_common::unified_runtime::retired_request().await;
                    };
                    let Some(now) = time.now() else {
                        return astral_common::unified_runtime::retired_request().await;
                    };
                    let admitted =
                        astral_common::unified_gateway::HostedGatewayContext::admission_tenant()
                            .map(|id| (id, now, reads.current.load().serving.image.root.clone()));
                    let resolve = Arc::new(
                        move |gateway: &VerifiedUnifiedGatewayContext, admission: bool| {
                            node.check_replica_owner().ok()?;
                            let c = gateway.context();
                            let snapshot = reads.current.load();
                            let session = snapshot.session(&c.token_id)?;
                            if session.facts.identity != c.identity
                                || session.facts.dependency.token
                                    != gateway.candidate_token_session()
                            {
                                return None;
                            }
                            let root = &snapshot.serving.image.root;
                            if admission {
                                let now = match &admitted {
                                    Some((tenant, now, initial))
                                        if *tenant == c.identity.tenant_id
                                            && (Arc::ptr_eq(initial, root)
                                                || root
                                                    .root()
                                                    .extends_by_creation(initial.root())) =>
                                    {
                                        *now
                                    }
                                    Some(_) => return None,
                                    None => time.now()?,
                                };
                                if now >= session.facts.dependency.valid_until
                                    || Instant::now()
                                        >= time.before(session.facts.dependency.valid_until)?
                                {
                                    return None;
                                }
                            }
                            let token = session.facts.dependency.token.binding;
                            let scopes = [
                                LocalFenceScope::Session {
                                    session: token.session_id,
                                },
                                LocalFenceScope::SessionFamily {
                                    family: token.family_id,
                                },
                                LocalFenceScope::PrincipalSessions {
                                    user: c.identity.user_id,
                                },
                            ];
                            // A session replaced by rotation or credential revocation
                            // cannot revive merely because its rows still exist.
                            if !fence.stamp_current(&session.checkpoint, &scopes)
                                || Instant::now()
                                    >= time.before(session.facts.dependency.valid_until)?
                            {
                                return None;
                            }
                            Some(TransactionReplica {
                                root: root.clone(),
                                database,
                                session: session.facts,
                                observed_at: time.now()?,
                            })
                        },
                    );
                    control.scope(scope_replica(resolve, next.run(req))).await
                }
            },
        ))
    }
    fn identity(&self, a: Arc<Authority>, router: Router) -> Router {
        let reads = self.clone();
        router.layer(axum::middleware::from_fn(
            move |req: Request, next: Next| {
                let a = a.clone();
                let reads = reads.clone();
                async move {
                    let mut response =
                        astral_db::unified_rollback_request_guard::replica::in_authority(
                            a.clone(),
                            next.run(req),
                        )
                        .await;
                    if let Some(notice) = response.extensions_mut().remove::<LocalSessionNotice>() {
                        if response.status().is_success() {
                            if let Ok(held) = reads.register(&a, notice, response).await {
                                return held;
                            }
                        }
                        return astral_common::unified_runtime::retired_request().await;
                    }
                    response
                }
            },
        ))
    }
}

struct Worker;
impl Authority {
    /// Persistent operations retained by the memory routes still need live
    /// rollback checks on both sides. Pure local allows never call this.
    pub(super) async fn read_source_observation(
        &self,
    ) -> Result<Option<astral_db::unified_rollback_source::SourceRollbackObservation>, Error> {
        if !self.distributed_governance_required {
            return Ok(None);
        }
        let guard = self.rollback_request_guard.get().ok_or(Error)?;
        guard.verified_head().await.map(Some).map_err(|error| {
            tracing::error!(?error, "partition source witness rejected operation");
            Error
        })
    }
}

impl Worker {
    async fn build(
        a: &Authority,
        node: &GovernanceFenceNode,
        guard: &UnifiedRollbackRequestGuard,
    ) -> anyhow::Result<Arc<Image>> {
        let budget = node.replica_budget().await?;
        let checkpoint = a
            .local_request_fence
            .as_ref()
            .and_then(|f| f.memory_checkpoint())
            .ok_or_else(|| anyhow::anyhow!("missing local admission"))?;
        use astral_db::memory_v1_candidate_loader::headroom;
        let candidate = Arc::new(
            guard
                .capture_replica(budget, headroom::headroom, Duration::from_secs(90))
                .await?,
        );
        anyhow::ensure!(
            candidate.registry().generation() == a.registry_generation
                && candidate.registry().content_hash() == &a.registry_hash,
            "unexpected registry"
        );
        let mut anchors = Vec::new();
        for scope in candidate.publication_changes()? {
            anchors.push(match scope.kind {
                PublicationScopeKind::CardBindings => a.resolve_card_anchor(scope).await?,
                PublicationScopeKind::SharedRuleSet => a.resolve_rule_set_anchor(scope).await?,
            });
        }
        let root = guard
            .verify_replica_publications(
                candidate,
                None,
                &a.database,
                &anchors,
                &a.governance_admission_verifier()?,
                a.limits.timeout,
            )
            .await?;
        Ok(Arc::new(Image {
            root: Arc::new(root),
            checkpoint: Arc::new(checkpoint),
        }))
    }
}

pub(crate) type HostedIdentity = (
    uuid::Uuid,
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<Router>,
    tokio::sync::oneshot::Sender<(Router, astral_common::unified_runtime::AdmissionClock)>,
);
impl Authority {
    pub(crate) async fn restore_from_member(
        &self,
        cluster: &astral_generation::Cluster,
    ) -> anyhow::Result<Arc<PublishedReplica>> {
        use astral_db::memory_v1_candidate_loader::{headroom, CaptureBudget};
        let prefix = cluster.barrier().await?;
        anyhow::ensure!(
            prefix.recovering() == Some(cluster.instance())
                && prefix.root().is_some()
                && prefix.active().next().is_none(),
            "missing recovery prefix"
        );
        let data = cluster.peer_authority(&prefix).await?;
        let generation = self.registry_generation;
        let hash = self.registry_hash;
        let root = tokio::task::spawn_blocking(move || {
            let CaptureBudget {
                max_rows,
                max_bytes,
            } = headroom::capture_budget().ok_or_else(|| anyhow::anyhow!("no rebuild budget"))?;
            anyhow::ensure!(data.len() <= max_bytes, "checkpoint too large");
            let budget = astral_authorization_root::memory_v1_hamt::CandidateBudget {
                max_table_rows: max_rows,
                max_bindings_per_read: max_rows,
            };
            Ok::<_, anyhow::Error>(PublishedReplica::restore_peer(
                &data,
                generation,
                hash,
                budget,
                headroom::headroom,
            )?)
        })
        .await??;
        anyhow::ensure!(
            Some(generations::commitment(&root)) == prefix.root(),
            "peer checkpoint differs from decision"
        );
        tracing::info!(
            activation = prefix.activation(),
            "rebuilt authority from admitted peer"
        );
        Ok(Arc::new(root))
    }
    pub(crate) async fn replica_router(
        self: Arc<Self>,
        node: Arc<GovernanceFenceNode>,
        control: Arc<Control>,
        peer: Option<Arc<PublishedReplica>>,
        identity: HostedIdentity,
        durable: Router,
    ) -> anyhow::Result<(
        Router,
        impl std::future::Future<Output = anyhow::Result<()>>,
    )> {
        anyhow::ensure!(
            self.distributed_governance_required && self.rollback_request_guard.get().is_some(),
            "distributed ownership required"
        );
        let restore =
            astral_generation::Phase::start("checkpoint_read", control.cluster().instance().boot);
        let image = if let Some(root) = peer {
            let checkpoint = control
                .owner()
                .fence()
                .memory_checkpoint()
                .ok_or_else(|| anyhow::anyhow!("rebuilding fence not current"))?;
            Arc::new(Image {
                root,
                checkpoint: Arc::new(checkpoint),
            })
        } else {
            let guard = self
                .rollback_request_guard
                .get()
                .ok_or_else(|| anyhow::anyhow!("missing cold seed guard"))?;
            tokio::time::timeout(Duration::from_secs(120), Worker::build(&self, &node, guard))
                .await??
        };
        restore.finish();
        let book = control.cluster().book();
        let image = if book
            .root()
            .is_some_and(|root| root != generations::root_id(&image))
        {
            generations::recovery::fetch(&control, &book, image).await?
        } else {
            image
        };
        drop(book);
        generations::await_initial_time(&control, &image).await?;
        let start = control.join(generations::root_id(&image)).await?;
        anyhow::ensure!(
            control.is_ready(),
            "generation invalid during root admission"
        );
        tracing::info!(
            activation = start.activation(),
            position = start.position(),
            "verified generation baseline"
        );
        let serving = Serving { image };
        let current = Arc::new(Current::new(control.owner(), serving)?);
        let (engine, issuer) = self.local_policy_engine()?;
        let reads = Reads {
            engine: Arc::new(engine),
            issuer: Arc::new(issuer),
            current,
            changed: Default::default(),
            clock: TimeSource::Live(control.clock().clone()),
        };
        let source = Arc::downgrade(&reads.current);
        let owner = Arc::downgrade(&control);
        control
            .cluster()
            .serve_authority(move |recipient, expected| {
                let owner = owner.upgrade()?;
                let current = source.upgrade()?.load();
                let image = &current.serving.image;
                // A term change may have closed all HTTP gates. A still-pinned
                // holder can serve the exact committed state for requalification.
                let prefix = owner.cluster().book();
                if !prefix.admitted(owner.cluster().instance())
                    || owner.clock().now().is_none()
                    || !(prefix.admitted(recipient) || prefix.recovering() == Some(recipient))
                    || prefix.root() != Some(expected)
                    || generations::root_id(image) != expected
                {
                    return None;
                }
                let root = image.root.clone();
                Some(Box::new(move || root.transfer().ok()))
            })?;
        self.replica_stage
            .set(Stage {
                control: control.clone(),
                reads: reads.clone(),
            })
            .map_err(|_| anyhow::anyhow!("duplicate replica owner"))?;
        {
            let (_, begin, rx, tx) = identity;
            begin
                .send(())
                .map_err(|_| anyhow::anyhow!("identity startup cancelled"))?;
            let clock = control.clock().clone();
            let source: astral_common::unified_runtime::AdmissionClock =
                Arc::new(move || clock.now());
            tx.send((
                reads.transactions(
                    node.clone(),
                    self.database.fingerprint(),
                    control.clone(),
                    reads.identity(self.clone(), rx.await?),
                ),
                source,
            ))
            .map_err(|_| anyhow::anyhow!("identity owner stopped"))?;
        }
        Ok((
            reads.transactions(
                node.clone(),
                self.database.fingerprint(),
                control.clone(),
                durable.merge(self.clone().memory_router(reads.clone())),
            ),
            generations::supervise(self, control, reads, start),
        ))
    }
}

#[cfg(feature = "test-support")]
impl Authority {
    pub(super) async fn fixture_replica(
        self: &Arc<Self>,
        bound: super::BoundUnifiedRequest,
        deadline: Instant,
    ) -> Result<Reads, Error> {
        if self.distributed_governance_required || self.rollback_request_guard.get().is_some() {
            return Err(Error);
        }
        let fence = self.local_request_fence.as_ref().ok_or(Error)?;
        let checkpoint = fence.memory_checkpoint().ok_or(Error)?;
        let baseline = fence.memory_checkpoint().ok_or(Error)?;
        let root = PublishedReplica::fixture(
            &self.pool,
            &self.database,
            &self.anchors.values().cloned().collect::<Vec<_>>(),
            &self.governance_admission_verifier().map_err(|_| Error)?,
            self.limits.timeout,
        )
        .await
        .map_err(|err| {
            eprintln!("fixture root unavailable {err:?}");
            Error
        })?;
        let id = bound.identity();
        let token = bound.token();
        let capture = astral_db::unified_session_candidate::capture_session_candidate(
            &self.pool,
            id,
            token,
            self.limits.timeout,
        )
        .await
        .map_err(|_| Error)?;
        let observed_us = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| Error)?
                .as_micros(),
        )
        .map_err(|_| Error)?;
        let window = ReadWindow {
            lower_us: observed_us,
            upper_us: observed_us,
            until: deadline,
            sampled: Instant::now(),
        };
        let facts = capture
            .dependency_candidate(window.now().ok_or_else(|| {
                eprintln!("fixture clock or lease expired");
                Error
            })?)
            .map_err(|err| {
                eprintln!("session {err:?}");
                Error
            })?;
        let checkpoint_session = fence
            .seal_memory(
                baseline,
                &[
                    LocalFenceScope::Session {
                        session: token.binding.session_id,
                    },
                    LocalFenceScope::SessionFamily {
                        family: token.binding.family_id,
                    },
                    LocalFenceScope::PrincipalSessions { user: id.user_id },
                ],
            )
            .ok_or(Error)?;
        let session = Arc::new(Session {
            checkpoint: checkpoint_session,
            facts,
        });
        let serving = Serving {
            image: Arc::new(Image {
                root: Arc::new(root),
                checkpoint: Arc::new(checkpoint),
            }),
        };
        let (engine, issuer) = self.local_policy_engine().map_err(|_| Error)?;
        let current =
            Arc::new(Current::fixture(serving, session, window.now().ok_or(Error)?).ok_or(Error)?);
        Ok(Reads {
            current,
            changed: Default::default(),
            clock: TimeSource::Fixture(window),
            engine: Arc::new(engine),
            issuer: Arc::new(issuer),
        })
    }
}

/// Shared by the APPLIED callback and the serving supervisor. A prepared
/// image is never readable until the exact root is activated.
pub(super) struct Stage {
    pub(super) control: Arc<Control>,
    pub(super) reads: Reads,
}
impl Stage {
    /// Only compare exact policy buckets at the checked predecessor. A
    /// changed editor predicate must be treated as a separate restriction.
    pub(super) fn proves_editor_rules_unchanged<'a>(
        &self,
        trusted: &super::TrustedUnifiedGovernanceRequest,
        actions: impl Iterator<
            Item = (
                &'a UnifiedPolicyRequest,
                &'a policy_engine::UnifiedMutationCandidate,
            ),
        >,
    ) -> Option<[u8; 32]> {
        use astral_types::unified_authorization::{GovernanceAction, RuleSetContent};
        use sha2::{Digest, Sha256};
        let batch = trusted.request().batch();
        let [one] = batch.changes() else { return None };
        let GovernanceAction::ReplaceRuleSetVersion {
            rule_set_id,
            version,
            ..
        } = &one.draft().action
        else {
            return None;
        };
        let previous = one.draft().expected_rule_set.as_ref()?;
        let (_, upper) = self.control.clock().now()?.seconds()?;
        let image = self.reads.current.load().serving.image.clone();
        let detail = image
            .root
            .detail(batch.target_tenant_id(), *rule_set_id, upper)
            .ok()?
            .into_detail();
        if detail.generation != previous.generation
            || detail.version != previous.current_version
            || detail.hash != previous.current_hash
        {
            return None;
        }
        let original = RuleSetContent::parse(&detail.content).ok()?;
        let mut h = Sha256::new()
            .chain_update(b"astral/editor-observation/v2\0")
            .chain_update(batch.digest())
            .chain_update(previous.current_hash);
        for (request, candidate) in actions {
            let resource = request.resource();
            let action = request.action();
            if !original
                .matching(resource, action)
                .eq(version.rules().matching(resource, action))
            {
                return None;
            }
            h.update(request.request_digest());
            h.update(candidate.evidence_digest());
        }
        Some(h.finalize().into())
    }
    pub(super) fn covers(
        &self,
        operation: Id,
        scopes: &[astral_db::unified_atomic_commit::AtomicScopeCurrentObservation],
    ) -> bool {
        let current = self.reads.current.load();
        !scopes.is_empty()
            && scopes.iter().all(|s| {
                current
                    .staged(operation)
                    .is_some_and(|image| image.root.matches_publication(s))
            })
    }

    pub(super) async fn applied(
        &self,
        operation: Id,
        a: &Authority,
        scopes: &[astral_db::unified_atomic_commit::AtomicScopeCurrentObservation],
    ) -> bool {
        let _ = a;
        self.covers(operation, scopes)
    }
}
impl Read {
    pub(super) fn sdk_root(&self) -> Arc<PublishedReplica> {
        self.image.root.clone()
    }
    pub(super) fn sdk_expiry(&self) -> Option<(i64, Instant)> {
        let until = self.session.facts.dependency.valid_until.min(
            self.image
                .root
                .subject_expiry(self.session.facts.identity, self.window.now()?)?,
        );
        Some((until, self.window.before(until)?))
    }
    pub(super) fn sdk_capture(
        &self,
        a: &Authority,
        bound: &astral_common::unified_gateway::BoundUnifiedRequest,
        request: &UnifiedPolicyRequest,
        digest: [u8; 32],
        register: bool,
    ) -> Result<UnifiedPolicyEvidence, Error> {
        let now = self.window.now().ok_or(Error)?;
        let issued = bound.gateway().context().issued_at_ms;
        if now < issued / 1000
            || now.saturating_mul(1000).abs_diff(issued) > a.max_gateway_skew_ms.saturating_add(999)
            || self.sdk_expiry().is_none()
        {
            return Err(Error);
        }
        let evidence = self.image.root.sdk_evidence(
            bound,
            request,
            &self.session.facts,
            digest,
            now,
            a.limits.max_scopes,
        )?;
        if !register {
            return Ok(evidence);
        }
        evidence.with_replica_registration(
            request,
            a.local_request_fence.as_ref().ok_or(Error)?,
            &self.image.checkpoint,
            &self.session.checkpoint,
        )
    }
}

#[cfg(test)]
mod clock_tests {
    use super::*;
    #[test]
    fn gateway_second_must_be_reached_within_the_original_window() {
        let sampled = Instant::now();
        let mut window = ReadWindow {
            upper_us: 1_990_000,
            until: sampled + Duration::from_millis(200),
            lower_us: 1_975_000,
            sampled,
        };
        let floor = sampled + Duration::from_micros(25_027);
        assert!(window.advance(floor, 1000).unwrap().lower_us >= 2_000_000);
        assert!(
            window
                .advance(floor - Duration::from_micros(1), 1000)
                .unwrap()
                .lower_us
                < 2_000_000
        );
        assert_eq!(window.gateway_floor(2004), Some(floor));
        assert_eq!(window.gateway_floor(1940), Some(sampled));
        window.until = floor;
        assert_eq!(window.gateway_floor(2004), None);
        assert_eq!(window.gateway_floor(i64::MAX), None);
    }
}
