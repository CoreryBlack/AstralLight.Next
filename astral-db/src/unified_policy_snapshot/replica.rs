//! Transactional operations reuse the issuing node's published graph.
//! The transaction still owns target locks, session currency and durable fences.
use super::{UnifiedPolicyScopes, UnifiedPolicySnapshotPins};
use crate::{
    unified_rollback_request_guard::replica::PublishedReplica,
    unified_session_candidate::SessionDependencyCandidate,
};
use astral_common::unified_gateway::{BoundUnifiedRequest, VerifiedUnifiedGatewayContext};
use astral_types::unified_authorization::{PublicationScopeKind, RuleVersionRead};
use policy_engine::{
    unified_rules::CandidateSessionDependency, UnifiedPolicyEvidence,
    UnifiedPolicyRepositoryError as Error, UnifiedPolicyRequest,
};
use std::{cell::OnceCell, sync::Arc, time::Instant};

pub struct TransactionReplica {
    pub root: Arc<PublishedReplica>,
    pub database: [u8; 32],
    pub session: SessionDependencyCandidate,
    pub observed_at: i64,
}

type Resolve =
    dyn Fn(&VerifiedUnifiedGatewayContext, bool) -> Option<TransactionReplica> + Send + Sync;
struct Owner {
    resolve: Arc<Resolve>,
    rows: std::cell::RefCell<super::LockedActorRows>,
    root: OnceCell<(
        Arc<PublishedReplica>,
        astral_common::unified_gateway::UnifiedGatewayContext,
        CandidateSessionDependency,
    )>,
}
tokio::task_local! {static OWNER: Owner;}
pub async fn scope_replica<F: std::future::Future>(resolve: Arc<Resolve>, handler: F) -> F::Output {
    OWNER
        .scope(
            Owner {
                resolve,
                rows: Default::default(),
                root: OnceCell::new(),
            },
            handler,
        )
        .await
}

pub(super) struct Pinned(TransactionReplica);
pub(super) fn current(bound: &BoundUnifiedRequest) -> Option<Result<Pinned, Error>> {
    OWNER
        .try_with(|owner| {
            let mut pin =
                (owner.resolve)(bound.gateway(), owner.root.get().is_none()).ok_or(Error)?;
            let (root, gateway, session) = owner.root.get_or_init(|| {
                (
                    pin.root.clone(),
                    bound.gateway().context().clone(),
                    pin.session.dependency,
                )
            });
            if (!Arc::ptr_eq(root, &pin.root) && !pin.root.root().extends_by_creation(root.root()))
                || gateway != bound.gateway().context()
                || *session != pin.session.dependency
            {
                tracing::warn!("transaction replica binding changed");
                return Err(Error);
            }
            // Keep the original evidence even when another request has
            // published a disjoint creation during our transaction.
            pin.root = root.clone();
            Ok(Pinned(pin))
        })
        .ok()
}

impl Pinned {
    pub(super) fn capture(
        &self,
        pins: &UnifiedPolicySnapshotPins<'_>,
        bound: &BoundUnifiedRequest,
        request: &UnifiedPolicyRequest,
        scopes: UnifiedPolicyScopes<'_>,
        digest: [u8; 32],
    ) -> Result<UnifiedPolicyEvidence, Error> {
        let started = Instant::now();
        let Self(pin) = self;
        let root = pin.root.root();
        let actor = bound.identity();
        if root.registry().generation() != pins.registry_generation
            || root.registry().content_hash() != &pins.registry_hash
        {
            return Err(Error);
        }
        // The caller still holds the exact actor, mapping and target in its
        // transaction. No source row can grant authority. Every recheck
        // obtains a live issuer stamp and the original UTC horizon.
        let session = &pin.session;
        let now = pin.observed_at;
        if pin.database != pins.database.fingerprint()
            || session.identity != actor
            || session.dependency.token != bound.token()
            || now <= 0
            || now >= session.dependency.valid_until
            || now
                .checked_mul(1000)
                .ok_or(Error)?
                .abs_diff(bound.gateway().context().issued_at_ms)
                > pins.max_gateway_skew_ms.saturating_add(999)
            || !root.active_subject(
                *actor.user_id.as_bytes(),
                *actor.identity_card_id.as_bytes(),
                *actor.tenant_id.as_bytes(),
                *actor.user_card_id.as_bytes(),
                now,
            )
        {
            tracing::warn!("transaction replica qualification lost");
            return Err(Error);
        }
        OWNER
            .try_with(|owner| {
                let mut rows = owner.rows.try_borrow_mut().map_err(|_| Error)?;
                let full = rows.slot(RuleVersionRead::Full);
                if full.is_none() {
                    *full = Some(Box::new(root.card_source(actor, now).map_err(|_| Error)?));
                }
                let source = rows
                    .slot(request.rule_version_read())
                    .as_deref_mut()
                    .ok_or(Error)?;
                if source.observed_at > now {
                    return Err(Error);
                }
                // Reuse only immutable facts, after the live root, session and
                // subject were rechecked for this challenge.
                source.observed_at = now;
                if source.requested != actor
                    || source.bindings.len() > pins.limits.max_bindings
                    || scopes.rule_sets.len() != source.rules.rule_sets.len()
                    || scopes.rule_sets.iter().any(|s| {
                        s.kind != PublicationScopeKind::SharedRuleSet
                            || s.tenant_id != actor.tenant_id
                            || !source.rules.rule_sets.contains_key(&s.aggregate_id)
                    })
                    || scopes
                        .rule_sets
                        .iter()
                        .map(|s| s.aggregate_id)
                        .collect::<std::collections::BTreeSet<_>>()
                        .len()
                        != scopes.rule_sets.len()
                {
                    tracing::warn!("transaction replica locked scopes disagree");
                    return Err(Error);
                }
                pin.root
                    .replica_evidence(bound, request, session, digest, (now, started), source)
                    .inspect_err(|_| tracing::warn!("transaction replica evidence incomplete"))
            })
            .map_err(|_| Error)?
    }
}
