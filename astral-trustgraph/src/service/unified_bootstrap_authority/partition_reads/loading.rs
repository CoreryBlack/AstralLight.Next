//! A lease brackets a group of ready requests for one tenant. Each slot
//! keeps its own observation, target, session, checkpoint and challenge.
//! Only the directory owner installs the results, after closing the bracket.
use super::{
    capture_bound_unified_snapshot_at_database_time, Error, Id, Input, LeaseError, LoadError,
    Loaded, Owner, PartitionLease, Payload, Slot, Worker, LOAD_BUDGET,
};
use futures_util::future::join_all;
use policy_engine::{UnifiedPolicyEvidence, UnifiedPolicyRequest};
use std::{sync::Arc, time::Instant};

fn current(input: &Input) -> bool {
    input
        .gateway()
        .local_transport_deadline()
        .is_some_and(|d| Instant::now() < d)
}

impl Worker {
    fn eligible(&self, input: &Input) -> bool {
        let key = input.key();
        if !current(input) || !self.directory.has_room(key) {
            return false;
        }
        // A negative precheck only. Do not compete with a draining publisher
        // for its membership row. The install checkpoint still covers discovery.
        match input {
            Input::Detail(_, target) => self
                .authority
                .local_request_fence
                .as_ref()
                .is_some_and(|f| f.rule_set_publication_pending(key.tenant, *target) == Ok(false)),
            _ => true,
        }
    }

    async fn capture_baseline(
        &self,
        input: &Input,
    ) -> Result<(UnifiedPolicyRequest, UnifiedPolicyEvidence, Payload), LoadError> {
        let a = &self.authority;
        let audit = Id::from_bytes(*uuid::Uuid::new_v4().as_bytes());
        let (request, facts, payload) = match input {
            Input::Context(gateway) | Input::Collection(gateway) => {
                let (req, payload) = if matches!(input, Input::Collection(_)) {
                    let tree = astral_db::unified_candidate::collection_tree_generation(
                        &a.read_pool,
                        &a.database,
                    )
                    .await
                    .map_err(|_| Error)?;
                    (
                        a.collection_actor(gateway, tree).map_err(|_| Error)?,
                        Payload::Collection(tree),
                    )
                } else {
                    (a.self_actor(gateway).map_err(|_| Error)?, Payload::Context)
                };
                let bound = &req.bound;
                let request = req
                    .policy_request(audit, a.limits.timeout)
                    .map_err(|_| Error)?;
                let anchors = req.anchors().await?;
                let snapshot = capture_bound_unified_snapshot_at_database_time(
                    &a.read_pool,
                    &a.database,
                    bound,
                    &anchors,
                    a.shared_rules.read_index.read_plan(),
                    a.limits,
                )
                .await
                .map_err(|_| Error)?;
                if let Payload::Collection(tree) = payload {
                    if snapshot.source().generations.tenant_tree != Some(tree) {
                        return Err(LoadError::Unavailable);
                    }
                }
                let facts = a.checked_snapshot_facts(bound, &request, &anchors, &snapshot)?;
                (request, facts, payload)
            }
            Input::Detail(gateway, set) => {
                let (request, facts, target) =
                    a.capture_memory_detail(gateway, *set, audit).await?;
                (request, facts, Payload::Detail(Arc::new(target)))
            }
        };
        Ok((request, facts, payload))
    }

    async fn load_group(
        &self,
        inputs: &[&Input],
    ) -> Result<Vec<Result<Loaded, LoadError>>, LoadError> {
        let a = &self.authority;
        let tenant = inputs.first().ok_or(Error)?.key().tenant;
        if inputs.iter().any(|input| input.key().tenant != tenant) {
            return Err(LoadError::Unavailable);
        }
        let fence = a.local_request_fence.as_ref().ok_or(Error)?;
        let (epoch, position, deadline, mut lease) = match &self.owner {
            Owner::Cluster(node, sessions) => {
                let lease =
                    self.lease(node, sessions, tenant)
                        .await
                        .map_err(|error| match error {
                            LeaseError::AwaitingPublisher => LoadError::AwaitingPublisher,
                            LeaseError::Blocked
                            | LeaseError::Unknown
                            | LeaseError::Publishing { .. } => LoadError::Unavailable,
                        })?;
                (
                    lease.epoch,
                    lease.head.checkpoint.generation.get(),
                    lease.deadline,
                    Some(lease),
                )
            }
            #[cfg(feature = "test-support")]
            Owner::Fixture(deadline) => (1, 1, *deadline, None),
        };
        let slots: Vec<_> = inputs
            .iter()
            .map(|_| {
                Arc::new(Slot::new(
                    fence.clone(),
                    self.signer.clone(),
                    a.shared_rules.read_index.clone(),
                ))
            })
            .collect();
        // Join only jobs already ready in the same scheduling turn. No sleep
        // to fill a batch, no detached work or directory writes during I/O.
        let captures = join_all(inputs.iter().zip(&slots).map(|(&input, slot)| async move {
            let install = slot.begin_install(epoch, position, deadline)?;
            let observation = self.capture_baseline(input).await?;
            Ok::<_, LoadError>((input, slot, install, observation))
        }))
        .await;
        if captures.iter().all(Result::is_err) {
            return Err(LoadError::Unavailable);
        }
        if let (Owner::Cluster(node, sessions), Some(before)) = (&self.owner, lease) {
            let after = self
                .lease(node, sessions, tenant)
                .await
                .map_err(|_| Error)?;
            let deadline = before.continuous_deadline(&after).ok_or(Error)?;
            lease = Some(PartitionLease { deadline, ..after });
        }
        Ok(captures
            .into_iter()
            .map(|capture| {
                let (input, slot, mut install, (request, facts, payload)) = capture?;
                if !current(input) {
                    return Err(LoadError::Unavailable);
                }
                if let Some(term) = lease {
                    install.limit_deadline(term.deadline);
                }
                install.publish(&request, facts)?;
                Ok(Loaded {
                    slot: slot.clone(),
                    lease,
                    payload,
                })
            })
            .collect())
    }

    pub(super) async fn initialize(&self, inputs: &[&Input]) -> Vec<Result<(), LoadError>> {
        let started = Instant::now();
        let mut results = vec![Err(LoadError::Unavailable); inputs.len()];
        let mut to_load = Vec::new();
        let mut indices = Vec::new();
        for (i, &input) in inputs.iter().enumerate() {
            if self.directory.get(input.key()).is_some() {
                results[i] = Ok(());
            } else if self.eligible(input) {
                indices.push(i);
                to_load.push(input);
            }
        }
        if to_load.is_empty() {
            return results;
        }
        let width = to_load.len();
        metrics::histogram!("astral_partition_load_group_size").record(width as f64);
        let loaded = tokio::time::timeout(LOAD_BUDGET, self.load_group(&to_load))
            .await
            .unwrap_or(Err(LoadError::Unavailable));
        match loaded {
            Ok(items) => {
                for (i, item) in indices.into_iter().zip(items) {
                    results[i] = item.and_then(|loaded| {
                        self.directory
                            .install(inputs[i].key(), loaded)
                            .then_some(())
                            .ok_or(LoadError::Unavailable)
                    });
                }
            }
            Err(error) => {
                for i in indices {
                    results[i] = Err(error);
                }
            }
        }
        if width > 1 && results.iter().all(Result::is_ok) {
            tracing::debug!(width, "partition read group confirmed");
        }
        for result in &results {
            let outcome = match result {
                Ok(()) => "ready",
                Err(LoadError::Unavailable) => "blocked",
                Err(LoadError::AwaitingPublisher) => "awaiting_publisher",
            };
            metrics::counter!("astral_partition_load_total","outcome"=>outcome).increment(1);
            metrics::histogram!("astral_partition_load_seconds","outcome"=>outcome)
                .record(started.elapsed().as_secs_f64());
            tracing::debug!(
                outcome,
                width,
                elapsed_ms = started.elapsed().as_millis() as u64,
                "partition read baseline"
            );
        }
        results
    }
}
