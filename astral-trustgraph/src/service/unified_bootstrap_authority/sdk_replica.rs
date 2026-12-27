//! Business I/O has an independently pinned writer. A missing serving
//! view, expired issuer session or stale checkpoint cannot consult cold SQL.
use super::UnifiedBootstrapSelfAuthority as Authority;
use astral_common::unified_gateway::{
    BoundUnifiedRequest, VerifiedUnifiedGatewayContext as Gateway,
};
use astral_db::{
    unified_sdk_mapping::{ReplicaProvider, SdkActor},
    UnifiedDatabaseAuthority,
};
use astral_types::unified_authorization::{AuthorizationId as Id, CandidateIdentity};
use policy_engine::{
    unified_rules::CandidateTokenSession, UnifiedPolicyEvidence,
    UnifiedPolicyRepositoryError as Error, UnifiedPolicyRequest,
};
use sqlx::{MySql, MySqlPool, Transaction};
use std::{sync::Arc, time::Instant};

pub(super) struct BusinessActor<'a, 'db> {
    tx: &'a mut Transaction<'db, MySql>,
    identity: CandidateIdentity,
    token: CandidateTokenSession,
    sets: Vec<Id>,
    pub until: i64,
    pub deadline: Instant,
}
impl<'db> SdkActor<'db> for BusinessActor<'_, 'db> {
    fn actor(&self) -> CandidateIdentity {
        self.identity
    }
    fn token(&self) -> CandidateTokenSession {
        self.token
    }
    fn rule_sets(&self) -> &[Id] {
        &self.sets
    }
    fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.tx
    }
}

impl Authority {
    pub(crate) async fn pin_sdk_writer(
        &self,
        registry: &astral_types::unified_authorization::RegistrySnapshot,
    ) -> anyhow::Result<()> {
        let url = std::env::var("ASTRAL_SDK_BUSINESS_DATABASE_URL")
            .map_err(|_| anyhow::anyhow!("missing SDK business writer"))?;
        let server = std::env::var("ASTRAL_SDK_BUSINESS_SERVER_ID")?.parse::<uuid::Uuid>()?;
        let name = std::env::var("ASTRAL_SDK_BUSINESS_DATABASE_NAME")?;
        let writer = UnifiedDatabaseAuthority::new(Id::from_bytes(*server.as_bytes()), name)?;
        anyhow::ensure!(
            writer != self.database,
            "SDK must use an independent business database"
        );
        let pool = sqlx::mysql::MySqlPoolOptions::new()
            .max_connections(16)
            .acquire_timeout(self.limits.timeout)
            .connect(&url)
            .await
            .map_err(|_| anyhow::anyhow!("SDK writer unavailable"))?;
        let mut tx = pool.begin().await?;
        writer.verify_in_tx(&mut tx).await?;
        tx.rollback().await?;
        self.sdk_writer
            .set((pool, writer, registry.clone()))
            .map_err(|_| anyhow::anyhow!("duplicate SDK writer"))
    }
    pub(super) fn sdk_pool(&self) -> &MySqlPool {
        #[cfg(any(test, feature = "test-support"))]
        if !self.distributed_governance_required && self.sdk_writer.get().is_none() {
            return &self.pool;
        }
        &self
            .sdk_writer
            .get()
            .expect("SDK writer pinned before route assembly")
            .0
    }
    pub(super) fn sdk_database(&self) -> &UnifiedDatabaseAuthority {
        #[cfg(any(test, feature = "test-support"))]
        if !self.distributed_governance_required && self.sdk_writer.get().is_none() {
            return &self.database;
        }
        &self
            .sdk_writer
            .get()
            .expect("SDK writer pinned before route assembly")
            .1
    }
    pub(super) async fn verify_sdk_audit(&self) -> anyhow::Result<()> {
        astral_db::unified_sensitive_read_audit::verify_sensitive_read_schema(
            self.sdk_pool(),
            self.sdk_database(),
            self.limits.timeout,
        )
        .await
        .map_err(|_| anyhow::anyhow!("SDK audit schema unavailable"))
    }
    pub(super) fn sdk_provider(self: &Arc<Self>) -> ReplicaProvider {
        let owner = Arc::downgrade(self);
        Arc::new(move |gateway| {
            let owner = owner.upgrade()?;
            let stage = owner.replica_stage.get()?;
            stage.control.admitted().ok()?;
            Some(stage.reads.acquire(gateway)?.sdk_root())
        })
    }
    pub(super) fn sdk_evidence(
        &self,
        bound: &BoundUnifiedRequest,
        request: &UnifiedPolicyRequest,
        digest: [u8; 32],
        register: bool,
    ) -> Result<UnifiedPolicyEvidence, Error> {
        let stage = self.replica_stage.get().ok_or(Error)?;
        stage.control.admitted().map_err(|_| Error)?;
        stage
            .reads
            .acquire(bound.gateway())
            .ok_or(Error)?
            .sdk_capture(self, bound, request, digest, register)
    }
    pub(super) async fn sdk_actor<'a, 'db>(
        &self,
        tx: &'a mut Transaction<'db, MySql>,
        gateway: &Gateway,
    ) -> Result<BusinessActor<'a, 'db>, Error> {
        let identity = gateway.context().identity;
        let token = gateway.candidate_token_session();
        #[cfg(any(test, feature = "test-support"))]
        if self.replica_stage.get().is_none() && !self.distributed_governance_required {
            let mut s = astral_db::unified_session_candidate::lock_access_session_candidate(
                tx,
                &self.database,
                gateway,
                gateway.context().issued_at_ms / 1000,
                self.limits.timeout,
            )
            .await
            .map_err(|_| Error)?;
            let until = s.dependency().dependency.valid_until;
            let sets = s
                .lock_actor_policy_scope(&self.database, self.limits.timeout)
                .await
                .map_err(|_| Error)?
                .rule_sets()
                .to_vec();
            return Ok(BusinessActor {
                tx,
                identity,
                token,
                sets,
                until,
                deadline: Instant::now() + self.limits.timeout,
            });
        }
        let stage = self.replica_stage.get().ok_or(Error)?;
        stage.control.admitted().map_err(|_| Error)?;
        let read = stage.reads.acquire(gateway).ok_or(Error)?;
        let (until, deadline) = read.sdk_expiry().ok_or(Error)?;
        Ok(BusinessActor {
            tx,
            identity,
            token,
            sets: Vec::new(),
            until,
            deadline,
        })
    }
}

impl Authority {
    pub(super) async fn sdk_denial(
        &self,
        intent: &policy_engine::UnifiedDenyAuditIntent,
    ) -> Result<policy_engine::UnifiedDenyAuditReceipt, Error> {
        #[cfg(any(test, feature = "test-support"))]
        if !self.distributed_governance_required && self.replica_stage.get().is_none() {
            return astral_db::unified_deny_audit::UnifiedPolicyDenyAuditStore::new(
                self.sdk_pool(),
                self.sdk_database(),
                self.limits.timeout,
            )
            .map_err(|_| Error)?
            .persist(intent)
            .await
            .map_err(|_| Error);
        }
        self.replica_stage
            .get()
            .ok_or(Error)?
            .control
            .record_denial(intent)
            .await
            .map_err(|_| Error)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) async fn sdk_fixture(
        &self,
        tx: &mut Transaction<'_, MySql>,
        bound: &BoundUnifiedRequest,
        request: &UnifiedPolicyRequest,
        authority_digest: [u8; 32],
        sets: &[Id],
    ) -> Result<UnifiedPolicyEvidence, Error> {
        use astral_db::unified_policy_snapshot::{UnifiedPolicyScopes, UnifiedPolicySnapshotPins};
        use astral_types::unified_authorization::{PublicationScope, PublicationScopeKind};
        if self.distributed_governance_required {
            return Err(Error);
        }
        let actor = bound.identity();
        let card = PublicationScope {
            tenant_id: actor.tenant_id,
            aggregate_id: actor.user_card_id,
            kind: PublicationScopeKind::CardBindings,
        };
        let rule_sets: Vec<_> = sets
            .iter()
            .map(|set| PublicationScope {
                tenant_id: actor.tenant_id,
                aggregate_id: *set,
                kind: PublicationScopeKind::SharedRuleSet,
            })
            .collect();
        let pins = UnifiedPolicySnapshotPins {
            database: self.sdk_database(),
            governance_public_key: self.signer.verifying_key().to_bytes(),
            registry_generation: self.registry_generation,
            registry_hash: self.registry_hash,
            anchors: &self.anchors,
            limits: self.limits,
            max_gateway_skew_ms: self.max_gateway_skew_ms,
        };
        self.capture_locked_source(
            tx,
            &pins,
            super::source_policy::LockedCandidateInput {
                bound,
                request,
                scopes: UnifiedPolicyScopes {
                    card,
                    rule_sets: &rule_sets,
                },
                authority_digest,
            },
        )
        .await
    }
}
