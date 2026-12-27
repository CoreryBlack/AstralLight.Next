//! In-process node consuming exact session PREPARE and PUBLISHED outbox bytes.
//! The transport is local. Both acknowledgements use the durable node protocol.
use super::UnifiedBootstrapSelfAuthority;
use astral_db::unified_content_mirror::ContentMirrorLimits;
use astral_trustgraph::service::unified_bootstrap_authority::FenceContentBounds;
use std::{num::NonZeroU64, sync::Arc, time::Duration};

use super::CAPTURE_DEADLINE;
use astral_db::{
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
    unified_governance_fence::{GovernanceFenceVerifier, SessionFenceVerifier},
    UnifiedDatabaseAuthority,
};
use astral_identity::auth::unified::{
    SessionBarrierAuthorityPins, SessionBarrierRelayAuthorities, UnifiedSessionFenceSigner,
};
use astral_trustgraph::service::unified_governance_fence_node::{
    GovernanceFenceNode, GovernanceFenceNodeConfig,
};
use astral_types::unified_authorization::AuthorizationId;
use ed25519_dalek::SigningKey;
use policy_engine::unified_request_fence::LocalRequestFence;
use sqlx::MySqlPool;

pub(super) struct Participant {
    authority: UnifiedBootstrapSelfAuthority,
    node: GovernanceFenceNode,
    verifier: Arc<SessionFenceVerifier>,
}

pub(super) async fn setup(
    pool: &MySqlPool,
    database: &UnifiedDatabaseAuthority,
    authority: UnifiedBootstrapSelfAuthority,
) -> (SessionBarrierAuthorityPins, Participant) {
    let (membership, incarnation) = crate::snapshot::ruleset_fixture::member(pool, database).await;
    sqlx::query("INSERT INTO unified_auth_sf_cluster_state (cluster_id,barrier_count,revision) VALUES (?,0,1)")
        .bind(membership.cluster_id().as_bytes().as_slice()).execute(pool).await.unwrap();
    let governance_key = SigningKey::from_bytes(&[43; 32]).verifying_key().to_bytes();
    let signer = UnifiedSessionFenceSigner::new([63; 32]).unwrap();
    let verifier = Arc::new(
        SessionFenceVerifier::new(
            database.fingerprint(),
            membership.clone(),
            signer.verification_key(),
        )
        .unwrap(),
    );
    let fence = Arc::new(LocalRequestFence::new(32, 16).unwrap());
    fence
        .record_externally_reconciled(&fence.recovery_checkpoint().unwrap())
        .unwrap();
    let node = GovernanceFenceNode::new(GovernanceFenceNodeConfig {
        pool: pool.clone(),
        database: database.clone(),
        membership: membership.clone(),
        node: membership.members()[0].node_id(),
        incarnation,
        generation: NonZeroU64::MIN,
        signing_seed: [51; 32],
        governance_key,
        fence: fence.clone(),
    })
    .unwrap();
    let pins = SessionBarrierAuthorityPins {
        relay_enabled: true,
        signer: Some(Arc::new(signer)),
        authorities: Some(Arc::new(SessionBarrierRelayAuthorities {
            governance_fence: Arc::new(
                GovernanceFenceVerifier::new(database.fingerprint(), membership.clone()).unwrap(),
            ),
            governance_admission: Arc::new(
                UnifiedGovernanceAdmissionVerifier::new(database.clone(), governance_key).unwrap(),
            ),
            session_fence: verifier.clone(),
            membership,
        })),
    };
    let authority = authority
        .with_local_request_fence(fence)
        .with_governance_fence_verifier(pins.authorities.as_ref().unwrap().governance_fence.clone())
        .unwrap();
    (
        pins,
        Participant {
            node,
            verifier,
            authority,
        },
    )
}

impl Participant {
    pub(super) async fn switch(
        &self,
        pool: &MySqlPool,
        operation: AuthorizationId,
        request: reqwest::RequestBuilder,
    ) -> reqwest::Response {
        let receive = async {
            let wire:Vec<u8>=tokio::time::timeout(CAPTURE_DEADLINE,async {
                loop {
                    if let Some(bytes)=sqlx::query_scalar("SELECT wire_bytes FROM unified_auth_sf_outbox WHERE operation_id=? AND notice_kind='PREPARE'")
                        .bind(operation.as_bytes().as_slice()).fetch_optional(pool).await.unwrap() {
                        break bytes;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }).await.expect("switch must persist PREPARE");
            let notice =
                astral_mq::unified_session_barrier::UnifiedSessionBarrierNotice::decode(&wire)
                    .unwrap();
            let prepared = self
                .node
                .prepare_session_message(
                    &self.verifier,
                    &wire,
                    Some(&notice.message_id().to_string()),
                    CAPTURE_DEADLINE,
                )
                .await
                .unwrap();
            assert_eq!(prepared.operation_id(), operation);
            self.node
                .persist_session_ack(&prepared, &self.verifier, CAPTURE_DEADLINE)
                .await
                .unwrap();
        };
        let (response, ()) = tokio::join!(request.send(), receive);
        let response = response.unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let wire:Vec<u8>=sqlx::query_scalar("SELECT wire_bytes FROM unified_auth_sf_outbox WHERE operation_id=? AND notice_kind='PUBLISHED'")
            .bind(operation.as_bytes().as_slice()).fetch_one(pool).await.unwrap();
        let notice =
            astral_mq::unified_session_barrier::UnifiedSessionBarrierNotice::decode(&wire).unwrap();
        let observed = self
            .node
            .observe_session_published_message(
                &self.verifier,
                &wire,
                Some(&notice.message_id().to_string()),
                CAPTURE_DEADLINE,
            )
            .await
            .unwrap();
        let limits =
            ContentMirrorLimits::new(100_000, 64 * 1024 * 1024, Duration::from_secs(60)).unwrap();
        let content = self
            .node
            .apply_session_published_content(
                &self.authority,
                observed,
                FenceContentBounds::new(limits),
                CAPTURE_DEADLINE,
            )
            .await
            .unwrap();
        let receipt = self
            .node
            .persist_session_published_content(
                &self.authority,
                &self.verifier,
                &content,
                CAPTURE_DEADLINE,
            )
            .await
            .unwrap();
        self.node
            .release_session_published_content(&self.authority, content, &receipt)
            .unwrap();
        response
    }
}
