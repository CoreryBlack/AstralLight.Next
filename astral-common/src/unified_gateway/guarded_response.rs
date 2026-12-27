//! Retain request validity through bounded HTTP body emission, including DB-only reads.
//!
//! The hosted gateway retains the same registration through socket flush.
//! A successful write never proves remote receipt.

use axum::{
    body::HttpBody,
    http::{
        header::{CONTENT_LENGTH, TRANSFER_ENCODING},
        StatusCode,
    },
    response::Response,
};
use policy_engine::{
    UnifiedDecisionValidity, UnifiedDeliveryPermit, UnifiedMutationCandidate, UnifiedPolicyDecision,
};
use std::{sync::Arc, time::Instant};

#[derive(Debug, Clone, Copy, thiserror::Error)]
#[error("authorization response is no longer valid")]
pub struct ResponseExpired;

/// A freshly issued or rotated token remains sensitive while queued in
/// Identity, Gateway, the HTTP body and the final socket buffer. Retain
/// the registration acquired against the checked session and its card.
pub fn hold_session_response(
    response: Response,
    fence: Arc<policy_engine::unified_request_fence::LocalRequestFence>,
    observed: policy_engine::unified_request_fence::LocalFenceObservation,
    expires: Instant,
) -> Result<Response, ResponseExpired> {
    let deadline = observed
        .service_deadline()
        .ok_or(ResponseExpired)?
        .min(expires);
    let now = Instant::now();
    let remaining = deadline
        .checked_duration_since(now)
        .ok_or(ResponseExpired)?;
    hold_at_terminal(
        response,
        Some(fence.terminal_gate()),
        (fence, observed),
        now,
        remaining,
        deadline,
        |(owner, registration)| owner.can_finish_response(registration),
    )
}

/// Exact deny-only actor scopes from an already verified Gateway context.
/// The owner must still validate the session against its authoritative writer.
pub fn gateway_actor_scopes(
    context: &crate::unified_gateway::UnifiedGatewayContext,
) -> [policy_engine::unified_request_fence::LocalFenceScope; 4] {
    use policy_engine::unified_request_fence::LocalFenceScope;
    [
        LocalFenceScope::Card {
            tenant: context.identity.tenant_id,
            card: context.identity.user_card_id,
        },
        LocalFenceScope::Session {
            session: context.session_id,
        },
        LocalFenceScope::SessionFamily {
            family: context.family_id,
        },
        LocalFenceScope::PrincipalSessions {
            user: context.identity.user_id,
        },
    ]
}

pub fn hold_denial_response(
    decision: UnifiedPolicyDecision,
    gateway_deadline: Instant,
) -> Result<Response, ResponseExpired> {
    let mut response = super::decision_http::denial_headers(&decision);
    if response.status() != StatusCode::FORBIDDEN || Instant::now() >= gateway_deadline {
        *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
        return Ok(response);
    }
    match decision {
        UnifiedPolicyDecision::Deny { validity, .. } => {
            hold_buffered_response(response, validity, gateway_deadline)
        }
        _ => Ok(response),
    }
}

/// Bound the lifetime even when the client stops polling. Unknown or expired
/// validity is rejected before headers are handed to the HTTP server.
pub fn hold_buffered_response(
    response: Response,
    validity: UnifiedDecisionValidity,
    gateway_deadline: Instant,
) -> Result<Response, ResponseExpired> {
    let checked_at = Instant::now();
    if validity.has_local_request_fence() {
        let permit = validity.acquire_delivery_permit().ok_or(ResponseExpired)?;
        let remaining = permit.remaining().ok_or(ResponseExpired)?;
        return hold_at_terminal(
            response,
            permit.terminal_gate(),
            permit,
            checked_at,
            remaining,
            gateway_deadline,
            UnifiedDeliveryPermit::can_finish_response,
        );
    }
    let remaining = validity.remaining().ok_or(ResponseExpired)?;
    hold_with_guard(
        response,
        validity,
        checked_at,
        remaining,
        gateway_deadline,
        // Recheck the request phase and memory validity on every emission.
        UnifiedDecisionValidity::can_finish_response,
    )
}

/// Hold the original candidate only after its owner has committed and checked
/// the business outcome. It is not itself a commit or authorization proof.
pub fn hold_mutation_response(
    response: Response,
    candidate: UnifiedMutationCandidate,
    gateway_deadline: Instant,
) -> Result<Response, ResponseExpired> {
    let checked_at = Instant::now();
    let remaining = candidate.remaining().ok_or(ResponseExpired)?;
    hold_at_terminal(
        response,
        candidate.terminal_gate(),
        candidate,
        checked_at,
        remaining,
        gateway_deadline,
        UnifiedMutationCandidate::can_finish_response,
    )
}

/// Retain every candidate used to authorize a multi-scope mutation.
pub fn hold_mutation_responses(
    response: Response,
    candidates: Vec<UnifiedMutationCandidate>,
    gateway_deadline: Instant,
) -> Result<Response, ResponseExpired> {
    let checked_at = Instant::now();
    let mut remaining: Option<std::time::Duration> = None;
    for candidate in &candidates {
        let current = candidate.remaining().ok_or(ResponseExpired)?;
        remaining = Some(remaining.map_or(current, |value| value.min(current)));
    }
    let remaining = remaining.ok_or(ResponseExpired)?;
    let gate = candidates[0].terminal_gate();
    if candidates.iter().any(
        |candidate| match (candidate.terminal_gate(), gate.as_ref()) {
            (None, None) => false,
            (Some(left), Some(right)) => !Arc::ptr_eq(&left, right),
            _ => true,
        },
    ) {
        return Err(ResponseExpired);
    }
    hold_at_terminal(
        response,
        gate,
        candidates,
        checked_at,
        remaining,
        gateway_deadline,
        |items| {
            items
                .iter()
                .all(UnifiedMutationCandidate::can_finish_response)
        },
    )
}

/// A verified local fence observation, not an authorization or readiness proof.
pub struct LocalResponseFence {
    fence: Arc<policy_engine::unified_request_fence::LocalRequestFence>,
    observation: policy_engine::unified_request_fence::LocalFenceObservation,
    deadline: Instant,
}
impl LocalResponseFence {
    pub fn new(
        fence: Arc<policy_engine::unified_request_fence::LocalRequestFence>,
        observation: policy_engine::unified_request_fence::LocalFenceObservation,
        deadline: Instant,
    ) -> Self {
        Self {
            fence,
            observation,
            deadline,
        }
    }

    pub fn hold(self, response: Response) -> Result<Response, ResponseExpired> {
        let checked_at = Instant::now();
        self.fence
            .recheck(&self.observation)
            .map_err(|_| ResponseExpired)?;
        let deadline = self
            .observation
            .service_deadline()
            .map_or(self.deadline, |lease| self.deadline.min(lease));
        let remaining = deadline
            .checked_duration_since(checked_at)
            .filter(|value| !value.is_zero())
            .ok_or(ResponseExpired)?;
        hold_at_terminal(
            response,
            Some(self.fence.terminal_gate()),
            self,
            checked_at,
            remaining,
            deadline,
            |guard| guard.fence.can_finish_response(&guard.observation),
        )
    }
}

fn hold_with_guard<T: Send + Sync + 'static>(
    response: Response,
    validity: T,
    checked_at: Instant,
    remaining: std::time::Duration,
    gateway_deadline: Instant,
    can_emit: fn(&T) -> bool,
) -> Result<Response, ResponseExpired> {
    hold_at_terminal(
        response,
        None,
        validity,
        checked_at,
        remaining,
        gateway_deadline,
        can_emit,
    )
}

fn hold_at_terminal<T: Send + Sync + 'static>(
    mut response: Response,
    gate: Option<Arc<policy_engine::unified_request_fence::TerminalGate>>,
    validity: T,
    checked_at: Instant,
    remaining: std::time::Duration,
    gateway_deadline: Instant,
    can_emit: fn(&T) -> bool,
) -> Result<Response, ResponseExpired> {
    let now = Instant::now();
    let deadline = checked_at
        .checked_add(remaining)
        .ok_or(ResponseExpired)?
        .min(gateway_deadline);
    if deadline <= now {
        return Err(ResponseExpired);
    }
    // Preserve a known, positive size so the gateway can allocate once.
    // Never infer it from an untrusted header or force it on an open stream.
    if response.status().is_success()
        && !response.headers().contains_key(CONTENT_LENGTH)
        && !response.headers().contains_key(TRANSFER_ENCODING)
    {
        if let Some(len) = response.body().size_hint().exact().filter(|&len| len > 0) {
            response.headers_mut().insert(CONTENT_LENGTH, len.into());
        }
    }
    if !can_emit(&validity) {
        return Err(ResponseExpired);
    }
    Ok(crate::unified_runtime::protect_output(
        response,
        deadline,
        gate,
        Box::new(move || can_emit(&validity)),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, Bytes};
    use futures_util::StreamExt;
    use std::io;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use tokio::sync::oneshot;

    fn tracked(ttl: Duration) -> (Response, oneshot::Receiver<()>) {
        let (guard, released) = oneshot::channel();
        let now = Instant::now();
        let response = hold_with_guard(
            Response::new(Body::from("payload")),
            guard,
            now,
            ttl,
            now + ttl,
            |_| true,
        )
        .unwrap();
        (response, released)
    }

    #[tokio::test]
    async fn unpolled_response_releases_its_guard_at_expiry_and_cannot_emit() {
        let (response, released) = tracked(Duration::from_millis(50));
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), released).await,
            Ok(Err(_))
        ));
        assert!(axum::body::to_bytes(response.into_body(), 1024)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn completion_and_disconnect_release_the_guard_before_the_deadline() {
        for consume in [false, true] {
            let (response, mut released) = tracked(Duration::from_secs(30));
            assert!(matches!(
                released.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            if consume {
                assert_eq!(
                    axum::body::to_bytes(response.into_body(), 1024)
                        .await
                        .unwrap(),
                    "payload"
                );
            } else {
                drop(response);
            }
            assert!(matches!(
                released.try_recv(),
                Err(oneshot::error::TryRecvError::Closed)
            ));
        }
    }

    #[tokio::test]
    async fn buffered_bytes_are_not_emitted_after_memory_qualification_is_lost() {
        let current = Arc::new(AtomicBool::new(true));
        let now = Instant::now();
        let ttl = std::time::Duration::from_secs(2);
        let response = hold_with_guard(
            Response::new(Body::from("context")),
            current.clone(),
            now,
            ttl,
            now + ttl,
            |flag| flag.load(Ordering::Acquire),
        )
        .unwrap();
        current.store(false, Ordering::Release);
        assert!(axum::body::to_bytes(response.into_body(), 1024)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn streamed_bytes_stop_after_qualification_is_lost() {
        let current = Arc::new(AtomicBool::new(true));
        let now = Instant::now();
        let ttl = Duration::from_secs(2);
        let stream = futures_util::stream::iter([
            Ok::<_, io::Error>(Bytes::from_static(b"first")),
            Ok(Bytes::from_static(b"second")),
        ]);
        let response = hold_with_guard(
            Response::new(Body::from_stream(stream)),
            current.clone(),
            now,
            ttl,
            now + ttl,
            |flag| flag.load(Ordering::Acquire),
        )
        .unwrap();
        let mut body = response.into_body().into_data_stream();
        let first = body.next().await.unwrap().unwrap();
        assert_eq!(first, "first");
        current.store(false, Ordering::Release);
        assert!(body.next().await.unwrap().is_err());
    }
}
