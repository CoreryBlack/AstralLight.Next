//! Keep an enabled request fence through a bounded buffered HTTP response body.
//!
//! The guard covers application body emission, not receipt by the remote peer.
//! Only use for the existing buffered JSON responses, which have no trailers.

use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Instant,
};

use arc_swap::ArcSwapOption;
use axum::{
    body::{Body, BodyDataStream, Bytes, HttpBody},
    http::{
        header::{CONTENT_LENGTH, TRANSFER_ENCODING},
        StatusCode,
    },
    response::Response,
};
use futures_util::{task::AtomicWaker, Stream};
use policy_engine::{UnifiedDecisionValidity, UnifiedMutationCandidate, UnifiedPolicyDecision};
use tokio::task::JoinHandle;

/// Exact deny-only actor scopes from an already verified Gateway context.
/// The owner must still validate the session against its authoritative writer.
pub(super) fn gateway_actor_scopes(
    context: &astral_common::unified_gateway::UnifiedGatewayContext,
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

struct Emission<T> {
    validity: ArcSwapOption<T>,
    wake: AtomicWaker,
}

struct GuardedBody<T> {
    inner: BodyDataStream,
    can_emit: fn(&T) -> bool,
    emission: Arc<Emission<T>>,
    deadline: Instant,
    timer: JoinHandle<()>,
    finished: bool,
}

impl<T> GuardedBody<T> {
    fn finish(&mut self) {
        if !self.finished {
            self.finished = true;
            self.emission.validity.store(None);
            self.timer.abort();
            self.emission.wake.take();
        }
    }
}

pub(super) fn hold_denial_response(
    decision: UnifiedPolicyDecision,
    gateway_deadline: Instant,
) -> Result<Response, ()> {
    let response = astral_common::unified_gateway::unified_policy_denial_response(&decision);
    match decision {
        UnifiedPolicyDecision::Deny { validity, .. } => {
            hold_buffered_response(response, validity, gateway_deadline)
        }
        _ => Ok(response),
    }
}

impl<T: Send + Sync + 'static> Stream for GuardedBody<T> {
    type Item = Result<Bytes, io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.finished {
            return Poll::Ready(None);
        }
        self.emission.wake.register(cx.waker());
        // Keep this guard through the poll even if the expiry task clears the
        // shared slot concurrently. The next poll cannot emit under it.
        let expired = || {
            Poll::Ready(Some(Err(io::Error::other(
                "authorization response expired",
            ))))
        };
        let Some(validity) = self.emission.validity.load_full() else {
            self.finish();
            return expired();
        };
        if Instant::now() >= self.deadline {
            self.finish();
            return expired();
        }
        match Pin::new(&mut self.inner).poll_next(cx) {
            Poll::Ready(Some(Ok(bytes))) => {
                if !(self.can_emit)(&validity) || Instant::now() >= self.deadline {
                    self.finish();
                    expired()
                } else {
                    Poll::Ready(Some(Ok(bytes)))
                }
            }
            Poll::Ready(Some(Err(error))) => {
                self.finish();
                Poll::Ready(Some(Err(io::Error::other(error))))
            }
            Poll::Ready(None) => {
                self.finish();
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T> Drop for GuardedBody<T> {
    fn drop(&mut self) {
        self.finish();
    }
}

/// Bound the lifetime even when the client stops polling. Unknown or expired
/// validity is rejected before headers are handed to the HTTP server.
pub(super) fn hold_buffered_response(
    mut response: Response,
    validity: UnifiedDecisionValidity,
    gateway_deadline: Instant,
) -> Result<Response, ()> {
    let checked_at = Instant::now();
    let remaining = validity.remaining().ok_or(())?;
    let has_fence = validity.has_local_request_fence();
    // The stream wrapper erases the exact size of a buffered JSON body.
    // Preserve a known, positive size so the gateway can allocate once.
    // Never infer it from an untrusted header or force it on an open stream.
    if has_fence
        && response.status() == StatusCode::OK
        && !response.headers().contains_key(CONTENT_LENGTH)
        && !response.headers().contains_key(TRANSFER_ENCODING)
    {
        if let Some(len) = response.body().size_hint().exact().filter(|&len| len > 0) {
            response.headers_mut().insert(CONTENT_LENGTH, len.into());
        }
    }
    hold_with_guard(
        response,
        validity,
        checked_at,
        remaining,
        gateway_deadline,
        has_fence,
        UnifiedDecisionValidity::memory_read_current,
    )
}

/// Hold the original candidate only after its owner has committed and checked
/// the business outcome. It is not itself a commit or authorization proof.
pub(super) fn hold_mutation_response(
    response: Response,
    candidate: UnifiedMutationCandidate,
    gateway_deadline: Instant,
) -> Result<Response, ()> {
    let checked_at = Instant::now();
    let remaining = candidate.remaining().ok_or(())?;
    let has_fence = candidate.has_local_request_fence();
    hold_with_guard(
        response,
        candidate,
        checked_at,
        remaining,
        gateway_deadline,
        has_fence,
        |_| true,
    )
}

/// Retain every candidate used to authorize a multi-scope mutation.
pub(super) fn hold_mutation_responses(
    response: Response,
    candidates: Vec<UnifiedMutationCandidate>,
    gateway_deadline: Instant,
) -> Result<Response, ()> {
    let checked_at = Instant::now();
    let mut remaining: Option<std::time::Duration> = None;
    for candidate in &candidates {
        let current = candidate.remaining().ok_or(())?;
        remaining = Some(remaining.map_or(current, |value| value.min(current)));
    }
    let remaining = remaining.ok_or(())?;
    let has_fence = candidates
        .iter()
        .any(UnifiedMutationCandidate::has_local_request_fence);
    hold_with_guard(
        response,
        candidates,
        checked_at,
        remaining,
        gateway_deadline,
        has_fence,
        |_| true,
    )
}

/// A verified local fence observation, not an authorization or readiness proof.
pub(super) struct LocalResponseFence {
    fence: Arc<policy_engine::unified_request_fence::LocalRequestFence>,
    observation: policy_engine::unified_request_fence::LocalFenceObservation,
    deadline: Instant,
}
impl LocalResponseFence {
    pub(super) fn new(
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

    pub(super) fn hold(self, response: Response) -> Result<Response, ()> {
        let checked_at = Instant::now();
        self.fence.recheck(&self.observation).map_err(|_| ())?;
        let deadline = self
            .observation
            .service_deadline()
            .map_or(self.deadline, |lease| self.deadline.min(lease));
        let remaining = deadline
            .checked_duration_since(checked_at)
            .filter(|value| !value.is_zero())
            .ok_or(())?;
        hold_with_guard(
            response,
            self,
            checked_at,
            remaining,
            deadline,
            true,
            |_| true,
        )
    }
}

fn hold_with_guard<T: Send + Sync + 'static>(
    response: Response,
    validity: T,
    checked_at: Instant,
    remaining: std::time::Duration,
    gateway_deadline: Instant,
    has_fence: bool,
    can_emit: fn(&T) -> bool,
) -> Result<Response, ()> {
    let now = Instant::now();
    let deadline = checked_at
        .checked_add(remaining)
        .ok_or(())?
        .min(gateway_deadline);
    if deadline <= now {
        return Err(());
    }
    if !has_fence {
        return Ok(response);
    }
    let emission = Arc::new(Emission {
        validity: ArcSwapOption::from(Some(Arc::new(validity))),
        wake: AtomicWaker::new(),
    });
    // Expiry must release the fence even when the body is never polled. The
    // response owns cancellation directly, without a per-response channel.
    let timeout = emission.clone();
    let timer = tokio::spawn(async move {
        tokio::time::sleep_until(deadline.into()).await;
        timeout.validity.store(None);
        timeout.wake.wake();
    });
    Ok(response.map(|body| {
        Body::from_stream(GuardedBody {
            inner: body.into_data_stream(),
            can_emit,
            emission,
            deadline,
            timer,
            finished: false,
        })
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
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
            true,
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
            true,
            |flag| flag.load(Ordering::Acquire),
        )
        .unwrap();
        current.store(false, Ordering::Release);
        assert!(axum::body::to_bytes(response.into_body(), 1024)
            .await
            .is_err());
    }
}
