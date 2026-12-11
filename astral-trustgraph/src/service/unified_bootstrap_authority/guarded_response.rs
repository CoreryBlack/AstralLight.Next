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
    body::{Body, BodyDataStream, Bytes},
    response::Response,
};
use futures_util::{task::AtomicWaker, Stream};
use policy_engine::{UnifiedDecisionValidity, UnifiedMutationCandidate, UnifiedPolicyDecision};
use tokio::sync::oneshot;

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

struct GuardedBody<T> {
    inner: BodyDataStream,
    validity: Arc<ArcSwapOption<T>>,
    wake: Arc<AtomicWaker>,
    deadline: Instant,
    done: Option<oneshot::Sender<()>>,
    finished: bool,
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
        self.wake.register(cx.waker());
        // Hold this particular Arc until poll returns, including a concurrent
        // timeout. A later poll cannot emit after the timer clears the slot.
        let Some(_validity) = self.validity.load_full() else {
            self.finished = true;
            return Poll::Ready(Some(Err(io::Error::other(
                "authorization response expired",
            ))));
        };
        if Instant::now() >= self.deadline {
            self.validity.store(None);
            self.finished = true;
            return Poll::Ready(Some(Err(io::Error::other(
                "authorization response expired",
            ))));
        }
        match Pin::new(&mut self.inner).poll_next(cx) {
            Poll::Ready(Some(Ok(bytes))) => {
                if Instant::now() >= self.deadline {
                    self.validity.store(None);
                    self.finished = true;
                    Poll::Ready(Some(Err(io::Error::other(
                        "authorization response expired",
                    ))))
                } else {
                    Poll::Ready(Some(Ok(bytes)))
                }
            }
            Poll::Ready(Some(Err(error))) => {
                self.validity.store(None);
                self.finished = true;
                Poll::Ready(Some(Err(io::Error::other(error))))
            }
            Poll::Ready(None) => {
                self.validity.store(None);
                self.finished = true;
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T> Drop for GuardedBody<T> {
    fn drop(&mut self) {
        self.validity.store(None);
        if let Some(done) = self.done.take() {
            let _ = done.send(());
        }
    }
}

/// Bound the lifetime even when the client stops polling. Unknown or expired
/// validity is rejected before headers are handed to the HTTP server.
pub(super) fn hold_buffered_response(
    response: Response,
    validity: UnifiedDecisionValidity,
    gateway_deadline: Instant,
) -> Result<Response, ()> {
    let checked_at = Instant::now();
    let remaining = validity.remaining().ok_or(())?;
    let has_fence = validity.has_local_request_fence();
    hold_with_guard(
        response,
        validity,
        checked_at,
        remaining,
        gateway_deadline,
        has_fence,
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
        hold_with_guard(response, self, checked_at, remaining, deadline, true)
    }
}

fn hold_with_guard<T: Send + Sync + 'static>(
    response: Response,
    validity: T,
    checked_at: Instant,
    remaining: std::time::Duration,
    gateway_deadline: Instant,
    has_fence: bool,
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
    let validity = Arc::new(ArcSwapOption::from(Some(Arc::new(validity))));
    let wake = Arc::new(AtomicWaker::new());
    let (done, finished) = oneshot::channel();
    let timer_validity = Arc::clone(&validity);
    let timer_wake = Arc::clone(&wake);
    tokio::spawn(async move {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline.into()) => {
                timer_validity.store(None);
                timer_wake.wake();
            }
            _ = finished => {}
        }
    });
    Ok(response.map(|body| {
        Body::from_stream(GuardedBody {
            inner: body.into_data_stream(),
            validity,
            wake,
            deadline,
            done: Some(done),
            finished: false,
        })
    }))
}
