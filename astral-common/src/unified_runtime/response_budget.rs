//! A single owner across hosted service hops and the final HTTP body.
use arc_swap::ArcSwapOption;
pub(super) mod terminal;
use axum::{
    body::{Body, Bytes, HttpBody},
    response::Response,
};
use futures_util::task::AtomicWaker;
use http_body::{Frame, SizeHint};
use policy_engine::unified_request_fence::TerminalGate;
use std::sync::atomic::{AtomicBool, Ordering};
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::{sync::OwnedSemaphorePermit, task::JoinHandle, time::Instant};

use std::{any::Any, cell::Cell};

type Check = Box<dyn Fn() -> bool + Send + Sync>;

/// No proof is inferred from this storage. Only the authority can construct
/// the private replica value and the policy engine still owns admission.
#[derive(Default)]
struct DeliveryState {
    gates: Vec<Arc<TerminalGate>>,
    slots: Vec<OwnedSemaphorePermit>,
    checks: Vec<Check>,
    deadline: Option<Instant>,
}

impl DeliveryState {
    fn cap(&mut self, limit: Instant) {
        self.deadline = Some(self.deadline.map_or(limit, |old| old.min(limit)));
    }

    fn current(&self) -> bool {
        self.deadline.is_none_or(|d| Instant::now() < d) && self.checks.iter().all(|check| check())
    }
}

// Only the request owner can contain a replica. Moving out delivery makes
// retaining the graph in an idle HTTP body impossible by construction.
#[derive(Default)]
struct RequestRoot {
    replica: Option<Arc<dyn Any + Send + Sync>>,
    delivery: DeliveryState,
}
impl RequestRoot {
    fn admit(mut self, permit: OwnedSemaphorePermit, deadline: Instant) -> Self {
        self.delivery.cap(deadline);
        self.delivery.slots.push(permit);
        self
    }
    fn protect(mut self, check: Check, limit: Instant, gate: Option<Arc<TerminalGate>>) -> Self {
        if let Some(gate) = gate {
            if !self.delivery.gates.iter().any(|g| Arc::ptr_eq(g, &gate)) {
                self.delivery.gates.push(gate);
            }
        }
        self.delivery.cap(limit);
        self.delivery.checks.push(check);
        self
    }
    fn bind<T: Any + Send + Sync>(
        mut self,
        create: impl FnOnce() -> Option<(T, std::time::Instant)>,
        accepts: impl FnOnce(&T) -> bool,
    ) -> Option<(Self, Arc<T>)> {
        if self.replica.is_none() {
            let (value, deadline) = create()?;
            self.delivery.cap(deadline.into());
            self.replica = Some(Arc::new(value));
        }
        let view = self.replica.as_ref()?.clone().downcast::<T>().ok()?;
        accepts(&view).then_some((self, view))
    }
}

enum Phase {
    Active(RequestRoot),
    Moving,
    Invalid,
}
struct Owner(Cell<Phase>);
impl Owner {
    // Every transition consumes the preceding value. Failure, cancellation,
    // reentrant calls or unwinding can never restore an earlier decision.
    fn advance<T>(&self, apply: impl FnOnce(RequestRoot) -> Option<(RequestRoot, T)>) -> Option<T> {
        let Phase::Active(root) = self.0.replace(Phase::Moving) else {
            self.0.set(Phase::Invalid);
            return None;
        };
        let (root, value) = apply(root)?;
        if !matches!(self.0.replace(Phase::Invalid), Phase::Moving) {
            return None;
        }
        self.0.set(Phase::Active(root));
        Some(value)
    }
    fn finish(&self) -> Option<DeliveryState> {
        match self.0.replace(Phase::Invalid) {
            Phase::Active(root) if root.delivery.current() => Some(root.delivery),
            _ => None,
        }
    }
}
tokio::task_local! {
    static REQUEST: Owner;
}

/// Pin one immutable replica binding. A different directory, identity or
/// stale binding poisons the request, including previously computed results.
pub fn request_replica<T: Any + Send + Sync>(
    create: impl FnOnce() -> Option<(T, std::time::Instant)>,
    accepts: impl FnOnce(&T) -> bool,
) -> Option<Arc<T>> {
    REQUEST
        .try_with(|owner| owner.advance(|root| root.bind(create, accepts)))
        .ok()
        .flatten()
}

/// Bound by the Gateway after parsing the command. Never copy inbound headers.
#[derive(Clone, Copy)]
pub struct ReconciliationId(pub astral_types::unified_authorization::AuthorizationId);

fn unavailable(response: &Response) -> Response {
    use axum::{
        http::{header::CACHE_CONTROL, HeaderValue, StatusCode},
        response::IntoResponse,
    };
    let mut failure = StatusCode::SERVICE_UNAVAILABLE.into_response();
    failure
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Some(id) = response.extensions().get::<ReconciliationId>() {
        failure.headers_mut().insert(
            "x-operation-id",
            id.0.to_string().parse().expect("canonical operation ID"),
        );
    }
    failure
}

pub(super) async fn dispatch(
    request: axum::extract::Request,
    next: axum::middleware::Next,
    permit: OwnedSemaphorePermit,
    deadline: Instant,
) -> Result<Response, axum::http::StatusCode> {
    let mut permit = Some(permit);
    // A hosted hop is part of the same request. Retain each service's
    // admission slot until the outermost response, even if it is rebuffered.
    if let Ok(admission) = REQUEST
        .try_with(|owner| owner.advance(|root| Some((root.admit(permit.take()?, deadline), ()))))
    {
        admission.ok_or(axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
        let response = next.run(request).await;
        let valid = REQUEST
            .with(|owner| owner.advance(|root| root.delivery.current().then_some((root, ()))));
        return Ok(if valid.is_some() {
            response
        } else {
            unavailable(&response)
        });
    }
    let root = RequestRoot::default().admit(permit.expect("outer admission"), deadline);
    let on_wire = request.extensions().get::<terminal::OnWire>().is_some();
    let (response, state) = REQUEST
        .scope(Owner(Cell::new(Phase::Active(root))), async move {
            let response = policy_engine::with_unified_request_scope(next.run(request)).await;
            (response, REQUEST.with(Owner::finish))
        })
        .await;
    Ok(match state {
        Some(delivery) => retain_output(response, delivery, deadline, on_wire),
        None => unavailable(&response),
    })
}

// The caller supplies a real permit or decision, never a boolean supplied by
// the client. The same checks protect direct service and hosted gateway output.
#[cfg(test)]
fn protect(response: Response, deadline: std::time::Instant, check: Check) -> Response {
    protect_output(response, deadline, None, check)
}

pub(crate) fn protect_output(
    response: Response,
    deadline: std::time::Instant,
    gate: Option<Arc<TerminalGate>>,
    check: Check,
) -> Response {
    let mut check = Some(check);
    let limit = deadline.into();
    if let Ok(result) = REQUEST.try_with(|owner| {
        owner.advance(|root| Some((root.protect(check.take()?, limit, gate.clone()), ())))
    }) {
        return if result.is_some() {
            response
        } else {
            unavailable(&response)
        };
    }
    let mut state = DeliveryState::default();
    state.gates.extend(gate);
    state.checks.push(check.expect("direct delivery"));
    retain_state(response, state, limit)
}

struct Slot {
    timer: std::sync::OnceLock<tokio::task::AbortHandle>,
    on_wire: bool,
    completed: AtomicBool,
    submitted: AtomicBool,
    permit: ArcSwapOption<DeliveryState>,
    wake: AtomicWaker,
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Some(timer) = self.timer.get() {
            timer.abort();
        }
    }
}

struct AdmittedBody {
    body: Body,
    slot: Arc<Slot>,
    expiry: JoinHandle<()>,
    finished: bool,
}

#[cfg(test)]
fn retain(response: Response, permit: OwnedSemaphorePermit, limit: Instant) -> Response {
    let mut state = DeliveryState::default();
    state.slots.push(permit);
    retain_state(response, state, limit)
}

fn retain_state(response: Response, state: DeliveryState, limit: Instant) -> Response {
    retain_output(response, state, limit, false)
}

fn retain_output(
    mut response: Response,
    state: DeliveryState,
    limit: Instant,
    on_wire: bool,
) -> Response {
    let mut state = state;
    state.cap(limit);
    let deadline = state.deadline.expect("capped delivery");
    let empty = response.body().is_end_stream();
    if empty && !on_wire {
        return response;
    }
    let slot = Arc::new(Slot {
        timer: Default::default(),
        on_wire,
        completed: AtomicBool::new(empty),
        submitted: AtomicBool::new(false),
        permit: ArcSwapOption::from(Some(Arc::new(state))),
        wake: AtomicWaker::new(),
    });
    if on_wire {
        response
            .extensions_mut()
            .insert(terminal::Pending(slot.clone()));
    }
    let timer = Arc::downgrade(&slot);
    let expiry = tokio::spawn(async move {
        tokio::time::sleep_until(deadline).await;
        let Some(timer) = timer.upgrade() else {
            return;
        };
        timer.permit.store(None);
        timer.wake.wake();
    });
    let _ = slot.timer.set(expiry.abort_handle());
    response.map(|body| {
        Body::new(AdmittedBody {
            body,
            slot,
            expiry,
            finished: false,
        })
    })
}

impl AdmittedBody {
    fn finish(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        if self.slot.on_wire {
            self.slot.completed.store(true, Ordering::Release);
        } else {
            self.expiry.abort();
            self.slot.permit.store(None);
        }
        self.slot.wake.take();
        self.body = Body::empty();
    }
}
impl Drop for AdmittedBody {
    fn drop(&mut self) {
        self.finish();
    }
}

impl HttpBody for AdmittedBody {
    type Data = Bytes;
    type Error = io::Error;
    fn is_end_stream(&self) -> bool {
        self.finished || self.body.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if self.finished {
            return Poll::Ready(None);
        }
        self.slot.wake.register(cx.waker());
        // Even if the timer fires during the inner poll, retain the slot
        // through this poll and discard any newly expired frame.
        let permit = self.slot.permit.load_full();
        let expired = || {
            Poll::Ready(Some(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "response deadline exceeded",
            ))))
        };
        if !permit.as_ref().is_some_and(|s| s.current()) {
            self.finish();
            return expired();
        }
        let frame = Pin::new(&mut self.body).poll_frame(cx);
        if !permit.as_ref().is_some_and(|s| s.current()) {
            self.finish();
            return expired();
        }
        match frame {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                if !matches!(&result, Some(Ok(_))) || self.body.is_end_stream() {
                    self.finish();
                }
                Poll::Ready(result.map(|item| item.map_err(io::Error::other)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::to_bytes,
        http::{Request, StatusCode},
        routing::get,
        Router,
    };
    use std::time::Duration;
    use tokio::sync::Semaphore;
    use tower::ServiceExt;

    #[test]
    fn reentrant_transition_cannot_reinstate_the_outer_binding() {
        let owner = Owner(Cell::new(Phase::Active(RequestRoot::default())));
        assert!(owner
            .advance(|root| {
                assert!(owner.advance(|inner| Some((inner, ()))).is_none());
                Some((root, ()))
            })
            .is_none());
        assert!(owner.finish().is_none());
    }

    #[tokio::test]
    async fn hosted_rebuffer_keeps_one_binding_and_checks_final_emission() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let valid = Arc::new(AtomicBool::new(true));
        let flag = valid.clone();
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let inner = super::super::scoped_requests_with_limit(
            Router::new().route(
                "/",
                get(move || {
                    let flag = flag.clone();
                    let tx = tx.clone();
                    async move {
                        let end = std::time::Instant::now() + Duration::from_secs(5);
                        let pin = request_replica(|| Some((42u32, end)), |_| true).unwrap();
                        tx.try_send(Arc::downgrade(&pin)).unwrap();
                        protect(
                            Response::new(Body::from("secret")),
                            end,
                            Box::new(move || flag.load(Ordering::Acquire)),
                        )
                    }
                }),
            ),
            1,
        );
        let nested = inner.clone();
        let outer = super::super::scoped_requests(Router::new().route(
            "/",
            get(move || {
                let service = nested.clone();
                async move {
                    let response = service.oneshot(Request::new(Body::empty())).await.unwrap();
                    let bytes = to_bytes(response.into_body(), 16).await.unwrap();
                    assert_eq!(bytes, "secret");
                    assert!(request_replica(
                        || panic!("unexpected second capture"),
                        |v: &u32| *v == 42
                    )
                    .is_some());
                    Body::from(bytes)
                }
            }),
        ));
        for revoke in [false, true] {
            let response = outer
                .clone()
                .oneshot(Request::new(Body::empty()))
                .await
                .unwrap();
            let binding = rx.try_recv().unwrap();
            assert!(
                binding.upgrade().is_none(),
                "slow clients must not pin the image"
            );
            assert_eq!(
                inner
                    .clone()
                    .oneshot(Request::new(Body::empty()))
                    .await
                    .unwrap()
                    .status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
            valid.store(!revoke, Ordering::Release);
            let result = to_bytes(response.into_body(), 16).await;
            if revoke {
                assert!(result.is_err());
            } else {
                assert_eq!(result.unwrap(), "secret");
            }
            assert!(binding.upgrade().is_none());
        }
    }

    #[tokio::test]
    async fn changed_binding_invalidates_even_an_earlier_result() {
        let app = super::super::scoped_requests(Router::new().route(
            "/",
            get(|| async {
                let end = std::time::Instant::now() + Duration::from_secs(5);
                assert!(request_replica(|| Some((1u32, end)), |_| true).is_some());
                assert!(request_replica(|| Some((2u32, end)), |id| *id == 2).is_none());
                assert!(request_replica(|| Some((1u32, end)), |_| true).is_none());
                "stale"
            }),
        ));
        assert_eq!(
            app.oneshot(Request::new(Body::empty()))
                .await
                .unwrap()
                .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn invalid_delivery_preserves_only_the_bound_operation() {
        let operation = astral_types::unified_authorization::AuthorizationId::from_bytes([7; 16]);
        let app = super::super::scoped_requests(Router::new().route(
            "/",
            get(move || async move {
                let mut result = Response::new(Body::from("do not emit"));
                result.extensions_mut().insert(ReconciliationId(operation));
                result
                    .headers_mut()
                    .insert("x-operation-id", "untrusted".parse().unwrap());
                result
                    .headers_mut()
                    .insert("set-cookie", "private".parse().unwrap());
                protect(
                    result,
                    std::time::Instant::now() + Duration::from_secs(5),
                    Box::new(|| false),
                )
            }),
        ));
        let result = app.oneshot(Request::new(Body::empty())).await.unwrap();
        assert_eq!(result.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(result.headers()["x-operation-id"], operation.to_string());
        assert_eq!(result.headers()["cache-control"], "no-store");
        assert!(!result.headers().contains_key("set-cookie"));
        assert!(to_bytes(result.into_body(), 0).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn slow_reader_holds_capacity_until_last_frame_or_disconnect() {
        let app = super::super::scoped_requests_with_limit(
            Router::new().route("/", get(|| async { "abc" })),
            1,
        );
        let call = || app.clone().oneshot(Request::new(Body::empty()));
        for consume in [true, false] {
            let response = call().await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.body().size_hint().exact(), Some(3));
            assert_eq!(
                call().await.unwrap().status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
            if consume {
                assert_eq!(to_bytes(response.into_body(), 3).await.unwrap(), "abc");
            } else {
                drop(response);
            }
        }
        assert_eq!(call().await.unwrap().status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn unpolled_timeout_releases_capacity_and_prevents_late_output() {
        let budget = Arc::new(Semaphore::new(1));
        let mut state = DeliveryState::default();
        state
            .slots
            .push(budget.clone().try_acquire_owned().unwrap());
        state.cap(Instant::now() + Duration::from_millis(30));
        let response = retain_state(
            Response::new(Body::from("abc")),
            state,
            Instant::now() + Duration::from_secs(30),
        );
        let _next = tokio::time::timeout(Duration::from_secs(2), budget.acquire())
            .await
            .unwrap()
            .unwrap();
        assert!(to_bytes(response.into_body(), 3).await.is_err());
    }

    #[tokio::test]
    async fn handler_time_cannot_be_reissued_as_a_new_body_budget() {
        let budget = Arc::new(Semaphore::new(1));
        let response = retain(
            Response::new(Body::from("expired")),
            budget.clone().try_acquire_owned().unwrap(),
            Instant::now(),
        );
        assert!(to_bytes(response.into_body(), 8).await.is_err());
        assert_eq!(budget.available_permits(), 1);
    }

    #[tokio::test]
    async fn inner_error_returns_capacity_even_before_drop() {
        let budget = Arc::new(Semaphore::new(1));
        let stream = futures_util::stream::iter([Err::<Bytes, _>(io::Error::other("failed"))]);
        let mut response = retain(
            Response::new(Body::from_stream(stream)),
            budget.clone().try_acquire_owned().unwrap(),
            Instant::now() + Duration::from_secs(30),
        );
        let result = std::future::poll_fn(|cx| Pin::new(response.body_mut()).poll_frame(cx)).await;
        assert!(matches!(result, Some(Err(_))));
        assert_eq!(budget.available_permits(), 1);
    }
}
