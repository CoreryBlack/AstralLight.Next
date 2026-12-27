//! Only a local WAL observation can split a governance response from the
//! outstanding publication. The original future still owns every task-local
//! (including its scope, cancellation, registration and response guards).
use astral_common::unified_gateway::{
    UNIFIED_GOVERNANCE_BATCH_PATH, UNIFIED_RULE_SET_CREATION_PATH,
};
use axum::{
    extract::Request,
    http::{header::CACHE_CONTROL, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use std::{sync::Arc, time::Duration};
use tokio::sync::{oneshot, Semaphore};

const BUDGET: u32 = 128;
#[derive(Clone)]
pub(super) struct Owner(Arc<Semaphore>);
impl Owner {
    pub(super) fn new() -> Self {
        Self(Arc::new(Semaphore::new(BUDGET as usize)))
    }
    pub(super) async fn drain(&self) -> anyhow::Result<()> {
        let _idle =
            tokio::time::timeout(Duration::from_secs(95), self.0.acquire_many(BUDGET)).await??;
        Ok(())
    }
}

pub(super) async fn accept(req: Request, next: Next) -> Response {
    if req.method() != Method::POST
        || !matches!(
            req.uri().path(),
            UNIFIED_GOVERNANCE_BATCH_PATH | UNIFIED_RULE_SET_CREATION_PATH
        )
    {
        return next.run(req).await;
    }
    let Some(owner) = req.extensions().get::<Owner>().cloned() else {
        return next.run(req).await;
    };
    let Ok(permit) = owner.0.try_acquire_owned() else {
        return astral_common::unified_runtime::retired_request().await;
    };
    let (tx, rx) = oneshot::channel();
    respond(
        permit,
        rx,
        astral_generation::local::observe(tx, next.run(req)),
    )
    .await
}

async fn respond(
    permit: tokio::sync::OwnedSemaphorePermit,
    rx: oneshot::Receiver<astral_generation::local::Accepted>,
    handler: impl std::future::Future<Output = Response> + Send + 'static,
) -> Response {
    let mut request = Box::pin(handler);
    let receipt = tokio::select! {
        biased;
        observed=rx=>match observed{Ok(local)=>local,Err(_)=>return request.await},
        response=&mut request=>return response,
    };
    let id = receipt.operation;
    // Return only an acknowledgement of the caller's own write, never its
    // result, resource data, a token, or a reusable authorization.
    tokio::spawn(async move {
        let _owned = permit;
        let result = tokio::time::timeout(Duration::from_secs(90), request).await;
        match result {
            Ok(response) if response.status().is_success() => {
                tracing::debug!(operation=%id,"publication handler returned")
            }
            Ok(response) => {
                tracing::warn!(operation=%id,status=%response.status(),"local operation requires reconciliation")
            }
            Err(_) => {
                tracing::warn!(operation=%id,"publication outcome unknown, retaining original operation")
            }
        }
    });
    let mut response = (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "operationId":id.to_string(),"state":"LOCAL_APPLIED",
            "restrictionInstalled":receipt.restriction,"activation":"PENDING"
        })),
    )
        .into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, "no-store".parse().expect("constant"));
    response.headers_mut().insert(
        "x-operation-id",
        id.to_string().parse().expect("canonical id"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn local_receipt_does_not_expose_the_pending_result_or_release_the_owner() {
        let owner = Owner::new();
        let (tx, rx) = oneshot::channel();
        let (finish, wait) = oneshot::channel();
        let (done, finished) = oneshot::channel();
        let operation = astral_generation::Id::from_bytes([8; 16]);
        let permit = owner.0.clone().try_acquire_owned().unwrap();
        let response = respond(permit, rx, async move {
            tx.send(astral_generation::local::Accepted {
                operation,
                restriction: true,
            })
            .unwrap_or_else(|_| panic!("observer dropped"));
            wait.await.unwrap();
            done.send(()).unwrap();
            (StatusCode::OK, "protected result").into_response()
        })
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        assert_eq!(response.headers()["x-operation-id"], operation.to_string());
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        assert_eq!(owner.0.available_permits(), BUDGET as usize - 1);
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({"operationId":operation.to_string(),"state":"LOCAL_APPLIED","restrictionInstalled":true,"activation":"PENDING"})
        );
        finish.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), owner.drain())
            .await
            .unwrap()
            .unwrap();
        finished.await.unwrap();
        assert_eq!(owner.0.available_permits(), BUDGET as usize);
    }
    #[tokio::test]
    async fn missing_wal_observation_preserves_the_original_rejection() {
        let owner = Owner::new();
        let (tx, rx) = oneshot::channel();
        drop(tx);
        let response = respond(owner.0.clone().try_acquire_owned().unwrap(), rx, async {
            StatusCode::FORBIDDEN.into_response()
        })
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(owner.0.available_permits(), BUDGET as usize);
    }
}
