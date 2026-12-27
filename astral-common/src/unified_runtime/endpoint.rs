//! A hosted authority can publish a single router to its owning process.
//! Only the Gateway owns an external HTTP socket.
use axum::Router;
use std::{future::Future, io};
use tokio::sync::oneshot;

pub async fn serve_hosted(
    port: oneshot::Sender<Router>,
    app: Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    let (live, observer) = tokio::sync::watch::channel(());
    let app = app.layer(axum::middleware::from_fn(
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            let observer = observer.clone();
            async move {
                if observer.has_changed().is_err() {
                    return super::retired_request().await;
                }
                next.run(request).await
            }
        },
    ));
    port.send(app)
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "node owner closed"))?;
    shutdown.await;
    drop(live);

    Ok(())
}
