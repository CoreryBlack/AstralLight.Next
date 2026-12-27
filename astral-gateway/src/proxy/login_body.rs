//! memory—v1: Bound login buffering without treating a transport error as an oversized password request.

use axum::body::{Body, Bytes};
use bytes::BytesMut;
use futures_util::StreamExt;

// A single frame can pass through without a copy. Multiple nonempty frames
// share one bounded buffer; never retain incoming frames after the limit.
pub(super) async fn collect(body: Body, limit: usize) -> Result<Option<Bytes>, axum::Error> {
    let mut stream = body.into_data_stream();
    let mut first: Option<Bytes> = None;
    let mut joined = BytesMut::new();
    while let Some(frame) = stream.next().await {
        let bytes = frame?;
        if bytes.is_empty() {
            continue;
        }
        let retained = first.as_ref().map_or(joined.len(), Bytes::len);
        if bytes.len() > limit - retained {
            return Ok(None);
        }
        if let Some(previous) = first.take() {
            joined = BytesMut::with_capacity(limit);
            joined.extend_from_slice(&previous);
        } else if joined.is_empty() {
            first = Some(bytes);
            continue;
        }
        joined.extend_from_slice(&bytes);
    }
    Ok(Some(first.unwrap_or_else(|| joined.freeze())))
}
