//! Only wire-contract fixtures can cross a socket. No URL from an HTTP
//! request or runtime configuration is ever passed through this module.
use super::{Destination, GatewayTarget};
use axum::{
    body::{Body, Bytes},
    http::{HeaderMap, Method, Uri},
    response::Response,
};
use std::time::Duration;

pub(super) struct Loopback {
    endpoint: reqwest::Url,
    client: reqwest::Client,
}

impl GatewayTarget {
    /// Explicit loopback transport for protocol and disconnect tests.
    pub fn loopback_fixture(endpoint: &str) -> Result<Self, &'static str> {
        let endpoint = reqwest::Url::parse(endpoint).map_err(|_| "invalid fixture endpoint")?;
        if endpoint.scheme() != "http"
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.path() != "/"
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
            || !endpoint
                .host_str()
                .and_then(|s| s.trim_matches(['[', ']']).parse::<std::net::IpAddr>().ok())
                .is_some_and(|ip| ip.is_loopback())
        {
            return Err("wire fixture requires a loopback origin");
        }
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_gzip()
            .no_brotli()
            .no_zstd()
            .no_deflate()
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(59))
            .build()
            .map_err(|_| "fixture transport unavailable")?;
        Ok(Self(Destination::WireFixture(Loopback {
            endpoint,
            client,
        })))
    }
}

impl Loopback {
    pub(super) async fn exchange(
        &self,
        method: Method,
        uri: Uri,
        headers: HeaderMap,
        body: Bytes,
    ) -> Result<Response, ()> {
        let mut url = self.endpoint.clone();
        url.set_path(uri.path());
        url.set_query(uri.query());
        let reply = self
            .client
            .request(method, url)
            .headers(headers)
            .body(body)
            .send()
            .await
            .map_err(|_| ())?;
        let status = reply.status();
        let headers = reply.headers().clone();
        let mut response = Response::new(Body::from_stream(reply.bytes_stream()));
        *response.status_mut() = status;
        *response.headers_mut() = headers;
        Ok(response)
    }
}
