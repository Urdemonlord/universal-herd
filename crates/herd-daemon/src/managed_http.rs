//! Loopback HTTP readiness probe shared by the managed
//! search and storage services. Plain HTTP on 127.0.0.1,
//! the hyper-util legacy client exactly as `mail.rs` builds
//! it. No new dependency.

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request as HyperRequest, StatusCode};
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::TokioExecutor;
use std::time::Duration;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

async fn get_status(url: &str) -> Option<StatusCode> {
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();
    let request =
        HyperRequest::builder().method(Method::GET).uri(url).body(Full::new(Bytes::new())).ok()?;
    let call = async {
        let response = client.request(request).await.ok()?;
        let status = response.status();
        let _ = response.into_body().collect().await;
        Some(status)
    };
    tokio::time::timeout(REQUEST_TIMEOUT, call).await.ok().flatten()
}

/// Poll `url` until it answers HTTP 200. Anything else,
/// including a refused connection, is "not ready yet".
pub async fn wait_http_ok(url: &str, timeout: Duration, poll: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if get_status(url).await == Some(StatusCode::OK) {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(poll).await;
    }
}
