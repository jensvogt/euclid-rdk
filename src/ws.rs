//! The WebSocket handshake with the gateway (feature `ws`), shared by the event stream and the
//! application log stream.
//!
//! The connection authenticates once, at handshake time: SigV4-signed as a `GET` with an empty
//! body, or with the bearer token, like every HTTP call.

use std::path::Path;
use std::time::Duration;

use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::{HeaderName, HeaderValue};

use crate::auth::sigv4;
use crate::service::Identity;
use crate::{Error, Result};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// Comfortably inside the gateway's idle timeout (300 s by default); the gateway does not ping.
pub(crate) const PING_INTERVAL: Duration = Duration::from_secs(60);

/// What a connection is opened with.
pub(crate) struct Handshake<'a> {
    pub base_url: &'a str,
    pub identity: &'a Identity,
    /// The target and action signed and sent; the gateway does not route by them.
    pub target: &'a str,
    pub action: &'a str,
    pub ca_cert_path: Option<&'a Path>,
    /// What is being connected, for error messages.
    pub what: &'a str,
}

/// Opens an authenticated connection to the gateway.
pub(crate) async fn connect(handshake: &Handshake<'_>) -> Result<Socket> {
    let what = handshake.what;
    let url = websocket_url(handshake.base_url);
    let mut request = url
        .as_str()
        .into_client_request()
        .map_err(|e| io_error(format!("invalid {what} URL {url}: {e}")))?;
    for (name, value) in handshake_headers(handshake) {
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|e| Error::invalid(format!("invalid header name {name:?}: {e}")))?;
        let value = HeaderValue::from_str(&value).map_err(|e| Error::invalid(format!("invalid header value: {e}")))?;
        request.headers_mut().insert(name, value);
    }

    let connecting = open_socket(request, handshake.ca_cert_path);
    match tokio::time::timeout(CONNECT_TIMEOUT, connecting).await {
        Ok(Ok((socket, _))) => Ok(socket),
        Ok(Err(e)) => Err(e.into_error(what, &url)),
        Err(_) => Err(io_error(format!("timed out connecting {what} to {url}"))),
    }
}

/// Routing headers plus authentication. The handshake is a `GET` with no body, so it is signed
/// as one - distinct from the `POST` signing of the action calls.
fn handshake_headers(handshake: &Handshake<'_>) -> Vec<(String, String)> {
    let id = handshake.identity;
    let mut headers: Vec<(String, String)> = Vec::new();
    if let Some(v) = &id.region {
        headers.push(("x-euclid-region".into(), v.clone()));
    }
    if let Some(v) = &id.account_id {
        headers.push(("x-euclid-account-id".into(), v.clone()));
    }
    if let Some(v) = &id.user_id {
        headers.push(("x-euclid-user-id".into(), v.clone()));
    }
    // The gateway reads the namespace from the handshake and scopes the connection's
    // subscriptions with it.
    if let Some(v) = id.namespace.as_deref().filter(|n| !n.is_empty()) {
        headers.push(("x-euclid-namespace".into(), v.to_owned()));
    }

    match id.signing_key() {
        Some((key_id, secret)) => {
            let host = authority(handshake.base_url);
            let mut signable: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
            signable.push(("host", &host));
            signable.push(("x-euclid-target", handshake.target));
            signable.push(("x-euclid-action", handshake.action));
            let signature = sigv4::sign(
                "GET",
                "/",
                &signable,
                b"",
                key_id,
                secret,
                id.region.as_deref().unwrap_or_default(),
                handshake.target,
                &sigv4::amz_date_now(),
            );
            headers.push(("x-amz-date".into(), signature.amz_date));
            headers.push(("x-amz-content-sha256".into(), signature.content_sha256));
            headers.push(("authorization".into(), signature.authorization));
        }
        None => headers.push(("authorization".into(), format!("Bearer {}", id.token))),
    }
    headers.push(("x-euclid-target".into(), handshake.target.into()));
    headers.push(("x-euclid-action".into(), handshake.action.into()));
    headers
}

fn websocket_url(base_url: &str) -> String {
    let url = if let Some(rest) = base_url.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = base_url.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        base_url.to_owned()
    };
    format!("{url}/")
}

/// `host[:port]` as written in the base URL - what the WebSocket client puts in the Host header.
fn authority(base_url: &str) -> String {
    let rest = base_url.split_once("://").map_or(base_url, |(_, rest)| rest);
    let authority = rest.split('/').next().unwrap_or_default();
    authority.rsplit('@').next().unwrap_or_default().to_owned()
}

pub(crate) fn io_error(message: impl Into<String>) -> Error {
    Error::Io(std::io::Error::other(message.into()))
}

pub(crate) type Socket = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;
type Connected = (Socket, tokio_tungstenite::tungstenite::handshake::client::Response);

/// Why a connection attempt failed: the TLS setup, or the handshake itself.
enum OpenError {
    Setup(Error),
    Handshake(tokio_tungstenite::tungstenite::Error),
}

impl OpenError {
    fn into_error(self, what: &str, url: &str) -> Error {
        match self {
            OpenError::Setup(e) => e,
            OpenError::Handshake(e) => io_error(format!("failed to connect {what} to {url}: {e}")),
        }
    }
}

/// Opens the connection, for `wss://` with the system/webpki roots plus the session's extra CA
/// certificate - the same trust the HTTP client has.
#[cfg(any(feature = "native-tls", feature = "rustls-tls"))]
async fn open_socket(
    request: tokio_tungstenite::tungstenite::handshake::client::Request,
    ca_cert_path: Option<&std::path::Path>,
) -> std::result::Result<Connected, OpenError> {
    let connector = tls_connector(ca_cert_path).map_err(OpenError::Setup)?;
    tokio_tungstenite::connect_async_tls_with_config(request, None, false, Some(connector))
        .await
        .map_err(OpenError::Handshake)
}

/// Without a TLS feature only `ws://` works.
#[cfg(not(any(feature = "native-tls", feature = "rustls-tls")))]
async fn open_socket(
    request: tokio_tungstenite::tungstenite::handshake::client::Request,
    _ca_cert_path: Option<&std::path::Path>,
) -> std::result::Result<Connected, OpenError> {
    tokio_tungstenite::connect_async_with_config(request, None, false)
        .await
        .map_err(OpenError::Handshake)
}

#[cfg(feature = "native-tls")]
fn tls_connector(ca_cert_path: Option<&std::path::Path>) -> Result<tokio_tungstenite::Connector> {
    let mut builder = native_tls::TlsConnector::builder();
    if let Some(path) = ca_cert_path {
        let pem = std::fs::read(path)?;
        for block in pem_blocks(&pem) {
            let cert = native_tls::Certificate::from_pem(block.as_bytes())
                .map_err(|e| io_error(format!("invalid CA certificate {}: {e}", path.display())))?;
            builder.add_root_certificate(cert);
        }
    }
    let connector = builder
        .build()
        .map_err(|e| io_error(format!("TLS setup failed: {e}")))?;
    Ok(tokio_tungstenite::Connector::NativeTls(connector))
}

#[cfg(all(feature = "rustls-tls", not(feature = "native-tls")))]
fn tls_connector(ca_cert_path: Option<&std::path::Path>) -> Result<tokio_tungstenite::Connector> {
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::CertificateDer;

    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = ca_cert_path {
        let pem = std::fs::read(path)?;
        for cert in CertificateDer::pem_slice_iter(&pem) {
            let cert = cert.map_err(|e| io_error(format!("invalid CA certificate {}: {e}", path.display())))?;
            roots
                .add(cert)
                .map_err(|e| io_error(format!("invalid CA certificate {}: {e}", path.display())))?;
        }
    }
    let config =
        rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| io_error(format!("TLS setup failed: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
    Ok(tokio_tungstenite::Connector::Rustls(std::sync::Arc::new(config)))
}

#[cfg(feature = "native-tls")]
fn pem_blocks(pem: &[u8]) -> Vec<String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let text = String::from_utf8_lossy(pem);
    let mut blocks = Vec::new();
    let mut rest = text.as_ref();
    while let Some(start) = rest.find(BEGIN) {
        let Some(end) = rest[start..].find(END) else { break };
        let end = start + end + END.len();
        blocks.push(rest[start..end].to_owned());
        rest = &rest[end..];
    }
    blocks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_and_authority() {
        assert_eq!(websocket_url("https://h:5566"), "wss://h:5566/");
        assert_eq!(websocket_url("http://h"), "ws://h/");
        assert_eq!(authority("https://h:5566"), "h:5566");
        assert_eq!(authority("https://u@h/x"), "h");
    }
}
