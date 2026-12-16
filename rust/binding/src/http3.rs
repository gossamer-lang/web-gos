//! HTTP/3 servers and clients over `quinn` and `h3`, reached by handle. A
//! module apart from `web_native`, so that the `h3` feature leaves all of it out.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use base64::Engine;
use gossamer_binding::{Bytes, GosError, gos_module};
use parking_lot::Mutex;

use crate::quic;

fn h3_error(e: quic::H3Error) -> GosError {
    GosError::new(e.to_string())
}

/// Servers, clients, and unanswered requests, each under the handle the
/// program holds.
#[derive(Default)]
struct Handles {
    servers: HashMap<i64, Arc<quic::Server>>,
    clients: HashMap<i64, quic::Client>,
    pending: HashMap<i64, tokio::sync::oneshot::Sender<quic::H3Response>>,
}

static HANDLES: Mutex<Option<Handles>> = Mutex::new(None);
static NEXT_HANDLE: AtomicI64 = AtomicI64::new(1);

fn with_handles<R>(f: impl FnOnce(&mut Handles) -> R) -> R {
    f(HANDLES.lock().get_or_insert_with(Handles::default))
}

fn next_handle() -> i64 {
    NEXT_HANDLE.fetch_add(1, Ordering::Relaxed)
}

fn base64_text(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn header_pairs(json: &str) -> Result<Vec<(String, String)>, GosError> {
    if json.is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str(json).map_err(|e| GosError::new(format!("h3: headers: {e}")))
}

#[gos_module("web_h3_native")]
mod native {
    use super::*;

    /// A server listening on `addr` with the PEM certificate and key at the
    /// two paths, answering the server's handle.
    pub fn listen(addr: String, cert_path: String, key_path: String) -> Result<i64, GosError> {
        let cert = std::fs::read(&cert_path)
            .map_err(|e| GosError::new(format!("h3 io: read cert: {e}")))?;
        let key =
            std::fs::read(&key_path).map_err(|e| GosError::new(format!("h3 io: read key: {e}")))?;
        let server =
            quic::listen(&addr, &cert, &key, quic::ServerConfig::default()).map_err(h3_error)?;
        let handle = next_handle();
        with_handles(|h| h.servers.insert(handle, Arc::new(server)));
        Ok(handle)
    }

    /// The address server `server` is bound to.
    pub fn local_addr(server: i64) -> Result<String, GosError> {
        with_handles(|h| h.servers.get(&server).map(|s| s.local_addr().to_string()))
            .ok_or_else(|| GosError::new("h3: no such server"))
    }

    /// The next request server `server` received, as JSON with the handle to
    /// answer it by, waiting for one; `Err` once the server is closed.
    #[gos_blocking]
    pub fn accept(server: i64) -> Result<String, GosError> {
        let Some(serving) = with_handles(|h| h.servers.get(&server).cloned()) else {
            return Err(GosError::new("h3: no such server"));
        };
        let Some(exchange) = serving.accept() else {
            return Err(GosError::new("h3: server closed"));
        };
        let id = next_handle();
        let request = &exchange.request;
        let json = serde_json::json!({
            "id": id,
            "method": request.method,
            "path": request.path,
            "query": request.query,
            "headers": request.headers,
            "body": base64_text(&request.body),
            "text": String::from_utf8_lossy(&request.body),
        });
        with_handles(|h| h.pending.insert(id, exchange.respond));
        Ok(json.to_string())
    }

    /// Answers request `request` with a status, `headers_json` (an array of
    /// `[name, value]` pairs), and a body.
    pub fn respond(
        request: i64,
        status: i64,
        headers_json: String,
        body: Bytes,
    ) -> Result<(), GosError> {
        let Some(respond) = with_handles(|h| h.pending.remove(&request)) else {
            return Err(GosError::new("h3: the request was already answered"));
        };
        let status =
            u16::try_from(status).map_err(|_| GosError::new(format!("h3: bad status {status}")))?;
        let response = quic::H3Response {
            status,
            headers: header_pairs(&headers_json)?,
            body: body.0,
        };
        // The stream may already be gone (a timeout, a reset); the answer then
        // has no one to reach.
        let _ = respond.send(response);
        Ok(())
    }

    /// Whether request `request` was cancelled: its deadline passed, or the
    /// peer reset the stream or closed the connection.
    pub fn cancelled(request: i64) -> bool {
        with_handles(|h| {
            h.pending
                .get(&request)
                .is_none_or(tokio::sync::oneshot::Sender::is_closed)
        })
    }

    /// Stops server `server` and gives back its handle.
    pub fn close(server: i64) {
        if let Some(serving) = with_handles(|h| h.servers.remove(&server)) {
            serving.close();
        }
    }

    /// A client verifying servers against the Mozilla roots, or, when
    /// `insecure`, trusting any certificate, whose requests each take at most
    /// `timeout_ms`.
    pub fn client(insecure: bool, timeout_ms: i64) -> Result<i64, GosError> {
        let timeout = u64::try_from(timeout_ms)
            .ok()
            .filter(|&ms| ms > 0)
            .map(std::time::Duration::from_millis)
            .ok_or_else(|| {
                GosError::new(format!("h3: timeout_ms must be positive, got {timeout_ms}"))
            })?;
        let client = if insecure {
            quic::Client::insecure()
        } else {
            quic::Client::new()
        }
        .and_then(|client| client.with_timeout(timeout))
        .map_err(h3_error)?;
        let handle = next_handle();
        with_handles(|h| h.clients.insert(handle, client));
        Ok(handle)
    }

    /// The response to a request, as JSON: its status, headers, and the body
    /// in base64.
    #[gos_blocking]
    pub fn request(
        client: i64,
        method: String,
        url: String,
        headers_json: String,
        body: Bytes,
    ) -> Result<String, GosError> {
        let Some(sending) = with_handles(|h| h.clients.get(&client).cloned()) else {
            return Err(GosError::new("h3: no such client"));
        };
        let headers = header_pairs(&headers_json)?;
        let body = (!body.0.is_empty()).then_some(body.0.as_slice());
        let response = sending
            .request(&method, &url, body, &headers)
            .map_err(h3_error)?;
        Ok(serde_json::json!({
            "status": response.status,
            "headers": response.headers,
            "body": base64_text(&response.body),
            "text": String::from_utf8_lossy(&response.body),
        })
        .to_string())
    }

    /// Gives back client `client`'s handle.
    pub fn client_close(client: i64) {
        with_handles(|h| h.clients.remove(&client));
    }
}
