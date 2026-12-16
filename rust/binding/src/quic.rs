//! QUIC + HTTP/3 (RFC 9114) for `web::h3`.
//!
//! `quinn` and `h3` are async and need a tokio reactor driving their timers
//! and UDP I/O. Every server and client of the process shares one
//! current-thread runtime, driven by a thread of its own, so the Gossamer
//! scheduler never runs tokio and no server or client starts threads of its
//! own. A server hands each request to the program through a channel the
//! program drains with `accept`, and answers it with `respond`, so no
//! Gossamer callback runs on a tokio thread.
#![allow(
    clippy::missing_errors_doc,
    clippy::module_name_repetitions,
    clippy::similar_names,
    clippy::redundant_closure_for_method_calls,
    clippy::items_after_statements,
    clippy::cast_possible_truncation,
    clippy::must_use_candidate,
    clippy::needless_pass_by_value
)]

use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, OnceLock, mpsc};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::runtime::{Builder as RtBuilder, Handle};
use tokio::sync::Semaphore;

/// The complete-body compatibility API is bounded independently from QUIC's
/// transport windows. A peer can therefore not turn one buffered request or
/// response into an unbounded allocation.
const MAX_BUFFERED_BODY_BYTES: usize = 8 * 1024 * 1024;

/// Unidirectional streams a peer may open: its control stream and its QPACK
/// encoder and decoder streams.
const H3_UNI_STREAMS: u8 = 3;

/// HTTP/3's code for closing without error (RFC 9114 section 8.1).
const H3_NO_ERROR: u32 = 0x100;

/// Resource limits for an HTTP/3 server.
///
/// HTTP/3 support deliberately exposes complete request/response bodies today.
/// It is therefore important that the transport windows are bounded as well as
/// the application buffers: a peer must not be able to retain an arbitrary
/// amount of QUIC receive memory while waiting for the buffered handler API to
/// consume it. Streaming request and response bodies are not implemented by
/// this API and must not be inferred from these limits.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Concurrent QUIC connections accepted by this endpoint.
    pub max_connections: usize,
    /// Concurrent HTTP request streams per QUIC connection.
    pub max_concurrent_streams: u32,
    /// Largest decoded HTTP field section accepted from a peer.
    pub max_header_list_size: u64,
    /// Largest fully buffered request body.
    pub max_request_body_bytes: usize,
    /// Largest fully buffered response body.
    pub max_response_body_bytes: usize,
    /// QUIC receive credit for one stream. This also bounds a peer's
    /// pre-application buffered data on any individual stream.
    pub stream_receive_window: u32,
    /// QUIC receive credit across all streams in one connection.
    pub connection_receive_window: u32,
    /// Upper bound on QUIC send buffering per connection.
    pub send_window: u64,
    /// Closes idle QUIC connections rather than retaining them indefinitely.
    pub idle_timeout: Duration,
    /// Bounds header and request-body I/O for an individual stream.
    pub request_io_timeout: Duration,
    /// Bounds how long a request waits for the program's response and how
    /// long writing that response may take. On expiry the request is
    /// cancelled, which the program can see before it answers.
    pub response_io_timeout: Duration,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            max_connections: 1_024,
            max_concurrent_streams: 64,
            max_header_list_size: 16 * 1024,
            max_request_body_bytes: MAX_BUFFERED_BODY_BYTES,
            max_response_body_bytes: MAX_BUFFERED_BODY_BYTES,
            stream_receive_window: 1_048_576,
            connection_receive_window: 8 * 1_048_576,
            send_window: 8 * 1_048_576,
            idle_timeout: Duration::from_secs(30),
            request_io_timeout: Duration::from_secs(30),
            response_io_timeout: Duration::from_secs(30),
        }
    }
}

impl ServerConfig {
    fn validate(&self) -> Result<(), H3Error> {
        if self.max_connections == 0 || self.max_concurrent_streams == 0 {
            return Err(H3Error::Protocol(
                "max_connections and max_concurrent_streams must be non-zero".into(),
            ));
        }
        if self.max_header_list_size == 0
            || self.max_request_body_bytes == 0
            || self.max_response_body_bytes == 0
            || self.stream_receive_window == 0
            || self.connection_receive_window == 0
            || self.send_window == 0
        {
            return Err(H3Error::Protocol(
                "HTTP/3 resource limits must be non-zero".into(),
            ));
        }
        if self.connection_receive_window < self.stream_receive_window {
            return Err(H3Error::Protocol(
                "connection_receive_window must be at least stream_receive_window".into(),
            ));
        }
        if self.idle_timeout.is_zero()
            || self.request_io_timeout.is_zero()
            || self.response_io_timeout.is_zero()
        {
            return Err(H3Error::Protocol("HTTP/3 timeouts must be non-zero".into()));
        }
        Ok(())
    }
}

/// Errors raised by the HTTP/3 server and client wrappers.
#[derive(Debug, thiserror::Error)]
pub enum H3Error {
    /// I/O error binding or reading the QUIC socket.
    #[error("h3 io: {0}")]
    Io(String),
    /// TLS configuration or handshake failure.
    #[error("h3 tls: {0}")]
    Tls(String),
    /// QUIC transport-level error (handshake, packet, stream).
    #[error("h3 quic: {0}")]
    Quic(String),
    /// h3 protocol-level error.
    #[error("h3 protocol: {0}")]
    Protocol(String),
    /// The connection ended without error: the server shut down, or the peer
    /// left with H3_NO_ERROR.
    #[error("h3: the connection closed")]
    Closed,
}

/// Whether `conn` ended without error: closed by this side, as a server
/// shutting down does, or by the peer with H3_NO_ERROR. h3 reports a local
/// close as a remote error of a code it does not define, so the QUIC
/// connection is asked rather than the h3 error.
fn closed_cleanly(conn: &quinn::Connection) -> bool {
    match conn.close_reason() {
        Some(quinn::ConnectionError::LocallyClosed) => true,
        Some(quinn::ConnectionError::ApplicationClosed(close)) => {
            close.error_code == quinn::VarInt::from_u32(H3_NO_ERROR)
        }
        _ => false,
    }
}

/// The `H3Error` for a failed stream operation named `op` on `conn`.
fn stream_error(op: &str, e: &h3::error::StreamError, conn: &quinn::Connection) -> H3Error {
    if e.is_h3_no_error() || closed_cleanly(conn) {
        H3Error::Closed
    } else {
        H3Error::Protocol(format!("{op}: {e}"))
    }
}

/// Closes a client's QUIC connection with H3_NO_ERROR (RFC 9114 section 8.1)
/// however its exchange ends, a request timeout cancelling it included.
struct CloseOnDrop(quinn::Connection);

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.close(H3_NO_ERROR.into(), b"");
    }
}

/// A request as it arrives off the wire, before any tier-specific
/// representation is built. `path` and `query` are already split;
/// `headers` carry the raw HTTP/3 pseudo-header-free header list
/// in arrival order.
pub struct H3Request {
    /// Uppercase HTTP method (`GET`, `POST`, ...).
    pub method: String,
    /// Path component of the request target (no query string).
    pub path: String,
    /// Query string without the leading `?`, empty when absent.
    pub query: String,
    /// Header name/value pairs in arrival order; names lowercase
    /// per HTTP/3 framing.
    pub headers: Vec<(String, String)>,
    /// Fully buffered request body.
    pub body: Vec<u8>,
}

/// A complete response handed back from a handler.
pub struct H3Response {
    /// HTTP status code.
    pub status: u16,
    /// Header name/value pairs to emit, in order.
    pub headers: Vec<(String, String)>,
    /// Response body bytes.
    pub body: Vec<u8>,
}

impl H3Response {
    /// Builds the canonical `500 internal server error` response a
    /// panicking or absent handler resolves to.
    #[must_use]
    pub fn internal_error() -> Self {
        Self {
            status: 500,
            headers: Vec::new(),
            body: b"internal server error".to_vec(),
        }
    }
}

/// Installs the rustls ring crypto provider exactly once for this
/// process. Idempotent - both server and client entry points call
/// this before touching any rustls configuration.
fn install_ring_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// The runtime every server and client shares, started on first use.
fn runtime() -> Result<&'static Handle, H3Error> {
    static RUNTIME: OnceLock<Result<Handle, String>> = OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            let rt = RtBuilder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            let handle = rt.handle().clone();
            std::thread::Builder::new()
                .name("web-h3".into())
                .spawn(move || rt.block_on(std::future::pending::<()>()))
                .map_err(|e| e.to_string())?;
            Ok(handle)
        })
        .as_ref()
        .map_err(|e| H3Error::Io(format!("tokio runtime: {e}")))
}

/// Runs `future` on the shared runtime and waits for what it answers.
fn run<F>(future: F) -> Result<F::Output, H3Error>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    let (answer, answered) = mpsc::channel();
    runtime()?.spawn(async move {
        let _ = answer.send(future.await);
    });
    answered
        .recv()
        .map_err(|_| H3Error::Io("the HTTP/3 runtime stopped".into()))
}

/// Splits a request target into `(path, query)` at the first `?`.
/// The query is returned without the leading `?`; an absent query
/// yields an empty string.
fn split_path_query(target: &str) -> (String, String) {
    match target.split_once('?') {
        Some((path, query)) => (path.to_string(), query.to_string()),
        None => (target.to_string(), String::new()),
    }
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

/// A server bound to `addr` with the PEM certificate chain and key, its
/// accept loop running on the shared runtime. A bind, TLS, or limit failure
/// answers `Err` before anything is accepted.
pub fn listen(
    addr: &str,
    cert_pem: &[u8],
    key_pem: &[u8],
    config: ServerConfig,
) -> Result<Server, H3Error> {
    config.validate()?;
    install_ring_provider();
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<_, _>>()
        .map_err(|e| H3Error::Tls(format!("cert parse: {e}")))?;
    if certs.is_empty() {
        return Err(H3Error::Tls("no certificates in PEM".into()));
    }
    let key: PrivateKeyDer<'static> = PrivateKeyDer::pem_slice_iter(key_pem)
        .next()
        .ok_or_else(|| H3Error::Tls("no private key in PEM".into()))?
        .map_err(|e| H3Error::Tls(format!("key parse: {e}")))?;

    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| H3Error::Tls(format!("server config: {e}")))?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_server = QuicServerConfig::try_from(tls)
        .map_err(|e| H3Error::Tls(format!("quic server config: {e}")))?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_server));
    {
        let transport = Arc::get_mut(&mut server_config.transport)
            .ok_or_else(|| H3Error::Quic("transport config aliased".into()))?;
        // Each HTTP/3 peer opens a control stream and the two QPACK streams
        // (RFC 9114 section 6.2, RFC 9204 section 4.2), so a peer that may
        // open none never finishes setting up the connection.
        transport.max_concurrent_uni_streams(H3_UNI_STREAMS.into());
        transport.max_concurrent_bidi_streams(config.max_concurrent_streams.into());
        transport.stream_receive_window(config.stream_receive_window.into());
        transport.receive_window(config.connection_receive_window.into());
        transport.send_window(config.send_window);
        transport.max_idle_timeout(Some(
            config
                .idle_timeout
                .try_into()
                .map_err(|e| H3Error::Quic(format!("idle timeout: {e}")))?,
        ));
    }

    let socket_addr: SocketAddr = addr
        .parse()
        .map_err(|e| H3Error::Io(format!("parse addr: {e}")))?;

    let endpoint = run(async move { quinn::Endpoint::server(server_config, socket_addr) })?
        .map_err(|e| H3Error::Io(format!("endpoint bind: {e}")))?;
    let local_addr = endpoint
        .local_addr()
        .map_err(|e| H3Error::Io(format!("local addr: {e}")))?;
    let (requests, incoming) = mpsc::channel::<Exchange>();
    let accepting = endpoint.clone();
    runtime()?.spawn(async move {
        run_server(accepting, requests, Arc::new(config)).await;
    });
    Ok(Server {
        endpoint,
        local_addr,
        incoming: parking_lot::Mutex::new(incoming),
    })
}

/// One request a server received and the channel its response goes back on.
/// The channel closes when the request is cancelled: its deadline passed, or
/// the peer reset the stream or closed the connection.
pub struct Exchange {
    pub request: H3Request,
    pub respond: tokio::sync::oneshot::Sender<H3Response>,
}

/// A listening HTTP/3 server.
pub struct Server {
    endpoint: quinn::Endpoint,
    local_addr: SocketAddr,
    incoming: parking_lot::Mutex<mpsc::Receiver<Exchange>>,
}

impl Server {
    /// The address the server is bound to, with the port a `:0` bind chose.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// The next request, waiting for one; `None` once the server is closed.
    pub fn accept(&self) -> Option<Exchange> {
        self.incoming.lock().recv().ok()
    }

    /// Stops accepting: open connections close, and `accept` answers `None`
    /// once the requests already received are taken.
    pub fn close(&self) {
        self.endpoint.close(H3_NO_ERROR.into(), b"server closed");
    }
}

async fn run_server(
    endpoint: quinn::Endpoint,
    requests: mpsc::Sender<Exchange>,
    limits: Arc<ServerConfig>,
) {
    let connections = Arc::new(Semaphore::new(limits.max_connections));
    while let Some(incoming) = endpoint.accept().await {
        // Reject excess handshakes immediately instead of retaining an
        // unbounded task/connection queue under a UDP flood.
        let Ok(permit) = Arc::clone(&connections).try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let requests = requests.clone();
        let limits = Arc::clone(&limits);
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) = serve_connection(incoming, requests, limits).await {
                eprintln!("h3: connection error: {e}");
            }
        });
    }
}

async fn serve_connection(
    incoming: quinn::Incoming,
    requests: mpsc::Sender<Exchange>,
    limits: Arc<ServerConfig>,
) -> Result<(), H3Error> {
    let conn = tokio::time::timeout(limits.request_io_timeout, incoming)
        .await
        .map_err(|_| H3Error::Quic("handshake timed out".into()))?
        .map_err(|e| H3Error::Quic(format!("accept: {e}")))?;
    let quic = conn.clone();
    let h3_conn = h3_quinn::Connection::new(conn);
    let mut builder = h3::server::builder();
    builder.max_field_section_size(limits.max_header_list_size);
    let mut h3_server = builder
        .build(h3_conn)
        .await
        .map_err(|e| H3Error::Protocol(format!("h3 conn: {e}")))?;

    // QUIC's advertised stream cap constrains peer-created streams, but keep a
    // local permit too: it bounds spawned handler tasks even if an upstream
    // transport changes its admission behavior.
    let stream_slots = Arc::new(Semaphore::new(limits.max_concurrent_streams as usize));
    loop {
        match h3_server.accept().await {
            Ok(Some(resolver)) => {
                let Ok(permit) = Arc::clone(&stream_slots).try_acquire_owned() else {
                    // Dropping an unresolved request releases its QUIC stream;
                    // do not queue work that has already exceeded the limit.
                    drop(resolver);
                    continue;
                };
                let requests = requests.clone();
                let limits = Arc::clone(&limits);
                let quic = quic.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    match serve_stream(resolver, requests, limits, quic).await {
                        Ok(()) | Err(H3Error::Closed) => {}
                        Err(e) => eprintln!("h3: stream error: {e}"),
                    }
                });
            }
            Ok(None) => break,
            Err(e) if e.is_h3_no_error() || closed_cleanly(&quic) => break,
            Err(e) => {
                return Err(H3Error::Protocol(format!("accept stream: {e}")));
            }
        }
    }
    Ok(())
}

async fn serve_stream<C>(
    resolver: h3::server::RequestResolver<C, Bytes>,
    requests: mpsc::Sender<Exchange>,
    limits: Arc<ServerConfig>,
    quic: quinn::Connection,
) -> Result<(), H3Error>
where
    C: h3::quic::Connection<Bytes>,
{
    // One absolute deadline for headers plus the complete body prevents a
    // peer from keeping a stream alive forever by dribbling one chunk just
    // before a per-read timeout expires.
    let request_deadline = tokio::time::Instant::now() + limits.request_io_timeout;
    let (req, mut stream) = tokio::time::timeout_at(request_deadline, resolver.resolve_request())
        .await
        .map_err(|_| H3Error::Protocol("request headers timed out".into()))?
        .map_err(|e| stream_error("resolve", &e, &quic))?;

    let (parts, ()) = req.into_parts();
    let method = parts.method.as_str().to_string();
    let path_q = parts
        .uri
        .path_and_query()
        .map_or_else(|| "/".to_string(), |pq| pq.as_str().to_string());
    let (path, query) = split_path_query(&path_q);

    let mut headers = Vec::new();
    for (name, value) in &parts.headers {
        if let Ok(v) = value.to_str() {
            headers.push((name.as_str().to_string(), v.to_string()));
        }
    }

    let mut body = Vec::<u8>::new();
    while let Some(mut chunk) = tokio::time::timeout_at(request_deadline, stream.recv_data())
        .await
        .map_err(|_| H3Error::Protocol("request body timed out".into()))?
        .map_err(|e| stream_error("recv body", &e, &quic))?
    {
        while chunk.has_remaining() {
            let bs = chunk.chunk();
            if body.len().saturating_add(bs.len()) > limits.max_request_body_bytes {
                return Err(H3Error::Protocol(format!(
                    "request body exceeds {}-byte cap",
                    limits.max_request_body_bytes
                )));
            }
            body.extend_from_slice(bs);
            let len = bs.len();
            chunk.advance(len);
        }
    }

    let request = H3Request {
        method,
        path,
        query,
        headers,
        body,
    };

    // The program answers through the channel; giving up on the answer at
    // the deadline drops the receiver, which the program sees as the request
    // being cancelled.
    let (respond, answer) = tokio::sync::oneshot::channel();
    if requests.send(Exchange { request, respond }).is_err() {
        return send_stream_response(&mut stream, H3Response::internal_error(), &limits, &quic)
            .await;
    }
    let response = match tokio::time::timeout(limits.response_io_timeout, answer).await {
        Ok(Ok(response)) => response,
        Ok(Err(_)) => H3Response::internal_error(),
        Err(_) => return Err(H3Error::Protocol("response timed out".into())),
    };
    send_stream_response(&mut stream, response, &limits, &quic).await
}

async fn send_stream_response<S>(
    stream: &mut h3::server::RequestStream<S, Bytes>,
    response: H3Response,
    limits: &ServerConfig,
    quic: &quinn::Connection,
) -> Result<(), H3Error>
where
    S: h3::quic::SendStream<Bytes>,
{
    if response.body.len() > limits.max_response_body_bytes {
        return Err(H3Error::Protocol(format!(
            "response body exceeds {}-byte cap",
            limits.max_response_body_bytes
        )));
    }
    let response_deadline = tokio::time::Instant::now() + limits.response_io_timeout;
    let status = ::http::StatusCode::from_u16(response.status)
        .map_err(|e| H3Error::Protocol(format!("bad status: {e}")))?;
    let mut builder = ::http::Response::builder().status(status);
    let headers = builder
        .headers_mut()
        .ok_or_else(|| H3Error::Protocol("response head".into()))?;
    for (name, value) in &response.headers {
        if let (Ok(name), Ok(value)) = (
            ::http::HeaderName::from_bytes(name.as_bytes()),
            ::http::HeaderValue::from_str(value),
        ) {
            headers.insert(name, value);
        }
    }
    let head = builder
        .body(())
        .map_err(|e| H3Error::Protocol(format!("build head: {e}")))?;
    tokio::time::timeout_at(response_deadline, stream.send_response(head))
        .await
        .map_err(|_| H3Error::Protocol("response headers timed out".into()))?
        .map_err(|e| stream_error("send_response", &e, quic))?;
    if !response.body.is_empty() {
        tokio::time::timeout_at(
            response_deadline,
            stream.send_data(Bytes::from(response.body)),
        )
        .await
        .map_err(|_| H3Error::Protocol("response body timed out".into()))?
        .map_err(|e| stream_error("send_data", &e, quic))?;
    }
    tokio::time::timeout_at(response_deadline, stream.finish())
        .await
        .map_err(|_| H3Error::Protocol("response finish timed out".into()))?
        .map_err(|e| stream_error("finish", &e, quic))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/// A response collected from an HTTP/3 client request.
pub struct ClientResponse {
    /// HTTP status code.
    pub status: u16,
    /// Response header name/value pairs in arrival order.
    pub headers: Vec<(String, String)>,
    /// Fully buffered response body.
    pub body: Vec<u8>,
}

/// HTTP/3 client: a `quinn::Endpoint` on an ephemeral UDP port for each address
/// family the host can bind, driven by the shared runtime, and the deadline each
/// request runs under. Cloning is O(1): the endpoints stay `Arc`-shared until the
/// last clone is dropped.
#[derive(Clone)]
pub struct Client {
    inner: Arc<ClientInner>,
    timeout: Duration,
}

/// How long a request may take, from resolving its host to the last byte of
/// the response, unless the client is given another deadline.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a connection to a host's first address family runs before one to
/// its other family starts alongside it (RFC 8305's connection attempt delay,
/// and Go's dialer fallback delay).
const FAMILY_FALLBACK_DELAY: Duration = Duration::from_millis(300);

/// A client endpoint per address family; at least one is present.
#[derive(Clone)]
struct Endpoints {
    v4: Option<quinn::Endpoint>,
    v6: Option<quinn::Endpoint>,
}

impl Endpoints {
    /// The endpoint that sends to `addr`, if this host could bind its family.
    fn for_addr(&self, addr: SocketAddr) -> Option<&quinn::Endpoint> {
        if addr.is_ipv6() {
            self.v6.as_ref()
        } else {
            self.v4.as_ref()
        }
    }
}

struct ClientInner {
    endpoints: Endpoints,
}

impl Client {
    /// Constructs a client that validates server certificates
    /// against the bundled Mozilla root store.
    pub fn new() -> Result<Self, H3Error> {
        Self::build(false)
    }

    /// Constructs a client that accepts any server certificate.
    /// Intended for tests and self-signed development endpoints -
    /// never use in production.
    pub fn insecure() -> Result<Self, H3Error> {
        Self::build(true)
    }

    fn build(skip_verify: bool) -> Result<Self, H3Error> {
        install_ring_provider();
        // `quinn::Endpoint::client` spawns its driver task, so it runs on the
        // shared runtime.
        let endpoints = run(async move { build_endpoints(skip_verify) })??;
        Ok(Self {
            inner: Arc::new(ClientInner { endpoints }),
            timeout: DEFAULT_REQUEST_TIMEOUT,
        })
    }

    /// This client with each request bounded by `timeout`, which must be
    /// non-zero.
    pub fn with_timeout(self, timeout: Duration) -> Result<Self, H3Error> {
        if timeout.is_zero() {
            return Err(H3Error::Protocol(
                "HTTP/3 request timeout must be non-zero".into(),
            ));
        }
        Ok(Self { timeout, ..self })
    }

    /// Issues a request with the supplied method, optional body, and
    /// extra headers against `url` (which must be `https://...`). A request
    /// still unanswered at the client's deadline is an `Err`.
    pub fn request(
        &self,
        method: &str,
        url: &str,
        body: Option<&[u8]>,
        headers: &[(String, String)],
    ) -> Result<ClientResponse, H3Error> {
        let parsed = parse_url(url)?;
        let method = ::http::Method::from_bytes(method.as_bytes())
            .map_err(|e| H3Error::Protocol(format!("bad method: {e}")))?;
        let body_owned = body.map(Bytes::copy_from_slice);
        let headers_owned = headers.to_vec();
        let endpoints = self.inner.endpoints.clone();
        let timeout = self.timeout;
        let target = url.to_string();
        let exchange = do_request_async(endpoints, method, parsed, body_owned, headers_owned);
        run(async move {
            tokio::time::timeout(timeout, exchange)
                .await
                .unwrap_or_else(|_| {
                    Err(H3Error::Io(format!(
                        "request to {target} took longer than {} ms",
                        timeout.as_millis()
                    )))
                })
        })?
    }
}

/// Parsed URL with the host / port / path-and-query split out for
/// the request pipeline.
struct ParsedUrl {
    host: String,
    port: u16,
    path_and_query: String,
    authority: String,
}

fn parse_url(url: &str) -> Result<ParsedUrl, H3Error> {
    let uri: ::http::Uri = url
        .parse()
        .map_err(|e| H3Error::Protocol(format!("bad URL: {e}")))?;
    if uri.scheme_str() != Some("https") {
        return Err(H3Error::Protocol(format!("not https: {url}")));
    }
    let authority = uri
        .authority()
        .ok_or_else(|| H3Error::Protocol(format!("missing authority: {url}")))?;
    let host = uri
        .host()
        .ok_or_else(|| H3Error::Protocol(format!("missing host: {url}")))?;
    let host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let path_and_query = uri.path_and_query().map_or("/", |pq| pq.as_str());
    Ok(ParsedUrl {
        host: host.to_string(),
        port: uri.port_u16().unwrap_or(443),
        path_and_query: path_and_query.to_string(),
        authority: authority.as_str().to_string(),
    })
}

fn build_endpoints(skip_verify: bool) -> Result<Endpoints, H3Error> {
    let mut client_config = if skip_verify {
        let crypto = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipVerify))
            .with_no_client_auth();
        quic_client_config_from_rustls(crypto)?
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let crypto = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        quic_client_config_from_rustls(crypto)?
    };
    let limits = ServerConfig::default();
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(5)));
    transport.max_concurrent_bidi_streams(0_u8.into());
    transport.max_concurrent_uni_streams(H3_UNI_STREAMS.into());
    transport.stream_receive_window(limits.stream_receive_window.into());
    transport.receive_window(limits.connection_receive_window.into());
    transport.send_window(limits.send_window);
    transport.max_idle_timeout(Some(
        limits
            .idle_timeout
            .try_into()
            .map_err(|e| H3Error::Quic(format!("client idle timeout: {e}")))?,
    ));
    client_config.transport_config(Arc::new(transport));
    let bind = |addr: SocketAddr| {
        quinn::Endpoint::client(addr).map(|mut endpoint| {
            endpoint.set_default_client_config(client_config.clone());
            endpoint
        })
    };
    // A host without IPv6 (or without IPv4) still reaches the other family.
    match (
        bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))),
        bind(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))),
    ) {
        (Err(e), Err(_)) => Err(H3Error::Io(format!("endpoint: {e}"))),
        (v4, v6) => Ok(Endpoints {
            v4: v4.ok(),
            v6: v6.ok(),
        }),
    }
}

/// Connects to the first of `addrs` that answers. As in RFC 8305, the addresses
/// of the first one's family are tried in turn, and those of the other family
/// start after `FAMILY_FALLBACK_DELAY`, or at once if the first family fails.
async fn connect(
    endpoints: &Endpoints,
    addrs: Vec<SocketAddr>,
    server_name: &str,
) -> Result<quinn::Connection, H3Error> {
    let addrs: Vec<SocketAddr> = addrs
        .into_iter()
        .filter(|a| endpoints.for_addr(*a).is_some())
        .collect();
    let first_v6 = addrs
        .first()
        .ok_or_else(|| H3Error::Io(format!("no reachable address for {server_name}")))?
        .is_ipv6();
    let (primary, fallback): (Vec<_>, Vec<_>) =
        addrs.into_iter().partition(|a| a.is_ipv6() == first_v6);
    if fallback.is_empty() {
        return connect_in_turn(endpoints, primary, server_name).await;
    }
    let (primary_failed, primary_failure) = tokio::sync::oneshot::channel::<()>();
    let primary = async {
        let answer = connect_in_turn(endpoints, primary, server_name).await;
        if answer.is_err() {
            let _ = primary_failed.send(());
        }
        answer
    };
    let fallback = async {
        tokio::select! {
            () = tokio::time::sleep(FAMILY_FALLBACK_DELAY) => {}
            _ = primary_failure => {}
        }
        connect_in_turn(endpoints, fallback, server_name).await
    };
    tokio::pin!(primary, fallback);
    // When both families fail, the error reported is the first family's.
    tokio::select! {
        answer = &mut primary => match answer {
            Ok(conn) => Ok(conn),
            Err(e) => fallback.await.map_err(|_| e),
        },
        answer = &mut fallback => match answer {
            Ok(conn) => Ok(conn),
            Err(_) => primary.await,
        },
    }
}

/// Connects to each of `addrs` in order until one completes its handshake.
async fn connect_in_turn(
    endpoints: &Endpoints,
    addrs: Vec<SocketAddr>,
    server_name: &str,
) -> Result<quinn::Connection, H3Error> {
    let mut last_err = H3Error::Io(format!("no reachable address for {server_name}"));
    for addr in addrs {
        let Some(endpoint) = endpoints.for_addr(addr) else {
            continue;
        };
        let attempt = match endpoint.connect(addr, server_name) {
            Ok(connecting) => connecting
                .await
                .map_err(|e| H3Error::Quic(format!("handshake with {addr}: {e}"))),
            Err(e) => Err(H3Error::Quic(format!("connect to {addr}: {e}"))),
        };
        match attempt {
            Ok(conn) => return Ok(conn),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

fn quic_client_config_from_rustls(
    mut crypto: rustls::ClientConfig,
) -> Result<quinn::ClientConfig, H3Error> {
    crypto.alpn_protocols = vec![b"h3".to_vec()];
    let quic = QuicClientConfig::try_from(crypto)
        .map_err(|e| H3Error::Tls(format!("quic client config: {e}")))?;
    Ok(quinn::ClientConfig::new(Arc::new(quic)))
}

/// Skip-cert-verification verifier for the [`Client::insecure`]
/// constructor. Production callers should never reach this path -
/// it bypasses every TLS authentication check.
#[derive(Debug)]
struct SkipVerify;

impl rustls::client::danger::ServerCertVerifier for SkipVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::ED25519,
        ]
    }
}

async fn do_request_async(
    endpoints: Endpoints,
    method: ::http::Method,
    url: ParsedUrl,
    body: Option<Bytes>,
    headers: Vec<(String, String)>,
) -> Result<ClientResponse, H3Error> {
    if body
        .as_ref()
        .is_some_and(|body| body.len() > MAX_BUFFERED_BODY_BYTES)
    {
        return Err(H3Error::Protocol(format!(
            "request body exceeds {MAX_BUFFERED_BODY_BYTES}-byte cap"
        )));
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((url.host.as_str(), url.port))
        .await
        .map_err(|e| H3Error::Io(format!("dns: {e}")))?
        .collect();
    let conn = connect(&endpoints, addrs, &url.host).await?;
    let _close = CloseOnDrop(conn.clone());
    let h3_conn = h3_quinn::Connection::new(conn);
    let mut h3_builder = h3::client::builder();
    h3_builder.max_field_section_size(16 * 1024);
    let (mut driver, mut send) = h3_builder
        .build(h3_conn)
        .await
        .map_err(|e| H3Error::Protocol(format!("h3 client: {e}")))?;
    let driver_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let uri = format!("https://{}{}", url.authority, url.path_and_query);
    let mut req_builder = ::http::Request::builder().method(method).uri(uri);
    {
        let hmap = req_builder
            .headers_mut()
            .ok_or_else(|| H3Error::Protocol("req headers".into()))?;
        for (name, value) in &headers {
            if let (Ok(n), Ok(v)) = (
                ::http::HeaderName::from_bytes(name.as_bytes()),
                ::http::HeaderValue::from_str(value),
            ) {
                hmap.insert(n, v);
            }
        }
    }
    let req: ::http::Request<()> = req_builder
        .body(())
        .map_err(|e| H3Error::Protocol(format!("req build: {e}")))?;
    let mut stream = send
        .send_request(req)
        .await
        .map_err(|e| H3Error::Protocol(format!("send_request: {e}")))?;
    if let Some(b) = body {
        stream
            .send_data(b)
            .await
            .map_err(|e| H3Error::Protocol(format!("send_data: {e}")))?;
    }
    stream
        .finish()
        .await
        .map_err(|e| H3Error::Protocol(format!("client finish: {e}")))?;

    let resp_head = stream
        .recv_response()
        .await
        .map_err(|e| H3Error::Protocol(format!("recv_response: {e}")))?;
    let status = resp_head.status().as_u16();
    let mut out_headers = Vec::new();
    for (name, value) in resp_head.headers() {
        if let Ok(v) = value.to_str() {
            out_headers.push((name.as_str().to_string(), v.to_string()));
        }
    }
    let mut body_bytes = BytesMut::new();
    while let Some(mut chunk) = stream
        .recv_data()
        .await
        .map_err(|e| H3Error::Protocol(format!("recv_data: {e}")))?
    {
        while chunk.has_remaining() {
            let s = chunk.chunk();
            if body_bytes.len().saturating_add(s.len()) > MAX_BUFFERED_BODY_BYTES {
                driver_task.abort();
                let _ = driver_task.await;
                return Err(H3Error::Protocol(format!(
                    "response body exceeds {MAX_BUFFERED_BODY_BYTES}-byte cap"
                )));
            }
            body_bytes.extend_from_slice(s);
            let len = s.len();
            chunk.advance(len);
        }
    }

    driver_task.abort();
    let _ = driver_task.await;

    Ok(ClientResponse {
        status,
        headers: out_headers,
        body: body_bytes.to_vec(),
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Generates a self-signed PEM keypair via `rcgen` and returns
    /// the `(cert_pem, key_pem)` byte blobs.
    fn make_cert() -> (Vec<u8>, Vec<u8>) {
        let cert =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen cert");
        (
            cert.cert.pem().into_bytes(),
            cert.signing_key.serialize_pem().into_bytes(),
        )
    }

    #[test]
    fn listen_rejects_unparseable_address() {
        let (cert, key) = make_cert();
        let err = listen("not-an-address", &cert, &key, ServerConfig::default())
            .err()
            .expect("an unparseable address fails before anything is accepted");
        assert!(matches!(err, H3Error::Io(_)), "got {err:?}");
    }

    #[test]
    fn listen_rejects_empty_cert_pem() {
        let (_, key) = make_cert();
        let err = listen("127.0.0.1:0", b"", &key, ServerConfig::default())
            .err()
            .expect("an empty certificate PEM fails");
        assert!(matches!(err, H3Error::Tls(_)), "got {err:?}");
    }

    #[test]
    fn server_config_defaults_bound_transport_and_buffers() {
        let config = ServerConfig::default();
        assert!(config.max_connections > 0);
        assert!(config.max_concurrent_streams > 0);
        assert!(config.max_header_list_size > 0);
        assert!(config.max_request_body_bytes > 0);
        assert!(config.max_response_body_bytes > 0);
        assert!(config.connection_receive_window >= config.stream_receive_window);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn server_config_rejects_zero_or_inconsistent_limits() {
        let config = ServerConfig {
            max_connections: 0,
            ..ServerConfig::default()
        };
        assert!(matches!(config.validate(), Err(H3Error::Protocol(_))));
        let stream_receive_window = ServerConfig::default().stream_receive_window;
        let config = ServerConfig {
            connection_receive_window: stream_receive_window - 1,
            ..ServerConfig::default()
        };
        assert!(matches!(config.validate(), Err(H3Error::Protocol(_))));
    }

    #[test]
    fn listen_validates_limits_before_tls_work() {
        let config = ServerConfig {
            max_concurrent_streams: 0,
            ..ServerConfig::default()
        };
        let err = listen("127.0.0.1:0", b"", b"", config)
            .err()
            .expect("invalid resource limits fail before the certificate is read");
        assert!(matches!(err, H3Error::Protocol(_)));
    }

    #[test]
    fn h3_client_insecure_builds() {
        let client = Client::insecure().expect("client");
        drop(client);
    }

    #[test]
    fn h3_parse_url_uses_structured_uri_rules() {
        let parsed = parse_url("https://example.com:8443/path?q=1").expect("valid https URL");
        assert_eq!(parsed.host, "example.com");
        assert_eq!(parsed.port, 8443);
        assert_eq!(parsed.path_and_query, "/path?q=1");
        assert_eq!(parsed.authority, "example.com:8443");

        let ipv6 = parse_url("https://[::1]/").expect("valid bracketed IPv6 URL");
        assert_eq!(ipv6.host, "::1");
        assert_eq!(ipv6.port, 443);

        assert!(parse_url("http://example.com/").is_err());
        assert!(parse_url("https://exa mple.com/").is_err());
    }

    #[test]
    fn a_request_reaches_a_server_on_an_ipv6_address() {
        let (cert, key) = make_cert();
        let server =
            Arc::new(listen("[::1]:0", &cert, &key, ServerConfig::default()).expect("listen"));
        let url = format!("https://[::1]:{}/six", server.local_addr().port());
        let serving = Arc::clone(&server);
        let answering = std::thread::spawn(move || {
            let exchange = serving.accept().expect("a request");
            let _ = exchange.respond.send(H3Response {
                status: 200,
                headers: Vec::new(),
                body: exchange.request.path.into_bytes(),
            });
        });
        let client = Client::insecure().expect("client");
        let resp = client.request("GET", &url, None, &[]).expect("request");
        answering.join().expect("the answering thread");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"/six");
        server.close();
    }

    #[test]
    fn a_host_whose_first_family_never_answers_is_reached_through_its_other_family() {
        let (cert, key) = make_cert();
        let server = listen("127.0.0.1:0", &cert, &key, ServerConfig::default()).expect("listen");
        let silent = std::net::UdpSocket::bind("[::1]:0").expect("a silent IPv6 socket");
        let addrs = vec![
            silent.local_addr().expect("silent address"),
            server.local_addr(),
        ];
        let reached = run(async move {
            let endpoints = build_endpoints(true)?;
            connect(&endpoints, addrs, "localhost")
                .await
                .map(|conn| conn.remote_address())
        })
        .expect("the runtime")
        .expect("a connection");
        assert_eq!(reached, server.local_addr());
        server.close();
    }

    #[test]
    fn a_request_round_trips_through_accept_and_respond() {
        let (cert, key) = make_cert();
        let server =
            Arc::new(listen("127.0.0.1:0", &cert, &key, ServerConfig::default()).expect("listen"));
        let url = format!("https://localhost:{}/hello?x=1", server.local_addr().port());
        let serving = Arc::clone(&server);
        let answering = std::thread::spawn(move || {
            let exchange = serving.accept().expect("a request");
            let reply = format!(
                "{} {} {}",
                exchange.request.method, exchange.request.path, exchange.request.query
            );
            let _ = exchange.respond.send(H3Response {
                status: 201,
                headers: vec![("x-served".into(), "h3".into())],
                body: reply.into_bytes(),
            });
        });
        let client = Client::insecure().expect("client");
        let resp = client.request("GET", &url, None, &[]).expect("request");
        answering.join().expect("the answering thread");
        assert_eq!(resp.status, 201);
        assert_eq!(resp.body, b"GET /hello x=1");
        assert!(
            resp.headers
                .iter()
                .any(|(k, v)| k == "x-served" && v == "h3")
        );
        server.close();
        assert!(server.accept().is_none());
    }

    #[test]
    fn a_request_the_server_never_answers_fails_at_the_client_deadline() {
        let (cert, key) = make_cert();
        let server = listen("127.0.0.1:0", &cert, &key, ServerConfig::default()).expect("listen");
        let url = format!("https://127.0.0.1:{}/slow", server.local_addr().port());
        let client = Client::insecure()
            .and_then(|c| c.with_timeout(Duration::from_millis(300)))
            .expect("client");
        let started = std::time::Instant::now();
        let err = client
            .request("GET", &url, None, &[])
            .err()
            .expect("nothing accepts the request, so it cannot be answered");
        assert!(
            matches!(&err, H3Error::Io(m) if m.contains("took longer than 300 ms")),
            "got {err:?}"
        );
        assert!(started.elapsed() < ServerConfig::default().response_io_timeout);
        server.close();
    }

    #[test]
    fn a_client_refuses_a_zero_request_timeout() {
        let client = Client::insecure().expect("client");
        assert!(matches!(
            client.with_timeout(Duration::ZERO),
            Err(H3Error::Protocol(_))
        ));
    }
}
