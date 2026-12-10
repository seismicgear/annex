//! Maintained hybrid TLS on the socket that carries the application bytes.
use std::{future::Future, io, pin::Pin, sync::Arc, task::{Context, Poll}, time::{Duration, Instant}};
use tokio::{io::{AsyncRead, AsyncWrite, ReadBuf}, net::TcpStream};
use tokio_rustls::{client::TlsStream, TlsConnector};
use rustls::{ClientConfig, ClientConnection, RootCertStore, pki_types::ServerName};
use crate::{Error, Result};

pub trait TransportEffectGuard: Send + Sync + 'static {
    /// Invoke one synchronous effect while its current authority lease is held.
    fn with_current(&self, effect: &mut dyn FnMut()) -> io::Result<()>;
}
fn under_guard<T>(guard: Option<&dyn TransportEffectGuard>, effect: impl FnOnce() -> T) -> io::Result<T> {
    let Some(guard) = guard else { return Ok(effect()); };
    let mut effect = Some(effect);
    let mut result = None;
    guard.with_current(&mut || {
        if let Some(effect) = effect.take() { result = Some(effect()); }
    })?;
    result.ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "transport authority refused effect"))
}
async fn guarded<T>(guard: Option<&dyn TransportEffectGuard>, future: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    tokio::pin!(future);
    std::future::poll_fn(|cx| match under_guard(guard, || future.as_mut().poll(cx)) {
        Ok(poll) => poll, Err(error) => Poll::Ready(Err(error)),
    }).await
}

pub fn hybrid_client_config() -> Result<Arc<ClientConfig>> {
    hybrid_client_config_for(b"http/1.1")
}
fn hybrid_client_config_for(alpn: &'static [u8]) -> Result<Arc<ClientConfig>> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    provider.cipher_suites.retain(|suite| matches!(suite.suite(),
        rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
        | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256));
    let mut roots = RootCertStore::empty();
    for certificate in rustls_native_certs::load_native_certs().certs {
        roots.add(certificate).map_err(|_| Error::new("tls_root_certificate"))?;
    }
    if roots.is_empty() { return Err(Error::new("tls_roots_missing")); }
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| Error::new("tls_provider"))?
        .with_root_certificates(roots).with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    config.enable_sni = true;
    config.alpn_protocols = vec![alpn.to_vec()];
    Ok(Arc::new(config))
}

fn admit(connection: &ClientConnection, expected_alpn: &[u8]) -> io::Result<()> {
    if connection.is_handshaking()
        || connection.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
        || connection.negotiated_key_exchange_group().map(|group| group.name()) != Some(rustls::NamedGroup::X25519MLKEM768)
        || !matches!(connection.negotiated_cipher_suite().map(|suite| suite.suite()),
            Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384 | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256))
        || !matches!(connection.handshake_kind(),
            Some(rustls::HandshakeKind::Full | rustls::HandshakeKind::FullWithHelloRetryRequest))
        || !connection.peer_certificates().is_some_and(|chain| !chain.is_empty())
        || connection.alpn_protocol().is_some_and(|protocol| protocol != expected_alpn)
    {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "hybrid TLS socket admission refused"));
    }
    Ok(())
}

pub struct HybridTlsStream {
    inner: TlsStream<TcpStream>,
    guard: Option<Arc<dyn TransportEffectGuard>>,
    retired: bool,
    expected_alpn: &'static [u8],
}
impl HybridTlsStream {
    pub fn local_addr(&self) -> io::Result<std::net::SocketAddr> { self.inner.get_ref().0.local_addr() }
    pub fn peer_addr(&self) -> io::Result<std::net::SocketAddr> { self.inner.get_ref().0.peer_addr() }
    fn poll_effect<T>(&mut self, effect: impl FnOnce(&mut TlsStream<TcpStream>) -> Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if self.retired { return Poll::Ready(Err(io::Error::new(io::ErrorKind::PermissionDenied, "transport retired"))); }
        let guard = self.guard.clone();
        let result = under_guard(guard.as_deref(), || {
            admit(self.inner.get_ref().1, self.expected_alpn)?;
            Ok(effect(&mut self.inner))
        });
        match result {
            Ok(Ok(poll)) => { if matches!(&poll, Poll::Ready(Err(_))) { self.retired = true; } poll }
            Ok(Err(error)) | Err(error) => { self.retired = true; Poll::Ready(Err(error)) }
        }
    }
}
impl AsyncRead for HybridTlsStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buffer: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buffer.filled().len();
        let had_capacity = buffer.remaining() != 0;
        let poll = this.poll_effect(|stream| Pin::new(stream).poll_read(cx, buffer));
        if had_capacity && matches!(&poll, Poll::Ready(Ok(()))) && buffer.filled().len() == before {
            this.retired = true;
        }
        poll
    }
}
impl AsyncWrite for HybridTlsStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        self.get_mut().poll_effect(|stream| Pin::new(stream).poll_write(cx, bytes))
    }
    fn poll_write_vectored(self: Pin<&mut Self>, cx: &mut Context<'_>, bytes: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> {
        self.get_mut().poll_effect(|stream| Pin::new(stream).poll_write_vectored(cx, bytes))
    }
    fn is_write_vectored(&self) -> bool { self.inner.is_write_vectored() }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_effect(|stream| Pin::new(stream).poll_flush(cx))
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_effect(|stream| Pin::new(stream).poll_shutdown(cx))
    }
}
pub type HybridWebSocket = tokio_tungstenite::WebSocketStream<HybridTlsStream>;

/// An admitted, credential-free WSS endpoint and its exact retained TLS socket.
/// This value has no public constructor, clone, or serialized representation.
pub struct AdmittedWss {
    stream: HybridTlsStream,
    endpoint: url::Url,
    deadline: Instant,
}
fn wss_target(value: &str) -> Result<url::Url> {
    if value.len() > 8192 { return Err(Error::new("wss_url_bound")); }
    let target = url::Url::parse(value).map_err(|_| Error::new("wss_url"))?;
    if target.scheme() != "wss" || !target.username().is_empty() || target.password().is_some()
        || target.fragment().is_some() { return Err(Error::new("wss_route")); }
    Ok(target)
}
impl AdmittedWss {
    pub fn endpoint(&self) -> &str { self.endpoint.as_str() }
    /// The credential-bearing upgrade consumes this exact socket once.
    /// The product caller separately admits its closed query/header grammar.
    pub async fn upgrade(self, value: &str)
        -> Result<(HybridWebSocket, tokio_tungstenite::tungstenite::handshake::client::Response)>
    {
        self.upgrade_with_config(value, None).await
    }
    pub async fn upgrade_bounded(self, value: &str, maximum_bytes: usize)
        -> Result<(HybridWebSocket, tokio_tungstenite::tungstenite::handshake::client::Response)>
    {
        if maximum_bytes == 0 || maximum_bytes > 4 * 1024 * 1024 { return Err(Error::new("wss_message_bound")); }
        let config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
            .read_buffer_size(16 * 1024).write_buffer_size(0)
            .max_write_buffer_size(maximum_bytes * 2 + 64 * 1024)
            .max_message_size(Some(maximum_bytes)).max_frame_size(Some(maximum_bytes));
        self.upgrade_with_config(value, Some(config)).await
    }
    async fn upgrade_with_config(self, value: &str, config: Option<tokio_tungstenite::tungstenite::protocol::WebSocketConfig>)
        -> Result<(HybridWebSocket, tokio_tungstenite::tungstenite::handshake::client::Response)>
    {
        let target = wss_target(value)?;
        if target.host_str() != self.endpoint.host_str()
            || target.port_or_known_default() != self.endpoint.port_or_known_default()
            || target.path() != self.endpoint.path()
        { return Err(Error::new("wss_admitted_route_changed")); }
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() { return Err(Error::new("wss_deadline")); }
        under_guard(self.stream.guard.as_deref(), || admit(self.stream.inner.get_ref().1, b"http/1.1"))
            .map_err(|_| Error::new("tls_authority"))?.map_err(|_| Error::new("tls_admission"))?;
        tokio::time::timeout(remaining, tokio_tungstenite::client_async_with_config(value, self.stream, config))
            .await.map_err(|_| Error::new("wss_deadline"))?.map_err(|_| Error::new("wss_upgrade"))
    }
}
pub async fn admit_wss_guarded(endpoint: &str, guard: Arc<dyn TransportEffectGuard>) -> Result<AdmittedWss> {
    admit_wss_with_guard(endpoint, Some(guard)).await
}
async fn admit_wss_with_guard(endpoint: &str, guard: Option<Arc<dyn TransportEffectGuard>>) -> Result<AdmittedWss> {
    let target = wss_target(endpoint)?;
    if target.query().is_some() { return Err(Error::new("wss_admission_requires_credential_free_endpoint")); }
    let host = target.host_str().ok_or_else(|| Error::new("wss_host"))?.trim_matches(['[', ']']).to_owned();
    let port = target.port_or_known_default().ok_or_else(|| Error::new("wss_port"))?;
    let name = ServerName::try_from(host.clone()).map_err(|_| Error::new("tls_hostname"))?;
    let configuration = hybrid_client_config()?;
    let deadline = Instant::now() + Duration::from_secs(30);
    tokio::time::timeout(Duration::from_secs(30), async {
        let stream = guarded(guard.as_deref(), TcpStream::connect((host.as_str(), port))).await
            .map_err(|_| Error::new("wss_connect"))?;
        stream.set_nodelay(true).map_err(|_| Error::new("wss_socket"))?;
        let stream = guarded(guard.as_deref(), TlsConnector::from(configuration).connect(name, stream)).await
            .map_err(|_| Error::new("tls_handshake"))?;
        under_guard(guard.as_deref(), || admit(stream.get_ref().1, b"http/1.1"))
            .map_err(|_| Error::new("tls_authority"))?.map_err(|_| Error::new("tls_admission"))?;
        Ok(AdmittedWss {
            stream: HybridTlsStream { inner: stream, guard, retired: false, expected_alpn: b"http/1.1" },
            endpoint: target, deadline,
        })
    }).await.map_err(|_| Error::new("wss_deadline"))?
}
/// Credential-free HTTPS TLS admission for a fixed, independently selected API.
/// The returned stream retains the same effect guard for every HTTP poll.
pub async fn connect_https_guarded(endpoint: &str, guard: Arc<dyn TransportEffectGuard>) -> Result<HybridTlsStream> {
    if endpoint.len() > 8192 { return Err(Error::new("https_url_bound")); }
    let mut target = url::Url::parse(endpoint).map_err(|_| Error::new("https_url"))?;
    if target.scheme() != "https" || !target.username().is_empty() || target.password().is_some()
        || target.query().is_some() || target.fragment().is_some()
    { return Err(Error::new("https_route")); }
    // Both HTTPS and WSS use the same admitted HTTP/1.1 TLS connection. No HTTP
    // header or WebSocket upgrade has been written by this admission function.
    target.set_scheme("wss").map_err(|_| Error::new("https_route"))?;
    Ok(admit_wss_with_guard(target.as_str(), Some(guard)).await?.stream)
}
pub async fn connect_wss(url: &str) -> Result<(HybridWebSocket, tokio_tungstenite::tungstenite::handshake::client::Response)> {
    connect_wss_with_guard(url, None).await
}
pub async fn connect_wss_guarded(url: &str, guard: Arc<dyn TransportEffectGuard>)
    -> Result<(HybridWebSocket, tokio_tungstenite::tungstenite::handshake::client::Response)>
{
    connect_wss_with_guard(url, Some(guard)).await
}
async fn connect_wss_with_guard(url: &str, guard: Option<Arc<dyn TransportEffectGuard>>)
    -> Result<(HybridWebSocket, tokio_tungstenite::tungstenite::handshake::client::Response)>
{
    let mut endpoint = wss_target(url)?;
    endpoint.set_query(None);
    admit_wss_with_guard(endpoint.as_str(), guard).await?.upgrade(url).await
}

/// Establish the actual TURNS/TCP connection before any TURN credential is used.
/// Its caller supplies the current ICE allocation/agent generation effect gate.
pub async fn connect_turn_tls_guarded(
    host: &str,
    port: u16,
    guard: Arc<dyn TransportEffectGuard>,
) -> Result<HybridTlsStream> {
    if host.is_empty() || host.len() > 253 || !host.is_ascii() || port == 0
        || host.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()
            || matches!(b, b'/' | b'\\' | b'@' | b'#' | b'?' | b'[' | b']'))
    {
        return Err(Error::new("turn_tls_endpoint"));
    }
    let name = ServerName::try_from(host.to_owned()).map_err(|_| Error::new("tls_hostname"))?;
    // RFC 7443's TURN ALPN label. Certificate and hostname verification retain
    // the same maintained platform roots and hybrid provider as other clients.
    let configuration = hybrid_client_config_for(b"stun.turn")?;
    tokio::time::timeout(Duration::from_secs(15), async {
        let stream = guarded(Some(guard.as_ref()), TcpStream::connect((host, port))).await
            .map_err(|_| Error::new("turn_tls_connect"))?;
        stream.set_nodelay(true).map_err(|_| Error::new("turn_tls_socket"))?;
        let stream = guarded(Some(guard.as_ref()), TlsConnector::from(configuration).connect(name, stream)).await
            .map_err(|_| Error::new("turn_tls_handshake"))?;
        under_guard(Some(guard.as_ref()), || admit(stream.get_ref().1, b"stun.turn"))
            .map_err(|_| Error::new("turn_tls_authority"))?
            .map_err(|_| Error::new("turn_tls_admission"))?;
        Ok(HybridTlsStream {
            inner: stream, guard: Some(guard), retired: false, expected_alpn: b"stun.turn",
        })
    }).await.map_err(|_| Error::new("turn_tls_deadline"))?
}
