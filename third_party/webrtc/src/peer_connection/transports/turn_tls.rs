//! Authenticated hybrid TLS and bounded TURN stream framing.

use crate::runtime::{AsyncTlsSocket, Runtime};
use bytes::BytesMut;
use futures::future::{Either, poll_fn, select};
use futures::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use futures::task::AtomicWaker;
use futures_rustls::{TlsConnector, client::TlsStream};
use rustls::crypto::aws_lc_rs;
use rustls::{CipherSuite, ClientConfig, NamedGroup, ProtocolVersion};
use rustls_platform_verifier::BuilderVerifierExt;
use rtc::turn::client::TlsChannelAdmission;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::time::{Duration, Instant};

const STUN_HEADER: usize = 20;
const CHANNEL_HEADER: usize = 4;
const MAX_TURN_FRAME: usize = STUN_HEADER + u16::MAX as usize;
const READ_CHUNK: usize = 8192;
const PARTIAL_FRAME_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_TIMEOUT: Duration = Duration::from_secs(600);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
type Stream = TlsStream<Box<dyn AsyncTlsSocket>>;

pub(super) async fn within<T>(
    runtime: &dyn Runtime,
    duration: Duration,
    operation: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    let timer = runtime.delay(duration);
    futures::pin_mut!(operation);
    match select(operation, timer).await {
        Either::Left((result, _)) => result,
        Either::Right((Ok(()), _)) => Err(io::Error::new(io::ErrorKind::TimedOut, "TURN TLS deadline expired")),
        Either::Right((Err(error), _)) => Err(error),
    }
}

/// The provider is an explicit dependency of the binary and offers only the
/// standardized hybrid group. No process-global/default provider can weaken it.
#[derive(Clone)]
pub(super) struct HybridTurnTlsConfig(Arc<ClientConfig>);

pub(super) fn client_config() -> io::Result<HybridTurnTlsConfig> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    provider.cipher_suites.retain(|suite| matches!(suite.suite(),
        CipherSuite::TLS13_AES_256_GCM_SHA384 | CipherSuite::TLS13_CHACHA20_POLY1305_SHA256));
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| io::Error::other("Hybrid TURN TLS provider is unavailable"))?
        .with_platform_verifier()
        .map_err(|_| io::Error::other("TURN TLS platform trust is unavailable"))?
        .with_no_client_auth();
    config.enable_early_data = false;
    config.resumption = rustls::client::Resumption::disabled();
    config.alpn_protocols = vec![b"stun.turn".to_vec()];
    Ok(HybridTurnTlsConfig(Arc::new(config)))
}

struct Cancellation {
    closed: AtomicBool,
    admission: TlsChannelAdmission,
    reader: AtomicWaker,
    writer: AtomicWaker,
}

impl Cancellation {
    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.admission.revoke();
        self.reader.wake();
        self.writer.wake();
    }
    fn is_closed(&self) -> bool { self.closed.load(Ordering::Acquire) || !self.admission.is_active() }
}

// A driver deadline or owner cancellation can drop send() at any await. TLS
// retains partially emitted records, so an abandoned write closes both halves
// before a later read poll could flush the abandoned epoch's ciphertext.
struct InFlightWrite { cancellation: Arc<Cancellation>, completed: bool }
impl Drop for InFlightWrite {
    fn drop(&mut self) { if !self.completed { self.cancellation.close(); } }
}

/// A single TURN allocation's authenticated read half. Partial records remain
/// in this object across driver polls; dropping either half cancels the other.
pub(crate) struct TurnTlsReader {
    io: ReadHalf<Stream>,
    runtime: Arc<dyn Runtime>,
    cancellation: Arc<Cancellation>,
    buffered: BytesMut,
    partial_since: Option<Instant>,
}

impl fmt::Debug for TurnTlsReader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("TurnTlsReader")
            .field("closed", &self.cancellation.is_closed()).finish_non_exhaustive()
    }
}

impl TurnTlsReader {
    pub(crate) async fn recv(&mut self) -> io::Result<BytesMut> {
        let result = self.receive_frame().await;
        if result.is_err() { self.cancellation.close(); }
        result
    }

    async fn receive_frame(&mut self) -> io::Result<BytesMut> {
        loop {
            if self.cancellation.is_closed() {
                return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "TURN TLS allocation closed"));
            }
            if let Some((message, wire)) = frame_length(&self.buffered)? {
                if wire > MAX_TURN_FRAME {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "TURN TLS frame exceeds its bound"));
                }
                if self.buffered.len() >= wire {
                    let mut packet = self.buffered.split_to(wire);
                    packet.truncate(message);
                    self.partial_since = if self.buffered.is_empty() { None } else { Some(Instant::now()) };
                    return Ok(packet);
                }
            }
            let remaining = match self.partial_since {
                Some(started) => PARTIAL_FRAME_TIMEOUT.checked_sub(started.elapsed())
                    .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "Incomplete TURN TLS frame expired"))?,
                None => IDLE_TIMEOUT,
            };
            let mut bytes = [0u8; READ_CHUNK];
            let count = within(self.runtime.as_ref(), remaining, poll_fn(|context| {
                self.cancellation.reader.register(context.waker());
                if self.cancellation.is_closed() {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionAborted, "TURN TLS allocation closed")));
                }
                Pin::new(&mut self.io).poll_read(context, &mut bytes)
            })).await?;
            if count == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "TURN TLS stream ended"));
            }
            if self.buffered.len() + count > MAX_TURN_FRAME + READ_CHUNK {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "TURN TLS receive bound exceeded"));
            }
            if self.buffered.is_empty() { self.partial_since = Some(Instant::now()); }
            self.buffered.extend_from_slice(&bytes[..count]);
        }
    }
}

impl Drop for TurnTlsReader {
    fn drop(&mut self) { self.cancellation.close(); }
}

pub(super) struct TurnTlsWriter {
    io: WriteHalf<Stream>,
    runtime: Arc<dyn Runtime>,
    cancellation: Arc<Cancellation>,
}

impl TurnTlsWriter {
    pub(super) fn is_closed(&self) -> bool { self.cancellation.is_closed() }

    pub(super) async fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        if self.is_closed() {
            return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "TURN TLS allocation closed"));
        }
        let framed = encode_frame(packet)?;
        let cancellation = self.cancellation.clone();
        let mut custody = InFlightWrite { cancellation: cancellation.clone(), completed: false };
        let operation = async {
            self.io.write_all(&framed).await?;
            self.io.flush().await
        };
        futures::pin_mut!(operation);
        let result = within(self.runtime.as_ref(), WRITE_TIMEOUT, poll_fn(|context| {
            cancellation.writer.register(context.waker());
            if cancellation.is_closed() {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionAborted, "TURN TLS allocation closed")))
            } else { operation.as_mut().poll(context) }
        })).await;
        if result.is_err() { self.cancellation.close(); }
        custody.completed = result.is_ok();
        result
    }
}

impl Drop for TurnTlsWriter {
    fn drop(&mut self) { self.cancellation.close(); }
}

pub(super) struct AdmittedTurnTls {
    pub(super) local_addr: SocketAddr,
    pub(super) peer_addr: SocketAddr,
    pub(super) admission: TlsChannelAdmission,
    pub(super) reader: TurnTlsReader,
    pub(super) writer: TurnTlsWriter,
}

pub(super) async fn connect(
    runtime: Arc<dyn Runtime>,
    config: HybridTurnTlsConfig,
    host: &str,
    address: SocketAddr,
    deadline: Duration,
) -> io::Result<AdmittedTurnTls> {
    let name = rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Invalid TURN TLS server name"))?;
    let tls = within(runtime.as_ref(), deadline, async {
        let socket = runtime.connect_tls_socket(address).await?;
        if socket.peer_addr()? != address {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "TURN TLS endpoint changed"));
        }
        TlsConnector::from(config.0).connect_with(name, socket, |connection| {
            connection.set_buffer_limit(Some(128 * 1024));
        }).await
    }).await?;
    let (socket, session) = tls.get_ref();
    let valid_cipher = session.negotiated_cipher_suite().is_some_and(|suite| matches!(suite.suite(),
        CipherSuite::TLS13_AES_256_GCM_SHA384 | CipherSuite::TLS13_CHACHA20_POLY1305_SHA256));
    if session.is_handshaking() || session.protocol_version() != Some(ProtocolVersion::TLSv1_3) ||
        session.negotiated_key_exchange_group().map(|group| group.name()) != Some(NamedGroup::X25519MLKEM768) ||
        !valid_cipher || session.peer_certificates().is_none_or(|chain| chain.is_empty()) ||
        session.alpn_protocol().is_some_and(|protocol| protocol != b"stun.turn") {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "TURN TLS security floor was not negotiated"));
    }
    let local_addr = socket.local_addr()?;
    let peer_addr = socket.peer_addr()?;
    let admission = TlsChannelAdmission::from_rustls(session, local_addr, peer_addr)
        .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "TURN TLS channel admission failed"))?;
    let (reader, writer) = tls.split();
    let cancellation = Arc::new(Cancellation { closed: AtomicBool::new(false),
        admission: admission.clone(),
        reader: AtomicWaker::new(), writer: AtomicWaker::new() });
    Ok(AdmittedTurnTls {
        local_addr, peer_addr, admission,
        reader: TurnTlsReader { io: reader, runtime: runtime.clone(), cancellation: cancellation.clone(),
            buffered: BytesMut::new(), partial_since: None },
        writer: TurnTlsWriter { io: writer, runtime, cancellation },
    })
}

/// RFC 8656 uses STUN's own length field and pads ChannelData to four octets
/// on TCP/TLS. A stream never supplies the UDP packet boundaries for us.
fn frame_length(bytes: &[u8]) -> io::Result<Option<(usize, usize)>> {
    if bytes.len() < CHANNEL_HEADER {
        return Ok(None);
    }
    let length = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
    match bytes[0] >> 6 {
        0 => {
            if length % 4 != 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "Invalid TURN STUN length"));
            }
            if bytes.len() < STUN_HEADER {
                return Ok(None);
            }
            if bytes[4..8] != [0x21, 0x12, 0xa4, 0x42] {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "Invalid TURN STUN cookie"));
            }
            Ok(Some((STUN_HEADER + length, STUN_HEADER + length)))
        }
        1 => {
            if bytes[0] > 0x4f {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "Reserved TURN channel number"));
            }
            let unpadded = CHANNEL_HEADER + length;
            Ok(Some((unpadded, (unpadded + 3) & !3)))
        }
        _ => Err(io::Error::new(io::ErrorKind::InvalidData, "Invalid TURN stream frame")),
    }
}

fn encode_frame(packet: &[u8]) -> io::Result<Vec<u8>> {
    let Some((message, wire)) = frame_length(packet)? else {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Truncated TURN frame"));
    };
    if message > MAX_TURN_FRAME || (packet.len() != message && packet.len() != wire) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Invalid TURN frame boundary"));
    }
    let mut framed = packet[..message].to_vec();
    framed.resize(wire, 0);
    Ok(framed)
}
