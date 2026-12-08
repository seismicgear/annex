//! TURN's existing UDP allocation carried over an admitted hybrid TLS stream.
//! Framing follows RFC 5766 section 11.5 / RFC 8656 section 12.5.
use std::{
    any::Any,
    io,
    net::SocketAddr,
    sync::{atomic::{AtomicBool, Ordering}, Arc, RwLock},
    time::Duration,
};
use annex_pq::transport::{connect_turn_tls_guarded, HybridTlsStream, TransportEffectGuard};
use async_trait::async_trait;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf},
    sync::Mutex,
};
use tokio_util::sync::CancellationToken;
use util::{Conn, Error, Result};

const MAX_PACKET: usize = u16::MAX as usize;
const FRAME_DEADLINE: Duration = Duration::from_secs(10);

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "hybrid TURN allocation retired")
}
fn malformed() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "bounded TURN stream framing refused")
}

struct Epoch {
    generation: u64,
    closed: bool,
    cancelled: CancellationToken,
}

/// Shared by the actual ICE agent and all its relay sockets. Stop and restart
/// take this short write barrier before any candidate cleanup can await.
pub(crate) struct RelayLifetime {
    epoch: RwLock<Epoch>,
    external: Option<Arc<dyn TransportEffectGuard>>,
}
impl RelayLifetime {
    pub(crate) fn new(external: Option<Arc<dyn TransportEffectGuard>>) -> Self {
        Self { external, epoch: RwLock::new(Epoch {
            generation: 1, closed: false, cancelled: CancellationToken::new(),
        }) }
    }
    pub(crate) fn advance(&self) {
        if let Ok(mut epoch) = self.epoch.write() {
            epoch.cancelled.cancel();
            match epoch.generation.checked_add(1) {
                Some(next) if !epoch.closed => {
                    epoch.generation = next;
                    epoch.cancelled = CancellationToken::new();
                }
                _ => epoch.closed = true,
            }
        }
    }
    pub(crate) fn stop(&self) {
        if let Ok(mut epoch) = self.epoch.write() {
            epoch.closed = true;
            epoch.cancelled.cancel();
        }
    }
    fn capture(self: &Arc<Self>) -> io::Result<Arc<RelayGuard>> {
        let epoch = self.epoch.read().map_err(|_| closed())?;
        if epoch.closed { return Err(closed()); }
        Ok(Arc::new(RelayGuard {
            lifetime: self.clone(), generation: epoch.generation,
            epoch_cancelled: epoch.cancelled.clone(), active: AtomicBool::new(true),
        }))
    }
}
struct RelayGuard {
    lifetime: Arc<RelayLifetime>,
    generation: u64,
    epoch_cancelled: CancellationToken,
    active: AtomicBool,
}
impl RelayGuard {
    fn retire(&self) {
        // The same write barrier drains any synchronous socket effect.
        let _barrier = self.lifetime.epoch.write();
        self.active.store(false, Ordering::Release);
    }
}
impl TransportEffectGuard for RelayGuard {
    fn with_current(&self, effect: &mut dyn FnMut()) -> io::Result<()> {
        let mut result = None;
        let mut guarded = || {
            result = Some((|| {
                let epoch = self.lifetime.epoch.read().map_err(|_| closed())?;
                if epoch.closed || epoch.generation != self.generation
                    || !self.active.load(Ordering::Acquire) || self.epoch_cancelled.is_cancelled()
                { return Err(closed()); }
                effect();
                Ok(())
            })());
        };
        if let Some(external) = &self.lifetime.external { external.with_current(&mut guarded)?; }
        else { guarded(); }
        result.ok_or_else(closed)?
    }
}

/// Cancellation after a partial TCP frame retires the connection. A later read
/// can never reinterpret the remaining bytes as another TURN message.
struct IncompleteFrame {
    guard: Arc<RelayGuard>,
    cancelled: CancellationToken,
    complete: bool,
}
impl Drop for IncompleteFrame {
    fn drop(&mut self) {
        if !self.complete {
            self.guard.retire();
            self.cancelled.cancel();
        }
    }
}

pub(crate) struct HybridTurnConn {
    reader: Mutex<Option<ReadHalf<HybridTlsStream>>>,
    writer: Mutex<Option<WriteHalf<HybridTlsStream>>>,
    local: SocketAddr,
    peer: SocketAddr,
    guard: Arc<RelayGuard>,
    cancelled: CancellationToken,
}
impl HybridTurnConn {
    pub(crate) async fn open(host: &str, port: u16, lifetime: Arc<RelayLifetime>) -> Result<Arc<Self>> {
        let guard = lifetime.capture()?;
        let stream = tokio::select! {
            biased;
            _ = guard.epoch_cancelled.cancelled() => return Err(closed().into()),
            result = connect_turn_tls_guarded(host, port, guard.clone()) =>
                result.map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "hybrid TURN TLS admission refused"))?,
        };
        let local = stream.local_addr()?;
        let peer = stream.peer_addr()?;
        let (reader, writer) = tokio::io::split(stream);
        guard.with_current(&mut || {})?;
        Ok(Arc::new(Self {
            reader: Mutex::new(Some(reader)), writer: Mutex::new(Some(writer)),
            local, peer, guard, cancelled: CancellationToken::new(),
        }))
    }

    async fn receive_packet(&self, output: &mut [u8]) -> io::Result<usize> {
        let mut operation = IncompleteFrame {
            guard: self.guard.clone(), cancelled: self.cancelled.clone(), complete: false,
        };
        let packet = tokio::select! {
            biased;
            _ = self.cancelled.cancelled() => return Err(closed()),
            _ = self.guard.epoch_cancelled.cancelled() => return Err(closed()),
            result = async {
                let mut slot = self.reader.lock().await;
                let reader = slot.as_mut().ok_or_else(closed)?;
                let mut header = [0u8; 4];
                // An idle allocation may remain open. Once a frame begins its
                // declared remainder has a fixed ten-second completion bound.
                reader.read_exact(&mut header[..1]).await?;
                let deadline = tokio::time::Instant::now() + FRAME_DEADLINE;
                tokio::time::timeout_at(deadline, reader.read_exact(&mut header[1..])).await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TURN frame deadline"))??;
                let length = u16::from_be_bytes([header[2], header[3]]) as usize;
                let channel_data = header[0] & 0xc0 == 0x40;
                let total = if channel_data { 4 + length } else if header[0] & 0xc0 == 0 {
                    if length % 4 != 0 { return Err(malformed()); }
                    20 + length
                } else { return Err(malformed()); };
                if total > MAX_PACKET || total > output.len() { return Err(malformed()); }
                let padded = if channel_data { (total + 3) & !3 } else { total };
                let mut packet = vec![0u8; padded];
                packet[..4].copy_from_slice(&header);
                tokio::time::timeout_at(deadline, reader.read_exact(&mut packet[4..])).await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TURN frame deadline"))??;
                if !channel_data && packet[4..8] != [0x21, 0x12, 0xa4, 0x42] {
                    return Err(malformed());
                }
                packet.truncate(total);
                Ok::<_, io::Error>(packet)
            } => result?,
        };
        let length = packet.len();
        self.guard.with_current(&mut || { output[..length].copy_from_slice(&packet); })?;
        operation.complete = true;
        Ok(length)
    }

    async fn send_packet(&self, input: &[u8], target: SocketAddr) -> io::Result<usize> {
        if target != self.peer || input.len() < 4 || input.len() > MAX_PACKET { return Err(malformed()); }
        let declared = u16::from_be_bytes([input[2], input[3]]) as usize;
        let channel_data = input[0] & 0xc0 == 0x40;
        let total = if channel_data { 4 + declared } else if input[0] & 0xc0 == 0 {
            if input.len() < 20 || declared % 4 != 0 || input[4..8] != [0x21, 0x12, 0xa4, 0x42] {
                return Err(malformed());
            }
            20 + declared
        } else { return Err(malformed()); };
        let padded = if channel_data { (total + 3) & !3 } else { total };
        if total > MAX_PACKET || input.len() != total && input.len() != padded { return Err(malformed()); }
        let mut frame = input[..total].to_vec();
        frame.resize(padded, 0);
        let mut operation = IncompleteFrame {
            guard: self.guard.clone(), cancelled: self.cancelled.clone(), complete: false,
        };
        tokio::select! {
            biased;
            _ = self.cancelled.cancelled() => return Err(closed()),
            _ = self.guard.epoch_cancelled.cancelled() => return Err(closed()),
            result = tokio::time::timeout(FRAME_DEADLINE, async {
                let mut slot = self.writer.lock().await;
                let writer = slot.as_mut().ok_or_else(closed)?;
                writer.write_all(&frame).await?;
                writer.flush().await
            }) => result.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TURN write deadline"))??,
        }
        self.guard.with_current(&mut || {})?;
        operation.complete = true;
        Ok(input.len())
    }
}
#[async_trait]
impl Conn for HybridTurnConn {
    async fn connect(&self, target: SocketAddr) -> Result<()> {
        if target != self.peer { return Err(Error::ErrNoRemAddr); }
        self.guard.with_current(&mut || {})?;
        Ok(())
    }
    async fn recv(&self, output: &mut [u8]) -> Result<usize> {
        Ok(self.receive_packet(output).await?)
    }
    async fn recv_from(&self, output: &mut [u8]) -> Result<(usize, SocketAddr)> {
        Ok((self.receive_packet(output).await?, self.peer))
    }
    async fn send(&self, input: &[u8]) -> Result<usize> {
        Ok(self.send_packet(input, self.peer).await?)
    }
    async fn send_to(&self, input: &[u8], target: SocketAddr) -> Result<usize> {
        Ok(self.send_packet(input, target).await?)
    }
    fn local_addr(&self) -> Result<SocketAddr> { Ok(self.local) }
    fn remote_addr(&self) -> Option<SocketAddr> { Some(self.peer) }
    async fn close(&self) -> Result<()> {
        self.guard.retire();
        self.cancelled.cancel();
        // Cancellation releases read/write guards; dropping both halves closes
        // the original TCP socket without emitting further authenticated bytes.
        self.reader.lock().await.take();
        self.writer.lock().await.take();
        Ok(())
    }
    fn as_any(&self) -> &(dyn Any + Send + Sync) { self }
}
impl Drop for HybridTurnConn {
    fn drop(&mut self) {
        self.guard.retire();
        self.cancelled.cancel();
    }
}
