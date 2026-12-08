//! Peer connection driver (event loop)
//!
//! Follows the rtc EventLoop pattern with async select

#![allow(clippy::collapsible_if)]

use super::transports::stun_gatherer::{
    RTCStunGatherEventIn, RTCStunGatherEventOut, RTCStunGatherer,
};
use super::transports::turn_relayer::{RTCTurnRelayEventIn, RTCTurnRelayEventOut, RTCTurnRelayer, TurnTlsReader};
use crate::data_channel::{DataChannel, DataChannelEvent, DataChannelImpl};
use crate::media_stream::track_remote::static_rtp::TrackRemoteStaticRTP;
use crate::media_stream::track_remote::{QueuedTrackRemoteEvent, TrackRemote, TrackRemoteEvent};
use crate::peer_connection::PeerConnectionRef;
use crate::rtp_transceiver::rtp_receiver::RtpReceiverImpl;
use crate::rtp_transceiver::{RtpReceiver, RtpTransceiverImpl};
use crate::runtime::{AsyncUdpSocket, Receiver, channel};
use crate::security::payload::MediaProtection;
use bytes::BytesMut;
use futures::FutureExt; // For .fuse() in futures::select!
use futures::future::{BoxFuture, Either, poll_fn, select};
use futures::stream::{FuturesUnordered, StreamExt};
use log::{error, trace};
use rtc::interceptor::{Interceptor, NoopInterceptor};
use rtc::mdns::MDNS_PORT;
use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent, RTCTrackEvent};
use rtc::peer_connection::message::RTCMessage;
use rtc::peer_connection::state::RTCIceGatheringState;
use rtc::peer_connection::transport::RTCIceCandidateInit;
use rtc::rtp_transceiver::{RTCRtpReceiverId, RTCRtpSenderId};
use rtc::sansio::Protocol;
use rtc::shared::error::{Error, Result};
use rtc::shared::{FourTuple, TaggedBytesMut, TransportContext, TransportProtocol};
use rtc::{rtcp, rtp};
use std::collections::{HashMap, VecDeque};
use std::collections::hash_map::Entry;
use std::io;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::Poll;
use std::time::{Duration, Instant};

/// Capacity of the internal driver event channel (WriteNotify, IceGathering, Close, …).
pub(crate) const PEER_CONNECTION_DRIVER_EVENT_CHANNEL_CAPACITY: usize = 256;

/// Capacity of each data-channel event channel (OnOpen, OnMessage, OnClose, …).
pub(crate) const DATA_CHANNEL_EVENT_CHANNEL_CAPACITY: usize = 256;

/// Capacity of each track-remote event channel (OnMute, OnUnmute, OnEnded, OnRtpPacket, OnRtcpPacket, …).
pub(crate) const TRACK_REMOTE_EVENT_CHANNEL_CAPACITY: usize = 256;

const DEFAULT_TIMEOUT_DURATION: Duration = Duration::from_secs(86400); // 1 day duration
const NETWORK_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_AUTOMATIC_TURN_RECONNECTS: u8 = 3;

enum SocketRecvResult {
    TurnTls {
        four_tuple: FourTuple,
        reader: TurnTlsReader,
        result: io::Result<BytesMut>,
    },
    Packet {
        n: usize,
        local_addr: SocketAddr,
        peer_addr: SocketAddr,
        idx: usize,
        buf: Vec<u8>,
    },
    Error {
        err: io::Error,
        local_addr: SocketAddr,
        idx: usize,
        buf: Vec<u8>,
    },
}

fn turn_tls_read<I: Interceptor>(four_tuple: FourTuple, mut reader: TurnTlsReader,
    inner: Arc<PeerConnectionRef<I>>) -> BoxFuture<'static, SocketRecvResult> {
    async move {
        let result = {
            let receive = reader.recv();
            let authority_lock = inner.peer_authenticator.lock();
            futures::pin_mut!(receive, authority_lock);
            poll_fn(|context| {
                let authority = match authority_lock.as_mut().poll(context) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(authority) => authority,
                };
                let result = match inner.security.generation() {
                    Ok(generation) => inner.security.with_enrolled_generation(generation, authority.as_ref(), || {
                        if inner.stopped.load(Ordering::Acquire) || inner.authority_paused.load(Ordering::Acquire) {
                            Poll::Ready(Err(io::Error::new(io::ErrorKind::PermissionDenied, "TURN TLS peer authority is paused")))
                        } else {
                            // rustls reads can flush TLS control output. A cancelled
                            // payload writer has already revoked both stream halves.
                            receive.as_mut().poll(context)
                        }
                    }).unwrap_or_else(|_| Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::PermissionDenied, "TURN TLS peer authority is no longer enrolled")))),
                    Err(_) => Poll::Ready(Err(io::Error::new(io::ErrorKind::PermissionDenied,
                        "TURN TLS payload generation is retired"))),
                };
                drop(authority);
                authority_lock.set(inner.peer_authenticator.lock());
                result
            }).await
        };
        SocketRecvResult::TurnTls { four_tuple, reader, result }
    }.boxed()
}

fn is_retryable_socket_recv_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::TimedOut
    )
}

/// Unified inner message type for the peer connection driver
#[derive(Debug)]
pub(crate) enum PeerConnectionDriverEvent {
    SenderRtp(u64, RTCRtpSenderId, rtp::Packet),
    SenderRtcp(u64, RTCRtpSenderId, Vec<Box<dyn rtcp::Packet>>),
    ReceiverRtcp(u64, RTCRtpReceiverId, Vec<Box<dyn rtcp::Packet>>),
    WriteNotify,
    IceGathering,
    Close,
}

/// The driver for a peer connection
///
/// Runs the event loop following rtc's EventLoop pattern with select!
pub(crate) struct PeerConnectionDriver<I = NoopInterceptor>
where
    I: Interceptor,
{
    inner: Arc<PeerConnectionRef<I>>,
    stun_gatherer: RTCStunGatherer,
    turn_relayer: RTCTurnRelayer,
    sockets: HashMap<SocketAddr, Arc<dyn AsyncUdpSocket>>,
    mdns_socket: Option<Arc<dyn AsyncUdpSocket>>,
    ice_gathering_active: bool,
    stun_gathering_complete: bool,
    turn_gathering_complete: bool,
    pending_tls_readers: VecDeque<(FourTuple, TurnTlsReader)>,
    payload_generation: u64,
    payload_was_active: bool,
    turn_reconnect_attempts: u8,
    turn_reconnect_after: Option<Instant>,
}

impl<I> PeerConnectionDriver<I>
where
    I: Interceptor,
{
    /// Create a new driver for the given peer connection
    pub(crate) async fn new(
        inner: Arc<PeerConnectionRef<I>>,
        stun_gatherer: RTCStunGatherer,
        turn_relayer: RTCTurnRelayer,
        sockets: HashMap<SocketAddr, Arc<dyn AsyncUdpSocket>>,
        mdns_socket: Option<Arc<dyn AsyncUdpSocket>>,
    ) -> Result<Self> {
        if sockets.is_empty() {
            return Err(Error::Other("no sockets available".to_owned()));
        }

        let payload_generation = inner.security.generation()?;
        Ok(Self {
            inner,
            stun_gatherer,
            turn_relayer,
            sockets,
            mdns_socket,
            ice_gathering_active: false,
            stun_gathering_complete: false,
            turn_gathering_complete: false,
            pending_tls_readers: VecDeque::new(),
            payload_generation,
            payload_was_active: false,
            turn_reconnect_attempts: 0,
            turn_reconnect_after: None,
        })
    }

    fn retire_payload_buffers(&mut self, generation: u64) {
        self.turn_relayer.retire_payload_epoch();
        if generation != self.payload_generation {
            self.turn_reconnect_attempts = 0;
            self.turn_reconnect_after = None;
        }
        self.payload_generation = generation;
        self.payload_was_active = false;
    }

    /// Revocation suspends application effects while keeping the actual socket
    /// futures owned by this driver available for an authorized replacement.
    async fn refresh_authority(&mut self) -> bool {
        let inner = self.inner.clone();
        let authority = inner.peer_authenticator.lock().await;
        if inner.stopped.load(Ordering::Acquire) { return false; }
        let generation = match inner.security.generation() {
            Ok(generation) => generation,
            Err(_) => {
                inner.authority_paused.store(true, Ordering::Release);
                inner.security.invalidate();
                return false;
            }
        };
        if generation != self.payload_generation { self.retire_payload_buffers(generation); }
        let active = inner.security.check().is_ok();
        let authorization_expired = self.payload_was_active && !active;
        self.payload_was_active |= active;
        if authority.check().is_ok() && !authorization_expired {
            return !inner.authority_paused.load(Ordering::Acquire);
        }
        if !inner.authority_paused.swap(true, Ordering::AcqRel) {
            inner.pending_rekey.store(false, Ordering::Release);
            inner.security.invalidate();
            self.retire_payload_buffers(generation);
            let mut core = inner.core.lock().await;
            if core.suspend_dtls_for_rekey().is_err() {
                error!("Native peer epoch could not be suspended");
            }
            inner.retire_data_channels().await;
        }
        false
    }

    async fn resume_prepared_epoch(&mut self) -> bool {
        let inner = self.inner.clone();
        let authority = inner.peer_authenticator.lock().await;
        if inner.stopped.load(Ordering::Acquire) || !inner.pending_rekey.load(Ordering::Acquire)
            || authority.check().is_err()
            || inner.security.generation().ok() != Some(self.payload_generation) { return false; }
        inner.pending_rekey.store(false, Ordering::Release);
        inner.authority_paused.store(false, Ordering::Release);
        true
    }

    async fn gather_turn(&mut self) -> Result<()> {
        let inner = self.inner.clone();
        let authority = inner.peer_authenticator.lock().await;
        let generation = inner.security.generation()?;
        let gather = self.turn_relayer.gather_with_runtime(inner.runtime.clone());
        futures::pin_mut!(gather);
        poll_fn(|context| {
            inner.security.with_enrolled_generation(generation, authority.as_ref(), || {
                if inner.stopped.load(Ordering::Acquire) || inner.authority_paused.load(Ordering::Acquire) {
                    Poll::Ready(Err(Error::Other("TURN gathering authority is paused".to_owned())))
                } else { gather.as_mut().poll(context) }
            }).unwrap_or_else(|_| Poll::Ready(Err(Error::Other("TURN gathering authority was retired".to_owned()))))
        }).await
    }

    async fn reconnect_turn_if_due(&mut self) {
        if !self.turn_relayer.needs_tls_retry() {
            self.turn_reconnect_after = None;
            return;
        }
        if self.turn_reconnect_attempts >= MAX_AUTOMATIC_TURN_RECONNECTS
            || self.turn_relayer.state() == RTCIceGatheringState::Gathering { return; }
        let now = Instant::now();
        let due = *self.turn_reconnect_after.get_or_insert(now + Duration::from_secs(1));
        if now < due { return; }
        self.turn_reconnect_attempts += 1;
        self.ice_gathering_active = true;
        self.turn_gathering_complete = false;
        if self.gather_turn().await.is_err() {
            trace!("Hybrid TURN reconnect did not admit an allocation");
        }
        self.turn_reconnect_after = Some(Instant::now()
            + Duration::from_secs(1u64 << self.turn_reconnect_attempts));
    }

    /// Run the driver event loop
    ///
    /// This follows rtc Event Loop pattern exactly with select!
    pub(crate) async fn event_loop(
        &mut self,
        mut driver_event_rx: Receiver<PeerConnectionDriverEvent>,
    ) -> Result<()> {
        // Collect socket info into a vec for indexed access
        let socket_list: Vec<(SocketAddr, Arc<dyn AsyncUdpSocket>)> = self
            .sockets
            .iter()
            .map(|(addr, sock)| (*addr, sock.clone()))
            .chain(self.mdns_socket.iter().filter_map(|socket| {
                socket
                    .local_addr()
                    .ok()
                    .map(|local_addr| (local_addr, socket.clone()))
            }))
            .collect();

        // Pre-allocate buffers once - one per socket, these will be reused forever
        let mut socket_buffers: Vec<Vec<u8>> =
            socket_list.iter().map(|_| vec![0u8; 2000]).collect();

        // Helper function to create a recv future for a specific socket
        let create_socket_recv_future = |idx: usize,
                                         local_addr: SocketAddr,
                                         socket: Arc<dyn AsyncUdpSocket>,
                                         mut buf: Vec<u8>| async move {
            match socket.recv_from(&mut buf).await {
                Ok((n, peer_addr)) => SocketRecvResult::Packet {
                    n,
                    local_addr,
                    peer_addr,
                    idx,
                    buf,
                },
                Err(err) => SocketRecvResult::Error {
                    err,
                    local_addr,
                    idx,
                    buf,
                },
            }
        };

        // Create initial set of futures in FuturesUnordered
        let mut socket_recv_futures: FuturesUnordered<_> = socket_list
            .iter()
            .enumerate()
            .map(|(idx, (local_addr, socket))| {
                let buf = std::mem::take(&mut socket_buffers[idx]);
                create_socket_recv_future(idx, *local_addr, socket.clone(), buf).boxed()
            })
            .collect();
        let mut active_socket_count = socket_list.len();

        loop {
            if self.inner.stopped.load(Ordering::Acquire) { return Ok(()); }
            let authorized = self.refresh_authority().await;
            if authorized {
            self.reconnect_turn_if_due().await;
            // 1.a stun_gatherer poll_write()
            {
                while !self.inner.authority_paused.load(Ordering::Acquire) && !self.inner.stopped.load(Ordering::Acquire) {
                    let Some(msg) = self.stun_gatherer.poll_write() else { break; };
                    let four_tuple: FourTuple = FourTuple::from(&msg.transport);
                    if let Err(err) = self.handle_write(msg, self.payload_generation, true).await {
                        error!(
                            "Failed to write packet to {:?} from {:?}: {}",
                            four_tuple.peer_addr, four_tuple.local_addr, err
                        );
                        if let Err(err) = self
                            .stun_gatherer
                            .handle_event(RTCStunGatherEventIn::SocketWriteFailure(four_tuple))
                        {
                            error!(
                                "Failed to handle event in stun_gatherer to {:?} from {:?}: {}",
                                four_tuple.peer_addr, four_tuple.local_addr, err
                            );
                        }
                    }
                }
            }

            // 1.b turn_relayer poll_write()
            {
                while !self.inner.authority_paused.load(Ordering::Acquire) && !self.inner.stopped.load(Ordering::Acquire) {
                    let Some(msg) = self.turn_relayer.poll_write() else { break; };
                    let four_tuple: FourTuple = FourTuple::from(&msg.transport);
                    let allocation_control = RTCTurnRelayer::is_allocation_control(&msg);
                    if let Err(err) = self.handle_write(msg, self.payload_generation, allocation_control).await {
                        error!(
                            "Failed to write packet to {:?} from {:?}: {}",
                            four_tuple.peer_addr, four_tuple.local_addr, err
                        );
                        if let Err(err) = self
                            .turn_relayer
                            .handle_event(RTCTurnRelayEventIn::SocketWriteFailure(four_tuple))
                        {
                            error!(
                                "Failed to handle event in turn_relayer to {:?} from {:?}: {}",
                                four_tuple.peer_addr, four_tuple.local_addr, err
                            );
                        }
                    }
                }
            }

            // 1.c peer_connection poll_write() - Send all outgoing packets
            {
                let mut core = self.inner.core.lock().await;
                while !self.inner.authority_paused.load(Ordering::Acquire) && !self.inner.stopped.load(Ordering::Acquire) {
                    let Some(msg) = core.poll_write() else { break; };
                    let generation = self.inner.security.generation()?;
                    drop(core);
                    let four_tuple: FourTuple = FourTuple::from(&msg.transport);
                    if let Err(err) = self.handle_write(msg, generation, false).await {
                        error!(
                            "Failed to write packet to {:?} from {:?}: {}",
                            four_tuple.peer_addr, four_tuple.local_addr, err
                        );
                    }
                    core = self.inner.core.lock().await;
                }
            }
            }

            // 2.a stun_gatherer poll_event()
            {
                while let Some(event) = self.stun_gatherer.poll_event() {
                    self.handle_stun_gather_event(event).await;
                }
            }

            // 2.b turn_relayer poll_event()
            {
                while let Some(event) = self.turn_relayer.poll_event() {
                    self.handle_turn_relay_event(event).await;
                }
            }

            // 2.c peer_connection poll_event() - Process all events
            {
                let mut core = self.inner.core.lock().await;
                while let Some(event) = core.poll_event() {
                    let generation = self.inner.security.generation()?;
                    drop(core);
                    self.handle_rtc_event(event, generation).await;
                    core = self.inner.core.lock().await;
                }
            }

            if !authorized && self.resume_prepared_epoch().await { continue; }

            // 3.a turn_relayer poll_read() - deliver decapsulated relay data,
            // but no need for stun_gatherer poll_read()
            if authorized {
                while let Some(message) = self.turn_relayer.poll_read() {
                    let mut core = self.inner.core.lock().await;
                    if self.inner.authority_paused.load(Ordering::Acquire) || self.inner.stopped.load(Ordering::Acquire) { break; }
                    if core.handle_read(message).is_err() { trace!("Rejected relay input for native peer epoch"); }
                }
            }

            // 3.b peer_connection poll_read() - Process incoming messages
            if authorized {
                let mut core = self.inner.core.lock().await;
                while !self.inner.authority_paused.load(Ordering::Acquire) && !self.inner.stopped.load(Ordering::Acquire) {
                    let Some(message) = core.poll_read() else { break; };
                    let generation = self.inner.security.generation()?;
                    drop(core);
                    self.handle_rtc_message(message, generation).await;
                    core = self.inner.core.lock().await;
                }
            }

            // 4.a poll next timeout
            while let Some((four_tuple, reader)) = self.pending_tls_readers.pop_front() {
                socket_recv_futures.push(turn_tls_read(four_tuple, reader, self.inner.clone()));
            }
            let mut timeout = if authorized {
                let mut core = self.inner.core.lock().await;
                core.poll_timeout()
                    .unwrap_or(Instant::now() + DEFAULT_TIMEOUT_DURATION)
            } else { Instant::now() + Duration::from_millis(250) };
            if authorized && let Some(stun_gatherer_timeout) = self.stun_gatherer.poll_timeout() {
                if stun_gatherer_timeout < timeout {
                    timeout = stun_gatherer_timeout;
                }
            }
            if authorized && let Some(turn_relay_timeout) = self.turn_relayer.poll_timeout() {
                if turn_relay_timeout < timeout {
                    timeout = turn_relay_timeout;
                }
            }

            let delay_from_now = timeout
                .checked_duration_since(Instant::now())
                .unwrap_or(Duration::from_secs(0))
                .min(Duration::from_millis(250));

            // 4.b handle immediate timeout
            if delay_from_now.is_zero() {
                let now = Instant::now();
                if self.refresh_authority().await {
                    self.stun_gatherer.handle_timeout(now)?;
                    self.turn_relayer.handle_timeout(now)?;
                    let mut core = self.inner.core.lock().await;
                    if core.handle_timeout(now).is_err() { trace!("Native peer timeout requires authenticated recovery"); }
                }
                continue;
            }

            let timer_runtime = self.inner.runtime.clone();
            let timer = timer_runtime.delay(delay_from_now);
            futures::pin_mut!(timer);

            // Runtime-agnostic select!
            futures::select! {
                // Timer expired
                result = timer.fuse() => {
                    result?;
                    let now = Instant::now();
                    if self.refresh_authority().await {
                        self.stun_gatherer.handle_timeout(now)?;
                        self.turn_relayer.handle_timeout(now)?;
                        let mut core = self.inner.core.lock().await;
                        if core.handle_timeout(now).is_err() { trace!("Native peer timeout requires authenticated recovery"); }
                    }
                }

                // Driver events (RTP, RTCP, or ICE candidate)
                evt = driver_event_rx.recv().fuse() => {
                    if let Some(evt) = evt {
                        let is_closed = self.handle_driver_event(evt).await;
                        if is_closed {
                            return Ok(());
                        }
                    } else { return Ok(()); }
                }

                // Incoming network packet from any socket
                result = socket_recv_futures.next().fuse() => {
                    match result {
                        Some(SocketRecvResult::Packet { n, local_addr, peer_addr, idx, buf }) => {
                            trace!("Received {} bytes from {} to {}", n, peer_addr, local_addr);

                            if let Err(err) = self.handle_read(TaggedBytesMut {
                                now: Instant::now(),
                                transport: TransportContext {
                                    local_addr,
                                    peer_addr,
                                    ecn: None,
                                    transport_protocol: TransportProtocol::UDP,
                                },
                                message: BytesMut::from(&buf[..n]),
                            }).await {
                                 error!("handle_read error: {}", err);
                            }

                            // Immediately create a new future for this socket and reuse the buffer
                            let (socket_local_addr, socket) = &socket_list[idx];
                            socket_recv_futures.push(
                                create_socket_recv_future(idx, *socket_local_addr, socket.clone(), buf).boxed()
                            );
                        }
                        Some(SocketRecvResult::Error { err, local_addr, idx, buf }) => {
                            if is_retryable_socket_recv_error(&err) {
                                trace!("Transient socket recv error on {}: {}", local_addr, err);

                                let (socket_local_addr, socket) = &socket_list[idx];
                                socket_recv_futures.push(
                                    create_socket_recv_future(idx, *socket_local_addr, socket.clone(), buf).boxed()
                                );
                                continue;
                            }

                            error!("Socket recv error on {}: {}", local_addr, err);
                            self.sockets.remove(&local_addr);
                            active_socket_count -= 1;

                            if active_socket_count == 0 && socket_recv_futures.is_empty() {
                                return Err(err.into());
                            }
                        }
                        Some(SocketRecvResult::TurnTls { four_tuple, reader, result }) => {
                            match result {
                                Ok(message) => {
                                    if self.handle_read(TaggedBytesMut {
                                        now: Instant::now(),
                                        transport: TransportContext {
                                            local_addr: four_tuple.local_addr,
                                            peer_addr: four_tuple.peer_addr,
                                            ecn: None,
                                            transport_protocol: TransportProtocol::TCP,
                                        },
                                        message,
                                    }).await.is_err() {
                                        self.turn_relayer.handle_event(
                                            RTCTurnRelayEventIn::SocketWriteFailure(four_tuple),
                                        )?;
                                    }
                                    socket_recv_futures.push(turn_tls_read(four_tuple, reader, self.inner.clone()));
                                }
                                Err(_) => {
                                    drop(reader);
                                    self.turn_relayer.handle_event(
                                        RTCTurnRelayEventIn::SocketWriteFailure(four_tuple),
                                    )?;
                                }
                            }
                        }
                        None => {
                            // All socket futures completed (should never happen in normal operation)
                            return Err(Error::Other("all socket futures completed".to_owned()));
                        }
                    }
                }
            }
        }
    }

    async fn handle_write(&mut self, msg: TaggedBytesMut, generation: u64, allocation_control: bool) -> Result<usize> {
        let inner = self.inner.clone();
        let authority = inner.peer_authenticator.lock().await;
        let current_generation = inner.security.generation()?;
        if current_generation != self.payload_generation { self.retire_payload_buffers(current_generation); }
        let payload_active = inner.security.check().is_ok();
        self.payload_was_active |= payload_active;
        if generation != current_generation || inner.stopped.load(Ordering::Acquire)
            || inner.authority_paused.load(Ordering::Acquire) || authority.check().is_err()
            || (self.payload_was_active && !payload_active)
        { return Ok(0); }
        // Before native activation the engine emits only handshake/control.
        // Once activated, this epoch never falls back to enrollment-only I/O.
        let requires_payload = !allocation_control && self.payload_was_active;
        let operation = async {
        if msg.transport.transport_protocol == TransportProtocol::TCP {
            // TLS failures never fall through to an unrelated UDP socket.
            self.turn_relayer.write_tls(&msg).await
        } else if msg.transport.peer_addr.port() == MDNS_PORT {
            if let Some(socket) = &self.mdns_socket {
                Ok(socket
                    .send_to(&msg.message, msg.transport.peer_addr)
                    .await?)
            } else {
                trace!(
                    "None mDNS socket, drop the packet to {:?} from {:?}",
                    msg.transport.peer_addr, msg.transport.local_addr
                );
                Ok(0)
            }
        } else if self
            .turn_relayer
            .contains_local_addr(msg.transport.local_addr)
        {
            let n = msg.message.len();
            self.turn_relayer.handle_write(msg)?;
            Ok(n)
        } else if let Some(socket) = self.sockets.get(&msg.transport.local_addr) {
            Ok(socket
                .send_to(&msg.message, msg.transport.peer_addr)
                .await?)
        } else {
            trace!(
                "None udp socket, drop the packet to {:?} from {:?}",
                msg.transport.peer_addr, msg.transport.local_addr
            );
            Ok(0)
        }
        };
        let deadline = inner.runtime.delay(NETWORK_WRITE_TIMEOUT);
        futures::pin_mut!(operation);
        let leased_operation = poll_fn(|context| {
            let effect = || {
                if inner.stopped.load(Ordering::Acquire) || inner.authority_paused.load(Ordering::Acquire) {
                    Poll::Ready(Err(Error::Other("peer network authority is paused".to_owned())))
                } else { operation.as_mut().poll(context) }
            };
            let result = if requires_payload {
                inner.security.with_authorized_generation(generation, effect)
            } else {
                inner.security.with_enrolled_generation(generation, authority.as_ref(), effect)
            };
            result.unwrap_or_else(|_| Poll::Ready(Err(Error::Other("peer network authority was retired".to_owned()))))
        });
        futures::pin_mut!(leased_operation);
        match select(leased_operation, deadline).await {
            Either::Left((result, _)) => result,
            Either::Right((Ok(()), _)) => Err(Error::Other("peer network write deadline expired".to_owned())),
            Either::Right((Err(error), _)) => Err(error.into()),
        }
    }

    async fn handle_read(&mut self, msg: TaggedBytesMut) -> Result<()> {
        let inner = self.inner.clone();
        let authority = inner.peer_authenticator.lock().await;
        if inner.stopped.load(Ordering::Acquire) || inner.authority_paused.load(Ordering::Acquire)
            || authority.check().is_err() { return Ok(()); }
        if self.turn_relayer.is_turn_message(&msg) {
            self.turn_relayer.handle_read(msg)?;
        } else if msg.transport.transport_protocol == TransportProtocol::TCP {
            return Err(Error::Other("TURN TLS stream no longer owns an allocation".to_owned()));
        } else if self.stun_gatherer.is_stun_message(&msg) {
            self.stun_gatherer.handle_read(msg)?;
        } else {
            let mut core = self.inner.core.lock().await;
            core.handle_read(msg)?;
        }

        Ok(())
    }

    async fn handle_stun_gather_event(&mut self, event: RTCStunGatherEventOut) {
        match event {
            RTCStunGatherEventOut::LocalIceCandidate(candidate) => {
                trace!("LocalIceCandidate {:?}", candidate);
                let mut core = self.inner.core.lock().await;
                if let Err(err) = core.add_local_candidate(candidate) {
                    error!("Failed to add local candidate: {}", err);
                }
            }
            RTCStunGatherEventOut::StunGatheringComplete => {
                self.stun_gathering_complete = true;
                self.finish_gathering_if_ready().await;
            }
        }
    }

    async fn handle_turn_relay_event(&mut self, event: RTCTurnRelayEventOut) {
        match event {
            RTCTurnRelayEventOut::TlsConnected { four_tuple, reader } => {
                self.pending_tls_readers.push_back((four_tuple, reader));
            }
            RTCTurnRelayEventOut::LocalIceCandidate(candidate) => {
                trace!("LocalRelayCandidate {:?}", candidate);
                let mut core = self.inner.core.lock().await;
                if let Err(err) = core.add_local_candidate(candidate) {
                    error!("Failed to add relay local candidate: {}", err);
                }
            }
            RTCTurnRelayEventOut::TurnGatheringComplete => {
                self.turn_gathering_complete = true;
                self.finish_gathering_if_ready().await;
            }
        }
    }

    async fn finish_gathering_if_ready(&mut self) {
        if self.ice_gathering_active && self.stun_gathering_complete && self.turn_gathering_complete
        {
            self.ice_gathering_active = false;
            let end_of_candidates = RTCIceCandidateInit::default();
            let mut core = self.inner.core.lock().await;
            if let Err(err) = core.add_local_candidate(end_of_candidates) {
                error!("Failed to add end_of_candidates: {}", err);
            }
        }
    }

    async fn handle_rtc_event(&mut self, event: RTCPeerConnectionEvent, generation: u64) {
        if self.inner.stopped.load(Ordering::Acquire) { return; }
        let application_event = matches!(&event, RTCPeerConnectionEvent::OnDataChannel(
            RTCDataChannelEvent::OnOpen(_) | RTCDataChannelEvent::OnBufferedAmountLow(_) |
            RTCDataChannelEvent::OnBufferedAmountHigh(_)) | RTCPeerConnectionEvent::OnTrack(_));
        if application_event && (self.inner.authority_paused.load(Ordering::Acquire)
            || self.inner.security.generation().ok() != Some(generation)) { return; }
        match event {
            RTCPeerConnectionEvent::OnNegotiationNeededEvent => {
                self.inner.handler.on_negotiation_needed().await;
            }
            RTCPeerConnectionEvent::OnIceCandidateEvent(evt) => {
                self.inner.handler.on_ice_candidate(evt).await;
            }
            RTCPeerConnectionEvent::OnIceCandidateErrorEvent(evt) => {
                self.inner.handler.on_ice_candidate_error(evt).await;
            }
            RTCPeerConnectionEvent::OnSignalingStateChangeEvent(state) => {
                self.inner.handler.on_signaling_state_change(state).await;
            }
            RTCPeerConnectionEvent::OnIceConnectionStateChangeEvent(state) => {
                self.inner
                    .handler
                    .on_ice_connection_state_change(state)
                    .await;
            }
            RTCPeerConnectionEvent::OnIceGatheringStateChangeEvent(state) => {
                self.inner
                    .handler
                    .on_ice_gathering_state_change(state)
                    .await;
            }
            RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => {
                self.inner.handler.on_connection_state_change(state).await;
            }
            RTCPeerConnectionEvent::OnDataChannel(evt) => {
                let channel_id = match evt {
                    RTCDataChannelEvent::OnOpen(id) => id,
                    RTCDataChannelEvent::OnError(id) => id,
                    RTCDataChannelEvent::OnClosing(id) => id,
                    RTCDataChannelEvent::OnClose(id) => id,
                    RTCDataChannelEvent::OnBufferedAmountLow(id) => id,
                    RTCDataChannelEvent::OnBufferedAmountHigh(id) => id,
                };

                if let RTCDataChannelEvent::OnOpen(_) = &evt {
                    let inner = self.inner.clone();
                    let authority = inner.peer_authenticator.lock().await;
                    if inner.stopped.load(Ordering::Acquire) || inner.authority_paused.load(Ordering::Acquire)
                        || authority.check().is_err() || inner.security.check_generation(generation).is_err() { return; }
                    let mut core = inner.core.lock().await;
                    if core.data_channel(channel_id).is_none() { return; }
                    let mut events = inner.data_channel_events_tx.lock().await;
                    let remote = if let Entry::Vacant(entry) = events.entry(channel_id) {
                        let (sender, receiver) = channel(DATA_CHANNEL_EVENT_CHANNEL_CAPACITY);
                        let channel: Arc<dyn DataChannel> = Arc::new(DataChannelImpl::new(channel_id, inner.clone(), receiver));
                        inner.data_channels.lock().await.insert(channel_id, Arc::downgrade(&channel));
                        let _ = sender.try_send(DataChannelEvent::OnOpen);
                        entry.insert(sender);
                        Some(channel)
                    } else {
                        if let Some(sender) = events.get(&channel_id) { let _ = sender.try_send(DataChannelEvent::OnOpen); }
                        None
                    };
                    drop(events);
                    drop(core);
                    drop(authority);
                    if let Some(channel) = remote { inner.handler.on_data_channel(channel).await; }
                    return;
                }

                let mut data_channels = self.inner.data_channel_events_tx.lock().await;
                if matches!(&evt, RTCDataChannelEvent::OnClose(_)) {
                    if let Some(channel) = self.inner.data_channels.lock().await.remove(&channel_id)
                        .and_then(|channel| channel.upgrade()) { channel.retire(); }
                    if let Some(sender) = data_channels.remove(&channel_id) {
                        let _ = sender.try_send(DataChannelEvent::OnClose);
                    }
                    return;
                }
                if let Some(evt_tx) = data_channels.get(&channel_id) {
                    let result = match evt {
                        RTCDataChannelEvent::OnOpen(_) => evt_tx.try_send(DataChannelEvent::OnOpen),
                        RTCDataChannelEvent::OnError(_) => {
                            evt_tx.try_send(DataChannelEvent::OnError)
                        }
                        RTCDataChannelEvent::OnClosing(_) => {
                            evt_tx.try_send(DataChannelEvent::OnClosing)
                        }
                        RTCDataChannelEvent::OnClose(_) => {
                            evt_tx.try_send(DataChannelEvent::OnClose)
                        }
                        RTCDataChannelEvent::OnBufferedAmountLow(_) => {
                            evt_tx.try_send(DataChannelEvent::OnBufferedAmountLow)
                        }
                        RTCDataChannelEvent::OnBufferedAmountHigh(_) => {
                            evt_tx.try_send(DataChannelEvent::OnBufferedAmountHigh)
                        }
                    };
                    if let Err(err) = result {
                        error!(
                            "Failed to send RTCDataChannelEvent to data channel {}: {:?}",
                            channel_id, err
                        );
                    }
                } else {
                    error!(
                        "Failed to get data_channel: {:?} for RTCDataChannelEvent",
                        channel_id
                    );
                }
            }
            RTCPeerConnectionEvent::OnTrack(evt) => {
                let track_id = match &evt {
                    RTCTrackEvent::OnOpen(init) => &init.track_id,
                    RTCTrackEvent::OnError(id) => id,
                    RTCTrackEvent::OnClosing(id) => id,
                    RTCTrackEvent::OnClose(id) => id,
                };

                let mut pending_on_track = None;

                if let RTCTrackEvent::OnOpen(init) = &evt {
                    let (id, track) = {
                        let mut core = self.inner.core.lock().await;
                        (
                            init.receiver_id.into(),
                            core.rtp_receiver(init.receiver_id).map(|receiver| {
                                let track = receiver.track();
                                MediaStreamTrack::new(
                                    track.stream_id().clone(),
                                    track.track_id().clone(),
                                    track.label().clone(),
                                    track.kind(),
                                    vec![],
                                )
                            }),
                        )
                    };

                    if let Some(track) = track {
                        // For simulcast, multiple RTCTrackEvent::OnOpen fire for the same
                        // track_id (one per RID as each layer's first RTP packet arrives).
                        // Only create the TrackRemote and call on_track the first time.
                        let already_open = self
                            .inner
                            .track_remote_events_tx
                            .lock()
                            .await
                            .contains_key(track_id);

                        if !already_open {
                            let (evt_tx, evt_rx) = channel(TRACK_REMOTE_EVENT_CHANNEL_CAPACITY);
                            let track_remote: Arc<dyn TrackRemote> =
                                Arc::new(TrackRemoteStaticRTP::new(
                                    track,
                                    init.receiver_id,
                                    self.inner.driver_event_tx.clone(),
                                    evt_rx,
                                    self.inner.security.clone(),
                                ));

                            {
                                let mut rtp_transceivers = self.inner.rtp_transceivers.lock().await;
                                rtp_transceivers.entry(id).or_insert_with(|| {
                                    Arc::new(RtpTransceiverImpl::new(id, Arc::clone(&self.inner)))
                                });

                                let rtp_transceiver = rtp_transceivers.get(&id).unwrap();

                                let receiver: Arc<dyn RtpReceiver> =
                                    Arc::new(RtpReceiverImpl::new(
                                        id.into(),
                                        Arc::clone(&self.inner),
                                        Arc::clone(&track_remote),
                                    ));
                                rtp_transceiver.set_receiver(Some(receiver)).await;
                            }

                            self.inner
                                .track_remote_events_tx
                                .lock()
                                .await
                                .insert(track_id.clone(), (evt_tx, Arc::clone(&track_remote)));

                            pending_on_track = Some(track_remote);
                        }
                    }
                }

                let track_remote_entry = self
                    .inner
                    .track_remote_events_tx
                    .lock()
                    .await
                    .get(track_id)
                    .map(|(evt_tx, track_remote)| (evt_tx.clone(), Arc::clone(track_remote)));

                if let Some((evt_tx, track_remote)) = track_remote_entry {
                    let (track_id, result) = match evt {
                        RTCTrackEvent::OnOpen(init) => {
                            self.populate_track_remote_codings(
                                init.receiver_id,
                                init.ssrc,
                                &track_remote,
                            )
                            .await;
                            (
                                init.track_id.clone(),
                                evt_tx.try_send(QueuedTrackRemoteEvent { generation, event: TrackRemoteEvent::OnOpen(init) }),
                            )
                        }
                        RTCTrackEvent::OnError(track_id) => {
                            (track_id, evt_tx.try_send(QueuedTrackRemoteEvent { generation, event: TrackRemoteEvent::OnError }))
                        }
                        RTCTrackEvent::OnClosing(track_id) => {
                            (track_id, evt_tx.try_send(QueuedTrackRemoteEvent { generation, event: TrackRemoteEvent::OnEnding }))
                        }
                        RTCTrackEvent::OnClose(track_id) => {
                            (track_id, evt_tx.try_send(QueuedTrackRemoteEvent { generation, event: TrackRemoteEvent::OnEnded }))
                        }
                    };
                    if let Err(err) = result {
                        error!(
                            "Failed to send RTCTrackEvent to track remote {}: {:?}",
                            track_id, err
                        );
                    }
                } else {
                    error!(
                        "Failed to get track_remote: {:?} for RTCTrackEvent",
                        track_id
                    );
                }

                if let Some(track_remote) = pending_on_track {
                    self.inner.handler.on_track(track_remote).await;
                }
            }
        }
    }

    async fn handle_rtc_message(&mut self, message: RTCMessage, generation: u64) {
        let inner = self.inner.clone();
        let authority = inner.peer_authenticator.lock().await;
        if inner.stopped.load(Ordering::Acquire) || inner.authority_paused.load(Ordering::Acquire)
            || authority.check().is_err() || inner.security.authorize_generation(generation).is_err() { return; }
        match message {
            RTCMessage::DataChannelMessage(channel_id, mut dc_message) => {
                if dc_message.is_string {
                    error!("Rejected unprotected text on data channel {}", channel_id);
                    return;
                }
                let maximum_plaintext = self.inner.core.lock().await.data_channel_plaintext_limit();
                let Ok((is_string, plaintext)) = self.inner.security.open_data(
                    channel_id, &dc_message.data, maximum_plaintext,
                ) else {
                    error!("Rejected protected data on channel {}", channel_id);
                    return;
                };
                if is_string && std::str::from_utf8(&plaintext).is_err() {
                    error!("Rejected invalid protected text on channel {}", channel_id);
                    return;
                }
                dc_message.is_string = is_string;
                dc_message.data = plaintext;
                let data_channels = self.inner.data_channel_events_tx.lock().await;
                if let Some(evt_tx) = data_channels.get(&channel_id) {
                    if evt_tx.try_send(DataChannelEvent::OnMessage(dc_message)).is_err() {
                        error!(
                            "Data channel {} delivery queue is unavailable",
                            channel_id
                        );
                    }
                } else {
                    error!(
                        "Failed to get data_channel: {:?} for DataChannelMessage",
                        channel_id
                    );
                }
            }
            RTCMessage::RtpPacket(track_id, mut packet) => {
                let remote = self.inner.track_remote_events_tx.lock().await.get(&track_id)
                    .map(|(sender, track)| (sender.clone(), Arc::clone(track)));
                if let Some((evt_tx, track)) = remote {
                    let stream = track.stream_id().await;
                    let Some(codec) = track.codec(packet.header.ssrc).await else {
                        error!("Protected media codec is unavailable for track {}", track_id);
                        return;
                    };
                    let protection = self.inner.security.remote_media_mode(
                        &stream, &track_id, packet.header.ssrc, &codec.mime_type,
                    );
                    match protection {
                        Ok(MediaProtection::RtpPayload) => {
                            if self.inner.security.open_rtp(&stream, &track_id, &mut packet).is_err() {
                                error!("Rejected protected RTP on track {}", track_id);
                                return;
                            }
                        }
                        Ok(MediaProtection::EncodedFrame) => {
                            // draft-ietf-avtcore-rtp-sframe-03: raw frames carry
                            // T=0. Only the reassembler may expose plaintext.
                            if packet.payload.len() < 2 || packet.payload[0] & 0x20 != 0 {
                                error!("Rejected encoded-frame RTP on track {}", track_id);
                                return;
                            }
                        }
                        Err(_) => {
                            error!("Media track {} is outside the authenticated plan", track_id);
                            return;
                        }
                    }
                    if evt_tx.try_send(QueuedTrackRemoteEvent { generation, event: TrackRemoteEvent::OnRtpPacket(packet) }).is_err() {
                        error!(
                            "Media delivery queue is unavailable for track {}",
                            track_id
                        );
                    }
                } else {
                    error!("Failed to get track_remote: {:?} for RtpPacket", track_id);
                }
            }
            RTCMessage::RtcpPacket(track_id, packets) => {
                let track_remotes = self.inner.track_remote_events_tx.lock().await;
                if let Some(evt_tx) = track_remotes.get(&track_id) {
                    if evt_tx.0.try_send(QueuedTrackRemoteEvent { generation, event: TrackRemoteEvent::OnRtcpPacket(packets) }).is_err() {
                        error!(
                            "RTCP delivery queue is unavailable for track {}",
                            track_id
                        );
                    }
                } else {
                    error!("Failed to get track_remote: {:?} for RtcpPacket", track_id);
                }
            }
        }
    }

    async fn handle_driver_event(&mut self, evt: PeerConnectionDriverEvent) -> bool {
        if self.inner.stopped.load(Ordering::Acquire) { return true; }
        match evt {
            PeerConnectionDriverEvent::SenderRtp(generation, sender_id, packet) => {
                let mut core = self.inner.core.lock().await;
                if self.inner.security.authorize_generation(generation).is_err() { return false; }
                if let Some(mut sender) = core.rtp_sender(sender_id) {
                    if let Err(err) = sender.write_rtp(packet) {
                        error!("Failed to send RTP: {}", err);
                    }
                } else {
                    error!(
                        "Failed to send RTP due to unknown sender id {:?}",
                        sender_id
                    );
                }
            }
            PeerConnectionDriverEvent::SenderRtcp(generation, sender_id, rtcp_packets) => {
                let mut core = self.inner.core.lock().await;
                if self.inner.security.authorize_generation(generation).is_err() { return false; }
                if let Some(mut sender) = core.rtp_sender(sender_id) {
                    if let Err(err) = sender.write_rtcp(rtcp_packets) {
                        error!("Failed to send RTCP: {}", err);
                    }
                } else {
                    error!(
                        "Failed to send RTCP feedback due to unknown sender id {:?}",
                        sender_id
                    );
                }
            }
            PeerConnectionDriverEvent::ReceiverRtcp(generation, receiver_id, rtcp_packets) => {
                let mut core = self.inner.core.lock().await;
                if self.inner.security.authorize_generation(generation).is_err() { return false; }
                if let Some(mut receiver) = core.rtp_receiver(receiver_id) {
                    if let Err(err) = receiver.write_rtcp(rtcp_packets) {
                        error!("Failed to send RTCP feedback: {}", err);
                    }
                } else {
                    error!(
                        "Failed to send RTCP feedback due to unknown receiver id {:?}",
                        receiver_id
                    );
                }
            }
            PeerConnectionDriverEvent::WriteNotify => {
                //Do nothing, just want to wake up from futures::select! in order to poll_write
            }
            PeerConnectionDriverEvent::IceGathering => {
                if !self.refresh_authority().await { return false; }
                self.ice_gathering_active = true;
                self.stun_gathering_complete = false;
                self.turn_gathering_complete = false;
                self.turn_reconnect_attempts = 0;
                self.turn_reconnect_after = None;
                if self.stun_gatherer.state() != RTCIceGatheringState::Gathering {
                    if let Err(err) = self.stun_gatherer.gather().await {
                        error!("Failed to gather ice gathering: {}", err);
                    }
                }
                if self.turn_relayer.state() != RTCIceGatheringState::Gathering {
                    if let Err(err) = self.gather_turn().await {
                        error!("Failed to gather relay candidates: {}", err);
                    }
                }
            }
            PeerConnectionDriverEvent::Close => {
                if let Err(err) = self.turn_relayer.close() {
                    error!("Failed to close turn_relayer: {}", err);
                }
                return true;
            }
        }

        false
    }

    async fn populate_track_remote_codings(
        &self,
        receiver_id: RTCRtpReceiverId,
        ssrc: u32,
        track_remote: &Arc<dyn TrackRemote>,
    ) {
        let codings = {
            let mut core = self.inner.core.lock().await;
            core.rtp_receiver(receiver_id).map(|receiver| {
                receiver
                    .track()
                    .codings()
                    .iter()
                    .filter(|coding| {
                        coding
                            .rtp_coding_parameters
                            .ssrc
                            .is_some_and(|coding_ssrc| coding_ssrc == ssrc)
                    })
                    .cloned()
                    .collect::<Vec<_>>()
            })
        };

        if let Some(codings) = codings {
            let mut existing_ssrcs = track_remote.ssrcs().await;
            for coding in codings {
                if let Some(coding_ssrc) = coding.rtp_coding_parameters.ssrc
                    && !existing_ssrcs.contains(&coding_ssrc)
                {
                    track_remote.add_coding(coding).await;
                    existing_ssrcs.push(coding_ssrc);
                }
            }
        }
    }
}

impl<I: Interceptor> Drop for PeerConnectionDriver<I> {
    fn drop(&mut self) {
        // Cancelling the driver also retires payload epochs and pending TLS I/O.
        self.inner.security.shutdown();
        self.inner.stopped.store(true, Ordering::Release);
        self.inner.authority_paused.store(true, Ordering::Release);
        let _ = self.turn_relayer.close();
        self.pending_tls_readers.clear();
    }
}

