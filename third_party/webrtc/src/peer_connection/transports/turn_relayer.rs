//! TURN relayer for async peer connections.

use crate::runtime;
use super::turn_tls::{self, TurnTlsWriter};
pub(crate) use super::turn_tls::TurnTlsReader;
use log::{debug, error, trace, warn};
use rtc::ice::url::SchemeType;
use rtc::peer_connection::configuration::{RTCIceServer, RTCIceTransportPolicy};
use rtc::peer_connection::state::RTCIceGatheringState;
use rtc::peer_connection::transport::{
    CandidateConfig, CandidateRelayConfig, RTCIceCandidate, RTCIceCandidateInit,
};
use rtc::sansio::Protocol;
use rtc::shared::error::{Error, Result};
use rtc::shared::{FourTuple, TaggedBytesMut, TransportContext, TransportProtocol};
use rtc::stun::message::{METHOD_ALLOCATE, METHOD_BINDING, METHOD_CHANNEL_BIND,
    METHOD_CREATE_PERMISSION, METHOD_REFRESH, Message as StunMessage, is_stun_message};
use rtc::turn::client::{
    Client as TurnClient, ClientConfig as TurnClientConfig, Event as TurnEvent,
};
use rtc::turn::proto::chandata::ChannelData;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_PENDING_PACKETS_PER_PEER: usize = 64;
const MAX_TURN_URLS: usize = 64;
const MAX_TLS_CONNECTIONS: usize = 16;
const MAX_TLS_CONNECT_ATTEMPTS: usize = 16;
const TLS_GATHER_TIMEOUT: Duration = Duration::from_secs(20);
const TLS_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_REKEY_QUEUED_ITEMS: usize = 4096;

#[derive(Debug)]
pub enum RTCTurnRelayEventIn {
    SocketWriteFailure(FourTuple),
}

#[derive(Debug)]
pub enum RTCTurnRelayEventOut {
    TlsConnected { four_tuple: FourTuple, reader: TurnTlsReader },
    LocalIceCandidate(RTCIceCandidateInit),
    TurnGatheringComplete,
}

#[derive(Debug)]
struct PendingPermission {
    relay_addr: SocketAddr,
    peer_addr: SocketAddr,
}

struct ManagedTurnClient {
    client: TurnClient,
    url: String,
    allocate_tid: rtc::stun::message::TransactionId,
    local_addr: SocketAddr,
    relay_addr: Option<SocketAddr>,
    gather_finished: bool,
    source: (usize, usize),
    tls_writer: Option<TurnTlsWriter>,
    retained_events: VecDeque<TurnEvent>,
}

pub struct RTCTurnRelayer {
    local_addrs: Vec<SocketAddr>,
    ice_servers: Vec<RTCIceServer>,
    ice_gather_policy: RTCIceTransportPolicy,
    state: RTCIceGatheringState,
    clients: HashMap<FourTuple, ManagedTurnClient>,
    relay_addrs: HashMap<SocketAddr, FourTuple>,
    pending_permissions: HashMap<rtc::stun::message::TransactionId, PendingPermission>,
    pending_permission_pairs: HashMap<(SocketAddr, SocketAddr), rtc::stun::message::TransactionId>,
    pending_packets: HashMap<(SocketAddr, SocketAddr), VecDeque<TaggedBytesMut>>,
    wouts: VecDeque<TaggedBytesMut>,
    routs: VecDeque<TaggedBytesMut>,
    events: VecDeque<RTCTurnRelayEventOut>,
    retry_tls: bool,
    closed: bool,
}

impl RTCTurnRelayer {
    pub fn new(
        local_addrs: Vec<SocketAddr>,
        ice_servers: Vec<RTCIceServer>,
        ice_gather_policy: RTCIceTransportPolicy,
    ) -> Self {
        Self {
            local_addrs,
            ice_servers,
            ice_gather_policy,
            state: RTCIceGatheringState::New,
            clients: HashMap::new(),
            relay_addrs: HashMap::new(),
            pending_permissions: HashMap::new(),
            pending_permission_pairs: HashMap::new(),
            pending_packets: HashMap::new(),
            wouts: VecDeque::new(),
            routs: VecDeque::new(),
            events: VecDeque::new(),
            retry_tls: false,
            closed: false,
        }
    }

    pub fn state(&self) -> RTCIceGatheringState {
        self.state
    }

    pub fn is_turn_message(&self, msg: &TaggedBytesMut) -> bool {
        self.matching_client_key(msg).is_some()
    }

    pub fn contains_local_addr(&self, local_addr: SocketAddr) -> bool {
        self.relay_addrs.contains_key(&local_addr)
    }

    pub(crate) fn needs_tls_retry(&self) -> bool { !self.closed && self.retry_tls }

    pub async fn gather(&mut self) -> Result<()> {
        let runtime = runtime::default_runtime()
            .ok_or_else(|| Error::Other("TURN gathering requires a runtime".to_owned()))?;
        self.gather_with_runtime(runtime).await
    }

    pub async fn gather_with_runtime(&mut self, runtime: Arc<dyn runtime::Runtime>) -> Result<()> {
        if self.closed { return Err(Error::Other("TURN relayer is closed".to_owned())); }
        let closed_tls: Vec<FourTuple> = self.clients.iter()
            .filter(|(_, client)| client.tls_writer.as_ref().is_some_and(TurnTlsWriter::is_closed))
            .map(|(tuple, _)| *tuple).collect();
        for tuple in closed_tls { self.remove_client(tuple); }
        self.maybe_emit_gathering_complete();
        if self.state == RTCIceGatheringState::Gathering {
            return Ok(());
        }

        if self.state == RTCIceGatheringState::Complete && !self.retry_tls {
            self.emit_existing_candidates()?;
            self.events
                .push_back(RTCTurnRelayEventOut::TurnGatheringComplete);
            return Ok(());
        }

        if self.ice_servers.iter().map(|server| server.urls.len()).sum::<usize>() > MAX_TURN_URLS {
            return Err(Error::Other("TURN server configuration exceeds its bound".to_owned()));
        }
        // Parse all configured URLs before starting any allocation. A malformed
        // later entry cannot leave the gathering state permanently half-started.
        let servers = self.ice_servers.iter().map(RTCIceServer::urls).collect::<Result<Vec<_>>>()?;
        if servers.iter().flatten().any(|url| url.scheme == SchemeType::Turn) {
            return Err(Error::Other("TURN allocation requires an admitted hybrid TLS connection".to_owned()));
        }
        self.state = RTCIceGatheringState::Gathering;
        self.retry_tls = false;
        let started = Instant::now();
        let mut tls_attempts = 0usize;
        let mut tls_config = None;
        let mut secure_failure = false;

        for (server_index, urls) in servers.into_iter().enumerate() {
            for (url_index, url) in urls.into_iter().enumerate() {
                if !matches!(url.scheme, SchemeType::Turn | SchemeType::Turns) {
                    continue;
                }

                let secure = url.is_secure();
                if (secure && url.proto.to_string() != "tcp") || (!secure && url.proto.to_string() != "udp") {
                    if secure { secure_failure = true; self.retry_tls = true; }
                    warn!("Skipping unsupported TURN URI transport");
                    continue;
                }

                let source = (server_index, url_index);
                if secure && self.clients.values().any(|client|
                    client.source == source && client.tls_writer.as_ref().is_some_and(|writer| !writer.is_closed())) {
                    continue;
                }

                let turn_server_addr = match url.host.parse::<std::net::IpAddr>() {
                    Ok(ip) => SocketAddr::new(ip, url.port).to_string(),
                    Err(_) => format!("{}:{}", url.host, url.port),
                };
                let Some(remaining) = TLS_GATHER_TIMEOUT.checked_sub(started.elapsed()) else {
                    if secure { secure_failure = true; self.retry_tls = true; }
                    continue;
                };
                let budget = remaining.min(DNS_TIMEOUT);
                let public_url = format!("{}:{}?transport={}", url.scheme, turn_server_addr, url.proto);
                let resolved_addrs = match turn_tls::within(runtime.as_ref(), budget,
                    runtime.resolve_host(turn_server_addr.clone())).await {
                    Ok(addrs) => addrs,
                    Err(err) => {
                        if secure { secure_failure = true; self.retry_tls = true; }
                        error!(
                            "Failed to resolve TURN server {}: {}",
                            turn_server_addr, err
                        );
                        continue;
                    }
                };

                if secure {
                    if self.clients.values().filter(|client| client.tls_writer.is_some()).count() >= MAX_TLS_CONNECTIONS {
                        secure_failure = true; self.retry_tls = true; continue;
                    }
                    if tls_config.is_none() {
                        match turn_tls::client_config() {
                            Ok(config) => tls_config = Some(config),
                            Err(_) => { secure_failure = true; self.retry_tls = true; continue; }
                        }
                    }
                    let mut seen = HashSet::new();
                    let addresses: Vec<_> = resolved_addrs.into_iter()
                        .filter(|address| self.local_addrs.iter().any(|local| local.is_ipv4() == address.is_ipv4()))
                        .filter(|address| seen.insert(*address)).take(4).collect();
                    let mut admitted = None;
                    for attempt in 0..4 {
                        if addresses.is_empty() || tls_attempts >= MAX_TLS_CONNECT_ATTEMPTS { break; }
                        let Some(remaining) = TLS_GATHER_TIMEOUT.checked_sub(started.elapsed()) else { break; };
                        if remaining.is_zero() { break; }
                        tls_attempts += 1;
                        let address = addresses[attempt % addresses.len()];
                        let Some(config) = tls_config.as_ref() else { break; };
                        match turn_tls::connect(runtime.clone(), config.clone(), &url.host, address,
                            remaining.min(TLS_CONNECT_TIMEOUT)).await {
                            Ok(connection) => {
                                let tuple = FourTuple { local_addr: connection.local_addr, peer_addr: connection.peer_addr };
                                if self.clients.contains_key(&tuple) || !self.local_addrs.iter()
                                    .any(|local| local.ip() == connection.local_addr.ip()) { continue; }
                                admitted = Some((tuple, connection)); break;
                            }
                            Err(_) => { debug!("Hybrid TURN TLS connection admission failed for {}", address); }
                        }
                    }
                    let Some((four_tuple, connection)) = admitted else {
                        secure_failure = true; self.retry_tls = true; continue;
                    };
                    // The admission fixes the authenticated TCP/TLS hop to the
                    // selected socket tuple; the peer allocation remains UDP.
                    let mut client = match TurnClient::new_protected(TurnClientConfig {
                        stun_serv_addr: connection.peer_addr.to_string(),
                        turn_serv_addr: connection.peer_addr.to_string(),
                        local_addr: connection.local_addr,
                        transport_protocol: TransportProtocol::UDP,
                        username: url.username.clone(), password: url.password.clone(),
                        realm: String::new(), software: String::new(), rto_in_ms: 0,
                    }, connection.admission.clone()) {
                        Ok(client) => client,
                        Err(_) => { secure_failure = true; self.retry_tls = true; continue; }
                    };
                    let allocate_tid = match client.allocate() {
                        Ok(id) => id,
                        Err(_) => { secure_failure = true; self.retry_tls = true; continue; }
                    };
                    self.clients.insert(four_tuple, ManagedTurnClient {
                        client, url: public_url, allocate_tid,
                        local_addr: connection.local_addr, relay_addr: None, gather_finished: false,
                        source, tls_writer: Some(connection.writer), retained_events: VecDeque::new(),
                    });
                    self.events.push_back(RTCTurnRelayEventOut::TlsConnected {
                        four_tuple, reader: connection.reader,
                    });
                    continue;
                }

            }
        }

        self.emit_existing_candidates()?;
        self.maybe_emit_gathering_complete();
        if secure_failure {
            return Err(Error::Other("A configured secure TURN endpoint did not admit hybrid TLS; no plaintext retry was made for that endpoint".to_owned()));
        }
        Ok(())
    }

    /// The driver routes TCP here before considering any UDP socket. A missing
    /// or dead allocation is an error, never permission to send plaintext.
    pub async fn write_tls(&mut self, message: &TaggedBytesMut) -> Result<usize> {
        if self.closed || message.transport.transport_protocol != TransportProtocol::TCP {
            return Err(Error::Other("Invalid TURN TLS write".to_owned()));
        }
        let tuple = FourTuple::from(&message.transport);
        let writer = self.clients.get_mut(&tuple).and_then(|client| client.tls_writer.as_mut())
            .ok_or_else(|| Error::Other("No admitted TURN TLS allocation for this stream".to_owned()))?;
        if writer.send(&message.message).await.is_err() {
            self.remove_client(tuple);
            self.maybe_emit_gathering_complete();
            return Err(Error::Other("TURN TLS stream write failed".to_owned()));
        }
        Ok(message.message.len())
    }

    /// Retire application datagrams at the membership boundary without
    /// replacing the server allocation, its permissions or its TLS socket.
    pub(crate) fn retire_payload_epoch(&mut self) {
        self.pending_packets.clear();
        self.routs.clear();
        let mut budget = MAX_REKEY_QUEUED_ITEMS;
        let mut retained = VecDeque::new();
        let mut close = HashSet::new();
        while let Some(packet) = self.wouts.pop_front() {
            if budget == 0 {
                close.extend(self.clients.keys().copied());
                self.wouts.clear();
                break;
            }
            budget -= 1;
            if Self::is_allocation_control(&packet) { retained.push_back(packet); }
        }
        self.wouts = retained;
        for (tuple, client) in &mut self.clients {
            if close.contains(tuple) { continue; }
            while let Some(mut packet) = client.client.poll_write() {
                if budget == 0 { close.insert(*tuple); break; }
                budget -= 1;
                if Self::is_allocation_control(&packet) {
                    if client.tls_writer.is_some() { packet.transport.transport_protocol = TransportProtocol::TCP; }
                    self.wouts.push_back(packet);
                }
            }
            let mut events = VecDeque::new();
            while let Some(event) = client.retained_events.pop_front().or_else(|| client.client.poll_event()) {
                if budget == 0 { close.insert(*tuple); break; }
                budget -= 1;
                if !matches!(event, TurnEvent::DataIndicationOrChannelData(..)) { events.push_back(event); }
            }
            client.retained_events = events;
        }
        for tuple in close { self.remove_client(tuple); }
        self.maybe_emit_gathering_complete();
    }

    pub(crate) fn is_allocation_control(packet: &TaggedBytesMut) -> bool {
        if !is_stun_message(&packet.message) { return false; }
        let mut message = StunMessage::new();
        message.raw = packet.message.to_vec();
        message.decode().is_ok() && matches!(message.typ.method,
            METHOD_ALLOCATE | METHOD_BINDING | METHOD_CHANNEL_BIND | METHOD_CREATE_PERMISSION | METHOD_REFRESH)
    }

    fn emit_existing_candidates(&mut self) -> Result<()> {
        for managed_client in self.clients.values() {
            if let Some(relay_addr) = managed_client.relay_addr {
                self.events
                    .push_back(RTCTurnRelayEventOut::LocalIceCandidate(
                        Self::build_local_candidate(
                            relay_addr,
                            managed_client.local_addr,
                            &managed_client.url,
                        )?,
                    ));
            }
        }

        Ok(())
    }

    fn build_local_candidate(
        relay_addr: SocketAddr,
        local_addr: SocketAddr,
        url: &str,
    ) -> Result<RTCIceCandidateInit> {
        let candidate = CandidateRelayConfig {
            base_config: CandidateConfig {
                network: "udp".to_owned(),
                address: relay_addr.ip().to_string(),
                port: relay_addr.port(),
                component: 1,
                ..Default::default()
            },
            rel_addr: local_addr.ip().to_string(),
            rel_port: local_addr.port(),
            url: Some(url.to_owned()),
        }
        .new_candidate_relay()?;

        let mut candidate_init = RTCIceCandidate::from(&candidate).to_json()?;
        candidate_init.url = Some(url.to_owned());
        Ok(candidate_init)
    }

    fn maybe_emit_gathering_complete(&mut self) {
        if self.state == RTCIceGatheringState::Gathering
            && self.clients.values().all(|client| client.gather_finished)
        {
            self.state = RTCIceGatheringState::Complete;
            self.events
                .push_back(RTCTurnRelayEventOut::TurnGatheringComplete);
        }
    }

    fn matching_client_key(&self, msg: &TaggedBytesMut) -> Option<FourTuple> {
        let exact = FourTuple::from(&msg.transport);
        if let Some(client) = self.clients.get(&exact) {
            let expected = if client.tls_writer.is_some() { TransportProtocol::TCP } else { TransportProtocol::UDP };
            return (msg.transport.transport_protocol == expected).then_some(exact);
        }

        if msg.transport.transport_protocol != TransportProtocol::UDP { return None; }

        let same_local: Vec<FourTuple> = self
            .clients
            .iter()
            .filter(|(four_tuple, client)| four_tuple.local_addr == msg.transport.local_addr && client.tls_writer.is_none())
            .map(|(four_tuple, _)| *four_tuple)
            .collect();
        if same_local.is_empty() {
            return None;
        }

        if ChannelData::is_channel_data(&msg.message) {
            return Self::match_same_local_client(&same_local, msg.transport.peer_addr);
        }

        if !is_stun_message(&msg.message) {
            return None;
        }

        let mut stun_message = StunMessage::new();
        stun_message.raw = msg.message.to_vec();
        if stun_message.decode().is_err() {
            return None;
        }

        if stun_message.typ.method == METHOD_BINDING {
            return None;
        }

        Self::match_same_local_client(&same_local, msg.transport.peer_addr)
    }

    fn match_same_local_client(
        candidates: &[FourTuple],
        peer_addr: SocketAddr,
    ) -> Option<FourTuple> {
        if candidates.len() == 1 {
            return Some(candidates[0]);
        }

        if let Some(exact) = candidates
            .iter()
            .copied()
            .find(|four_tuple| four_tuple.peer_addr == peer_addr)
        {
            return Some(exact);
        }

        let mut matching_port = candidates
            .iter()
            .copied()
            .filter(|four_tuple| four_tuple.peer_addr.port() == peer_addr.port());
        let first = matching_port.next()?;
        if matching_port.next().is_none() {
            Some(first)
        } else {
            None
        }
    }

    fn remove_client(&mut self, four_tuple: FourTuple) {
        if let Some(mut managed_client) = self.clients.remove(&four_tuple) {
            if managed_client.tls_writer.is_some() { self.retry_tls = !self.closed; }
            self.wouts.retain(|packet| FourTuple::from(&packet.transport) != four_tuple);
            if let Some(relay_addr) = managed_client.relay_addr.take() {
                self.relay_addrs.remove(&relay_addr);
                self.pending_packets
                    .retain(|(addr, _), _| *addr != relay_addr);
                self.pending_permissions
                    .retain(|_, pending| pending.relay_addr != relay_addr);
                self.pending_permission_pairs
                    .retain(|(addr, _), _| *addr != relay_addr);
            }
            let _ = managed_client.client.close();
        }
    }

    fn buffer_packet(
        &mut self,
        relay_addr: SocketAddr,
        peer_addr: SocketAddr,
        packet: TaggedBytesMut,
    ) {
        let queue = self
            .pending_packets
            .entry((relay_addr, peer_addr))
            .or_default();
        if queue.len() >= MAX_PENDING_PACKETS_PER_PEER {
            let _ = queue.pop_front();
        }
        queue.push_back(packet);
    }

    fn flush_pending_packets(&mut self, relay_addr: SocketAddr, peer_addr: SocketAddr) {
        let Some(four_tuple) = self.relay_addrs.get(&relay_addr).copied() else {
            return;
        };
        let Some(mut packets) = self.pending_packets.remove(&(relay_addr, peer_addr)) else {
            return;
        };
        let Some(managed_client) = self.clients.get_mut(&four_tuple) else {
            return;
        };

        while let Some(packet) = packets.pop_front() {
            match managed_client
                .client
                .relay(relay_addr)
                .and_then(|mut relay| relay.send_to(&packet.message, peer_addr))
            {
                Ok(()) => {}
                Err(Error::ErrNoPermission) => {
                    self.pending_packets
                        .entry((relay_addr, peer_addr))
                        .or_default()
                        .push_front(packet);
                    break;
                }
                Err(err) => {
                    error!(
                        "Failed to flush buffered relay packet to {} via {}: {}",
                        peer_addr, relay_addr, err
                    );
                }
            }
        }
    }
}

impl Protocol<TaggedBytesMut, TaggedBytesMut, RTCTurnRelayEventIn> for RTCTurnRelayer {
    type Rout = TaggedBytesMut;
    type Wout = TaggedBytesMut;
    type Eout = RTCTurnRelayEventOut;
    type Error = Error;
    type Time = Instant;

    fn handle_read(&mut self, msg: TaggedBytesMut) -> Result<()> {
        if let Some(client_key) = self.matching_client_key(&msg)
            && let Some(managed_client) = self.clients.get_mut(&client_key)
        {
            managed_client.client.handle_read(msg)?;
        }
        Ok(())
    }

    fn poll_read(&mut self) -> Option<Self::Rout> {
        self.routs.pop_front()
    }

    fn handle_write(&mut self, msg: TaggedBytesMut) -> Result<()> {
        let relay_addr = msg.transport.local_addr;
        let peer_addr = msg.transport.peer_addr;

        let Some(four_tuple) = self.relay_addrs.get(&relay_addr).copied() else {
            return Err(Error::Other(format!(
                "unknown relay local address {} for outbound packet",
                relay_addr
            )));
        };
        let Some(managed_client) = self.clients.get_mut(&four_tuple) else {
            return Err(Error::Other(format!(
                "missing TURN client for relay local address {}",
                relay_addr
            )));
        };

        match managed_client
            .client
            .relay(relay_addr)
            .and_then(|mut relay| relay.send_to(&msg.message, peer_addr))
        {
            Ok(()) => Ok(()),
            Err(Error::ErrNoPermission) => {
                if !self
                    .pending_permission_pairs
                    .contains_key(&(relay_addr, peer_addr))
                    && let Some(tid) = managed_client
                        .client
                        .relay(relay_addr)?
                        .create_permission(peer_addr)?
                {
                    self.pending_permissions.insert(
                        tid,
                        PendingPermission {
                            relay_addr,
                            peer_addr,
                        },
                    );
                    self.pending_permission_pairs
                        .insert((relay_addr, peer_addr), tid);
                }

                self.buffer_packet(relay_addr, peer_addr, msg);
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    fn poll_write(&mut self) -> Option<Self::Wout> {
        for managed_client in self.clients.values_mut() {
            while let Some(mut msg) = managed_client.client.poll_write() {
                if managed_client.tls_writer.is_some() {
                    msg.transport.transport_protocol = TransportProtocol::TCP;
                }
                self.wouts.push_back(msg);
            }
        }
        self.wouts.pop_front()
    }

    fn handle_event(&mut self, evt: RTCTurnRelayEventIn) -> Result<()> {
        match evt {
            RTCTurnRelayEventIn::SocketWriteFailure(four_tuple) => {
                self.remove_client(four_tuple);
                self.maybe_emit_gathering_complete();
            }
        }
        Ok(())
    }

    fn poll_event(&mut self) -> Option<Self::Eout> {
        let keys: Vec<FourTuple> = self.clients.keys().copied().collect();
        for four_tuple in keys {
            let mut gathered_complete = false;
            let mut failed_tls_allocation = false;
            let mut local_candidate = None;
            let mut pending_flush: Vec<(SocketAddr, SocketAddr)> = vec![];
            let mut pending_drop: Vec<(SocketAddr, SocketAddr)> = vec![];
            let mut read_msgs: Vec<TaggedBytesMut> = vec![];

            if let Some(managed_client) = self.clients.get_mut(&four_tuple) {
                while let Some(event) = managed_client.retained_events.pop_front()
                    .or_else(|| managed_client.client.poll_event()) {
                    match event {
                        TurnEvent::AllocateResponse(tid, relay_addr) => {
                            if tid == managed_client.allocate_tid {
                                managed_client.relay_addr = Some(relay_addr);
                                managed_client.gather_finished = true;
                                self.relay_addrs.insert(relay_addr, four_tuple);
                                local_candidate = Some(Self::build_local_candidate(
                                    relay_addr,
                                    managed_client.local_addr,
                                    &managed_client.url,
                                ));
                                gathered_complete = true;
                            }
                        }
                        TurnEvent::AllocateError(tid, err) => {
                            if tid == managed_client.allocate_tid {
                                error!(
                                    "TURN allocation failed from {} to {}: {}",
                                    four_tuple.local_addr, four_tuple.peer_addr, err
                                );
                                managed_client.gather_finished = true;
                                gathered_complete = true;
                                failed_tls_allocation = managed_client.tls_writer.is_some();
                            }
                        }
                        TurnEvent::CreatePermissionResponse(tid, peer_addr) => {
                            if let Some(pending) = self.pending_permissions.remove(&tid) {
                                self.pending_permission_pairs
                                    .remove(&(pending.relay_addr, pending.peer_addr));
                                pending_flush.push((pending.relay_addr, peer_addr));
                            }
                        }
                        TurnEvent::CreatePermissionError(tid, err) => {
                            error!("TURN permission request failed: {}", err);
                            if let Some(pending) = self.pending_permissions.remove(&tid) {
                                self.pending_permission_pairs
                                    .remove(&(pending.relay_addr, pending.peer_addr));
                                pending_drop.push((pending.relay_addr, pending.peer_addr));
                            }
                        }
                        TurnEvent::DataIndicationOrChannelData(_, peer_addr, data) => {
                            if let Some(relay_addr) = managed_client.relay_addr {
                                read_msgs.push(TaggedBytesMut {
                                    now: Instant::now(),
                                    transport: TransportContext {
                                        local_addr: relay_addr,
                                        peer_addr,
                                        ecn: None,
                                        transport_protocol: TransportProtocol::UDP,
                                    },
                                    message: data,
                                });
                            }
                        }
                        TurnEvent::TransactionTimeout(tid) => {
                            error!("TURN transaction timed out: {:?}", tid);
                            if let Some(pending) = self.pending_permissions.remove(&tid) {
                                self.pending_permission_pairs
                                    .remove(&(pending.relay_addr, pending.peer_addr));
                                pending_drop.push((pending.relay_addr, pending.peer_addr));
                            } else if tid == managed_client.allocate_tid {
                                managed_client.gather_finished = true;
                                gathered_complete = true;
                                failed_tls_allocation = managed_client.tls_writer.is_some();
                            }
                        }
                        TurnEvent::BindingResponse(_, _) | TurnEvent::BindingError(_, _) => {}
                    }
                }
            }

            if failed_tls_allocation {
                // A rejected or timed-out allocation cannot be reused merely
                // because its TLS socket remains open. The next ICE gathering
                // performs a fresh bounded authenticated connection.
                self.remove_client(four_tuple);
                self.maybe_emit_gathering_complete();
                continue;
            }

            for (relay_addr, peer_addr) in pending_flush {
                self.flush_pending_packets(relay_addr, peer_addr);
            }
            for (relay_addr, peer_addr) in pending_drop {
                self.pending_packets.remove(&(relay_addr, peer_addr));
            }
            for msg in read_msgs {
                self.routs.push_back(msg);
            }
            if let Some(candidate_result) = local_candidate {
                match candidate_result {
                    Ok(candidate) => {
                        trace!("LocalRelayCandidate {:?}", candidate);
                        self.events
                            .push_back(RTCTurnRelayEventOut::LocalIceCandidate(candidate));
                    }
                    Err(err) => {
                        error!("failed to build relay candidate after allocation: {}", err);
                    }
                }
            }
            if gathered_complete {
                self.maybe_emit_gathering_complete();
            }
        }

        self.events.pop_front()
    }

    fn handle_timeout(&mut self, now: Self::Time) -> Result<()> {
        for managed_client in self.clients.values_mut() {
            managed_client.client.handle_timeout(now)?;
        }
        Ok(())
    }

    fn poll_timeout(&mut self) -> Option<Self::Time> {
        let mut eto = None;
        for managed_client in self.clients.values_mut() {
            if let Some(next) = managed_client.client.poll_timeout() {
                eto = Some(eto.map_or(next, |current| std::cmp::min(current, next)));
            }
        }
        eto
    }

    fn close(&mut self) -> Result<()> {
        self.closed = true;
        self.retry_tls = false;
        let keys: Vec<FourTuple> = self.clients.keys().copied().collect();
        for key in keys {
            self.remove_client(key);
        }
        self.events.clear(); self.wouts.clear(); self.routs.clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;
    use rtc::peer_connection::configuration::RTCIceServer;
    use rtc::stun::attributes::{ATTR_NONCE, ATTR_REALM};
    use rtc::stun::error_code::CODE_UNAUTHORIZED;
    use rtc::stun::message::{CLASS_ERROR_RESPONSE, MessageType, TransactionId};
    use rtc::stun::textattrs::{Nonce, Realm};
    use std::net::{IpAddr, Ipv4Addr};

    fn build_turn_allocate_unauthorized(transaction_id: TransactionId) -> StunMessage {
        let mut msg = StunMessage::new();
        msg.build(&[
            Box::new(transaction_id),
            Box::new(MessageType::new(
                rtc::stun::message::METHOD_ALLOCATE,
                CLASS_ERROR_RESPONSE,
            )),
            Box::new(CODE_UNAUTHORIZED),
            Box::new(Realm::new(ATTR_REALM, "webrtc.rs".to_owned())),
            Box::new(Nonce::new(ATTR_NONCE, "nonce".to_owned())),
        ])
        .expect("failed to build TURN unauthorized response");
        msg
    }

    #[test]
    fn routes_turn_allocate_response_by_local_addr_and_port() {
        crate::runtime::block_on(async {
            let local_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50000);
            let turn_peer_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3478);
            let mut relayer = RTCTurnRelayer::new(
                vec![local_addr],
                vec![RTCIceServer {
                    urls: vec![format!("turn:{}?transport=udp", turn_peer_addr)],
                    username: "user".to_owned(),
                    credential: "pass".to_owned(),
                }],
                RTCIceTransportPolicy::Relay,
            );

            relayer.gather().await.expect("TURN gather should start");
            let initial_request = relayer.poll_write().expect("initial Allocate request");
            assert_eq!(initial_request.transport.peer_addr, turn_peer_addr);

            let mut initial_request_msg = StunMessage::new();
            initial_request_msg.raw = initial_request.message.to_vec();
            initial_request_msg
                .decode()
                .expect("decode initial Allocate request");

            let response = build_turn_allocate_unauthorized(initial_request_msg.transaction_id);
            let msg = TaggedBytesMut {
                now: Instant::now(),
                transport: TransportContext {
                    local_addr,
                    peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 3478),
                    ecn: None,
                    transport_protocol: TransportProtocol::UDP,
                },
                message: BytesMut::from(&response.raw[..]),
            };

            assert!(
                relayer.is_turn_message(&msg),
                "TURN error response on the same local socket and TURN port should route to the relayer"
            );

            relayer
                .handle_read(msg)
                .expect("relayer should accept TURN unauthorized response");

            let retry_request = relayer
                .poll_write()
                .expect("authenticated Allocate retry after unauthorized response");
            assert_eq!(retry_request.transport.peer_addr.port(), 3478);
            assert!(
                retry_request.message.len() > initial_request.message.len(),
                "authenticated retry should be larger than the unauthenticated Allocate request"
            );
        });
    }
}

