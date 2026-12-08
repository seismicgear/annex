//! Ciphertext-only carrier adapter around the same native DTLS and bilateral
//! possession exchange used by RTC. An outer carrier supplies no authority.
use super::handler::peer_auth::{self, PeerProofExchange, Record};
use super::security::{AuthenticatedDtlsSession, DtlsChannelBinding, DtlsPeerAuthenticator};
use dtls::native::{NativeConnection, NativeIdentity, NativeRole, MAX_APPLICATION_DATAGRAM_BYTES};
use shared::error::{Error, Result};
use shared::marshal::{Marshal, MarshalSize, Unmarshal};
use srtp::context::Context;
use srtp::option::{srtcp_replay_protection, srtp_replay_protection};
use srtp::protection_profile::ProtectionProfile;
use sha2::{Digest, Sha512};
use std::{collections::VecDeque, sync::Arc, time::Instant};
use zeroize::Zeroizing;

const MAX_QUEUE: usize = 512;
const MAX_QUEUE_BYTES: usize = 4 * 1024 * 1024;
const RECORD_KIND: u8 = 4;
const AUTHENTICATION_EXPORTER: &[u8] = b"EXPORTER-KI-RTC-Peer-Authentication-v1";
const PAYLOAD_EXPORTER: &[u8] = b"EXPORTER-KI-RTC-Payload-v1";
fn refused() -> Error { Error::Other("protected native record transport refused".into()) }

pub enum RecordMedia {
    Rtp(rtp::Packet),
    Rtcp(Vec<u8>),
}

/// Retain the current enrollment/proof through exactly one synchronous native
/// effect. The callback cannot poll the outer carrier or cross an await.
pub trait RecordIoAuthority: Send + Sync {
    fn with_current(&self, authenticated: bool, effect: &mut dyn FnMut() -> Result<()>) -> Result<()>;
}

pub struct NativeRecordTransport {
    native: NativeConnection,
    client: bool,
    authenticator: Arc<dyn DtlsPeerAuthenticator>,
    authority: Arc<dyn RecordIoAuthority>,
    exchange: Option<PeerProofExchange>,
    datagrams: VecDeque<Vec<u8>>,
    datagram_bytes: usize,
    applications: VecDeque<Vec<u8>>,
    application_bytes: usize,
    local_srtp: Option<Context>,
    remote_srtp: Option<Context>,
    media: VecDeque<RecordMedia>,
    media_bytes: usize,
    terminal: bool,
}

impl NativeRecordTransport {
    pub fn new(identity: &NativeIdentity, client: bool, peer_fingerprint: [u8; 32],
        authenticator: Arc<dyn DtlsPeerAuthenticator>, authority: Arc<dyn RecordIoAuthority>, now: Instant) -> Result<Self>
    {
        let mut result = None;
        authority.with_current(false, &mut || {
            if result.is_some() { return Err(refused()); }
            result = Some(NativeConnection::new(identity, if client { NativeRole::Client } else { NativeRole::Server }, peer_fingerprint, now)?);
            Ok(())
        })?;
        let mut result = Self { native: result.ok_or_else(refused)?, client, authenticator, authority,
            exchange: None, datagrams: VecDeque::new(), datagram_bytes: 0,
            applications: VecDeque::new(), application_bytes: 0,
            local_srtp: None, remote_srtp: None, media: VecDeque::new(), media_bytes: 0,
            terminal: false };
        result.advance(now)?;
        Ok(result)
    }

    fn io<T>(&mut self, operation: impl FnOnce(&mut NativeConnection) -> Result<T>) -> Result<T> {
        if self.terminal { return Err(refused()); }
        let authority = self.authority.clone();
        let authenticated = self.is_ready();
        let mut operation = Some(operation);
        let mut result = None;
        authority.with_current(authenticated, &mut || {
            let next = operation.take().ok_or_else(refused)?(&mut self.native)?;
            result = Some(next); Ok(())
        })?;
        result.ok_or_else(refused)
    }

    pub fn is_ready(&self) -> bool {
        !self.terminal && self.exchange.as_ref().is_some_and(|exchange| exchange.activated)
    }
    pub fn receive(&mut self, datagram: &[u8], now: Instant) -> Result<()> {
        if datagram.is_empty() || datagram.len() > dtls::native::MAX_DATAGRAM_BYTES { return Err(refused()); }
        // RFC 7983 demultiplexing occurs only inside this admitted inner
        // transport. No outer WebRTC RTP packet is accepted as media.
        if datagram[0] & 0xc0 == 0x80 {
            if let Err(error) = self.receive_srtp(datagram) { self.close(now); return Err(error); }
            return Ok(());
        }
        if let Err(error) = self.io(|native| Ok(native.receive_datagram(datagram, now)?)).and_then(|_| self.progress(now)) {
            self.close(now); return Err(error);
        }
        Ok(())
    }
    pub fn advance(&mut self, now: Instant) -> Result<()> {
        if let Err(error) = self.io(|native| Ok(native.handle_timeout(now)?)).and_then(|_| self.progress(now)) {
            self.close(now); return Err(error);
        }
        Ok(())
    }
    pub fn timeout(&self) -> Option<Instant> {
        if self.terminal { return None; }
        match (self.native.poll_timeout(), self.exchange.as_ref().and_then(PeerProofExchange::timeout)) {
            (Some(left), Some(right)) => Some(left.min(right)), (left, right) => left.or(right),
        }
    }
    fn collect_datagrams(&mut self) -> Result<()> {
        while let Some(bytes) = self.io(|native| Ok(native.poll_datagram()))? {
            if self.datagrams.len() >= MAX_QUEUE || self.datagram_bytes + bytes.len() > MAX_QUEUE_BYTES { return Err(refused()); }
            self.datagram_bytes += bytes.len(); self.datagrams.push_back(bytes);
        }
        Ok(())
    }
    fn progress(&mut self, now: Instant) -> Result<()> {
        if self.native.is_closed() { return Err(refused()); }
        if !self.native.is_handshake_complete() { return self.collect_datagrams(); }
        let facts = self.native.negotiated().ok_or_else(refused)?;
        if facts.protocol_version != 0xfefc || facts.named_group != 0x11ec || facts.srtp_profile != 0x0008 || facts.cipher_suite != 0x1302 {
            return Err(refused());
        }
        if self.exchange.is_none() {
            let mut context = b"ki.rtc.channel.v1\0".to_vec();
            context.extend_from_slice(&facts.protocol_version.to_be_bytes());
            context.extend_from_slice(&facts.named_group.to_be_bytes());
            context.extend_from_slice(&facts.srtp_profile.to_be_bytes());
            context.extend_from_slice(&facts.client_certificate_sha256);
            context.extend_from_slice(&facts.server_certificate_sha256);
            let mut authentication_exporter = Zeroizing::new([0; 64]);
            self.io(|native| Ok(native.export_keying_material(AUTHENTICATION_EXPORTER, &context, &mut authentication_exporter[..])?))?;
            let channel = DtlsChannelBinding { protocol_version: facts.protocol_version, named_group: facts.named_group,
                srtp_profile: facts.srtp_profile, local_is_client: self.client,
                client_certificate_sha256: facts.client_certificate_sha256,
                server_certificate_sha256: facts.server_certificate_sha256, authentication_exporter };
            self.exchange = Some(PeerProofExchange::new(channel, self.authenticator.as_ref(), now)?);
        }
        while let Some(record) = self.io(|native| Ok(native.poll_application_data()))? {
            if record.len() >= 8 && &record[..4] == b"KIPQ" && record[5] == RECORD_KIND {
                if record[4] != 1 || record[6] != if self.client { 2 } else { 1 } || record[7] != 0 ||
                    record.len() <= 8 || record.len() > MAX_APPLICATION_DATAGRAM_BYTES || !self.is_ready() {
                    return Err(refused());
                }
                self.exchange.as_ref().ok_or_else(refused)?.authorization()?.check()?;
                if self.applications.len() >= MAX_QUEUE || self.application_bytes + record.len() - 8 > MAX_QUEUE_BYTES { return Err(refused()); }
                self.application_bytes += record.len() - 8; self.applications.push_back(record[8..].to_vec());
            } else {
                let record = peer_auth::parse_record(&record, self.client)?;
                if matches!(record, Record::Sctp(_)) { return Err(refused()); }
                self.exchange.as_mut().ok_or_else(refused)?.receive(record, self.authenticator.as_ref(), now)?;
            }
        }
        let flight = self.exchange.as_mut().ok_or_else(refused)?.flight(now)?;
        let sent = !flight.is_empty();
        for record in flight {
            self.io(|native| Ok(native.write_application_data(&record, now)?))?;
            self.collect_datagrams()?;
        }
        if sent { self.exchange.as_mut().ok_or_else(refused)?.mark_flight_sent(); }
        if self.exchange.as_ref().is_some_and(|exchange| exchange.ready() && !exchange.activated) {
            let exchange = self.exchange.as_ref().ok_or_else(refused)?;
            let authorization = exchange.authorization()?;
            let binding = authorization.binding().to_vec();
            let authentication_exporter_sha512 = Sha512::digest(exchange.channel.authentication_exporter()).into();
            let mut exporter = Zeroizing::new([0; 64]);
            self.io(|native| Ok(native.export_keying_material(PAYLOAD_EXPORTER, &binding, &mut exporter[..])?))?;
            let client = self.client;
            let (local, remote) = self.io(|native| {
                // RFC 5764: client key, server key, client salt, server salt.
                // This is the same maintained profile and exporter as RTC.
                let mut material = Zeroizing::new([0u8; 88]);
                native.export_keying_material(b"EXTRACTOR-dtls_srtp", &[], &mut material[..])?;
                let (lk, rk, ls, rs) = if client {
                    (&material[..32], &material[32..64], &material[64..76], &material[76..88])
                } else { (&material[32..64], &material[..32], &material[76..88], &material[64..76]) };
                Ok((Context::new(lk, ls, ProtectionProfile::AeadAes256Gcm, None, None)?,
                    Context::new(rk, rs, ProtectionProfile::AeadAes256Gcm,
                        Some(srtp_replay_protection(4096)), Some(srtcp_replay_protection(4096)))?))
            })?;
            authorization.activate(AuthenticatedDtlsSession { binding, authentication_exporter_sha512,
                payload_exporter: Some(exporter), authorization: authorization.clone() })?;
            self.local_srtp = Some(local); self.remote_srtp = Some(remote);
            self.exchange.as_mut().ok_or_else(refused)?.activated = true;
        }
        self.collect_datagrams()
    }
    pub fn send_application(&mut self, bytes: &[u8], now: Instant) -> Result<()> {
        if !self.is_ready() || bytes.is_empty() || bytes.len() > MAX_APPLICATION_DATAGRAM_BYTES - 8 { return Err(refused()); }
        let mut record = b"KIPQ".to_vec();
        record.extend_from_slice(&[1, RECORD_KIND, if self.client { 1 } else { 2 }, 0]); record.extend_from_slice(bytes);
        self.io(|native| Ok(native.write_application_data(&record, now)?))?;
        self.collect_datagrams()
    }
    pub fn poll_datagram(&mut self) -> Option<Vec<u8>> {
        let bytes = self.datagrams.pop_front()?; self.datagram_bytes -= bytes.len(); Some(bytes)
    }
    pub fn poll_application(&mut self) -> Option<Vec<u8>> {
        let bytes = self.applications.pop_front()?; self.application_bytes -= bytes.len(); Some(bytes)
    }
    fn media_io<T>(&mut self, effect: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        if !self.is_ready() { return Err(refused()); }
        let authority = self.authority.clone();
        let mut effect = Some(effect); let mut result = None;
        authority.with_current(true, &mut || {
            result = Some(effect.take().ok_or_else(refused)?(self)?); Ok(())
        })?;
        result.ok_or_else(refused)
    }
    fn enqueue_datagram(&mut self, bytes: Vec<u8>) -> Result<()> {
        if self.datagrams.len() >= MAX_QUEUE || self.datagram_bytes + bytes.len() > MAX_QUEUE_BYTES
            || bytes.is_empty() || bytes.len() > dtls::native::DEFAULT_LINK_MTU { return Err(refused()); }
        self.datagram_bytes += bytes.len(); self.datagrams.push_back(bytes); Ok(())
    }
    pub fn send_rtp(&mut self, packet: &rtp::Packet) -> Result<()> {
        if packet.marshal_size() > dtls::native::DEFAULT_LINK_MTU - 16 { return Err(refused()); }
        self.media_io(|this| {
            let encrypted = this.local_srtp.as_mut().ok_or_else(refused)?.encrypt_rtp(&packet.marshal()?)?;
            this.enqueue_datagram(encrypted.to_vec())
        })
    }
    pub fn send_rtcp(&mut self, packet: &[u8]) -> Result<()> {
        if packet.len() < 8 || packet.len() > dtls::native::DEFAULT_LINK_MTU - 20
            || !shared::util::is_rtcp(packet) { return Err(refused()); }
        self.media_io(|this| {
            let encrypted = this.local_srtp.as_mut().ok_or_else(refused)?.encrypt_rtcp(packet)?;
            this.enqueue_datagram(encrypted.to_vec())
        })
    }
    fn receive_srtp(&mut self, datagram: &[u8]) -> Result<()> {
        if datagram.len() > dtls::native::DEFAULT_LINK_MTU { return Err(refused()); }
        self.media_io(|this| {
            let remote = this.remote_srtp.as_mut().ok_or_else(refused)?;
            let (message, size) = if shared::util::is_rtcp(datagram) {
                let plaintext = remote.decrypt_rtcp(datagram)?;
                // Parse the maintained compound RTCP format before exposing it.
                if rtcp::packet::unmarshal(&mut plaintext.clone())?.is_empty() { return Err(refused()); }
                let size = plaintext.len(); (RecordMedia::Rtcp(plaintext.to_vec()), size)
            } else {
                let mut plaintext = remote.decrypt_rtp(datagram)?;
                let packet = rtp::Packet::unmarshal(&mut plaintext)?;
                let size = packet.marshal_size(); (RecordMedia::Rtp(packet), size)
            };
            if this.media.len() >= MAX_QUEUE || this.media_bytes + size > MAX_QUEUE_BYTES { return Err(refused()); }
            this.media_bytes += size; this.media.push_back(message); Ok(())
        })
    }
    pub fn poll_media(&mut self) -> Option<RecordMedia> {
        let message = self.media.pop_front()?;
        self.media_bytes -= match &message { RecordMedia::Rtp(packet) => packet.marshal_size(), RecordMedia::Rtcp(bytes) => bytes.len() };
        Some(message)
    }
    pub fn close(&mut self, now: Instant) {
        self.terminal = true; self.exchange = None;
        self.datagrams.clear(); self.datagram_bytes = 0;
        self.applications.clear(); self.application_bytes = 0;
        self.local_srtp = None; self.remote_srtp = None;
        self.media.clear(); self.media_bytes = 0;
        let _ = self.native.close(now);
    }
}
impl Drop for NativeRecordTransport { fn drop(&mut self) { self.close(Instant::now()); } }
