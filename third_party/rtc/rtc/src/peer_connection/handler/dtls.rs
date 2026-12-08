use crate::peer_connection::configuration::setting_engine::ReplayProtection;
use crate::peer_connection::event::RTCEventInternal;
use crate::peer_connection::handler::peer_auth::{self, PeerProofExchange, Record};
use crate::peer_connection::message::internal::{DTLSMessage, RTCMessageInternal, TaggedRTCMessageInternal};
use crate::peer_connection::security::{AuthenticatedDtlsSession, DtlsChannelBinding, DtlsPeerAuthenticator, PeerSecurityGate};
use crate::peer_connection::transport::dtls::RTCDtlsTransport;
use crate::peer_connection::transport::dtls::role::RTCDtlsRole;
use crate::peer_connection::transport::dtls::state::RTCDtlsTransportState;
use crate::statistics::accumulator::{CertificateStatsAccumulator, RTCStatsAccumulator};
use bytes::BytesMut;
use dtls::native::{NativeConnection, NegotiatedDtls};
use sha2::{Digest, Sha512};
use shared::TransportContext;
use shared::error::{Error, Result};
use srtp::option::{srtcp_replay_protection, srtp_replay_protection};
use srtp::protection_profile::ProtectionProfile;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const MAX_NATIVE_QUEUE: usize = 512;
const AUTHENTICATION_EXPORTER: &[u8] = b"EXPORTER-KI-RTC-Peer-Authentication-v1";
const PAYLOAD_EXPORTER: &[u8] = b"EXPORTER-KI-RTC-Payload-v1";

#[derive(Default)]
pub(crate) struct DtlsHandlerContext {
    pub(crate) dtls_transport: RTCDtlsTransport,
    pub(crate) security: Arc<PeerSecurityGate>,
    pub(crate) authenticator: Option<Arc<dyn DtlsPeerAuthenticator>>,
    exchange: Option<PeerProofExchange>,
    pub(crate) needs_retirement: bool,
    pub(crate) remote_closed: bool,
    pub(crate) read_outs: VecDeque<TaggedRTCMessageInternal>,
    pub(crate) write_outs: VecDeque<TaggedRTCMessageInternal>,
    pub(crate) event_outs: VecDeque<RTCEventInternal>,
}

impl DtlsHandlerContext {
    pub(crate) fn new(dtls_transport: RTCDtlsTransport, authenticator: Arc<dyn DtlsPeerAuthenticator>) -> Self {
        Self { dtls_transport, authenticator: Some(authenticator), ..Default::default() }
    }
    pub(crate) fn suspend(&mut self) {
        self.security.suspend();
        self.dtls_transport.suspend();
        self.exchange = None;
        self.read_outs.clear();
        self.write_outs.clear();
        self.event_outs.clear();
        self.needs_retirement = false;
        self.remote_closed = false;
    }
    pub(crate) fn restart(&mut self, authenticator: Arc<dyn DtlsPeerAuthenticator>, now: Instant) -> Result<()> {
        self.suspend();
        self.security.restart()?;
        self.authenticator = Some(authenticator);
        if let Err(error) = self.dtls_transport.restart(now) {
            self.security.suspend();
            return Err(error);
        }
        Ok(())
    }
}

pub(crate) struct DtlsHandler<'a> {
    ctx: &'a mut DtlsHandlerContext,
    stats: &'a mut RTCStatsAccumulator,
}

fn drain_native(native: &mut NativeConnection, queue: &mut VecDeque<TaggedRTCMessageInternal>, now: Instant) -> Result<()> {
    while let Some(datagram) = native.poll_datagram() {
        if queue.len() >= MAX_NATIVE_QUEUE { return Err(Error::Other("native DTLS output bound exceeded".to_owned())); }
        queue.push_back(TaggedRTCMessageInternal {
            now, transport: TransportContext::default(),
            message: RTCMessageInternal::Dtls(DTLSMessage::Raw(BytesMut::from(datagram.as_slice()))),
        });
    }
    Ok(())
}

impl<'a> DtlsHandler<'a> {
    pub(crate) fn new(ctx: &'a mut DtlsHandlerContext, stats: &'a mut RTCStatsAccumulator) -> Self { Self { ctx, stats } }
    pub(crate) fn name(&self) -> &'static str { "DtlsHandler" }

    fn fail(&mut self) {
        self.ctx.suspend();
        self.ctx.needs_retirement = true;
        self.ctx.dtls_transport.state_change(RTCDtlsTransportState::Failed);
    }

    fn drive(&mut self, now: Instant) -> Result<()> {
        if self.ctx.security.suspended() { return Ok(()); }
        if self.ctx.security.admitted() { self.ctx.security.check()?; }
        if self.ctx.remote_closed { return Ok(()); }
        let local_is_client = self.ctx.dtls_transport.role() == RTCDtlsRole::Client;
        let Some(native) = self.ctx.dtls_transport.native.as_mut() else { return Ok(()); };
        if native.is_closed() {
            // A clean close can follow the final application record in the same
            // datagram. Keep only those already authenticated records available
            // until the application drains them, then retire the whole epoch.
            native.negotiated().ok_or(Error::ErrConnectionClosed)?;
            let exchange = self.ctx.exchange.as_mut().filter(|exchange| exchange.activated)
                .ok_or(Error::ErrConnectionClosed)?;
            self.ctx.security.check()?;
            while let Some(record) = native.poll_application_data() {
                if let Record::Sctp(payload) = peer_auth::parse_record(&record, local_is_client)? {
                    self.ctx.security.check()?;
                    if self.ctx.read_outs.len() >= MAX_NATIVE_QUEUE {
                        return Err(Error::Other("native DTLS input bound exceeded".to_owned()));
                    }
                    self.ctx.read_outs.push_back(TaggedRTCMessageInternal {
                        now, transport: TransportContext::default(),
                        message: RTCMessageInternal::Dtls(DTLSMessage::Raw(BytesMut::from(payload))),
                    });
                }
            }
            exchange.authorization()?.check()?;
            native.close(now)?;
            self.ctx.write_outs.clear();
            self.ctx.remote_closed = true;
            return Ok(());
        }
        if !native.is_handshake_complete() { return drain_native(native, &mut self.ctx.write_outs, now); }
        let facts = native.negotiated().ok_or(Error::ErrDtlsTransportNotStarted)?;
        if facts.protocol_version != 0xfefc || facts.named_group != 0x11ec || facts.srtp_profile != 0x0008
            || facts.cipher_suite != 0x1302 {
            return Err(Error::Other("native DTLS negotiation did not meet the protected profile".to_owned()));
        }
        let authenticator = self.ctx.authenticator.as_ref().ok_or_else(crate::peer_connection::security::denied)?;
        if self.ctx.exchange.is_none() {
            let mut context = b"ki.rtc.channel.v1\0".to_vec();
            context.extend_from_slice(&facts.protocol_version.to_be_bytes());
            context.extend_from_slice(&facts.named_group.to_be_bytes());
            context.extend_from_slice(&facts.srtp_profile.to_be_bytes());
            context.extend_from_slice(&facts.client_certificate_sha256);
            context.extend_from_slice(&facts.server_certificate_sha256);
            let mut authentication_exporter = Zeroizing::new([0u8; 64]);
            native.export_keying_material(AUTHENTICATION_EXPORTER, &context, &mut authentication_exporter[..])?;
            let channel = DtlsChannelBinding {
                protocol_version: facts.protocol_version, named_group: facts.named_group, srtp_profile: facts.srtp_profile,
                local_is_client,
                client_certificate_sha256: facts.client_certificate_sha256,
                server_certificate_sha256: facts.server_certificate_sha256,
                authentication_exporter,
            };
            self.ctx.exchange = Some(PeerProofExchange::new(channel, authenticator.as_ref(), now)?);
        }
        let exchange = self.ctx.exchange.as_mut().ok_or(Error::ErrDtlsTransportNotStarted)?;
        while let Some(record) = native.poll_application_data() {
            match peer_auth::parse_record(&record, exchange.channel.local_is_client())? {
                Record::Sctp(payload) => {
                    if !exchange.activated { continue; }
                    self.ctx.security.check()?;
                    if self.ctx.read_outs.len() >= MAX_NATIVE_QUEUE { return Err(Error::Other("native DTLS input bound exceeded".to_owned())); }
                    self.ctx.read_outs.push_back(TaggedRTCMessageInternal {
                        now, transport: TransportContext::default(),
                        message: RTCMessageInternal::Dtls(DTLSMessage::Raw(BytesMut::from(payload))),
                    });
                }
                control => exchange.receive(control, authenticator.as_ref(), now)?,
            }
        }
        let flight = exchange.flight(now)?;
        let sent_flight = !flight.is_empty();
        for record in flight {
            native.write_application_data(&record, now)?;
            drain_native(native, &mut self.ctx.write_outs, now)?;
        }
        if sent_flight { exchange.mark_flight_sent(); }
        let mut activated = false;
        if exchange.ready() && !exchange.activated {
            let authorization = exchange.authorization()?;
            let binding = authorization.binding().to_vec();
            let mut exporter = Zeroizing::new([0u8; 64]);
            native.export_keying_material(PAYLOAD_EXPORTER, &binding, &mut exporter[..])?;
            let contexts = Self::srtp_contexts(native, exchange.channel.local_is_client(), &self.ctx.dtls_transport.replay_protection)?;
            authorization.activate(AuthenticatedDtlsSession {
                binding, authentication_exporter_sha512: Sha512::digest(exchange.channel.authentication_exporter()).into(),
                payload_exporter: Some(exporter), authorization: authorization.clone(),
            })?;
            if let Err(error) = self.ctx.security.install(authorization.clone()) { authorization.revoke(); return Err(error); }
            exchange.activated = true;
            self.ctx.dtls_transport.state = RTCDtlsTransportState::Connected;
            self.ctx.event_outs.push_back(RTCEventInternal::DTLSHandshakeComplete(Some(contexts.0), Some(contexts.1)));
            activated = true;
        }
        drain_native(native, &mut self.ctx.write_outs, now)?;
        if activated { self.update_stats(facts); }
        Ok(())
    }

    fn srtp_contexts(native: &mut NativeConnection, client: bool, replay: &ReplayProtection)
        -> Result<(srtp::context::Context, srtp::context::Context)> {
        // RFC 5764 exporter layout: client key, server key, client salt, server salt.
        let mut material = Zeroizing::new([0u8; 88]);
        native.export_keying_material(b"EXTRACTOR-dtls_srtp", &[], &mut material[..])?;
        let (local_key, remote_key, local_salt, remote_salt) = if client {
            (&material[..32], &material[32..64], &material[64..76], &material[76..88])
        } else { (&material[32..64], &material[..32], &material[76..88], &material[64..76]) };
        let local = srtp::context::Context::new(local_key, local_salt, ProtectionProfile::AeadAes256Gcm, None, None)?;
        let remote = srtp::context::Context::new(remote_key, remote_salt, ProtectionProfile::AeadAes256Gcm,
            Some(srtp_replay_protection(if replay.srtp == 0 { 64 } else { replay.srtp })),
            Some(srtcp_replay_protection(if replay.srtcp == 0 { 64 } else { replay.srtcp })))?;
        Ok((local, remote))
    }

    fn update_stats(&mut self, facts: NegotiatedDtls) {
        self.stats.transport.on_dtls_state_changed(RTCDtlsTransportState::Connected);
        self.stats.transport.dtls_role = self.ctx.dtls_transport.dtls_role;
        self.stats.transport.srtp_cipher = "SRTP_AEAD_AES_256_GCM".to_owned();
        self.stats.transport.tls_version = "DTLS 1.3".to_owned();
        self.stats.transport.dtls_cipher = "TLS_AES_256_GCM_SHA384".to_owned();
        if let Some(certificate) = self.ctx.dtls_transport.certificates.first() {
            if let (Some(fingerprint), Some(der)) = (certificate.get_fingerprints().first(), certificate.dtls_certificate.certificate.first()) {
                self.stats.register_certificate(fingerprint.value.clone(), CertificateStatsAccumulator {
                    fingerprint: fingerprint.value.clone(), fingerprint_algorithm: fingerprint.algorithm.clone(),
                    base64_certificate: hex::encode(der.as_ref()), issuer_certificate_id: String::new(),
                });
                self.stats.transport.local_certificate_id = fingerprint.value.clone();
            }
        }
        let peer = if self.ctx.dtls_transport.role() == RTCDtlsRole::Client { facts.server_certificate_sha256 } else { facts.client_certificate_sha256 };
        let fingerprint = peer.iter().map(|byte| format!("{byte:02x}")).collect::<Vec<_>>().join(":");
        let id = format!("remote-certificate-{}", hex::encode(&peer[..4]));
        self.stats.register_certificate(id.clone(), CertificateStatsAccumulator {
            fingerprint, fingerprint_algorithm: "sha-256".to_owned(),
            base64_certificate: String::new(), issuer_certificate_id: String::new(),
        });
        self.stats.transport.remote_certificate_id = id;
    }
}

impl sansio::Protocol<TaggedRTCMessageInternal, TaggedRTCMessageInternal, RTCEventInternal> for DtlsHandler<'_> {
    type Rout = TaggedRTCMessageInternal;
    type Wout = TaggedRTCMessageInternal;
    type Eout = RTCEventInternal;
    type Error = Error;
    type Time = Instant;

    fn handle_read(&mut self, msg: TaggedRTCMessageInternal) -> Result<()> {
        let native_record = matches!(&msg.message, RTCMessageInternal::Dtls(DTLSMessage::Raw(_)));
        let result = (|| {
            match msg.message {
                RTCMessageInternal::Dtls(DTLSMessage::Raw(packet)) => {
                    if self.ctx.security.suspended() || self.ctx.remote_closed { return Ok(()); }
                    // ICE already admitted the selected source tuple before tunnelling.
                    self.ctx.dtls_transport.select_path(msg.now)?;
                    self.ctx.dtls_transport.native.as_mut().ok_or(Error::ErrDtlsTransportNotStarted)?
                        .receive_datagram(&packet, msg.now)?;
                    self.drive(msg.now)
                }
                RTCMessageInternal::Rtp(packet) => {
                    if self.ctx.security.check().is_err() { return Ok(()); }
                    self.ctx.read_outs.push_back(TaggedRTCMessageInternal { now: msg.now, transport: msg.transport, message: RTCMessageInternal::Rtp(packet) });
                    Ok(())
                }
                message => { self.ctx.read_outs.push_back(TaggedRTCMessageInternal { now: msg.now, transport: msg.transport, message }); Ok(()) }
            }
        })();
        if result.is_err() && native_record { self.fail(); }
        result
    }

    fn poll_read(&mut self) -> Option<Self::Rout> {
        if self.ctx.security.check().is_err() { self.ctx.read_outs.clear(); return None; }
        self.ctx.read_outs.pop_front()
    }

    fn handle_write(&mut self, msg: TaggedRTCMessageInternal) -> Result<()> {
        if self.ctx.remote_closed { return Err(Error::ErrConnectionClosed); }
        let result = (|| {
            match msg.message {
                RTCMessageInternal::Dtls(DTLSMessage::Raw(packet)) => {
                    self.ctx.security.check()?;
                    let record = peer_auth::sctp_record(&packet, self.ctx.dtls_transport.role() == RTCDtlsRole::Client)?;
                    let native = self.ctx.dtls_transport.native.as_mut().ok_or(Error::ErrDtlsTransportNotStarted)?;
                    native.write_application_data(&record, msg.now)?;
                    self.ctx.security.check()?;
                    drain_native(native, &mut self.ctx.write_outs, msg.now)
                }
                RTCMessageInternal::Rtp(packet) => {
                    self.ctx.security.check()?;
                    self.ctx.write_outs.push_back(TaggedRTCMessageInternal { now: msg.now, transport: msg.transport, message: RTCMessageInternal::Rtp(packet) });
                    Ok(())
                }
                message => { self.ctx.write_outs.push_back(TaggedRTCMessageInternal { now: msg.now, transport: msg.transport, message }); Ok(()) }
            }
        })();
        if result.is_err() && self.ctx.security.admitted() { self.fail(); }
        result
    }

    fn poll_write(&mut self) -> Option<Self::Wout> {
        if self.ctx.remote_closed { self.ctx.write_outs.clear(); return None; }
        if self.drive(Instant::now()).is_err() { self.fail(); return None; }
        if self.ctx.security.suspended() { self.ctx.write_outs.clear(); return None; }
        self.ctx.write_outs.pop_front()
    }

    fn handle_event(&mut self, event: RTCEventInternal) -> Result<()> {
        if matches!(event, RTCEventInternal::ICESelectedCandidatePairChange) {
            self.ctx.dtls_transport.select_path(Instant::now())?;
            if let Err(error) = self.drive(Instant::now()) { self.fail(); return Err(error); }
        } else { self.ctx.event_outs.push_back(event); }
        Ok(())
    }
    fn poll_event(&mut self) -> Option<Self::Eout> { self.ctx.event_outs.pop_front() }
    fn handle_timeout(&mut self, now: Instant) -> Result<()> {
        if self.ctx.security.suspended() || self.ctx.remote_closed { return Ok(()); }
        let result = (|| {
            if let Some(native) = self.ctx.dtls_transport.native.as_mut() { native.handle_timeout(now)?; }
            self.drive(now)
        })();
        if result.is_err() { self.fail(); }
        result
    }
    fn poll_timeout(&mut self) -> Option<Instant> {
        if self.ctx.security.suspended() { return None; }
        let native = self.ctx.dtls_transport.native.as_ref().and_then(NativeConnection::poll_timeout);
        let proof = self.ctx.exchange.as_ref().and_then(PeerProofExchange::timeout);
        let authority = self.ctx.security.admitted().then(|| Instant::now() + Duration::from_millis(250));
        [native, proof, authority].into_iter().flatten().min()
    }
    fn close(&mut self) -> Result<()> {
        self.ctx.security.stop();
        self.ctx.exchange = None;
        self.ctx.read_outs.clear(); self.ctx.write_outs.clear(); self.ctx.event_outs.clear();
        self.ctx.dtls_transport.stop()
    }
}

