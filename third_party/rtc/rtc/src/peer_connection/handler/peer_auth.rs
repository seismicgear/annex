//! Bounded mutual authority proof exchange inside the actual DTLS channel.

use crate::peer_connection::security::{DtlsChannelBinding, DtlsPeerAuthenticator, DtlsPeerAuthorization};
use sha2::{Digest, Sha512};
use shared::error::{Error, Result};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAGIC: &[u8; 4] = b"KIPQ";
const VERSION: u8 = 1;
const PROOF: u8 = 1;
const ACK: u8 = 2;
const SCTP: u8 = 3;
const FRAGMENT: usize = 920;
const PROOF_HEADER: usize = 80;
const MAX_PROOF: usize = 128 * 1024;
pub(crate) const MAX_AUTHORIZATION_BINDING: usize = 64 * 1024;
const AUTH_DEADLINE: Duration = Duration::from_secs(20);
const RETRANSMIT: Duration = Duration::from_millis(500);
const MAX_RETRANSMITS: u8 = 16;

fn invalid() -> Error { Error::Other("invalid native peer authorization exchange".to_owned()) }

fn header(kind: u8, client: bool) -> Vec<u8> {
    let mut result = Vec::with_capacity(1000);
    result.extend_from_slice(MAGIC);
    result.extend_from_slice(&[VERSION, kind, if client { 1 } else { 2 }, 0]);
    result
}

pub(crate) enum Record<'a> { Proof(&'a [u8]), Ack([u8; 64]), Sctp(&'a [u8]) }

pub(crate) fn parse_record(bytes: &[u8], local_client: bool) -> Result<Record<'_>> {
    let remote_role = if local_client { 2 } else { 1 };
    if bytes.len() < 8 || &bytes[..4] != MAGIC || bytes[4] != VERSION || bytes[7] != 0
        || bytes[6] != remote_role { return Err(invalid()); }
    match bytes[5] {
        PROOF if bytes.len() >= PROOF_HEADER && bytes.len() <= 1000 => Ok(Record::Proof(bytes)),
        ACK if bytes.len() == 72 => Ok(Record::Ack(bytes[8..].try_into().map_err(|_| invalid())?)),
        SCTP if bytes.len() > 8 && bytes.len() <= dtls::native::MAX_APPLICATION_DATAGRAM_BYTES => Ok(Record::Sctp(&bytes[8..])),
        _ => Err(invalid()),
    }
}

pub(crate) fn sctp_record(payload: &[u8], client: bool) -> Result<Vec<u8>> {
    if payload.is_empty() || payload.len() > dtls::native::MAX_APPLICATION_DATAGRAM_BYTES - 8 { return Err(invalid()); }
    let mut record = header(SCTP, client);
    record.extend_from_slice(payload);
    Ok(record)
}

struct Reassembly {
    digest: [u8; 64],
    bytes: Vec<u8>,
    received: Vec<bool>,
    remaining: usize,
}

impl Reassembly {
    fn new(total: usize, digest: [u8; 64]) -> Result<Self> {
        if total == 0 || total > MAX_PROOF { return Err(invalid()); }
        let fragments = total.div_ceil(FRAGMENT);
        Ok(Self { digest, bytes: vec![0; total], received: vec![false; fragments], remaining: fragments })
    }
    fn insert(&mut self, packet: &[u8]) -> Result<bool> {
        let total = u32::from_be_bytes(packet[8..12].try_into().map_err(|_| invalid())?) as usize;
        let offset = u32::from_be_bytes(packet[12..16].try_into().map_err(|_| invalid())?) as usize;
        if total != self.bytes.len() || packet[16..80] != self.digest || offset >= total || offset % FRAGMENT != 0
            || packet.len() - PROOF_HEADER != (total - offset).min(FRAGMENT) { return Err(invalid()); }
        let chunk = offset / FRAGMENT;
        let end = offset + packet.len() - PROOF_HEADER;
        if self.received[chunk] {
            if self.bytes[offset..end] != packet[PROOF_HEADER..] { return Err(invalid()); }
        } else {
            self.bytes[offset..end].copy_from_slice(&packet[PROOF_HEADER..]);
            self.received[chunk] = true;
            self.remaining -= 1;
        }
        if self.remaining == 0 && <[u8; 64]>::from(Sha512::digest(&self.bytes)) != self.digest { return Err(invalid()); }
        Ok(self.remaining == 0)
    }
}

pub(crate) struct PeerProofExchange {
    pub(crate) channel: DtlsChannelBinding,
    local_proof: Vec<u8>,
    local_digest: [u8; 64],
    remote: Option<Reassembly>,
    authorization: Option<Arc<dyn DtlsPeerAuthorization>>,
    expected_ack: Option<[u8; 64]>,
    received_ack: Option<[u8; 64]>,
    ack_sent: bool,
    pub(crate) activated: bool,
    started: Instant,
    next_transmit: Instant,
    retransmits: u8,
    response_pending: bool,
}

impl PeerProofExchange {
    pub(crate) fn new(channel: DtlsChannelBinding, authenticator: &dyn DtlsPeerAuthenticator, now: Instant) -> Result<Self> {
        let local_proof = authenticator.issue(&channel)?;
        if local_proof.is_empty() || local_proof.len() > MAX_PROOF { return Err(invalid()); }
        let local_digest = Sha512::digest(&local_proof).into();
        Ok(Self { channel, local_proof, local_digest, remote: None, authorization: None,
            expected_ack: None, received_ack: None, ack_sent: false, activated: false,
            started: now, next_transmit: now, retransmits: 0, response_pending: false })
    }

    pub(crate) fn receive(&mut self, record: Record<'_>, authenticator: &dyn DtlsPeerAuthenticator, now: Instant) -> Result<()> {
        self.check_deadline(now)?;
        match record {
            Record::Proof(packet) => {
                if self.remote.is_none() {
                    let total = u32::from_be_bytes(packet[8..12].try_into().map_err(|_| invalid())?) as usize;
                    let digest = packet[16..80].try_into().map_err(|_| invalid())?;
                    self.remote = Some(Reassembly::new(total, digest)?);
                }
                let remote = self.remote.as_mut().ok_or_else(invalid)?;
                if remote.insert(packet)? && self.authorization.is_none() {
                    let authorization = authenticator.authorize(&self.channel, &remote.bytes)?;
                    authorization.check()?;
                    if authorization.binding().is_empty() || authorization.binding().len() > MAX_AUTHORIZATION_BINDING { return Err(invalid()); }
                    let mut hash = Sha512::new();
                    hash.update(b"KI-RTC-Peer-Authority-ACK-v1\0");
                    hash.update((authorization.binding().len() as u32).to_be_bytes());
                    hash.update(authorization.binding());
                    if self.channel.local_is_client() { hash.update(self.local_digest); hash.update(remote.digest); }
                    else { hash.update(remote.digest); hash.update(self.local_digest); }
                    self.expected_ack = Some(hash.finalize().into());
                    self.authorization = Some(authorization);
                    self.response_pending = true;
                } else if self.authorization.is_some() {
                    self.response_pending = true;
                }
            }
            Record::Ack(ack) => {
                if self.received_ack.is_some_and(|previous| previous != ack) { return Err(invalid()); }
                self.received_ack = Some(ack);
                // Lost ACKs are recovered by the bounded proof retransmission;
                // responding to every ACK would create an endless ACK loop.
            }
            Record::Sctp(_) => return Err(invalid()),
        }
        if let (Some(expected), Some(received)) = (self.expected_ack, self.received_ack) {
            if expected != received { return Err(invalid()); }
        }
        Ok(())
    }

    pub(crate) fn flight(&mut self, now: Instant) -> Result<Vec<Vec<u8>>> {
        self.check_deadline(now)?;
        let retransmit = !self.activated && now >= self.next_transmit;
        if !retransmit && !self.response_pending { return Ok(Vec::new()); }
        let mut frames = Vec::new();
        if retransmit {
            if self.retransmits >= MAX_RETRANSMITS { return Err(invalid()); }
            for (index, chunk) in self.local_proof.chunks(FRAGMENT).enumerate() {
                let mut record = header(PROOF, self.channel.local_is_client());
                record.extend_from_slice(&(self.local_proof.len() as u32).to_be_bytes());
                record.extend_from_slice(&((index * FRAGMENT) as u32).to_be_bytes());
                record.extend_from_slice(&self.local_digest);
                record.extend_from_slice(chunk);
                frames.push(record);
            }
            self.retransmits += 1;
            self.next_transmit = now + RETRANSMIT;
        }
        if let Some(ack) = self.expected_ack {
            let mut record = header(ACK, self.channel.local_is_client());
            record.extend_from_slice(&ack);
            frames.push(record);
        }
        self.response_pending = false;
        Ok(frames)
    }

    pub(crate) fn mark_flight_sent(&mut self) { self.ack_sent |= self.expected_ack.is_some(); }

    pub(crate) fn ready(&self) -> bool {
        self.ack_sent && self.expected_ack.is_some() && self.expected_ack == self.received_ack
    }

    pub(crate) fn authorization(&self) -> Result<Arc<dyn DtlsPeerAuthorization>> {
        let authorization = self.authorization.clone().ok_or_else(invalid)?;
        authorization.check()?;
        Ok(authorization)
    }

    pub(crate) fn timeout(&self) -> Option<Instant> {
        if self.activated { None } else { Some(self.next_transmit.min(self.started + AUTH_DEADLINE)) }
    }

    fn check_deadline(&self, now: Instant) -> Result<()> {
        if !self.activated && now.saturating_duration_since(self.started) > AUTH_DEADLINE { return Err(invalid()); }
        if let Some(authorization) = &self.authorization { authorization.check()?; }
        Ok(())
    }
}

impl Drop for PeerProofExchange {
    fn drop(&mut self) {
        if let Some(authorization) = self.authorization.take() { authorization.revoke(); }
    }
}
