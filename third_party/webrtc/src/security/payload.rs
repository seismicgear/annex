//! RFC 9605 suite 0x0005 payload protection and the RTP SFrame -03 profile.
//! Key ingress is restricted to the independently authorized native DTLS session.

use crate::error::{Error, Result};
use crate::security::AuthenticatedPayloadEpoch;
use crate::security::authority::{PeerAuthenticator, PeerAuthorization, PeerRole};
use bytes::{Bytes, BytesMut};
use openssl::sha::sha512;
use sframe::frame::validation::{ReplayAttackProtection, Tolerance};
use sframe::frame::{EncryptedFrameView, MediaFrameView, MonotonicCounter};
use sframe::header::SframeHeader;
use sframe::key::{DecryptionKey, EncryptionKey};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};
use zeroize::Zeroizing;

const SFRAME_SUITE: sframe::CipherSuite = sframe::CipherSuite::AesGcm256Sha512;
pub(crate) const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const SFRAME_OVERHEAD: usize = 17 + 16;
pub(crate) const DATA_OVERHEAD: usize = SFRAME_OVERHEAD + 1;
pub(crate) const RTP_SFRAME_OVERHEAD: usize = SFRAME_OVERHEAD + 1;
const MAX_BOUND_CONTEXT_BYTES: usize = 4096;
const MAX_MEDIA_ENTRIES: usize = 256;
// All SCTP stream identifiers remain usable. State is allocated only for an
// actually authenticated channel and is never evicted within an epoch.
const MAX_DATA_CONTEXTS: usize = 65_536;
const MEDIA_REPLAY_WINDOW: usize = 4096;
const DATA_COUNTER_LIMIT: u64 = 65_535;
const MEDIA_COUNTER_LIMIT: u64 = (1 << 24) - 1;
const KEY_BYTE_LIMIT: u64 = 1 << 36;
const RTP_PROFILE: &[u8] = b"draft-ietf-avtcore-rtp-sframe-03";

fn rejected() -> Error { Error::Other("authenticated payload rejected".into()) }

fn bounded_payload(length: usize, maximum: usize) -> Result<()> {
    if length > maximum || maximum > MAX_FRAME_BYTES {
        return Err(Error::Other("authenticated payload exceeds its bound".into()));
    }
    Ok(())
}

/// Canonical DTLS role of the original media sender.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MediaSender { Client, Server }

impl MediaSender {
    fn from_client(client: bool) -> Self { if client { Self::Client } else { Self::Server } }
    fn byte(self) -> u8 { match self { Self::Client => 0, Self::Server => 1 } }
}

/// Input to SFrame encryption, fixed by the independently authorized media plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MediaProtection {
    /// One raw encoded frame, followed by SFrame RTP fragmentation (T=0).
    EncodedFrame,
    /// Each codec-packetized RTP payload is protected independently (T=1).
    RtpPayload,
}

impl MediaProtection {
    fn byte(self) -> u8 { match self { Self::EncodedFrame => 0, Self::RtpPayload => 1 } }
}

/// An expected original stream and its exact codec MIME identity.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct MediaProtectionEntry {
    pub sender: MediaSender,
    pub stream_id: String,
    pub track_id: String,
    pub ssrc: u32,
    pub codec: String,
    pub mode: MediaProtection,
}

/// Immutable, bounded client/server media map covered by the peer proof.
#[derive(Clone, Debug)]
pub struct MediaProtectionPlan {
    entries: Vec<MediaProtectionEntry>,
    digest: [u8; 64],
}

impl Default for MediaProtectionPlan {
    fn default() -> Self { Self { entries: Vec::new(), digest: sha512(&plan_bytes(&[])) } }
}

impl MediaProtectionPlan {
    pub fn new(mut entries: Vec<MediaProtectionEntry>) -> Result<Self> {
        if entries.len() > MAX_MEDIA_ENTRIES { return Err(rejected()); }
        let mut sources = BTreeSet::new();
        for entry in &mut entries {
            valid_name(&entry.stream_id, 256)?;
            valid_name(&entry.track_id, 256)?;
            valid_name(&entry.codec, 128)?;
            if !entry.codec.is_ascii() || !entry.codec.contains('/')
                || !sources.insert((entry.sender, entry.ssrc))
            { return Err(rejected()); }
            entry.codec.make_ascii_lowercase();
        }
        entries.sort();
        let digest = sha512(&plan_bytes(&entries));
        Ok(Self { entries, digest })
    }
    pub fn digest(&self) -> [u8; 64] { self.digest }
    pub fn entries(&self) -> &[MediaProtectionEntry] { &self.entries }
    pub(crate) fn validate_local_track(&self, track: &rtc::media_stream::MediaStreamTrack,
        local_is_client: bool) -> Result<()>
    {
        let sender = MediaSender::from_client(local_is_client);
        let mut count = 0;
        for ssrc in track.ssrcs() {
            let codec = track.codec(ssrc).ok_or_else(rejected)?;
            self.find(sender, track.stream_id(), track.track_id(), ssrc, &codec.mime_type)?;
            count += 1;
        }
        if count == 0 { return Err(rejected()); }
        Ok(())
    }
    fn find(&self, sender: MediaSender, stream: &str, track: &str, ssrc: u32,
        codec: &str) -> Result<(usize, &MediaProtectionEntry)>
    {
        self.entries.iter().enumerate().find(|(_, entry)| {
            entry.sender == sender && entry.stream_id == stream && entry.track_id == track
                && entry.ssrc == ssrc && entry.codec.eq_ignore_ascii_case(codec)
        }).ok_or_else(rejected)
    }
}

fn valid_name(value: &str, maximum: usize) -> Result<()> {
    if value.is_empty() || value.len() > maximum || value.chars().any(char::is_control) {
        return Err(rejected());
    }
    Ok(())
}

fn field(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&(value.len() as u32).to_be_bytes());
    output.extend_from_slice(value);
}

fn plan_bytes(entries: &[MediaProtectionEntry]) -> Vec<u8> {
    let mut output = b"KI WebRTC media protection plan v1\0".to_vec();
    field(&mut output, RTP_PROFILE);
    output.extend_from_slice(&0x0005u16.to_be_bytes());
    output.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for entry in entries {
        output.push(entry.sender.byte());
        field(&mut output, entry.stream_id.as_bytes());
        field(&mut output, entry.track_id.as_bytes());
        output.extend_from_slice(&entry.ssrc.to_be_bytes());
        field(&mut output, entry.codec.as_bytes());
        output.push(entry.mode.byte());
    }
    output
}

/// Clones share custody, counters and replay state; cloning never rekeys.
#[derive(Clone)]
pub(crate) struct PayloadSession { inner: Arc<Mutex<SessionState>> }

struct SessionState {
    plan: MediaProtectionPlan,
    local_is_client: bool,
    epoch_floor: Option<u64>,
    trust_floor: Option<u64>,
    prepared_epochs: Option<(u64, u64)>,
    generation: u64,
    retired: bool,
    active: Option<EpochState>,
}

struct EpochState {
    authorization: PeerAuthorization,
    send_base: Zeroizing<[u8; 32]>,
    receive_base: Zeroizing<[u8; 32]>,
    send: BTreeMap<u64, SendContext>,
    receive: BTreeMap<u64, ReceiveContext>,
}

struct SendContext { key: EncryptionKey, counter: MonotonicCounter, bytes: u64 }
struct ReceiveContext { key: DecryptionKey, replay: ReplayAttackProtection, bytes: u64 }

impl PayloadSession {
    pub(crate) fn same_slot(&self, other: &Self) -> bool { Arc::ptr_eq(&self.inner, &other.inner) }
    pub(crate) fn slot_order(&self) -> usize { Arc::as_ptr(&self.inner) as usize }
    pub(crate) fn pending() -> Self {
        Self::pending_with_plan(MediaProtectionPlan::default(), false)
    }
    pub(crate) fn pending_with_plan(plan: MediaProtectionPlan, local_is_client: bool) -> Self {
        Self { inner: Arc::new(Mutex::new(SessionState {
            plan, local_is_client, epoch_floor: None, trust_floor: None,
            prepared_epochs: None, generation: 0, retired: false, active: None,
        })) }
    }
    fn lock(&self) -> Result<MutexGuard<'_, SessionState>> {
        let state = self.inner.lock().map_err(|_| rejected())?;
        if state.retired { return Err(rejected()); }
        Ok(state)
    }
    /// Permanently retire this shared slot on owner Stop or final driver teardown.
    /// A late native admission cannot reactivate even a never-installed epoch.
    pub(crate) fn shutdown(&self) {
        let mut state = match self.inner.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        if !state.retired {
            state.retired = true;
            state.generation = state.generation.saturating_add(1);
        }
        state.prepared_epochs = None;
        state.active = None;
    }
    pub(crate) fn install_authenticated_for_generation(&self, epoch: AuthenticatedPayloadEpoch,
        generation: u64) -> Result<()>
    {
        let (authorization, exporter) = epoch.into_parts();
        authorization.check().map_err(|_| rejected())?;
        let mut state = self.lock()?;
        if state.generation != generation
            || state.local_is_client != authorization.local_is_client()
            || state.plan.digest() != *authorization.media_manifest_sha512()
            || state.epoch_floor.is_some_and(|floor| authorization.epoch() <= floor)
            || state.trust_floor.is_some_and(|floor| authorization.trust_epoch() < floor)
            || state.prepared_epochs.is_some_and(|expected|
                expected != (authorization.epoch(), authorization.trust_epoch()))
            || authorization.binding().len() > MAX_BOUND_CONTEXT_BYTES
        { return Err(rejected()); }
        // The dedicated exporter has a canonical peer-proof context. Its halves
        // are independent sender base keys, not alternative KEM shares.
        let mut client = Zeroizing::new([0u8; 32]);
        let mut server = Zeroizing::new([0u8; 32]);
        client.copy_from_slice(&exporter[..32]);
        server.copy_from_slice(&exporter[32..]);
        let (send_base, receive_base) = if state.local_is_client { (client, server) }
            else { (server, client) };
        state.epoch_floor = Some(authorization.epoch());
        state.trust_floor = Some(authorization.trust_epoch());
        state.prepared_epochs = None;
        state.active = Some(EpochState {
            authorization, send_base, receive_base, send: BTreeMap::new(), receive: BTreeMap::new(),
        });
        Ok(())
    }
    pub(crate) fn prepare_rekey(&self, plan: MediaProtectionPlan, local_is_client: bool,
        next_payload_epoch: u64, next_trust_epoch: u64) -> Result<()>
    {
        let mut state = self.lock()?;
        if next_payload_epoch == 0 || next_trust_epoch == 0
            || state.epoch_floor.is_some_and(|floor| next_payload_epoch <= floor)
            || state.trust_floor.is_some_and(|floor| next_trust_epoch < floor)
            || state.prepared_epochs.is_some_and(|(epoch, trust)|
                next_payload_epoch < epoch || next_trust_epoch < trust)
        { return Err(rejected()); }
        let generation = state.generation.checked_add(1).ok_or_else(rejected)?;
        state.active = None;
        state.plan = plan;
        state.local_is_client = local_is_client;
        state.prepared_epochs = Some((next_payload_epoch, next_trust_epoch));
        state.generation = generation;
        Ok(())
    }
    pub(crate) fn generation(&self) -> Result<u64> { Ok(self.lock()?.generation) }
    pub(crate) fn check_generation(&self, generation: u64) -> Result<()> {
        if self.lock()?.generation != generation { return Err(Error::ErrDataChannelClosed); }
        Ok(())
    }
    pub(crate) fn authorize_generation(&self, generation: u64) -> Result<()> {
        let mut state = self.lock()?;
        if state.generation != generation { return Err(Error::ErrDataChannelClosed); }
        active(&mut state).map(|_| ())
    }

    /// Lease one synchronous handshake/control effect at its actual I/O poll.
    /// The caller holds its current authenticator slot before entering this
    /// method. The effect must not return deferred work or reenter payload or
    /// authority mutation; all guards are released before the poll returns.
    pub(crate) fn with_enrolled_generation<T>(&self, generation: u64,
        authenticator: &PeerAuthenticator, effect: impl FnOnce() -> T) -> Result<T>
    {
        let state = self.lock()?;
        if state.generation != generation { return Err(Error::ErrDataChannelClosed); }
        let expected = authenticator.expected();
        if state.local_is_client != (authenticator.local_role() == PeerRole::Client)
            || state.plan.digest() != expected.media_manifest_sha512
            || state.epoch_floor.is_some_and(|floor| expected.payload_epoch < floor)
            || state.trust_floor.is_some_and(|floor| expected.trust_epoch < floor)
            || state.prepared_epochs.is_some_and(|epochs|
                epochs != (expected.payload_epoch, expected.trust_epoch))
        { return Err(rejected()); }
        let result = authenticator.with_enrolled(effect).map_err(|_| rejected());
        drop(state);
        result
    }

    /// Lease one actual payload-output poll under the installed peer proof.
    /// A missing or revoked proof never falls back to enrollment authority.
    /// The generation mutex serializes this effect with rekey and owner Stop.
    pub(crate) fn with_authorized_generation<T>(&self, generation: u64,
        effect: impl FnOnce() -> T) -> Result<T>
    {
        let mut state = self.lock()?;
        if state.generation != generation { return Err(Error::ErrDataChannelClosed); }
        let authorization = state.active.as_ref().ok_or_else(rejected)?.authorization.clone();
        let result = authorization.with_authorized(effect);
        if result.is_err() { state.active = None; }
        drop(state);
        result.map_err(|_| rejected())
    }

    pub(crate) fn invalidate(&self) {
        // Preserve floors after erasure: reactivation cannot reset used counters.
        match self.inner.lock() {
            Ok(mut state) => state.active = None,
            Err(poisoned) => poisoned.into_inner().active = None,
        }
    }
    pub(crate) fn invalidate_generation(&self, generation: u64) {
        match self.inner.lock() {
            Ok(mut state) => {
                if state.generation == generation { state.active = None; }
            }
            Err(poisoned) => poisoned.into_inner().active = None,
        }
    }
    pub(crate) fn check(&self) -> Result<()> {
        let mut state = self.lock()?;
        active(&mut state).map(|_| ())
    }
    pub(crate) fn epoch(&self) -> Result<u64> {
        let mut state = self.lock()?;
        Ok(active(&mut state)?.authorization.epoch())
    }
    /// Configuration validation before any network activity; it grants no keys.
    pub(crate) fn validate_local_track(&self, track: &rtc::media_stream::MediaStreamTrack) -> Result<()> {
        let state = self.lock()?;
        state.plan.validate_local_track(track, state.local_is_client)
    }
    pub(crate) fn local_media_mode(&self, stream: &str, track: &str, ssrc: u32,
        codec: &str) -> Result<MediaProtection>
    {
        let mut state = self.lock()?;
        active(&mut state)?;
        let sender = MediaSender::from_client(state.local_is_client);
        Ok(state.plan.find(sender, stream, track, ssrc, codec)?.1.mode)
    }
    pub(crate) fn remote_media_mode(&self, stream: &str, track: &str, ssrc: u32,
        codec: &str) -> Result<MediaProtection>
    {
        let mut state = self.lock()?;
        active(&mut state)?;
        let sender = MediaSender::from_client(!state.local_is_client);
        Ok(state.plan.find(sender, stream, track, ssrc, codec)?.1.mode)
    }
    pub(crate) fn remote_media(&self, ssrc: u32) -> Result<MediaProtectionEntry> {
        let mut state = self.lock()?;
        active(&mut state)?;
        let sender = MediaSender::from_client(!state.local_is_client);
        state.plan.entries.iter().find(|entry| entry.sender == sender && entry.ssrc == ssrc)
            .cloned().ok_or_else(rejected)
    }
    pub(crate) fn seal_data(&self, channel_id: u16, is_string: bool, data: &[u8],
        maximum_plaintext: usize) -> Result<BytesMut>
    {
        self.seal_data_inner(None, channel_id, is_string, data, maximum_plaintext)
    }
    pub(crate) fn seal_data_for_generation(&self, generation: u64, channel_id: u16,
        is_string: bool, data: &[u8], maximum_plaintext: usize) -> Result<BytesMut>
    {
        self.seal_data_inner(Some(generation), channel_id, is_string, data, maximum_plaintext)
    }
    fn seal_data_inner(&self, generation: Option<u64>, channel_id: u16, is_string: bool,
        data: &[u8], maximum_plaintext: usize) -> Result<BytesMut>
    {
        bounded_payload(data.len(), maximum_plaintext)?;
        if is_string && std::str::from_utf8(data).is_err() { return Err(rejected()); }
        let mut input = Zeroizing::new(Vec::with_capacity(data.len() + 1));
        input.push(u8::from(is_string));
        input.extend_from_slice(data);
        let mut state = self.lock()?;
        if generation.is_some_and(|generation| state.generation != generation) {
            return Err(Error::ErrDataChannelClosed);
        }
        let sender = MediaSender::from_client(state.local_is_client);
        let epoch = active(&mut state)?;
        let (kid, metadata) = data_context(epoch, sender, channel_id);
        let encrypted = seal(epoch, kid, &metadata, &input, true)?;
        Ok(BytesMut::from(encrypted.as_slice()))
    }
    pub(crate) fn open_data(&self, channel_id: u16, data: &[u8],
        maximum_plaintext: usize) -> Result<(bool, BytesMut)>
    {
        if maximum_plaintext > MAX_FRAME_BYTES || data.len() > maximum_plaintext + DATA_OVERHEAD {
            return Err(rejected());
        }
        let mut state = self.lock()?;
        let sender = MediaSender::from_client(!state.local_is_client);
        let epoch = active(&mut state)?;
        let (kid, metadata) = data_context(epoch, sender, channel_id);
        let plaintext = Zeroizing::new(open(epoch, kid, &metadata, data, true)?);
        let (&kind, contents) = plaintext.split_first().ok_or_else(rejected)?;
        bounded_payload(contents.len(), maximum_plaintext)?;
        if kind > 1 || (kind == 1 && std::str::from_utf8(contents).is_err()) { return Err(rejected()); }
        Ok((kind == 1, BytesMut::from(contents)))
    }
    pub(crate) fn seal_frame(&self, stream: &str, track: &str, ssrc: u32,
        codec: &str, frame: &[u8]) -> Result<Bytes>
    {
        bounded_payload(frame.len(), MAX_FRAME_BYTES)?;
        self.media_crypt(true, stream, track, ssrc, codec, MediaProtection::EncodedFrame, frame)
    }
    pub(crate) fn open_frame(&self, stream: &str, track: &str, ssrc: u32,
        codec: &str, frame: &[u8]) -> Result<Bytes>
    {
        if frame.len() > MAX_FRAME_BYTES + SFRAME_OVERHEAD { return Err(rejected()); }
        self.media_crypt(false, stream, track, ssrc, codec, MediaProtection::EncodedFrame, frame)
    }
    fn media_crypt(&self, sending: bool, stream: &str, track: &str, ssrc: u32,
        codec: &str, mode: MediaProtection, input: &[u8]) -> Result<Bytes>
    {
        let mut state = self.lock()?;
        let sender = MediaSender::from_client(state.local_is_client == sending);
        let (index, entry) = state.plan.find(sender, stream, track, ssrc, codec)?;
        if entry.mode != mode { return Err(rejected()); }
        // Distinct KIDs are the RTP draft's alternative to per-SSRC HKDF.
        // Canonical plan positions never overlap data-channel KIDs.
        let kid = 1 + index as u64;
        let mut context = vec![sender.byte(), mode.byte()];
        field(&mut context, RTP_PROFILE);
        field(&mut context, entry.stream_id.as_bytes());
        field(&mut context, entry.track_id.as_bytes());
        context.extend_from_slice(&entry.ssrc.to_be_bytes());
        field(&mut context, entry.codec.as_bytes());
        let epoch = active(&mut state)?;
        let mut metadata = common_metadata(epoch);
        metadata.push(1);
        field(&mut metadata, &context);
        let result = if sending { seal(epoch, kid, &metadata, input, false)? }
            else { open(epoch, kid, &metadata, input, false)? };
        Ok(Bytes::from(result))
    }
    pub(crate) fn seal_rtp(&self, stream: &str, track: &str,
        packet: &mut rtc::rtp::Packet) -> Result<()>
    {
        let entry = self.local_media_by_ssrc(stream, track, packet.header.ssrc)?;
        let ciphertext = self.media_crypt(true, stream, track, packet.header.ssrc,
            &entry.codec, MediaProtection::RtpPayload, &packet.payload)?;
        let mut payload = BytesMut::with_capacity(ciphertext.len() + 1);
        payload.extend_from_slice(&[0xe0]); // S=E=T=1, reserved bits zero.
        payload.extend_from_slice(&ciphertext);
        packet.payload = payload.freeze();
        Ok(())
    }
    pub(crate) fn open_rtp(&self, stream: &str, track: &str,
        packet: &mut rtc::rtp::Packet) -> Result<()>
    {
        let entry = self.remote_media(packet.header.ssrc)?;
        let (&descriptor, ciphertext) = packet.payload.split_first().ok_or_else(rejected)?;
        // The protected packet profile reserves overhead before packetization.
        if descriptor & 0xe0 != 0xe0 { return Err(rejected()); }
        packet.payload = self.media_crypt(false, stream, track, packet.header.ssrc,
            &entry.codec, MediaProtection::RtpPayload, ciphertext)?;
        Ok(())
    }
    fn local_media_by_ssrc(&self, stream: &str, track: &str,
        ssrc: u32) -> Result<MediaProtectionEntry>
    {
        let mut state = self.lock()?;
        active(&mut state)?;
        let sender = MediaSender::from_client(state.local_is_client);
        state.plan.entries.iter().find(|entry| entry.sender == sender && entry.ssrc == ssrc
            && entry.stream_id == stream && entry.track_id == track).cloned().ok_or_else(rejected)
    }
}

fn active(state: &mut SessionState) -> Result<&mut EpochState> {
    if state.active.as_ref().is_none_or(|epoch| epoch.authorization.check().is_err()) {
        state.active = None;
        return Err(rejected());
    }
    state.active.as_mut().ok_or_else(rejected)
}

fn common_metadata(epoch: &EpochState) -> Vec<u8> {
    let mut result = b"KI WebRTC SFrame metadata v1\0".to_vec();
    result.extend_from_slice(&0x0005u16.to_be_bytes());
    result.extend_from_slice(&epoch.authorization.epoch().to_be_bytes());
    result.extend_from_slice(&epoch.authorization.trust_epoch().to_be_bytes());
    field(&mut result, epoch.authorization.binding());
    result
}

fn data_context(epoch: &EpochState, sender: MediaSender, channel: u16) -> (u64, Vec<u8>) {
    let mut metadata = common_metadata(epoch);
    metadata.push(2);
    metadata.push(sender.byte());
    metadata.extend_from_slice(&channel.to_be_bytes());
    (0x1_0000_0000 | u64::from(channel), metadata)
}

fn seal(epoch: &mut EpochState, kid: u64, metadata: &[u8], plaintext: &[u8],
    data_channel: bool) -> Result<Vec<u8>>
{
    let authorization = epoch.authorization.clone();
    authorization.with_authorized(|| seal_authorized(epoch, kid, metadata, plaintext, data_channel))
        .map_err(|_| rejected())?
}

fn seal_authorized(epoch: &mut EpochState, kid: u64, metadata: &[u8], plaintext: &[u8],
    data_channel: bool) -> Result<Vec<u8>>
{
    if plaintext.len() > MAX_FRAME_BYTES + usize::from(data_channel) { return Err(rejected()); }
    if !epoch.send.contains_key(&kid) {
        if epoch.send.len() >= MAX_MEDIA_ENTRIES + MAX_DATA_CONTEXTS { return Err(rejected()); }
        let key = EncryptionKey::derive_from(SFRAME_SUITE, kid, &epoch.send_base[..])
            .map_err(|_| rejected())?;
        epoch.send.insert(kid, SendContext {
            key, counter: MonotonicCounter::new(if data_channel { DATA_COUNTER_LIMIT }
                else { MEDIA_COUNTER_LIMIT }), bytes: 0,
        });
    }
    let context = epoch.send.get_mut(&kid).ok_or_else(rejected)?;
    if context.bytes.saturating_add(plaintext.len() as u64) > KEY_BYTE_LIMIT
        || context.counter.is_exhausted()
    { return Err(Error::Other("payload epoch exhausted; authenticated rekey required".into())); }
    let media = MediaFrameView::try_with_meta_data(&mut context.counter, plaintext, metadata)
        .map_err(|_| rejected())?;
    let mut output = Zeroizing::new(Vec::new());
    let encrypted = media.encrypt_into(&context.key, &mut *output).map_err(|_| rejected())?;
    let result = encrypted.sframe_cipher_text().to_vec();
    context.bytes += plaintext.len() as u64;
    Ok(result)
}

fn open(epoch: &mut EpochState, kid: u64, metadata: &[u8], ciphertext: &[u8],
    data_channel: bool) -> Result<Vec<u8>>
{
    let authorization = epoch.authorization.clone();
    authorization.with_authorized(|| open_authorized(epoch, kid, metadata, ciphertext, data_channel))
        .map_err(|_| rejected())?
}

fn open_authorized(epoch: &mut EpochState, kid: u64, metadata: &[u8], ciphertext: &[u8],
    data_channel: bool) -> Result<Vec<u8>>
{
    if ciphertext.len() > MAX_FRAME_BYTES + SFRAME_OVERHEAD + usize::from(data_channel) {
        return Err(rejected());
    }
    let header = SframeHeader::deserialize(ciphertext).map_err(|_| rejected())?;
    let canonical = SframeHeader::new(header.key_id(), header.counter());
    let mut canonical_bytes = [0u8; 17];
    canonical.serialize(&mut canonical_bytes[..canonical.len()]).map_err(|_| rejected())?;
    if header.key_id() != kid || header.len() != canonical.len()
        || ciphertext.get(..canonical.len()) != Some(&canonical_bytes[..canonical.len()])
        || header.counter() > if data_channel { DATA_COUNTER_LIMIT } else { MEDIA_COUNTER_LIMIT }
    { return Err(rejected()); }
    if !epoch.receive.contains_key(&kid) {
        if epoch.receive.len() >= MAX_MEDIA_ENTRIES + MAX_DATA_CONTEXTS { return Err(rejected()); }
        let key = DecryptionKey::derive_from(SFRAME_SUITE, kid, &epoch.receive_base[..])
            .map_err(|_| rejected())?;
        // The whole data epoch fits the window, preserving reliable unordered
        // delivery; media uses a bounded real-time window. Authentication occurs
        // before the maintained library records any replay counter.
        let tolerance = Tolerance::try_new(if data_channel { DATA_COUNTER_LIMIT as usize + 1 }
            else { MEDIA_REPLAY_WINDOW }).map_err(|_| rejected())?;
        epoch.receive.insert(kid, ReceiveContext {
            key, replay: ReplayAttackProtection::new(kid, tolerance), bytes: 0,
        });
    }
    let context = epoch.receive.get_mut(&kid).ok_or_else(rejected)?;
    if context.bytes.saturating_add(ciphertext.len() as u64) > KEY_BYTE_LIMIT + SFRAME_OVERHEAD as u64 {
        return Err(rejected());
    }
    let encrypted = EncryptedFrameView::try_with_meta_data(ciphertext, metadata)
        .map_err(|_| rejected())?;
    let mut output = Zeroizing::new(Vec::new());
    let media = encrypted.validated_decrypt_into(&context.key, &mut *output, &mut context.replay)
        .map_err(|_| rejected())?;
    let result = media.payload().to_vec();
    context.bytes += result.len() as u64;
    Ok(result)
}

/// Bounded raw-origin depacketization for draft-ietf-avtcore-rtp-sframe-03 §5.2.
/// Descriptor bits are routing hints only; callers authenticate the completed
/// SFrame against the independently signed media context before decoding it.
#[derive(Default)]
pub(crate) struct RtpFrameReassembler {
    epoch: Option<u64>,
    pending: BTreeMap<(u32, u32), FragmentSet>,
    bytes: usize,
}

struct FragmentSet {
    created: std::time::Instant,
    packets: BTreeMap<u16, rtc::rtp::Packet>,
    first: Option<u16>,
    last: Option<u16>,
    bytes: usize,
    content_bytes: usize,
}

impl RtpFrameReassembler {
    pub(crate) fn push(&mut self, epoch: u64, packet: rtc::rtp::Packet)
        -> Result<Option<(rtc::rtp::header::Header, Bytes)>>
    {
        use rtc::shared::marshal::MarshalSize;
        const MAX_PENDING_FRAMES: usize = 32;
        const MAX_FRAGMENTS: usize = 32_768;
        const MAX_BUFFERED_BYTES: usize = 32 * 1024 * 1024;
        let now = std::time::Instant::now();
        if self.epoch != Some(epoch) {
            self.pending.clear();
            self.bytes = 0;
            self.epoch = Some(epoch);
        }
        self.pending.retain(|_, fragments| {
            now.duration_since(fragments.created) < std::time::Duration::from_secs(2)
        });
        self.bytes = self.pending.values().map(|fragments| fragments.bytes).sum();
        let (&descriptor, content) = packet.payload.split_first().ok_or_else(rejected)?;
        // Reserved descriptor bits are ignored as required by the draft.
        if descriptor & 0x20 != 0 || content.is_empty()
            || packet.header.marker && descriptor & 0x40 == 0
            || packet.marshal_size() > 65_535
        { return Err(rejected()); }
        let key = (packet.header.ssrc, packet.header.timestamp);
        let mut fragments = if let Some(existing) = self.pending.remove(&key) {
            self.bytes -= existing.bytes;
            existing
        } else {
            if self.pending.len() >= MAX_PENDING_FRAMES { return Err(rejected()); }
            FragmentSet { created: now, packets: BTreeMap::new(), first: None,
                last: None, bytes: 0, content_bytes: 0 }
        };
        let sequence = packet.header.sequence_number;
        if let Some(previous) = fragments.packets.get(&sequence) {
            let identical = previous.payload == packet.payload
                && previous.header.marker == packet.header.marker
                && previous.header.payload_type == packet.header.payload_type
                && previous.header.csrc == packet.header.csrc;
            if !identical { return Err(rejected()); }
            self.bytes += fragments.bytes;
            self.pending.insert(key, fragments);
            return Ok(None);
        }
        if fragments.packets.values().next().is_some_and(|previous|
            previous.header.payload_type != packet.header.payload_type
                || previous.header.csrc != packet.header.csrc)
        { return Err(rejected()); }
        if descriptor & 0x80 != 0 {
            if fragments.first.is_some() { return Err(rejected()); }
            fragments.first = Some(sequence);
        }
        if descriptor & 0x40 != 0 {
            if fragments.last.is_some() { return Err(rejected()); }
            fragments.last = Some(sequence);
        }
        fragments.bytes += packet.marshal_size();
        fragments.content_bytes += content.len();
        if fragments.content_bytes > MAX_FRAME_BYTES + SFRAME_OVERHEAD
            || fragments.packets.len() >= MAX_FRAGMENTS
            || self.bytes + fragments.bytes > MAX_BUFFERED_BYTES
        { return Err(rejected()); }
        fragments.packets.insert(sequence, packet);
        if let (Some(first), Some(last)) = (fragments.first, fragments.last) {
            let count = usize::from(last.wrapping_sub(first)) + 1;
            if count > MAX_FRAGMENTS || fragments.packets.keys().any(|sequence|
                usize::from(sequence.wrapping_sub(first)) >= count)
            { return Err(rejected()); }
            if fragments.packets.len() == count {
                let mut ciphertext = BytesMut::with_capacity(fragments.content_bytes);
                let header = fragments.packets.get(&last).ok_or_else(rejected)?.header.clone();
                for offset in 0..count {
                    let fragment = fragments.packets.get(&first.wrapping_add(offset as u16))
                        .ok_or_else(rejected)?;
                    let flags = fragment.payload[0] & 0xe0;
                    let expected = (u8::from(offset == 0) << 7)
                        | (u8::from(offset + 1 == count) << 6);
                    if flags != expected { return Err(rejected()); }
                    ciphertext.extend_from_slice(&fragment.payload[1..]);
                }
                return Ok(Some((header, ciphertext.freeze())));
            }
        }
        self.bytes += fragments.bytes;
        self.pending.insert(key, fragments);
        Ok(None)
    }
}
