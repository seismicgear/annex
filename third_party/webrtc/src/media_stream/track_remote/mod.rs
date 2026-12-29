pub(crate) mod static_rtp;

use crate::error::Result;
use crate::media_stream::Track;
use rtc::peer_connection::event::RTCTrackEventInit;
use rtc::{rtcp, rtp};

/// Hop-authenticated RTP metadata that an intervening relay can rewrite.
/// Applications must treat these fields as untrusted end-to-end assertions.
#[derive(Debug, Clone)]
pub struct UntrustedRtpMetadata {
    pub header: rtp::header::Header,
}

/// Complete SFrame-authenticated bytes in their authorized original codec.
/// End-to-end context is fixed by the peer's signed media plan. RTP timing,
/// marker and extensions remain separately typed untrusted transport metadata.
#[derive(Debug, Clone)]
pub struct DecodedMediaFrame {
    pub data: bytes::Bytes,
    pub transport: UntrustedRtpMetadata,
}

#[derive(Debug, Clone)]
pub enum TrackRemoteEvent {
    OnOpen(RTCTrackEventInit),
    OnError,
    OnEnding, // RTCTrackEvent::OnClosing
    OnEnded,  // RTCTrackEvent::OnClose

    OnMute,
    OnUnmute,

    OnRtpPacket(rtp::Packet),
    OnRtcpPacket(Vec<Box<dyn rtcp::Packet>>),
}

/// Internal delivery generation; the public media event stays wire-independent.
#[derive(Debug)]
pub(crate) struct QueuedTrackRemoteEvent {
    pub(crate) generation: u64,
    pub(crate) event: TrackRemoteEvent,
}

#[async_trait::async_trait]
pub trait TrackRemote: Track {
    async fn write_rtcp(&self, packets: Vec<Box<dyn rtcp::Packet>>) -> Result<()>;

    async fn poll(&self) -> Option<TrackRemoteEvent>;

    /// Reassemble the negotiated RTP SFrame raw-frame profile and authenticate
    /// it before returning any encoded bytes. This consumes the same event
    /// stream as `poll`; use one receiving method per track.
    async fn poll_frame(&self) -> Option<Result<DecodedMediaFrame>>;

    /// Authenticate a complete SFrame ciphertext reassembled by the caller.
    /// Only streams declared as EncodedFrame in the signed plan are accepted.
    async fn decrypt_frame(&self, ssrc: u32, frame: &[u8]) -> Result<bytes::Bytes>;
}

