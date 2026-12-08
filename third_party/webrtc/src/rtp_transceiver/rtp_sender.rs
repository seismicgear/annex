use crate::error::{Error, Result};
use crate::media_stream::track_local::{TrackLocal, TrackLocalContext};
use crate::media_stream::Track;
use crate::runtime::Mutex;
use crate::peer_connection::{Interceptor, NoopInterceptor, PeerConnectionRef};
use crate::rtp_transceiver::RtpSender;
use rtc::media_stream::{MediaStreamId, MediaStreamTrack, MediaStreamTrackId,
    MediaStreamTrackState, MediaTrackCapabilities, MediaTrackConstraints, MediaTrackSettings};
use rtc::rtp_transceiver::{RTCRtpSenderId, RtpStreamId, SSRC};
use rtc::rtp_transceiver::rtp_sender::{
    RTCRtpCapabilities, RTCRtpCodec, RTCRtpEncodingParameters, RTCRtpSendParameters, RTCSetParameterOptions, RtpCodecKind,
};
use rtc::{rtcp, rtp};
use rtc::statistics::StatsSelector;
use rtc::statistics::report::RTCStatsReport;
use std::sync::Arc;
use std::time::Instant;

/// Concrete async rtp sender implementation (generic over interceptor type).
///
/// This wraps a rtp sender and provides async send/receive APIs.
pub(crate) struct RtpSenderImpl<I = NoopInterceptor>
where
    I: Interceptor,
{
    /// Unique identifier for this rtp sender
    id: RTCRtpSenderId,

    /// Inner PeerConnection Reference
    inner: Arc<PeerConnectionRef<I>>,

    track: Arc<dyn TrackLocal>,
    active_track: Arc<SwitchableTrack>,
    replace_guard: Mutex<()>,
}

impl<I> RtpSenderImpl<I>
where
    I: Interceptor,
{
    /// Create a new rtp sender wrapper
    pub(crate) fn new(
        id: RTCRtpSenderId,
        inner: Arc<PeerConnectionRef<I>>,
        track: Arc<dyn TrackLocal>,
    ) -> Self {
        let active_track = Arc::new(SwitchableTrack { current: Mutex::new(track) });
        Self { id, inner, track: active_track.clone(), active_track, replace_guard: Mutex::new(()) }
    }
}

#[async_trait::async_trait]
impl<I> RtpSender for RtpSenderImpl<I>
where
    I: Interceptor + 'static,
{
    fn id(&self) -> RTCRtpSenderId {
        self.id
    }

    fn track(&self) -> &Arc<dyn TrackLocal> {
        &self.track
    }

    async fn get_capabilities(&self, kind: RtpCodecKind) -> Result<Option<RTCRtpCapabilities>> {
        let mut peer_connection = self.inner.core.lock().await;

        Ok(peer_connection
            .rtp_sender(self.id)
            .ok_or(Error::ErrRTPSenderNotExisted)?
            .get_capabilities(kind))
    }

    async fn set_parameters(
        &self,
        parameters: RTCRtpSendParameters,
        set_parameter_options: Option<RTCSetParameterOptions>,
    ) -> Result<()> {
        let mut peer_connection = self.inner.core.lock().await;

        peer_connection
            .rtp_sender(self.id)
            .ok_or(Error::ErrRTPSenderNotExisted)?
            .set_parameters(parameters, set_parameter_options)
    }

    async fn get_parameters(&self) -> Result<RTCRtpSendParameters> {
        let mut peer_connection = self.inner.core.lock().await;

        Ok(peer_connection
            .rtp_sender(self.id)
            .ok_or(Error::ErrRTPSenderNotExisted)?
            .get_parameters()
            .to_owned())
    }

    async fn replace_track(&self, track: Arc<dyn TrackLocal>) -> Result<()> {
        let _replacement = self.replace_guard.lock().await;
        if Arc::ptr_eq(&track, &self.track) {
            return Ok(());
        }
        let metadata = track.track().await;
        self.inner.security.validate_local_track(&metadata)?;
        let parameters = {
            let mut peer_connection = self.inner.core.lock().await;
            let mut sender = peer_connection.rtp_sender(self.id).ok_or(Error::ErrRTPSenderNotExisted)?;
            sender.replace_track(metadata)?;
            sender.get_parameters().rtp_parameters.clone()
        };
        let old_track = self.active_track.current().await;
        old_track.unbind().await;
        track.bind(TrackLocalContext {
            rtp_sender_id: self.id,
            rtp_parameters: parameters,
            driver_event_tx: self.inner.driver_event_tx.clone(),
            security: self.inner.security.clone(),
        }).await;
        *self.active_track.current.lock().await = track;
        Ok(())
    }

    async fn set_streams(&self, streams: Vec<MediaStreamId>) -> Result<()> {
        let mut peer_connection = self.inner.core.lock().await;

        peer_connection
            .rtp_sender(self.id)
            .ok_or(Error::ErrRTPSenderNotExisted)?
            .set_streams(streams);
        Ok(())
    }

    async fn get_stats(&self, now: Instant) -> Result<RTCStatsReport> {
        let mut peer_connection = self.inner.core.lock().await;
        peer_connection
            .rtp_sender(self.id)
            .ok_or(Error::ErrRTPSenderNotExisted)?;
        Ok(peer_connection.get_stats(now, StatsSelector::Sender(self.id)))
    }
}

/// Keep the public sender track handle stable while replacement updates the
/// actual source, its metadata, and its authenticated payload context together.
struct SwitchableTrack {
    current: Mutex<Arc<dyn TrackLocal>>,
}

impl SwitchableTrack {
    async fn current(&self) -> Arc<dyn TrackLocal> {
        self.current.lock().await.clone()
    }
}

#[async_trait::async_trait]
impl Track for SwitchableTrack {
    async fn stream_id(&self) -> MediaStreamId { self.current().await.stream_id().await }
    async fn track_id(&self) -> MediaStreamTrackId { self.current().await.track_id().await }
    async fn label(&self) -> String { self.current().await.label().await }
    async fn kind(&self) -> RtpCodecKind { self.current().await.kind().await }
    async fn rid(&self, ssrc: SSRC) -> Option<RtpStreamId> { self.current().await.rid(ssrc).await }
    async fn codec(&self, ssrc: SSRC) -> Option<RTCRtpCodec> { self.current().await.codec(ssrc).await }
    async fn ssrcs(&self) -> Vec<SSRC> { self.current().await.ssrcs().await }
    async fn enabled(&self) -> bool { self.current().await.enabled().await }
    async fn set_enabled(&self, enabled: bool) { self.current().await.set_enabled(enabled).await; }
    async fn muted(&self) -> bool { self.current().await.muted().await }
    async fn set_muted(&self, muted: bool) { self.current().await.set_muted(muted).await; }
    async fn ready_state(&self) -> MediaStreamTrackState { self.current().await.ready_state().await }
    async fn stop(&self) { self.current().await.stop().await; }
    async fn get_capabilities(&self) -> MediaTrackCapabilities { self.current().await.get_capabilities().await }
    async fn get_constraints(&self) -> MediaTrackConstraints { self.current().await.get_constraints().await }
    async fn get_settings(&self) -> MediaTrackSettings { self.current().await.get_settings().await }
    async fn apply_constraints(&self, constraints: Option<MediaTrackConstraints>) {
        self.current().await.apply_constraints(constraints).await;
    }
    async fn codings(&self) -> Vec<RTCRtpEncodingParameters> { self.current().await.codings().await }
    async fn add_coding(&self, coding: RTCRtpEncodingParameters) { self.current().await.add_coding(coding).await; }
}

#[async_trait::async_trait]
impl TrackLocal for SwitchableTrack {
    async fn track(&self) -> MediaStreamTrack { self.current().await.track().await }
    async fn bind(&self, context: TrackLocalContext) { self.current().await.bind(context).await; }
    async fn unbind(&self) { self.current().await.unbind().await; }
    async fn write_rtp(&self, packet: rtp::Packet) -> Result<()> { self.current().await.write_rtp(packet).await }
    async fn write_rtcp(&self, packets: Vec<Box<dyn rtcp::Packet>>) -> Result<()> {
        self.current().await.write_rtcp(packets).await
    }
}

