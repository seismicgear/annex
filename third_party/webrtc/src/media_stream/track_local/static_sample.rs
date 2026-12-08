use crate::error::{Error, Result};
use crate::media_stream::track_local::static_rtp::TrackLocalStaticRTP;
use crate::media_stream::track_local::{TrackLocal, TrackLocalContext};
use crate::security::payload::{MediaProtection, MAX_FRAME_BYTES, RTP_SFRAME_OVERHEAD};
use bytes::BytesMut;
use rtc::media::Sample;
use rtc::media_stream::{
    MediaStreamId, MediaStreamTrack, MediaStreamTrackId, MediaStreamTrackState,
    MediaTrackCapabilities, MediaTrackConstraints, MediaTrackSettings,
};
use rtc::rtp::packetizer::Packetizer;
use rtc::rtp::sequence::Sequencer;
use rtc::rtp_transceiver::rtp_sender::{RTCRtpCodec, RTCRtpEncodingParameters, RtpCodecKind};
use rtc::rtp_transceiver::{RtpStreamId, SSRC};
use rtc::shared::error::flatten_errs;
use rtc::shared::marshal::MarshalSize;
use rtc::{rtcp, rtp};
use std::collections::HashMap;

const RTP_OUTBOUND_MTU: usize = 1200;

/// TrackLocalStaticRTP  is a TrackLocal that has a pre-set codec and accepts RTP Packets.
/// If you wish to send a media.Sample use TrackLocalStaticSample
#[derive(Clone)]
pub struct TrackLocalStaticSample {
    rtp_track: TrackLocalStaticRTP,
    packetizers: HashMap<SSRC, Mutex<Box<dyn Packetizer>>>,
    sequencers: HashMap<SSRC, Box<dyn Sequencer>>,
    frame_sequencers: HashMap<SSRC, Box<dyn Sequencer>>,
    send_locks: HashMap<SSRC, Mutex<()>>,
}

impl TrackLocalStaticSample {
    pub fn new(track: MediaStreamTrack) -> Result<Self> {
        let (mut packetizers, mut sequencers) = (HashMap::new(), HashMap::new());
        let (mut frame_sequencers, mut send_locks) = (HashMap::new(), HashMap::new());
        for ssrc in track.ssrcs() {
            if let Some(codec) = track.codec(ssrc) {
                let payloader = codec.payloader()?;
                let sequencer: Box<dyn Sequencer> = Box::new(rtp::sequence::new_random_sequencer());
                let packetizer: Mutex<Box<dyn Packetizer>> =
                    Mutex::new(Box::new(rtp::packetizer::new_packetizer(
                        RTP_OUTBOUND_MTU - RTP_SFRAME_OVERHEAD - 128,
                        0, // Value is handled when writing
                        ssrc,
                        payloader,
                        sequencer.clone(),
                        codec.clock_rate,
                    )));
                packetizers.insert(ssrc, packetizer);
                sequencers.insert(ssrc, sequencer);
                frame_sequencers.insert(ssrc, Box::new(rtp::sequence::new_random_sequencer())
                    as Box<dyn Sequencer>);
                send_locks.insert(ssrc, Mutex::new(()));
            }
        }

        Ok(Self {
            rtp_track: TrackLocalStaticRTP::new(track),
            packetizers,
            sequencers,
            frame_sequencers,
            send_locks,
        })
    }

    pub fn sample_writer(&self, ssrc: SSRC) -> SampleWriter<'_> {
        SampleWriter::new(self, ssrc)
    }

    pub async fn write_sample(
        &self,
        ssrc: SSRC,
        sample: &Sample,
        extensions: &[rtp::extension::HeaderExtension],
    ) -> Result<()> {
        let send_lock = self.send_locks.get(&ssrc).ok_or(Error::CodecNotFound)?;
        let _sending = send_lock.lock().await;
        if sample.data.len() > MAX_FRAME_BYTES || sample.prev_dropped_packets > 65_535 {
            return Err(Error::Other("encoded sample exceeds its bound".into()));
        }
        let security = self.rtp_track.payload_session().await?;
        let generation = security.generation()?;
        let stream = self.stream_id().await;
        let track = self.track_id().await;
        let codec = self.codec(ssrc).await.ok_or(Error::CodecNotFound)?;
        let mode = security.local_media_mode(&stream, &track, ssrc, &codec.mime_type)?;
        // skip packets by the number of previously dropped packets
        if let Some(sequencer) = self.sequencers.get(&ssrc) {
            for _ in 0..sample.prev_dropped_packets {
                sequencer.next_sequence_number();
            }
        }

        let clock_rate = codec.clock_rate as f64;

        let mut packets = if let Some(packetizer) = self.packetizers.get(&ssrc) {
            let mut packetizer = packetizer.lock().await;
            let samples = (sample.duration.as_secs_f64() * clock_rate) as u32;
            if sample.prev_dropped_packets > 0 {
                let skipped = samples.checked_mul(sample.prev_dropped_packets as u32)
                    .ok_or_else(|| Error::Other("sample timestamp advance exceeds its bound".into()))?;
                packetizer.skip_samples(skipped);
            }
            packetizer.packetize(&sample.data, samples)?
        } else {
            return Err(Error::CodecNotFound);
        };

        if mode == MediaProtection::EncodedFrame {
            // RTP SFrame draft -03 section 5.1.1: obtain RTP metadata from the
            // last codec packet, encrypt the original raw frame once, and only
            // then fragment ciphertext. Ciphertext never enters a codec parser.
            let Some(template) = packets.pop() else { return Ok(()); };
            let template = self.rtp_track.apply_extensions(template, extensions).await?;
            let available = RTP_OUTBOUND_MTU.checked_sub(template.header.marshal_size() + 1)
                .filter(|available| *available >= 64)
                .ok_or_else(|| Error::Other("RTP extensions exceed the frame packet budget".into()))?;
            let ciphertext = security.seal_frame(&stream, &track, ssrc, &codec.mime_type, &sample.data)?;
            let sequencer = self.frame_sequencers.get(&ssrc).ok_or(Error::CodecNotFound)?;
            let count = ciphertext.len().div_ceil(available);
            for (index, fragment) in ciphertext.chunks(available).enumerate() {
                let first = index == 0;
                let last = index + 1 == count;
                let mut packet = template.clone();
                packet.header.sequence_number = sequencer.next_sequence_number();
                packet.header.marker = template.header.marker && last;
                let mut payload = BytesMut::with_capacity(fragment.len() + 1);
                payload.extend_from_slice(&[(u8::from(first) << 7) | (u8::from(last) << 6)]);
                payload.extend_from_slice(fragment);
                packet.payload = payload.freeze();
                self.rtp_track.write_sframe_fragment(packet, &[], generation).await?;
            }
            return Ok(());
        }

        let mut write_errs = vec![];
        for pkt in packets {
            if let Err(err) = self
                .rtp_track
                .write_sample_packet(pkt, extensions, generation)
                .await
            {
                write_errs.push(err);
            }
        }

        flatten_errs(write_errs)
    }
}

#[async_trait::async_trait]
impl Track for TrackLocalStaticSample {
    async fn stream_id(&self) -> MediaStreamId {
        self.rtp_track.stream_id().await
    }

    async fn track_id(&self) -> MediaStreamTrackId {
        self.rtp_track.track_id().await
    }

    async fn label(&self) -> String {
        self.rtp_track.label().await
    }

    async fn kind(&self) -> RtpCodecKind {
        self.rtp_track.kind().await
    }

    async fn rid(&self, ssrc: SSRC) -> Option<RtpStreamId> {
        self.rtp_track.rid(ssrc).await
    }

    async fn codec(&self, ssrc: SSRC) -> Option<RTCRtpCodec> {
        self.rtp_track.codec(ssrc).await
    }

    async fn ssrcs(&self) -> Vec<SSRC> {
        self.rtp_track.ssrcs().await
    }

    async fn enabled(&self) -> bool {
        self.rtp_track.enabled().await
    }

    async fn set_enabled(&self, enabled: bool) {
        self.rtp_track.set_enabled(enabled).await;
    }

    async fn muted(&self) -> bool {
        self.rtp_track.muted().await
    }

    async fn set_muted(&self, muted: bool) {
        self.rtp_track.set_muted(muted).await;
    }

    async fn ready_state(&self) -> MediaStreamTrackState {
        self.rtp_track.ready_state().await
    }

    async fn stop(&self) {
        self.rtp_track.stop().await;
    }

    async fn get_capabilities(&self) -> MediaTrackCapabilities {
        self.rtp_track.get_capabilities().await
    }

    async fn get_constraints(&self) -> MediaTrackConstraints {
        self.rtp_track.get_constraints().await
    }

    async fn get_settings(&self) -> MediaTrackSettings {
        self.rtp_track.get_settings().await
    }

    async fn apply_constraints(&self, constraints: Option<MediaTrackConstraints>) {
        self.rtp_track.apply_constraints(constraints).await;
    }

    async fn codings(&self) -> Vec<RTCRtpEncodingParameters> {
        self.rtp_track.codings().await
    }

    async fn add_coding(&self, coding: RTCRtpEncodingParameters) {
        self.rtp_track.add_coding(coding).await;
    }
}

#[async_trait::async_trait]
impl TrackLocal for TrackLocalStaticSample {
    async fn track(&self) -> MediaStreamTrack {
        self.rtp_track.track().await
    }

    async fn bind(&self, ctx: TrackLocalContext) {
        self.rtp_track.bind(ctx).await;
    }

    async fn unbind(&self) {
        self.rtp_track.unbind().await;
    }

    async fn write_rtp(&self, packet: rtp::Packet) -> Result<()> {
        self.rtp_track.write_rtp(packet).await
    }

    async fn write_rtcp(&self, packets: Vec<Box<dyn rtcp::Packet>>) -> Result<()> {
        self.rtp_track.write_rtcp(packets).await
    }
}

mod sample_writer {
    use super::TrackLocalStaticSample;
    use crate::error::Result;
    use rtc::media::Sample;
    use rtc::rtp::extension::HeaderExtension;
    use rtc::rtp::extension::audio_level_extension::AudioLevelExtension;
    use rtc::rtp::extension::video_orientation_extension::VideoOrientationExtension;
    use rtc::rtp_transceiver::SSRC;

    /// Helper for writing Samples via [`TrackLocalStaticSample`] that carry extra RTP data.
    ///
    /// Created via [`TrackLocalStaticSample::sample_writer`].
    pub struct SampleWriter<'track> {
        ssrc: SSRC,
        track: &'track TrackLocalStaticSample,
        extensions: Vec<HeaderExtension>,
    }

    impl<'track> SampleWriter<'track> {
        pub(super) fn new(track: &'track TrackLocalStaticSample, ssrc: SSRC) -> Self {
            Self {
                ssrc,
                track,
                extensions: vec![],
            }
        }

        /// Add a RTP audio level extension to all packets written for the sample.
        ///
        /// This overwrites any previously configured audio level extension.
        pub fn with_audio_level(self, ext: AudioLevelExtension) -> Self {
            self.with_extension(HeaderExtension::AudioLevel(ext))
        }

        /// Add a RTP video orientation extension to all packets written for the sample.
        ///
        /// This overwrites any previously configured video orientation extension.
        pub fn with_video_orientation(self, ext: VideoOrientationExtension) -> Self {
            self.with_extension(HeaderExtension::VideoOrientation(ext))
        }

        /// Add any RTP extension to all packets written for the sample.
        pub fn with_extension(mut self, ext: HeaderExtension) -> Self {
            self.extensions.retain(|e| !e.is_same(&ext));

            self.extensions.push(ext);

            self
        }

        /// Write the sample to the track.
        ///
        /// Creates one or more RTP packets with any extensions specified for each packet and sends
        /// them.
        pub async fn write_sample(self, sample: &Sample) -> Result<()> {
            self.track
                .write_sample(self.ssrc, sample, &self.extensions)
                .await
        }
    }
}

use crate::media_stream::Track;
use crate::runtime::Mutex;
pub use sample_writer::SampleWriter;
