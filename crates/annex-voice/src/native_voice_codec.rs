use crate::error::VoiceError;
use audio_codec::{
    pcmu::{PcmuDecoder, PcmuEncoder},
    resampler::BoxedResampler,
    Decoder as PcmDecoder, Encoder as PcmEncoder,
};
use opusic_c::{
    Application, Bitrate, Channels, Decoder as OpusDecoder, Encoder as OpusEncoder, SampleRate,
};
use zeroize::{Zeroize, Zeroizing};

const CAPTURE_SAMPLES: usize = 960;
const PCMU_CAPTURE_SAMPLES: usize = 160;
const MAX_DECODED_SAMPLES: usize = 5760;
const MAX_PCMU_BYTES: usize = MAX_DECODED_SAMPLES / 6;
const MAX_OPUS_BYTES: usize = 16 * 1024;
const MAX_OPUS_ENCODED_BYTES: usize = 1275;
const DEFAULT_BITRATE: u32 = 64_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Codec {
    Opus,
    Pcmu,
}

fn refused() -> VoiceError {
    VoiceError::WebRtc("native audio codec refused".into())
}

fn codec(mime: &str) -> Result<Codec, VoiceError> {
    match mime {
        "audio/opus" => Ok(Codec::Opus),
        "audio/pcmu" => Ok(Codec::Pcmu),
        _ => Err(refused()),
    }
}

/// Stateful native codecs for one authorized audio peer. RTP, jitter ordering,
/// authenticated media-plan selection and current authority remain with the
/// owning peer; this component never chooses a different codec on failure.
pub(super) struct VoiceCodecs {
    encoder: OpusEncoder,
    decoder: OpusDecoder,
    pcmu_encoder: PcmuEncoder,
    pcmu_decoder: PcmuDecoder,
    downsample: BoxedResampler,
    upsample: BoxedResampler,
    bitrate: u32,
    encoding: Option<Codec>,
    decoding: Option<Codec>,
    usable: bool,
}

impl VoiceCodecs {
    pub(super) fn new() -> Result<Self, VoiceError> {
        let mut encoder = OpusEncoder::new(
            Channels::Mono,
            SampleRate::Hz48000,
            Application::Voip,
        )
        .map_err(|_| refused())?;
        encoder
            .set_bitrate(Bitrate::Value(DEFAULT_BITRATE))
            .map_err(|_| refused())?;
        let decoder = OpusDecoder::new(Channels::Mono, SampleRate::Hz48000)
            .map_err(|_| refused())?;
        let downsample = BoxedResampler::new(48_000, 8_000).map_err(|_| refused())?;
        let upsample = BoxedResampler::new(8_000, 48_000).map_err(|_| refused())?;
        Ok(Self {
            encoder,
            decoder,
            pcmu_encoder: PcmuEncoder::new(),
            pcmu_decoder: PcmuDecoder::new(),
            downsample,
            upsample,
            bitrate: DEFAULT_BITRATE,
            encoding: None,
            decoding: None,
            usable: true,
        })
    }

    pub(super) fn encode(&mut self, mime: &str, pcm: &[f32]) -> Result<Vec<u8>, VoiceError> {
        let selected = codec(mime)?;
        if !self.usable
            || pcm.len() != CAPTURE_SAMPLES
            || pcm.iter().any(|sample| !sample.is_finite() || !(-1.0..=1.0).contains(sample))
        {
            return Err(refused());
        }
        if self.encoding != Some(selected) {
            self.encoder.reset().map_err(|_| refused())?;
            self.encoder
                .set_bitrate(Bitrate::Value(self.bitrate))
                .map_err(|_| refused())?;
            self.downsample.reset();
            self.encoding = Some(selected);
        }
        match selected {
            Codec::Opus => {
                // A single 20 ms mono Opus frame has at most 1275 coded bytes.
                let mut encoded = Zeroizing::new([0u8; MAX_OPUS_ENCODED_BYTES]);
                let written = self
                    .encoder
                    .encode_float_to_slice(pcm, &mut encoded[..])
                    .map_err(|_| refused())?;
                if written == 0 || written > MAX_OPUS_ENCODED_BYTES {
                    return Err(refused());
                }
                Ok(encoded[..written].to_vec())
            }
            Codec::Pcmu => {
                // The maintained resampler retains anti-alias filter history
                // across packets and uses exact integer timing: 960 -> 160.
                let mut linear = Zeroizing::new([0i16; CAPTURE_SAMPLES]);
                for (target, sample) in linear.iter_mut().zip(pcm) {
                    *target = (sample * 32768.0).round().clamp(-32768.0, 32767.0) as i16;
                }
                let mut narrowband = Zeroizing::new([0i16; PCMU_CAPTURE_SAMPLES]);
                let samples = self
                    .downsample
                    .resample_into(&linear[..], &mut narrowband[..])
                    .map_err(|_| refused())?;
                if samples != PCMU_CAPTURE_SAMPLES {
                    return Err(refused());
                }
                let mut encoded = Zeroizing::new([0u8; PCMU_CAPTURE_SAMPLES]);
                let written = self
                    .pcmu_encoder
                    .encode_into(&narrowband[..samples], &mut encoded[..])
                    .map_err(|_| refused())?;
                if written != PCMU_CAPTURE_SAMPLES {
                    return Err(refused());
                }
                Ok(encoded[..written].to_vec())
            }
        }
    }

    pub(super) fn decode(&mut self, mime: &str, encoded: &[u8]) -> Result<Vec<f32>, VoiceError> {
        let selected = codec(mime)?;
        if !self.usable || encoded.is_empty() {
            return Err(refused());
        }
        match selected {
            Codec::Opus if encoded.len() > MAX_OPUS_BYTES => return Err(refused()),
            Codec::Pcmu if encoded.len() > MAX_PCMU_BYTES => return Err(refused()),
            _ => {}
        }
        if self.decoding != Some(selected) {
            self.decoder.reset().map_err(|_| refused())?;
            self.upsample.reset();
            self.decoding = Some(selected);
        }
        match selected {
            Codec::Opus => {
                let expected = self.decoder.get_nb_samples(encoded).map_err(|_| refused())?;
                if expected == 0 || expected > MAX_DECODED_SAMPLES {
                    return Err(refused());
                }
                let mut decoded = Zeroizing::new([0.0f32; MAX_DECODED_SAMPLES]);
                let written = self
                    .decoder
                    .decode_float_to_slice(encoded, &mut decoded[..expected], false)
                    .map_err(|_| refused())?;
                if written != expected || decoded[..written].iter().any(|sample| !sample.is_finite()) {
                    return Err(refused());
                }
                // Opus float output can overshoot full scale. Apply the same
                // saturating output boundary as PCM playback, after decoding.
                Ok(decoded[..written].iter().map(|sample| sample.clamp(-1.0, 1.0)).collect())
            }
            Codec::Pcmu => {
                let mut narrowband = Zeroizing::new([0i16; MAX_PCMU_BYTES]);
                let decoded = self
                    .pcmu_decoder
                    .decode_into(encoded, &mut narrowband[..encoded.len()])
                    .map_err(|_| refused())?;
                if decoded != encoded.len() {
                    return Err(refused());
                }
                let expected = decoded.checked_mul(6).ok_or_else(refused)?;
                if expected == 0 || expected > MAX_DECODED_SAMPLES {
                    return Err(refused());
                }
                let mut wideband = Zeroizing::new([0i16; MAX_DECODED_SAMPLES]);
                let written = self
                    .upsample
                    .resample_into(&narrowband[..decoded], &mut wideband[..expected])
                    .map_err(|_| refused())?;
                if written != expected {
                    return Err(refused());
                }
                Ok(wideband[..written].iter().map(|sample| *sample as f32 / 32768.0).collect())
            }
        }
    }

    /// PCMU remains its fixed 64 kbit/s wire codec. This setting changes only
    /// the native Opus encoder's admitted rate.
    pub(super) fn set_bitrate(&mut self, bps: u32) -> Result<(), VoiceError> {
        if !self.usable || !(6_000..=128_000).contains(&bps) {
            return Err(refused());
        }
        self.encoder.set_bitrate(Bitrate::Value(bps)).map_err(|_| refused())?;
        self.bitrate = bps;
        Ok(())
    }

    /// Called at the owning peer's discontinuity/retirement boundary. A
    /// native reset failure prevents further encode/decode use.
    pub(super) fn reset(&mut self) {
        let encoder_reset = self.encoder.reset().is_ok();
        let decoder_reset = self.decoder.reset().is_ok();
        let rate_reset = self.encoder.set_bitrate(Bitrate::Value(self.bitrate)).is_ok();
        self.downsample.reset();
        self.upsample.reset();
        self.encoding = None;
        self.decoding = None;
        self.usable = encoder_reset && decoder_reset && rate_reset;
    }
}

impl Drop for VoiceCodecs {
    fn drop(&mut self) {
        self.reset();
        self.bitrate.zeroize();
        self.usable = false;
    }
}
