use anyhow::Result;
use clap::Parser;
use env_logger::Target;
use futures::FutureExt;
use rtc::interceptor::Registry;
use rtc::media::Sample;
use rtc::media::io::ivf_reader::IVFReader;
use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::configuration::RTCConfigurationBuilder;
use rtc::peer_connection::configuration::interceptor_registry::register_default_interceptors;
use rtc::peer_connection::configuration::media_engine::{MIME_TYPE_VP8, MediaEngine};
use rtc::peer_connection::sdp::RTCSessionDescription;
use rtc::peer_connection::transport::RTCIceServer;
use rtc::rtp_transceiver::rtp_sender::{RTCRtpCodec, RtpCodecKind};
use rtc::rtp_transceiver::rtp_sender::{
    RTCRtpCodecParameters, RTCRtpCodingParameters, RTCRtpEncodingParameters,
};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use std::{
    fs,
    fs::{File, OpenOptions},
    io::{BufReader, Write},
    str::FromStr,
};
use webrtc::media_stream::track_local::TrackLocal;
use webrtc::media_stream::track_local::static_sample::TrackLocalStaticSample;
use webrtc::peer_connection::{
    PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler, RTCIceGatheringState,
    RTCPeerConnectionState,
};
use webrtc::runtime::{Sender, block_on, channel, default_runtime, interval};
use webrtc::security::payload::{MediaProtection, MediaSender};

// ── CLI ───────────────────────────────────────────────────────────────────────

#[derive(Parser)]
#[command(name = "insertable-streams")]
#[command(author = "Rain Liu <yliu@webrtc.rs>")]
#[command(version = "0.1.0")]
#[command(about = "Stream authenticated AES-256 SFrame media over hybrid native DTLS.")]
struct Cli {
    #[arg(short, long)]
    debug: bool,
    #[arg(short, long, default_value_t = format!("INFO"))]
    log_level: String,
    #[arg(short, long, default_value_t = format!(""))]
    input_sdp_file: String,
    #[arg(short, long, default_value_t = format!(""))]
    output_log_file: String,
    /// VP8 IVF video file to stream
    #[arg(short, long)]
    video: String,
    /// Independently provisioned session, peer identities, media map and trust floor.
    #[arg(long)]
    provisioning_file: std::path::PathBuf,
    /// Owner-provided SHA-512 of the exact provisioning file.
    #[arg(long)]
    provisioning_sha512: String,
    #[arg(long)]
    authority_roots: std::path::PathBuf,
    #[arg(long)]
    authority_anchor: std::path::PathBuf,
    #[arg(long)]
    authority_journal: std::path::PathBuf,
    #[arg(long)]
    signer_capsule: std::path::PathBuf,
    #[arg(long)]
    signer_unlock_file: std::path::PathBuf,
}

// ── Event handler ─────────────────────────────────────────────────────────────

#[derive(Clone)]
struct Handler {
    gather_complete_tx: Sender<()>,
    done_tx: Sender<()>,
    connected_tx: Sender<()>,
}

#[async_trait::async_trait]
impl PeerConnectionEventHandler for Handler {
    async fn on_ice_gathering_state_change(&self, state: RTCIceGatheringState) {
        if state == RTCIceGatheringState::Complete {
            let _ = self.gather_complete_tx.try_send(());
        }
    }

    async fn on_connection_state_change(&self, state: RTCPeerConnectionState) {
        println!("Peer Connection State has changed: {state}");
        match state {
            RTCPeerConnectionState::Connected => {
                let _ = self.connected_tx.try_send(());
            }
            RTCPeerConnectionState::Failed => {
                let _ = self.done_tx.try_send(());
            }
            _ => {}
        }
    }
}

// ── Entry point ───────────────────────────────────────────────────────────────

fn main() -> Result<()> {
    block_on(async_main())
}

async fn async_main() -> Result<()> {
    let cli = Cli::parse();
    let log_level = log::LevelFilter::from_str(&cli.log_level)?;

    if cli.debug {
        env_logger::Builder::new()
            .target(if !cli.output_log_file.is_empty() {
                Target::Pipe(Box::new(
                    OpenOptions::new()
                        .create(true)
                        .write(true)
                        .truncate(true)
                        .open(&cli.output_log_file)?,
                ))
            } else {
                Target::Stdout
            })
            .format(|buf, record| {
                writeln!(
                    buf,
                    "{}:{} [{}] {} - {}",
                    record.file().unwrap_or("unknown"),
                    record.line().unwrap_or(0),
                    record.level(),
                    chrono::Local::now().format("%H:%M:%S.%6f"),
                    record.args()
                )
            })
            .filter(None, log_level)
            .init();
    }

    if !Path::new(&cli.video).exists() {
        return Err(anyhow::anyhow!("video file: '{}' not exist", cli.video));
    }

    let provisioned = provisioning::load(&cli)?;
    let sender = if provisioned.local_is_client { MediaSender::Client } else { MediaSender::Server };
    let local_media: Vec<_> = provisioned.plan.entries().iter()
        .filter(|entry| entry.sender == sender).cloned().collect();
    if local_media.len() != 1 || local_media[0].mode != MediaProtection::EncodedFrame
        || !local_media[0].codec.eq_ignore_ascii_case(MIME_TYPE_VP8)
    {
        anyhow::bail!("the pinned plan must declare one local VP8 encoded-frame stream");
    }
    let media = &local_media[0];
    let ssrc = media.ssrc;

    // Everything below is the WebRTC-rs API! Thanks for using it ❤️.

    let mut media_engine = MediaEngine::default();

    let video_codec = RTCRtpCodecParameters {
        rtp_codec: RTCRtpCodec {
            mime_type: MIME_TYPE_VP8.to_owned(),
            clock_rate: 90000,
            channels: 0,
            sdp_fmtp_line: "".to_owned(),
            rtcp_feedback: vec![],
        },
        payload_type: 96,
        ..Default::default()
    };
    media_engine.register_codec(video_codec.clone(), RtpCodecKind::Video)?;

    let registry = register_default_interceptors(Registry::new(), &mut media_engine)?;

    let config = RTCConfigurationBuilder::new()
        .with_ice_servers(vec![RTCIceServer {
            urls: vec!["stun:stun.l.google.com:19302".to_string()],
            ..Default::default()
        }])
        .build();

    let (done_tx, mut done_rx) = channel::<()>(1);
    let (gather_complete_tx, mut gather_complete_rx) = channel::<()>(1);
    let (connected_tx, mut connected_rx) = channel::<()>(1);
    let (ctrlc_tx, mut ctrlc_rx) = channel::<()>(1);
    ctrlc::set_handler(move || {
        let _ = ctrlc_tx.try_send(());
    })?;

    let runtime =
        default_runtime().ok_or_else(|| std::io::Error::other("no async runtime found"))?;

    let handler = Arc::new(Handler {
        gather_complete_tx,
        done_tx: done_tx.clone(),
        connected_tx,
    });

    let peer_connection = PeerConnectionBuilder::new()
        .with_peer_authenticator(provisioned.authenticator)
        .with_media_protection_plan(provisioned.plan)
        .with_configuration(config)
        .with_media_engine(media_engine)
        .with_interceptor_registry(registry)
        .with_handler(handler)
        .with_runtime(runtime.clone())
        .with_udp_addrs(vec![format!("{}:0", signal::get_local_ip())])
        .build()
        .await?;

    let video_track = Arc::new(TrackLocalStaticSample::new(MediaStreamTrack::new(
        media.stream_id.clone(),
        media.track_id.clone(),
        format!("webrtc-rs-track-label-{}", RtpCodecKind::Video),
        RtpCodecKind::Video,
        vec![RTCRtpEncodingParameters {
            rtp_coding_parameters: RTCRtpCodingParameters {
                ssrc: Some(ssrc),
                ..Default::default()
            },
            codec: video_codec.rtp_codec.clone(),
            ..Default::default()
        }],
    ))?);
    peer_connection
        .add_track(Arc::clone(&video_track) as Arc<dyn TrackLocal>)
        .await?;

    // Read the offer from stdin or file
    print!("Paste the enrolled peer's SFrame offer and press Enter: ");
    let line = if cli.input_sdp_file.is_empty() {
        signal::must_read_stdin()?
    } else {
        fs::read_to_string(&cli.input_sdp_file)?
    };
    let desc_data = signal::decode(line.as_str())?;
    let offer = serde_json::from_str::<RTCSessionDescription>(&desc_data)?;

    peer_connection.set_remote_description(offer).await?;
    let answer = peer_connection.create_answer(None).await?;
    peer_connection.set_local_description(answer).await?;

    // Block until ICE Gathering is complete (non-trickle ICE)
    let _ = gather_complete_rx.recv().await;

    if let Some(local_desc) = peer_connection.local_description().await {
        let json_str = serde_json::to_string(&local_desc)?;
        let b64 = signal::encode(&json_str);
        println!("{b64}");
    } else {
        println!("generate local_description failed!");
    }

    // Wait for connection before streaming
    println!("Waiting for peer connection...");
    connected_rx.recv().await;
    println!("Connected! Starting video stream.");

    let video_file_name = cli.video.clone();
    let (video_done_tx, mut video_done_rx) = channel::<()>(1);
    runtime.spawn(Box::pin(async move {
        if let Err(e) = stream_video(video_file_name, video_track, ssrc).await {
            eprintln!("video streaming error: {e}");
        }
        let _ = video_done_tx.try_send(());
    }));

    println!("Press ctrl-c to stop");
    futures::select! {
        _ = done_rx.recv().fuse() => {
            println!("received done signal!");
        }
        _ = ctrlc_rx.recv().fuse() => {
            println!("received ctrl-c signal!");
        }
        _ = video_done_rx.recv().fuse() => {
            println!("video streaming completed.");
        }
    }

    peer_connection.close().await?;
    Ok(())
}

// ── Streaming helper ──────────────────────────────────────────────────────────

async fn stream_video(
    video_file_name: String,
    track: Arc<TrackLocalStaticSample>,
    ssrc: u32,
) -> Result<()> {
    println!("play video from disk file {video_file_name}");

    let file = File::open(&video_file_name)?;
    let (mut ivf, header) = IVFReader::new(BufReader::new(file))?;

    let frame_duration = Duration::from_millis(
        ((1000 * header.timebase_numerator) / header.timebase_denominator) as u64,
    );
    let mut ticker = interval(frame_duration);

    loop {
        let frame = match ivf.parse_next_frame() {
            Ok((frame, _)) => frame,
            Err(err) => {
                println!("All video frames parsed and sent: {err}");
                break;
            }
        };

        // TrackLocalStaticSample encrypts the complete encoded frame with the
        // authenticated session exporter before RTP SFrame fragmentation.
        track
            .sample_writer(ssrc)
            .write_sample(&Sample {
                data: frame.freeze(),
                duration: frame_duration,
                ..Default::default()
            })
            .await?;

        let _ = ticker.tick().await;
    }

    Ok(())
}

mod provisioning {
    use super::Cli;
    use anyhow::{Result, bail, ensure};
    use openssl::sha::sha512;
    use serde_json::{Map, Value};
    use std::fs::File;
    use std::io::Read;
    use std::path::Path;
    use std::sync::Arc;
    use webrtc::security::authority::{
        AuthorityHead, AuthorityProvider, AuthorityStore, ClassicalAlgorithm,
        FileAuthorityCustody, KeyIdentifiers, PeerAuthenticator, PeerIdentity,
        PeerRole, PeerSigner, SessionExpectation, SignerCustodyScope, TrustedRoots,
        open_owner_custody_file,
    };
    use webrtc::security::payload::{
        MediaProtection, MediaProtectionEntry, MediaProtectionPlan, MediaSender,
    };
    use zeroize::Zeroizing;

    pub(super) struct Provisioned {
        pub authenticator: Arc<PeerAuthenticator>,
        pub plan: MediaProtectionPlan,
        pub local_is_client: bool,
    }

    fn object<'a>(value: &'a Value, names: &[&str]) -> Result<&'a Map<String, Value>> {
        let result = value.as_object().ok_or_else(|| anyhow::anyhow!("provisioning object required"))?;
        ensure!(result.len() == names.len() && names.iter().all(|name| result.contains_key(*name)),
            "unexpected provisioning fields");
        Ok(result)
    }

    fn text<'a>(value: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
        let value = value.get(name).and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("provisioning string required"))?;
        ensure!(!value.is_empty() && value.len() <= 1024 && !value.chars().any(char::is_control),
            "invalid provisioning string");
        Ok(value)
    }

    fn integer(value: &Map<String, Value>, name: &str) -> Result<u64> {
        value.get(name).and_then(Value::as_u64)
            .ok_or_else(|| anyhow::anyhow!("provisioning unsigned integer required"))
    }

    fn hex<const N: usize>(value: &str) -> Result<[u8; N]> {
        ensure!(value.len() == N * 2 && value.is_ascii(), "invalid pinned digest length");
        let mut result = [0u8; N];
        for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
            let nibble = |byte: u8| -> Result<u8> {
                match byte {
                    b'0'..=b'9' => Ok(byte - b'0'),
                    b'a'..=b'f' => Ok(byte - b'a' + 10),
                    b'A'..=b'F' => Ok(byte - b'A' + 10),
                    _ => bail!("invalid pinned digest"),
                }
            };
            result[index] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
        }
        Ok(result)
    }

    fn bounded_read(mut file: File, maximum: usize) -> Result<Zeroizing<Vec<u8>>> {
        ensure!(file.metadata()?.is_file(), "provisioning requires a regular file");
        let mut bytes = Zeroizing::new(Vec::new());
        (&mut file).take(maximum as u64 + 1).read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= maximum, "provisioning file exceeds its bound");
        Ok(bytes)
    }

    fn read_pinned(path: &Path, expected: &[u8; 64], maximum: usize) -> Result<Zeroizing<Vec<u8>>> {
        let bytes = bounded_read(File::open(path)?, maximum)?;
        ensure!(sha512(&bytes) == *expected, "independent provisioning pin mismatch");
        Ok(bytes)
    }

    fn independent_locations(left: &Path, right: &Path) -> Result<()> {
        ensure!(left.is_absolute() && right.is_absolute(), "absolute owner custody paths required");
        let left = left.parent().ok_or_else(|| anyhow::anyhow!("custody parent required"))?;
        let right = right.parent().ok_or_else(|| anyhow::anyhow!("custody parent required"))?;
        let left = std::fs::canonicalize(left)?;
        let right = std::fs::canonicalize(right)?;
        ensure!(!left.starts_with(&right) && !right.starts_with(&left),
            "custody and recovery files require independent directory trees");
        Ok(())
    }

    fn identity(value: &Value) -> Result<PeerIdentity> {
        let value = object(value, &["issuer", "subject"])?;
        Ok(PeerIdentity { issuer: text(value, "issuer")?.to_owned(),
            subject: text(value, "subject")?.to_owned() })
    }

    pub(super) fn load(cli: &Cli) -> Result<Provisioned> {
        let bytes = read_pinned(&cli.provisioning_file,
            &hex::<64>(&cli.provisioning_sha512)?, 256 * 1024)?;
        let value: Value = serde_json::from_slice(&bytes)?;
        let config = object(&value, &["schema", "roots_sha512", "authority_minimum",
            "local_role", "classical_algorithm", "key_ids", "session", "media_plan"])?;
        ensure!(text(config, "schema")? == "ki.webrtc.insertable-streams.v1", "unsupported provisioning schema");
        let local_role = match text(config, "local_role")? {
            "client" => PeerRole::Client,
            "server" => PeerRole::Server,
            _ => bail!("invalid expected local DTLS role"),
        };
        let algorithm = match text(config, "classical_algorithm")? {
            "Ed25519" => ClassicalAlgorithm::Ed25519,
            "ECDSA-P384-SHA384" => ClassicalAlgorithm::EcdsaP384Sha384,
            _ => bail!("unsupported enrolled classical algorithm"),
        };
        let raw_entries = config["media_plan"].as_array()
            .ok_or_else(|| anyhow::anyhow!("media plan array required"))?;
        ensure!(raw_entries.len() <= 256, "media plan exceeds its bound");
        let mut entries = Vec::with_capacity(raw_entries.len());
        for entry in raw_entries {
            let entry = object(entry, &["sender", "stream_id", "track_id", "ssrc", "codec", "mode"])?;
            entries.push(MediaProtectionEntry {
                sender: match text(entry, "sender")? {
                    "client" => MediaSender::Client, "server" => MediaSender::Server,
                    _ => bail!("invalid media sender"),
                },
                stream_id: text(entry, "stream_id")?.to_owned(),
                track_id: text(entry, "track_id")?.to_owned(),
                ssrc: u32::try_from(integer(entry, "ssrc")?)?,
                codec: text(entry, "codec")?.to_owned(),
                mode: match text(entry, "mode")? {
                    "encoded-frame" => MediaProtection::EncodedFrame,
                    "rtp-payload" => MediaProtection::RtpPayload,
                    _ => bail!("unsupported media protection mode"),
                },
            });
        }
        let plan = MediaProtectionPlan::new(entries)?;
        let session = object(&config["session"], &["session_id", "tenant", "audience",
            "roster_sha512", "media_manifest_sha512", "client", "server", "payload_epoch", "trust_epoch"])?;
        let expected = SessionExpectation {
            session_id: hex::<32>(text(session, "session_id")?)?,
            tenant: text(session, "tenant")?.to_owned(),
            audience: text(session, "audience")?.to_owned(),
            roster_sha512: hex::<64>(text(session, "roster_sha512")?)?,
            media_manifest_sha512: hex::<64>(text(session, "media_manifest_sha512")?)?,
            client: identity(&session["client"])?,
            server: identity(&session["server"])?,
            payload_epoch: integer(session, "payload_epoch")?,
            trust_epoch: integer(session, "trust_epoch")?,
        };
        ensure!(expected.media_manifest_sha512 == plan.digest(), "media plan is outside pinned session authority");
        let minimum = object(&config["authority_minimum"], &["epoch", "state_sha512"])?;
        let minimum = AuthorityHead { epoch: integer(minimum, "epoch")?,
            state_sha512: hex::<64>(text(minimum, "state_sha512")?)? };
        ensure!(minimum.epoch > 0, "existing enrolled authority checkpoint required");
        let provider = AuthorityProvider::new()?;
        let roots_pin = hex::<64>(text(config, "roots_sha512")?)?;
        let roots = read_pinned(&cli.authority_roots, &roots_pin, 128 * 1024)?;
        let roots = TrustedRoots::from_pinned_bytes(&roots, &roots_pin)?;
        // The anchor is independently retained outside journal restore sets.
        // The custody backend leases both existing files and enforces durable
        // compare-and-swap. There is no first-run trust or root generation here.
        independent_locations(&cli.authority_anchor, &cli.authority_journal)?;
        let custody = Arc::new(FileAuthorityCustody::new(
            open_owner_custody_file(&cli.authority_anchor, true, false)?,
            open_owner_custody_file(&cli.authority_journal, true, false)?,
            minimum,
        )?);
        let store = AuthorityStore::open(provider.clone(), roots, custody)?;
        let keys = object(&config["key_ids"], &["classical", "ml_dsa_87"])?;
        let key_ids = KeyIdentifiers { classical: text(keys, "classical")?.to_owned(),
            ml_dsa_87: text(keys, "ml_dsa_87")?.to_owned() };
        independent_locations(&cli.signer_capsule, &cli.signer_unlock_file)?;
        let capsule = bounded_read(open_owner_custody_file(&cli.signer_capsule, false, false)?, 65_536)?;
        let unlock = bounded_read(open_owner_custody_file(&cli.signer_unlock_file, false, true)?, 32)?;
        let unlock_key: &[u8; 32] = unlock.as_slice().try_into()?;
        let identity = if local_role == PeerRole::Client { expected.client.clone() } else { expected.server.clone() };
        let scope = SignerCustodyScope { tenant: expected.tenant.clone(), audience: expected.audience.clone(),
            trust_epoch: expected.trust_epoch };
        let signer = PeerSigner::open_sealed(provider, identity, key_ids, algorithm, &scope, &capsule, unlock_key)?;
        let authenticator = Arc::new(PeerAuthenticator::new(store, signer, expected, local_role)?);
        Ok(Provisioned { authenticator, plan, local_is_client: local_role == PeerRole::Client })
    }
}

