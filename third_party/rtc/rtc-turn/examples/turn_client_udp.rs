use bytes::BytesMut;
use clap::Parser;
use log::trace;
use rtc_turn::client::*;
use rustls::crypto::aws_lc_rs::{cipher_suite, kx_group};
use rustls::{ClientConnection, StreamOwned};
use rustls_platform_verifier::BuilderVerifierExt;
use sansio::Protocol;
use shared::error::{Error, Result};
use shared::{TransportContext, TransportMessage, TransportProtocol};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const MAX_TURN_RECORD: usize = 65_556;
const TLS_READ_BYTES: usize = 16 * 1024;
const MAX_BUFFERED_INPUT: usize = MAX_TURN_RECORD + TLS_READ_BYTES;
const MAX_RECORDS_PER_TURN: usize = 64;
const IO_BUDGET: usize = 4 * MAX_TURN_RECORD;

#[derive(Parser)]
#[command(name = "TURN Client UDP")]
#[command(author = "Rusty Rain <y@ngr.tc>")]
#[command(version = "0.1.0")]
#[command(about = "UDP TURN relay through authenticated hybrid TLS", long_about = None)]
struct Cli {
    #[arg(long, default_value_t = format!("127.0.0.1"))]
    host: String,
    #[arg(long, default_value_t = 5349)]
    port: u16,
    #[arg(long)]
    user: String,
    #[arg(long, default_value_t = format!("webrtc.rs"))]
    realm: String,
    #[arg(long)]
    ping: bool,
    #[arg(short, long)]
    debug: bool,
    #[arg(long, default_value_t = format!("INFO"))]
    log_level: String,
}

/// Bound successive IO operations inside rustls complete_io by one deadline.
struct BoundedSocket {
    socket: TcpStream,
    deadline: Instant,
    remaining_bytes: usize,
}

impl BoundedSocket {
    fn window(&mut self, deadline: Instant, bytes: usize) {
        self.deadline = deadline;
        self.remaining_bytes = bytes;
    }

    fn remaining(&self) -> io::Result<Duration> {
        if self.remaining_bytes == 0 {
            return Err(io::Error::new(ErrorKind::InvalidData, "TLS I/O budget exceeded"));
        }
        self.deadline.checked_duration_since(Instant::now())
            .filter(|duration| !duration.is_zero())
            .ok_or_else(|| io::Error::new(ErrorKind::TimedOut, "TLS operation deadline reached"))
    }
}

impl Read for BoundedSocket {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(Some(self.remaining()?))?;
        let limit = output.len().min(self.remaining_bytes);
        let count = self.socket.read(&mut output[..limit])?;
        self.remaining_bytes -= count;
        Ok(count)
    }
}

impl Write for BoundedSocket {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(Some(self.remaining()?))?;
        let limit = input.len().min(self.remaining_bytes);
        let count = self.socket.write(&input[..limit])?;
        self.remaining_bytes -= count;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.set_write_timeout(Some(self.remaining()?))?;
        self.socket.flush()
    }
}

struct AdmittedTurnStream {
    stream: StreamOwned<ClientConnection, BoundedSocket>,
    admission: TlsChannelAdmission,
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
}

impl AdmittedTurnStream {
    fn connect(host: &str, port: u16) -> Result<Self> {
        if host.is_empty() || host.len() > 253 || port == 0 {
            return Err(Error::Other("invalid TURN TLS endpoint".into()));
        }
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![kx_group::X25519MLKEM768];
        provider.cipher_suites = vec![
            cipher_suite::TLS13_AES_256_GCM_SHA384,
            cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ];
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(tls_error)?
            .with_platform_verifier()
            .map_err(tls_error)?
            .with_no_client_auth();
        config.resumption = rustls::client::Resumption::disabled();
        config.enable_early_data = false;
        config.alpn_protocols = vec![b"stun.turn".to_vec()];
        let server_name = rustls::pki_types::ServerName::try_from(host.to_owned())
            .map_err(|_| Error::Other("invalid TURN certificate hostname".into()))?;
        let mut connection = ClientConnection::new(Arc::new(config), server_name)
            .map_err(tls_error)?;
        connection.set_buffer_limit(Some(2 * MAX_TURN_RECORD));

        let mut connected = None;
        for address in (host, port).to_socket_addrs()?.take(4) {
            if let Ok(socket) = TcpStream::connect_timeout(&address, Duration::from_secs(5)) {
                connected = Some(socket);
                break;
            }
        }
        let socket = connected.ok_or_else(|| Error::Other("TURN TLS connection failed".into()))?;
        socket.set_nodelay(true)?;
        let local_addr = socket.local_addr()?;
        let peer_addr = socket.peer_addr()?;
        let mut socket = BoundedSocket {
            socket,
            deadline: Instant::now() + Duration::from_secs(10),
            remaining_bytes: 1024 * 1024,
        };
        while connection.is_handshaking() || connection.wants_write() {
            connection.complete_io(&mut socket)?;
        }
        // Admission reads the actual completed handshake after the platform
        // verifier has validated the server certificate and requested hostname.
        let admission = TlsChannelAdmission::from_rustls(&connection, local_addr, peer_addr)?;
        Ok(Self {
            stream: StreamOwned::new(connection, socket),
            admission,
            local_addr,
            peer_addr,
        })
    }

    fn send(&mut self, mut transmit: TransportMessage<BytesMut>) -> Result<()> {
        self.admission.check()?;
        if transmit.transport.transport_protocol != TransportProtocol::TCP
            || transmit.transport.local_addr != self.local_addr
            || transmit.transport.peer_addr != self.peer_addr
        {
            return Err(Error::Other("TURN output escaped its admitted TLS tuple".into()));
        }
        let (message_len, wire_len) = turn_record_lengths(&transmit.message)?
            .ok_or_else(|| Error::Other("incomplete outbound TURN header".into()))?;
        if transmit.message.len() == message_len {
            transmit.message.resize(wire_len, 0);
        } else if transmit.message.len() != wire_len {
            return Err(Error::Other("invalid outbound TURN stream framing".into()));
        }
        self.stream.sock.window(Instant::now() + Duration::from_secs(5), IO_BUDGET);
        if let Err(error) = self.stream.write_all(&transmit.message).and_then(|()| self.stream.flush()) {
            self.admission.revoke();
            return Err(error.into());
        }
        trace!("TLS sent {} TURN bytes", wire_len);
        Ok(())
    }

    fn receive(&mut self, input: &mut BytesMut, deadline: Instant) -> Result<()> {
        self.admission.check()?;
        self.stream.sock.window(deadline, IO_BUDGET);
        let mut buffer = [0u8; TLS_READ_BYTES];
        match self.stream.read(&mut buffer) {
            Ok(0) => {
                self.admission.revoke();
                Err(Error::ErrConnClosed)
            }
            Ok(count) => {
                if input.len().checked_add(count).is_none_or(|size| size > MAX_BUFFERED_INPUT) {
                    self.admission.revoke();
                    return Err(Error::Other("TURN stream receive bound exceeded".into()));
                }
                input.extend_from_slice(&buffer[..count]);
                Ok(())
            }
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => Ok(()),
            Err(error) => {
                self.admission.revoke();
                Err(error.into())
            }
        }
    }

    fn shutdown(&mut self) -> Result<()> {
        self.admission.revoke();
        self.stream.sock.window(Instant::now() + Duration::from_secs(2), IO_BUDGET);
        self.stream.conn.send_close_notify();
        let result = self.stream.flush();
        let _ = self.stream.sock.socket.shutdown(Shutdown::Both);
        result.map_err(Into::into)
    }
}

impl Drop for AdmittedTurnStream {
    fn drop(&mut self) {
        self.admission.revoke();
        let _ = self.stream.sock.socket.shutdown(Shutdown::Both);
    }
}

fn tls_error(error: rustls::Error) -> Error {
    Error::Other(format!("TURN TLS admission failed: {error}"))
}

/// RFC 8489 section 6 and RFC 8656 section 12: STUN uses its own length;
/// ChannelData on TLS is padded to a four-byte boundary. Stream reads can split
/// or coalesce either record.
fn turn_record_lengths(bytes: &[u8]) -> Result<Option<(usize, usize)>> {
    if bytes.len() < 4 {
        return Ok(None);
    }
    let body = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
    let (message_len, wire_len) = match bytes[0] >> 6 {
        0 => {
            if bytes.len() < 20 {
                return Ok(None);
            }
            if bytes[4..8] != [0x21, 0x12, 0xa4, 0x42] || body % 4 != 0 {
                return Err(Error::Other("invalid STUN stream header".into()));
            }
            let length = 20usize.checked_add(body)
                .ok_or_else(|| Error::Other("STUN stream length overflow".into()))?;
            (length, length)
        }
        1 => {
            let length = 4usize.checked_add(body)
                .ok_or_else(|| Error::Other("TURN channel length overflow".into()))?;
            let padded = length.checked_add(3).map(|length| length & !3)
                .ok_or_else(|| Error::Other("TURN channel padding overflow".into()))?;
            (length, padded)
        }
        _ => return Err(Error::Other("unsupported TURN stream record".into())),
    };
    if wire_len > MAX_TURN_RECORD {
        return Err(Error::Other("TURN stream record exceeds its bound".into()));
    }
    Ok(Some((message_len, wire_len)))
}

fn deliver_records(client: &mut Client, stream: &AdmittedTurnStream, input: &mut BytesMut) -> Result<bool> {
    for _ in 0..MAX_RECORDS_PER_TURN {
        let Some((message_len, wire_len)) = turn_record_lengths(input)? else {
            return Ok(false);
        };
        if input.len() < wire_len {
            return Ok(false);
        }
        stream.admission.check()?;
        let mut message = input.split_to(wire_len);
        message.truncate(message_len);
        client.handle_read(TransportMessage {
            now: Instant::now(),
            transport: TransportContext {
                local_addr: stream.local_addr,
                peer_addr: stream.peer_addr,
                transport_protocol: TransportProtocol::TCP,
                ecn: None,
            },
            message,
        })?;
    }
    Ok(turn_record_lengths(input)?.is_some_and(|(_, wire_len)| input.len() >= wire_len))
}

struct StopPinger(Arc<AtomicBool>);
impl Drop for StopPinger {
    fn drop(&mut self) { self.0.store(true, Ordering::Release); }
}

fn main() -> Result<()> {
    let mut cli = Cli::parse();
    if cli.debug {
        let level = log::LevelFilter::from_str(&cli.log_level)
            .map_err(|_| Error::Other("invalid log level".into()))?;
        env_logger::Builder::new()
            .format(|buffer, record| writeln!(buffer, "[{}] {}", record.level(), record.args()))
            .filter(None, level)
            .init();
    }
    let user = Zeroizing::new(std::mem::take(&mut cli.user));
    let (username, password) = user.split_once('=')
        .filter(|(username, password)| !username.is_empty() && !password.is_empty())
        .ok_or_else(|| Error::Other("user must contain username=password".into()))?;
    if user.len() > 16 * 1024 || cli.realm.len() > 4096 {
        return Err(Error::Other("TURN credential input exceeds its bound".into()));
    }

    // Credentials enter Client only after the real TLS hop is admitted.
    let mut stream = AdmittedTurnStream::connect(&cli.host, cli.port)?;
    let pinger = UdpSocket::bind(SocketAddr::new(stream.local_addr.ip(), 0))?;
    let peer_addr = pinger.local_addr()?;
    let mut pinger = Some(pinger);
    let turn_server_addr = stream.peer_addr.to_string();
    let mut client = Client::new_protected(ClientConfig {
        stun_serv_addr: turn_server_addr.clone(),
        turn_serv_addr: turn_server_addr,
        local_addr: stream.local_addr,
        // The allocated peer transport remains UDP; control uses TCP/TLS.
        transport_protocol: TransportProtocol::UDP,
        username: username.to_owned(),
        password: password.to_owned(),
        realm: cli.realm,
        software: String::new(),
        rto_in_ms: 0,
    }, stream.admission.clone())?;
    drop(user);

    let allocate_tid = client.allocate()?;
    let mut relayed_addr = None;
    let mut create_permission_tid = None;
    let stopped = Arc::new(AtomicBool::new(false));
    let _stop_pinger = StopPinger(stopped.clone());
    let (stop_tx, stop_rx) = crossbeam_channel::bounded::<()>(1);
    ctrlc::set_handler(move || { let _ = stop_tx.try_send(()); })
        .map_err(|error| Error::Other(format!("Ctrl-C handler: {error}")))?;
    println!("Press Ctrl-C to stop");

    let mut input = BytesMut::with_capacity(TLS_READ_BYTES);
    loop {
        match stop_rx.try_recv() {
            Ok(()) => break,
            Err(error) if error.is_disconnected() => break,
            Err(_) => {}
        }
        stream.admission.check()?;
        for _ in 0..MAX_RECORDS_PER_TURN {
            let Some(transmit) = client.poll_write() else { break; };
            stream.send(transmit)?;
        }
        let buffered_records = deliver_records(&mut client, &stream, &mut input)?;
        for _ in 0..MAX_RECORDS_PER_TURN {
            let Some(event) = client.poll_event() else { break; };
            match event {
                Event::TransactionTimeout(_) => return Err(Error::ErrTimeout),
                Event::BindingResponse(_, address) => println!("reflexive address {address}"),
                Event::BindingError(_, error) | Event::AllocateError(_, error)
                | Event::CreatePermissionError(_, error) => return Err(error),
                Event::AllocateResponse(tid, address) => {
                    if relayed_addr.is_some() || tid != allocate_tid {
                        return Err(Error::Other("unexpected TURN allocation response".into()));
                    }
                    println!("relayed address {address}");
                    relayed_addr = Some(address);
                    create_permission_tid = Some(client.relay(address)?.create_permission(peer_addr)?
                        .ok_or_else(|| Error::Other("TURN permission was not created".into()))?);
                }
                Event::CreatePermissionResponse(tid, granted_peer) => {
                    if create_permission_tid.is_some_and(|initial| initial != tid)
                        || granted_peer != peer_addr {
                        return Err(Error::Other("unexpected TURN permission response".into()));
                    }
                    create_permission_tid = None;
                    println!("UDP permission granted for {granted_peer}");
                    if cli.ping {
                        if let (Some(socket), Some(relay)) = (pinger.take(), relayed_addr) {
                            start_udp_ping(socket, relay, stopped.clone())?;
                        }
                    }
                }
                Event::DataIndicationOrChannelData(_, from, data) => {
                    if from != peer_addr {
                        return Err(Error::Other("unexpected UDP relay peer".into()));
                    }
                    trace!("relay received {} bytes from {}", data.len(), from);
                    if let Some(relay) = relayed_addr {
                        client.relay(relay)?.send_to(&data, from)?;
                    }
                }
            }
        }
        client.handle_timeout(Instant::now())?;
        if buffered_records { continue; }
        let mut deadline = Instant::now() + Duration::from_millis(100);
        if let Some(next) = client.poll_timeout() { deadline = deadline.min(next); }
        if deadline > Instant::now() { stream.receive(&mut input, deadline)?; }
    }
    client.close()?;
    stream.shutdown()
}

fn start_udp_ping(socket: UdpSocket, relay: RelayedAddr, stopped: Arc<AtomicBool>) -> Result<()> {
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    socket.set_write_timeout(Some(Duration::from_secs(2)))?;
    thread::spawn(move || {
        let message = b"12345678910";
        let mut buffer = [0u8; 1500];
        for index in 0..10 {
            if stopped.load(Ordering::Acquire) { break; }
            if socket.send_to(message, relay).is_err() { break; }
            match socket.recv_from(&mut buffer) {
                Ok((count, from)) if from == relay && &buffer[..count] == message =>
                    println!("UDP relay ping {} received ({} bytes)", index + 1, count),
                _ => break,
            }
            thread::sleep(Duration::from_secs(1));
        }
    });
    Ok(())
}

