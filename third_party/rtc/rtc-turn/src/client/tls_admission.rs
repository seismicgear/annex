//! A live capability created only from a completed, authenticated hybrid TLS hop.

use rustls::{CipherSuite, ClientConnection, HandshakeKind, NamedGroup, ProtocolVersion};
use shared::error::{Error, Result};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone)]
pub struct TlsChannelAdmission {
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
    active: Arc<AtomicBool>,
}

impl TlsChannelAdmission {
    /// Call after the actual stream completes certificate/hostname verification.
    /// The stream owner retains a clone and revokes it on EOF, error or close.
    /// There is no constructor from a claimed suite, exporter, or boolean.
    pub fn from_rustls(session: &ClientConnection, local_addr: SocketAddr, peer_addr: SocketAddr) -> Result<Self> {
        let full = matches!(session.handshake_kind(), Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest));
        let cipher = session.negotiated_cipher_suite().is_some_and(|suite| matches!(suite.suite(),
            CipherSuite::TLS13_AES_256_GCM_SHA384 | CipherSuite::TLS13_CHACHA20_POLY1305_SHA256));
        if session.is_handshaking() || !full || session.protocol_version() != Some(ProtocolVersion::TLSv1_3) ||
            session.negotiated_key_exchange_group().map(|group| group.name()) != Some(NamedGroup::X25519MLKEM768) || !cipher ||
            session.peer_certificates().is_none_or(|chain| chain.is_empty()) ||
            session.alpn_protocol().is_some_and(|protocol| protocol != b"stun.turn") ||
            local_addr.port() == 0 || peer_addr.port() == 0 || local_addr.is_ipv4() != peer_addr.is_ipv4() {
            return Err(Error::Other("TURN requires an authenticated hybrid TLS 1.3 channel".to_owned()));
        }
        Ok(Self { local_addr, peer_addr, active: Arc::new(AtomicBool::new(true)) })
    }

    pub fn revoke(&self) { self.active.store(false, Ordering::Release); }
    pub fn is_active(&self) -> bool { self.active.load(Ordering::Acquire) }
    pub fn check(&self) -> Result<()> {
        if self.is_active() { Ok(()) } else { Err(Error::ErrConnClosed) }
    }

    pub(super) fn matches(&self, local_addr: SocketAddr, peer_addr: SocketAddr) -> bool {
        self.is_active() && self.local_addr == local_addr && self.peer_addr == peer_addr
    }
}
