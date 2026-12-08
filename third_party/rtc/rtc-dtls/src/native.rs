//! Bounded datagram transport for the pinned native hybrid DTLS provider.

use std::cell::Cell;
use std::fmt;
use std::marker::PhantomData;
use std::ptr::{self, NonNull};
use std::time::{Duration, Instant};

pub const BORINGSSL_REVISION: &str = env!("KI_RTC_BORINGSSL_REVISION");
pub const MAX_DATAGRAM_BYTES: usize = 18_432;
pub const MAX_PENDING_DATAGRAMS: usize = 64;
pub const MAX_PENDING_APPLICATION_BYTES: usize = 262_144;
pub const MAX_APPLICATION_DATAGRAM_BYTES: usize = 1100;
pub const MAX_HANDSHAKE_STEPS: usize = 32;
pub const DEFAULT_LINK_MTU: usize = 1200;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeDtlsError {
    InvalidConfiguration,
    UnsupportedProvider,
    InvalidCertificate,
    PeerFingerprint,
    Downgrade,
    ResourceLimit,
    Handshake,
    Closed,
}

impl fmt::Display for NativeDtlsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "native DTLS rejected: {:?}", self)
    }
}

impl std::error::Error for NativeDtlsError {}

impl From<NativeDtlsError> for shared::error::Error {
    fn from(error: NativeDtlsError) -> Self {
        match error {
            NativeDtlsError::ResourceLimit => Self::ErrBufferFull,
            NativeDtlsError::Closed => Self::ErrAlreadyClosed,
            _ => Self::Other(error.to_string()),
        }
    }
}

type Result<T> = std::result::Result<T, NativeDtlsError>;

fn status(value: i32) -> Result<()> {
    match value {
        0 => Ok(()),
        1 => Err(NativeDtlsError::InvalidConfiguration),
        2 => Err(NativeDtlsError::UnsupportedProvider),
        3 => Err(NativeDtlsError::InvalidCertificate),
        4 => Err(NativeDtlsError::PeerFingerprint),
        5 => Err(NativeDtlsError::Downgrade),
        6 => Err(NativeDtlsError::ResourceLimit),
        8 => Err(NativeDtlsError::Closed),
        _ => Err(NativeDtlsError::Handshake),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeRole {
    Client,
    Server,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NegotiatedDtls {
    pub protocol_version: u16,
    pub named_group: u16,
    pub srtp_profile: u16,
    pub cipher_suite: u16,
    pub client_certificate_sha256: [u8; 32],
    pub server_certificate_sha256: [u8; 32],
}

impl NegotiatedDtls {
    fn satisfies_floor(&self) -> bool {
        self.protocol_version == 0xfefc
            && self.named_group == 0x11ec
            && self.srtp_profile == 0x0008
            && self.cipher_suite == 0x1302
            && self.client_certificate_sha256.iter().any(|byte| *byte != 0)
            && self.server_certificate_sha256.iter().any(|byte| *byte != 0)
    }
}

mod ffi {
    use super::NegotiatedDtls;

    #[repr(C)]
    pub struct Identity { _opaque: [u8; 0] }
    #[repr(C)]
    pub struct Connection { _opaque: [u8; 0] }

    unsafe extern "C" {
        pub fn ki_rtc_dtls_identity_new(
            certificates: *const *const u8, certificate_lengths: *const usize, count: usize,
            private_key: *const u8, private_key_length: usize, output: *mut *mut Identity,
        ) -> i32;
        pub fn ki_rtc_dtls_identity_free(identity: *mut Identity);
        pub fn ki_rtc_dtls_new(
            identity: *const Identity, is_server: i32, expected_peer_sha256: *const u8,
            now_micros: u64, output: *mut *mut Connection,
        ) -> i32;
        pub fn ki_rtc_dtls_free(connection: *mut Connection);
        pub fn ki_rtc_dtls_receive(connection: *mut Connection, datagram: *const u8, length: usize, now_micros: u64) -> i32;
        pub fn ki_rtc_dtls_write(connection: *mut Connection, plaintext: *const u8, length: usize, now_micros: u64) -> i32;
        pub fn ki_rtc_dtls_pop_datagram(connection: *mut Connection, output: *mut u8, capacity: usize) -> usize;
        pub fn ki_rtc_dtls_pop_application(connection: *mut Connection, output: *mut u8, capacity: usize) -> usize;
        pub fn ki_rtc_dtls_timeout(connection: *mut Connection, now_micros: u64) -> i32;
        pub fn ki_rtc_dtls_timeout_delay(connection: *const Connection, delay_micros: *mut u64) -> i32;
        pub fn ki_rtc_dtls_negotiated(connection: *const Connection, output: *mut NegotiatedDtls) -> i32;
        pub fn ki_rtc_dtls_is_closed(connection: *const Connection) -> i32;
        pub fn ki_rtc_dtls_export(
            connection: *const Connection, label: *const u8, label_length: usize,
            context: *const u8, context_length: usize, output: *mut u8, output_length: usize,
        ) -> i32;
        pub fn ki_rtc_dtls_close(connection: *mut Connection, now_micros: u64) -> i32;
    }
}

/// Immutable native credential. Private DER is imported directly from the
/// caller's volatile custody and is never retained in a Rust byte buffer here.
pub struct NativeIdentity { inner: NonNull<ffi::Identity> }

// BoringSSL credentials are immutable here, with atomic provider reference
// counts. A connection retains its own credential reference during creation.
unsafe impl Send for NativeIdentity {}
unsafe impl Sync for NativeIdentity {}

impl NativeIdentity {
    pub fn from_der(certificate_chain: &[Vec<u8>], private_key_der: &[u8]) -> Result<Self> {
        if certificate_chain.is_empty() || certificate_chain.len() > 8
            || private_key_der.is_empty() || private_key_der.len() > 16_384
            || certificate_chain.iter().any(|certificate| certificate.is_empty() || certificate.len() > 65_536)
            || certificate_chain.iter().map(Vec::len).sum::<usize>() > 65_536
        { return Err(NativeDtlsError::InvalidCertificate); }
        let pointers: Vec<_> = certificate_chain.iter().map(|certificate| certificate.as_ptr()).collect();
        let lengths: Vec<_> = certificate_chain.iter().map(Vec::len).collect();
        let mut pointer = ptr::null_mut();
        status(unsafe {
            ffi::ki_rtc_dtls_identity_new(pointers.as_ptr(), lengths.as_ptr(), pointers.len(),
                private_key_der.as_ptr(), private_key_der.len(), &mut pointer)
        })?;
        Ok(Self { inner: NonNull::new(pointer).ok_or(NativeDtlsError::UnsupportedProvider)? })
    }
}

impl Drop for NativeIdentity {
    fn drop(&mut self) { unsafe { ffi::ki_rtc_dtls_identity_free(self.inner.as_ptr()); } }
}

/// A single sans-I/O DTLS connection. Its mutable state is never shared across
/// threads; moving it transfers exclusive access to the native SSL object.
pub struct NativeConnection {
    inner: NonNull<ffi::Connection>,
    origin: Instant,
    last_now: Instant,
    _not_sync: PhantomData<Cell<()>>,
}

unsafe impl Send for NativeConnection {}

impl NativeConnection {
    pub fn new(identity: &NativeIdentity, role: NativeRole, expected_peer_sha256: [u8; 32], now: Instant) -> Result<Self> {
        if expected_peer_sha256.iter().all(|byte| *byte == 0) { return Err(NativeDtlsError::PeerFingerprint); }
        let mut pointer = ptr::null_mut();
        status(unsafe {
            ffi::ki_rtc_dtls_new(identity.inner.as_ptr(), i32::from(role == NativeRole::Server),
                expected_peer_sha256.as_ptr(), 0, &mut pointer)
        })?;
        Ok(Self {
            inner: NonNull::new(pointer).ok_or(NativeDtlsError::UnsupportedProvider)?,
            origin: now, last_now: now, _not_sync: PhantomData,
        })
    }

    fn advance_clock(&mut self, now: Instant) -> Result<u64> {
        if now < self.last_now { return Err(NativeDtlsError::InvalidConfiguration); }
        let elapsed = now.checked_duration_since(self.origin).ok_or(NativeDtlsError::InvalidConfiguration)?;
        let micros = u64::try_from(elapsed.as_micros()).map_err(|_| NativeDtlsError::InvalidConfiguration)?;
        self.last_now = now;
        Ok(micros)
    }

    pub fn receive_datagram(&mut self, bytes: &[u8], now: Instant) -> Result<()> {
        let micros = self.advance_clock(now)?;
        status(unsafe { ffi::ki_rtc_dtls_receive(self.inner.as_ptr(), bytes.as_ptr(), bytes.len(), micros) })
    }

    pub fn poll_datagram(&mut self) -> Option<Vec<u8>> {
        let mut bytes = vec![0; MAX_DATAGRAM_BYTES];
        let length = unsafe { ffi::ki_rtc_dtls_pop_datagram(self.inner.as_ptr(), bytes.as_mut_ptr(), bytes.len()) };
        if length == 0 { return None; }
        if length > bytes.len() { return None; }
        bytes.truncate(length);
        Some(bytes)
    }

    pub fn poll_application_data(&mut self) -> Option<Vec<u8>> {
        let mut bytes = vec![0; MAX_APPLICATION_DATAGRAM_BYTES];
        let length = unsafe { ffi::ki_rtc_dtls_pop_application(self.inner.as_ptr(), bytes.as_mut_ptr(), bytes.len()) };
        if length == 0 { return None; }
        if length > bytes.len() { return None; }
        bytes.truncate(length);
        Some(bytes)
    }

    pub fn handle_timeout(&mut self, now: Instant) -> Result<()> {
        let micros = self.advance_clock(now)?;
        status(unsafe { ffi::ki_rtc_dtls_timeout(self.inner.as_ptr(), micros) })
    }

    pub fn poll_timeout(&self) -> Option<Instant> {
        let mut delay = 0;
        if unsafe { ffi::ki_rtc_dtls_timeout_delay(self.inner.as_ptr(), &mut delay) } != 1 { return None; }
        self.last_now.checked_add(Duration::from_micros(delay))
    }

    /// Authenticated negotiation facts remain available after a clean peer
    /// close so the engine can drain records it already admitted. They do not
    /// permit new exports or writes, and local close erases the snapshot.
    pub fn negotiated(&self) -> Option<NegotiatedDtls> {
        let mut selected = NegotiatedDtls::default();
        if unsafe { ffi::ki_rtc_dtls_negotiated(self.inner.as_ptr(), &mut selected) } != 1
            || !selected.satisfies_floor()
        { return None; }
        Some(selected)
    }

    pub fn is_handshake_complete(&self) -> bool { !self.is_closed() && self.negotiated().is_some() }

    pub fn is_closed(&self) -> bool {
        unsafe { ffi::ki_rtc_dtls_is_closed(self.inner.as_ptr()) != 0 }
    }

    /// The engine calls this only inside its authority/ACK transition. Native
    /// protocol and fingerprint admission is still rechecked for every export.
    pub fn export_keying_material(&self, label: &[u8], context: &[u8], output: &mut [u8]) -> Result<()> {
        output.fill(0);
        status(unsafe {
            ffi::ki_rtc_dtls_export(self.inner.as_ptr(), label.as_ptr(), label.len(),
                context.as_ptr(), context.len(), output.as_mut_ptr(), output.len())
        })
    }

    /// One application record is retained whole while the provider retries a
    /// blocked write. Queue admission is bounded and never reports a partial write.
    pub fn write_application_data(&mut self, bytes: &[u8], now: Instant) -> Result<()> {
        let micros = self.advance_clock(now)?;
        status(unsafe { ffi::ki_rtc_dtls_write(self.inner.as_ptr(), bytes.as_ptr(), bytes.len(), micros) })
    }

    pub fn close(&mut self, now: Instant) -> Result<()> {
        // Cancellation always purges native custody, even if the caller is
        // retiring an event that was queued before the latest transport input.
        let micros = self.advance_clock(now.max(self.last_now))?;
        status(unsafe { ffi::ki_rtc_dtls_close(self.inner.as_ptr(), micros) })
    }
}

impl Drop for NativeConnection {
    fn drop(&mut self) { unsafe { ffi::ki_rtc_dtls_free(self.inner.as_ptr()); } }
}
