//! Authority over the actual native DTLS channel and its payload exporter.
//!
//! Only the engine constructs channel facts or an authenticated session. The
//! application supplies independently enrolled authority, never a TLS result.

use shared::error::{Error, Result};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

pub(crate) const DTLS_APPLICATION_HEADER_BYTES: usize = 8;

pub struct DtlsChannelBinding {
    pub(crate) protocol_version: u16,
    pub(crate) named_group: u16,
    pub(crate) srtp_profile: u16,
    pub(crate) local_is_client: bool,
    pub(crate) client_certificate_sha256: [u8; 32],
    pub(crate) server_certificate_sha256: [u8; 32],
    pub(crate) authentication_exporter: Zeroizing<[u8; 64]>,
}

impl DtlsChannelBinding {
    pub fn protocol_version(&self) -> u16 { self.protocol_version }
    pub fn named_group(&self) -> u16 { self.named_group }
    pub fn srtp_profile(&self) -> u16 { self.srtp_profile }
    pub fn local_is_client(&self) -> bool { self.local_is_client }
    pub fn client_certificate_sha256(&self) -> [u8; 32] { self.client_certificate_sha256 }
    pub fn server_certificate_sha256(&self) -> [u8; 32] { self.server_certificate_sha256 }
    pub fn authentication_exporter(&self) -> &[u8] { &self.authentication_exporter[..] }
}

/// Issues and verifies the application's canonical dual-signed peer proofs.
/// The implementation must resolve peers through independent root authority.
pub trait DtlsPeerAuthenticator: Send + Sync + 'static {
    fn issue(&self, channel: &DtlsChannelBinding) -> Result<Vec<u8>>;
    fn authorize(&self, channel: &DtlsChannelBinding, proof: &[u8])
        -> Result<Arc<dyn DtlsPeerAuthorization>>;
}

/// A revocable, effect-time admission for one canonical peer relationship.
pub trait DtlsPeerAuthorization: Send + Sync + 'static {
    fn check(&self) -> Result<()>;
    fn binding(&self) -> &[u8];
    fn activate(&self, session: AuthenticatedDtlsSession) -> Result<()>;
    fn revoke(&self);
}

/// Single-use custody of a payload exporter from the actual authenticated
/// native session. It has no public constructor and cannot be cloned.
pub struct AuthenticatedDtlsSession {
    pub(crate) binding: Vec<u8>,
    pub(crate) authentication_exporter_sha512: [u8; 64],
    pub(crate) payload_exporter: Option<Zeroizing<[u8; 64]>>,
    pub(crate) authorization: Arc<dyn DtlsPeerAuthorization>,
}

impl AuthenticatedDtlsSession {
    pub fn binding(&self) -> &[u8] { &self.binding }
    pub fn authentication_exporter_sha512(&self) -> &[u8; 64] { &self.authentication_exporter_sha512 }
    pub fn into_payload_exporter(mut self) -> Result<Zeroizing<[u8; 64]>> {
        self.authorization.check()?;
        if self.authorization.binding() != self.binding {
            return Err(Error::Other("native DTLS authorization binding changed".to_owned()));
        }
        self.payload_exporter.take().ok_or_else(|| Error::Other("native payload exporter was already consumed".to_owned()))
    }
}

#[derive(Default)]
struct GateState {
    terminal: bool,
    suspended: bool,
    authorization: Option<Arc<dyn DtlsPeerAuthorization>>,
}

/// Shared by the actual DTLS, SRTP and SCTP handlers. A provider handshake
/// alone never opens this gate.
#[derive(Default)]
pub(crate) struct PeerSecurityGate { state: Mutex<GateState> }

impl PeerSecurityGate {
    pub(crate) fn check(&self) -> Result<()> {
        let authorization = {
            let state = self.state.lock().map_err(|_| denied())?;
            if state.terminal || state.suspended { return Err(denied()); }
            state.authorization.clone().ok_or_else(denied)?
        };
        if let Err(error) = authorization.check() { self.suspend(); return Err(error); }
        Ok(())
    }
    pub(crate) fn install(&self, authorization: Arc<dyn DtlsPeerAuthorization>) -> Result<()> {
        authorization.check()?;
        let mut state = self.state.lock().map_err(|_| denied())?;
        if state.terminal || state.suspended || state.authorization.is_some() { return Err(denied()); }
        state.authorization = Some(authorization);
        Ok(())
    }
    pub(crate) fn suspended(&self) -> bool {
        self.state.lock().map(|state| state.suspended || state.terminal).unwrap_or(true)
    }
    pub(crate) fn admitted(&self) -> bool {
        self.state.lock().map(|state| state.authorization.is_some()).unwrap_or(false)
    }
    pub(crate) fn suspend(&self) {
        let authorization = match self.state.lock() {
            Ok(mut state) => { state.suspended = true; state.authorization.take() }
            Err(poisoned) => { let mut state = poisoned.into_inner(); state.suspended = true; state.authorization.take() }
        };
        if let Some(authorization) = authorization { authorization.revoke(); }
    }
    pub(crate) fn restart(&self) -> Result<()> {
        self.suspend();
        let mut state = self.state.lock().map_err(|_| denied())?;
        if state.terminal { return Err(denied()); }
        state.suspended = false;
        Ok(())
    }
    pub(crate) fn stop(&self) {
        self.suspend();
        match self.state.lock() {
            Ok(mut state) => state.terminal = true,
            Err(poisoned) => poisoned.into_inner().terminal = true,
        }
    }
}

impl Drop for PeerSecurityGate {
    fn drop(&mut self) { self.stop(); }
}

pub(crate) fn denied() -> Error { Error::Other("native peer authority is not active".to_owned()) }
