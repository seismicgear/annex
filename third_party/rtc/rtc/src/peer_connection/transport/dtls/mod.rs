use crate::peer_connection::certificate::RTCCertificate;
use crate::peer_connection::configuration::setting_engine::ReplayProtection;
use crate::peer_connection::transport::dtls::parameters::DTLSParameters;
use crate::peer_connection::transport::dtls::fingerprint::RTCDtlsFingerprint;
use crate::peer_connection::transport::dtls::role::{DEFAULT_DTLS_ROLE_ANSWER, RTCDtlsRole};
use crate::peer_connection::transport::dtls::state::RTCDtlsTransportState;
use crate::peer_connection::transport::ice::role::RTCIceRole;
use dtls::extension::extension_use_srtp::SrtpProtectionProfile;
use dtls::native::{NativeConnection, NativeIdentity, NativeRole};
use rcgen::KeyPair;
use shared::error::{Error, Result};
use std::time::{Instant, SystemTime};

pub(crate) mod fingerprint;
pub(crate) mod parameters;
pub(crate) mod role;
pub(crate) mod state;

pub(crate) fn default_srtp_protection_profiles() -> Vec<SrtpProtectionProfile> {
    vec![SrtpProtectionProfile::Srtp_Aead_Aes_256_Gcm]
}

pub(crate) fn fingerprint_sha256(fingerprint: &RTCDtlsFingerprint) -> Result<[u8; 32]> {
    if fingerprint.algorithm != "sha-256" || fingerprint.value.len() != 95 {
        return Err(Error::ErrUnsupportedFingerprintAlgorithm);
    }
    let mut digest = [0u8; 32];
    let mut count = 0;
    for (index, octet) in fingerprint.value.split(':').enumerate() {
        if index >= digest.len() || octet.len() != 2 { return Err(Error::ErrNoMatchingCertificateFingerprint); }
        digest[index] = u8::from_str_radix(octet, 16).map_err(|_| Error::ErrNoMatchingCertificateFingerprint)?;
        count += 1;
    }
    if count != digest.len() { return Err(Error::ErrNoMatchingCertificateFingerprint); }
    Ok(digest)
}

#[derive(Default)]
pub(crate) struct RTCDtlsTransport {
    pub(crate) dtls_role: RTCDtlsRole,
    pub(crate) native: Option<NativeConnection>,
    pub(crate) state: RTCDtlsTransportState,
    pub(crate) certificates: Vec<RTCCertificate>,
    pub(crate) answering_dtls_role: RTCDtlsRole,
    pub(crate) replay_protection: ReplayProtection,
    identity: Option<NativeIdentity>,
    expected_peer: Option<[u8; 32]>,
    path_selected: bool,
    suspended: bool,
    terminal: bool,
}

impl RTCDtlsTransport {
    pub(crate) fn new(
        mut certificates: Vec<RTCCertificate>,
        answering_dtls_role: RTCDtlsRole,
        srtp_protection_profiles: Vec<SrtpProtectionProfile>,
        allow_insecure_verification_algorithm: bool,
        replay_protection: ReplayProtection,
    ) -> Result<Self> {
        if allow_insecure_verification_algorithm || srtp_protection_profiles.iter()
            .any(|profile| *profile != SrtpProtectionProfile::Srtp_Aead_Aes_256_Gcm) {
            return Err(Error::Other("native DTLS requires authenticated AES-256-GCM SRTP".to_owned()));
        }
        if certificates.is_empty() {
            certificates.push(RTCCertificate::from_key_pair(KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?)?);
        }
        let now = SystemTime::now();
        for certificate in &certificates {
            certificate.expires.duration_since(now).map_err(|_| Error::ErrCertificateExpired)?;
        }
        let certificate = &certificates[0].dtls_certificate;
        let chain: Vec<Vec<u8>> = certificate.certificate.iter().map(|der| der.as_ref().to_vec()).collect();
        let identity = NativeIdentity::from_der(&chain, &certificate.private_key.serialized_der)?;
        Ok(Self {
            dtls_role: RTCDtlsRole::Auto, native: None, state: RTCDtlsTransportState::New,
            certificates, answering_dtls_role, replay_protection, identity: Some(identity),
            expected_peer: None, path_selected: false, suspended: false, terminal: false,
        })
    }

    pub(crate) fn state_change(&mut self, state: RTCDtlsTransportState) { self.state = state; }

    fn derive_role(&self, ice_role: RTCIceRole, remote_role: RTCDtlsRole) -> RTCDtlsRole {
        match remote_role {
            RTCDtlsRole::Client => return RTCDtlsRole::Server,
            RTCDtlsRole::Server => return RTCDtlsRole::Client,
            _ => {}
        }
        match self.answering_dtls_role {
            RTCDtlsRole::Server => return RTCDtlsRole::Server,
            RTCDtlsRole::Client => return RTCDtlsRole::Client,
            _ => {}
        }
        if ice_role == RTCIceRole::Controlling { RTCDtlsRole::Server } else { DEFAULT_DTLS_ROLE_ANSWER }
    }

    pub(crate) fn role(&self) -> RTCDtlsRole { self.dtls_role }

    pub(crate) fn validate_peer_parameters(&self, parameters: &DTLSParameters) -> Result<[u8; 32]> {
        let mut expected = None;
        for fingerprint in &parameters.fingerprints {
            let digest = fingerprint_sha256(fingerprint)?;
            if expected.is_some_and(|previous| previous != digest) {
                return Err(Error::ErrNoMatchingCertificateFingerprint);
            }
            expected = Some(digest);
        }
        let expected = expected.ok_or(Error::ErrNoMatchingCertificateFingerprint)?;
        if self.expected_peer.is_some_and(|previous| previous != expected) {
            return Err(Error::Other("the enrolled DTLS certificate cannot change on an existing transport".to_owned()));
        }
        if matches!((self.dtls_role, parameters.role),
            (RTCDtlsRole::Client, RTCDtlsRole::Client) | (RTCDtlsRole::Server, RTCDtlsRole::Server)) {
            return Err(Error::Other("the established DTLS role cannot change during renegotiation".to_owned()));
        }
        Ok(expected)
    }

    pub(crate) fn start(&mut self, ice_role: RTCIceRole, parameters: DTLSParameters) -> Result<()> {
        if self.terminal || self.suspended || self.state != RTCDtlsTransportState::New {
            return Err(Error::ErrInvalidDTLSStart);
        }
        let expected = self.validate_peer_parameters(&parameters)?;
        self.expected_peer = Some(expected);
        self.dtls_role = self.derive_role(ice_role, parameters.role);
        self.state = RTCDtlsTransportState::Connecting;
        if self.path_selected { self.begin_native(Instant::now())?; }
        Ok(())
    }

    pub(crate) fn select_path(&mut self, now: Instant) -> Result<()> {
        self.path_selected = true;
        if self.expected_peer.is_some() && !self.suspended && !self.terminal { self.begin_native(now)?; }
        Ok(())
    }

    pub(crate) fn begin_native(&mut self, now: Instant) -> Result<()> {
        if self.terminal || self.suspended { return Err(Error::ErrConnectionClosed); }
        if self.native.is_some() { return Ok(()); }
        let role = match self.dtls_role {
            RTCDtlsRole::Client => NativeRole::Client,
            RTCDtlsRole::Server => NativeRole::Server,
            _ => return Err(Error::ErrInvalidDTLSStart),
        };
        let identity = self.identity.as_ref().ok_or(Error::ErrNonCertificate)?;
        let fingerprint = self.expected_peer.ok_or(Error::ErrNoMatchingCertificateFingerprint)?;
        self.native = Some(NativeConnection::new(identity, role, fingerprint, now)?);
        Ok(())
    }

    pub(crate) fn suspend(&mut self) {
        self.suspended = true;
        self.native = None;
        if !self.terminal { self.state = RTCDtlsTransportState::Connecting; }
    }

    pub(crate) fn restart(&mut self, now: Instant) -> Result<()> {
        if self.terminal { return Err(Error::ErrConnectionClosed); }
        self.native = None;
        self.suspended = false;
        self.state = RTCDtlsTransportState::Connecting;
        if self.path_selected && self.expected_peer.is_some() { self.begin_native(now)?; }
        Ok(())
    }

    pub(crate) fn stop(&mut self) -> Result<()> {
        self.terminal = true;
        self.suspend();
        self.identity = None;
        self.state = RTCDtlsTransportState::Closed;
        Ok(())
    }
}

