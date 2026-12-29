//! Independently enrolled peer authority and session-bound authorization.
//!
//! The authenticated statement is one bounded canonical byte sequence. Public
//! keys are resolved from enrolled authority state rather than from a peer's
//! signed document, and every authorization remains subject to current epoch
//! and revocation state at the point where it is used.

use foreign_types::{ForeignType, ForeignTypeRef};
use openssl::cipher::Cipher;
use openssl::cipher_ctx::CipherCtx;
use openssl::lib_ctx::LibCtx;
use openssl::md::Md;
use openssl::md_ctx::MdCtx;
use openssl::nid::Nid;
use openssl::pkey::{HasPublic, PKey, Private, Public};
use openssl::pkey_ctx::{HkdfMode, PkeyCtx};
use openssl::provider::Provider;
use openssl::sha::sha512;
use openssl_sys as ffi;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{c_char, c_int, c_long, c_uchar, c_uint, CStr};
use std::fmt;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

const CANONICAL_DOMAIN: &[u8] = b"ki.webrtc.authority.v1\0";
const MAX_CANONICAL_BYTES: usize = 1_048_576;
const MAX_ID_BYTES: usize = 256;
const MAX_KEY_DER_BYTES: usize = 16_384;
const MAX_SIGNATURE_BYTES: usize = 32_768;
const MAX_WIRE_BYTES: usize = MAX_CANONICAL_BYTES + 262_144;
const MAX_PEER_PROOF_BYTES: usize = 16_384;
const MAX_CAPSULE_BYTES: usize = 65_536;
const MAX_PRIVATE_BUNDLE_BYTES: usize = 3 * (MAX_KEY_DER_BYTES + 4) + 64;
const MAX_ISSUERS: usize = 256;
const MAX_REVOCATIONS: usize = 65_536;
const MAX_CUSTODY_RECORDS: u64 = 8192;
const MAX_CUSTODY_BYTES: u64 = 512 * 1024 * 1024;
const HEAD_SLOT_BYTES: usize = 144;
const HEAD_MAGIC: &[u8; 8] = b"KIWAH1\0\0";
const PEER_PROOF_SECONDS: u64 = 300;
const AUTHORIZATION_SECONDS: u64 = 7200;
const CHANNEL_SUITE: &str = "DTLS1.3/X25519MLKEM768";
const PQ_ALGORITHM: &CStr = c"ML-DSA-87";
const OFFLINE_ALGORITHM: &CStr = c"SLH-DSA-SHA2-256s";
const PROVIDER_PROPERTIES: &CStr = c"provider=default";

// The maintained wrapper does not yet expose these OpenSSL 3.x context-aware
// entry points. Signatures below match the pinned OpenSSL evp.h/x509.h APIs.
unsafe extern "C" {
    fn EVP_PKEY_CTX_new_from_name(
        context: *mut ffi::OSSL_LIB_CTX,
        algorithm: *const c_char,
        properties: *const c_char,
    ) -> *mut ffi::EVP_PKEY_CTX;
    fn EVP_CIPHER_get0_provider(cipher: *const ffi::EVP_CIPHER) -> *const ffi::OSSL_PROVIDER;
    fn RAND_bytes_ex(context: *mut ffi::OSSL_LIB_CTX, output: *mut c_uchar, length: usize, strength: c_uint) -> c_int;
    fn RAND_priv_bytes_ex(context: *mut ffi::OSSL_LIB_CTX, output: *mut c_uchar, length: usize, strength: c_uint) -> c_int;
    fn i2d_PrivateKey(key: *const ffi::EVP_PKEY, output: *mut *mut c_uchar) -> c_int;
    fn d2i_PUBKEY_ex(
        output: *mut *mut ffi::EVP_PKEY,
        input: *mut *const c_uchar,
        length: c_long,
        context: *mut ffi::OSSL_LIB_CTX,
        properties: *const c_char,
    ) -> *mut ffi::EVP_PKEY;
    fn d2i_AutoPrivateKey_ex(
        output: *mut *mut ffi::EVP_PKEY,
        input: *mut *const c_uchar,
        length: c_long,
        context: *mut ffi::OSSL_LIB_CTX,
        properties: *const c_char,
    ) -> *mut ffi::EVP_PKEY;
    fn EVP_DigestSignInit_ex(
        context: *mut ffi::EVP_MD_CTX,
        key_context: *mut *mut ffi::EVP_PKEY_CTX,
        digest: *const c_char,
        library: *mut ffi::OSSL_LIB_CTX,
        properties: *const c_char,
        key: *mut ffi::EVP_PKEY,
        parameters: *const ffi::OSSL_PARAM,
    ) -> c_int;
    fn EVP_DigestVerifyInit_ex(
        context: *mut ffi::EVP_MD_CTX,
        key_context: *mut *mut ffi::EVP_PKEY_CTX,
        digest: *const c_char,
        library: *mut ffi::OSSL_LIB_CTX,
        properties: *const c_char,
        key: *mut ffi::EVP_PKEY,
        parameters: *const ffi::OSSL_PARAM,
    ) -> c_int;
    fn EVP_PKEY_get0_provider(key: *const ffi::EVP_PKEY) -> *const ffi::OSSL_PROVIDER;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthorityError {
    InvalidEncoding,
    InvalidKey,
    UnsupportedProvider,
    InvalidSignature,
    UnknownIssuer,
    WrongContext,
    Expired,
    Revoked,
    StaleEpoch,
    Replay,
    StateConflict,
    Custody,
}

impl fmt::Display for AuthorityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never include peer statements, private material, or provider errors.
        write!(formatter, "peer authority rejected: {:?}", self)
    }
}

impl std::error::Error for AuthorityError {}

type Result<T> = std::result::Result<T, AuthorityError>;

fn valid_identifier(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > MAX_ID_BYTES
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err(AuthorityError::InvalidEncoding);
    }
    Ok(())
}

fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| AuthorityError::Expired)
}

fn nonzero(bytes: &[u8]) -> bool {
    bytes.iter().any(|byte| *byte != 0)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClassicalAlgorithm {
    Ed25519,
    EcdsaP384Sha384,
}

impl ClassicalAlgorithm {
    fn name(self) -> &'static str {
        match self {
            Self::Ed25519 => "Ed25519",
            Self::EcdsaP384Sha384 => "ECDSA-P384-SHA384",
        }
    }

    fn key_name(self) -> &'static CStr {
        match self {
            Self::Ed25519 => c"ED25519",
            Self::EcdsaP384Sha384 => c"EC",
        }
    }

    fn digest(self) -> Option<&'static CStr> {
        match self {
            Self::Ed25519 => None,
            Self::EcdsaP384Sha384 => Some(c"SHA384"),
        }
    }
}

/// An isolated built-in OpenSSL provider; no configuration or provider module
/// is loaded from a peer, signaling document, project directory, or environment.
pub struct AuthorityProvider {
    provider: Provider,
    context: LibCtx,
}

impl AuthorityProvider {
    pub fn new() -> Result<Arc<Self>> {
        let version = openssl::version::number() as u64;
        let family = version & 0xfff0_0000;
        let patch = (version >> 4) & 0xff;
        if !((family == 0x3050_0000 && patch >= 10)
            || (family == 0x4000_0000 && patch >= 4)
            || (family == 0x4010_0000 && patch >= 1))
        {
            return Err(AuthorityError::UnsupportedProvider);
        }
        let context = LibCtx::new().map_err(|_| AuthorityError::UnsupportedProvider)?;
        let provider = Provider::load(Some(&context), "default")
            .map_err(|_| AuthorityError::UnsupportedProvider)?;
        Ok(Arc::new(Self { provider, context }))
    }

    pub fn generate_unlock_key(&self) -> Result<Zeroizing<[u8; 32]>> {
        let mut key = Zeroizing::new([0; 32]);
        if unsafe { RAND_priv_bytes_ex(self.context.as_ptr(), key.as_mut_ptr(), key.len(), 256) } != 1 {
            return Err(AuthorityError::UnsupportedProvider);
        }
        Ok(key)
    }

    fn key_context(&self, algorithm: &CStr) -> Result<PkeyCtx<()>> {
        let pointer = unsafe { EVP_PKEY_CTX_new_from_name(self.context.as_ptr(), algorithm.as_ptr(), PROVIDER_PROPERTIES.as_ptr()) };
        if pointer.is_null() { return Err(AuthorityError::UnsupportedProvider); }
        Ok(unsafe { PkeyCtx::from_ptr(pointer) })
    }

    fn generate_key(self: &Arc<Self>, algorithm: &CStr, curve: Option<Nid>) -> Result<ProviderKey<Private>> {
        let mut context = self.key_context(algorithm)?;
        context.keygen_init().map_err(|_| AuthorityError::UnsupportedProvider)?;
        if let Some(curve) = curve {
            context.set_ec_paramgen_curve_nid(curve).map_err(|_| AuthorityError::UnsupportedProvider)?;
        }
        let key = context.keygen().map_err(|_| AuthorityError::UnsupportedProvider)?;
        let key = ProviderKey { key, provider: self.clone() };
        key.require_algorithm(algorithm)?;
        Ok(key)
    }

    fn wrapping_key(&self, unlock: &[u8; 32], salt: &[u8; 32], aad: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        if !nonzero(unlock) { return Err(AuthorityError::Custody); }
        let digest = Md::fetch(Some(&self.context), "SHA512", Some("provider=default"))
            .map_err(|_| AuthorityError::UnsupportedProvider)?;
        let mut context = self.key_context(c"HKDF")?;
        context.derive_init().map_err(|_| AuthorityError::UnsupportedProvider)?;
        context.set_hkdf_mode(HkdfMode::EXTRACT_THEN_EXPAND).map_err(|_| AuthorityError::UnsupportedProvider)?;
        context.set_hkdf_md(&digest).map_err(|_| AuthorityError::UnsupportedProvider)?;
        context.set_hkdf_salt(salt).map_err(|_| AuthorityError::UnsupportedProvider)?;
        context.set_hkdf_key(unlock).map_err(|_| AuthorityError::UnsupportedProvider)?;
        context.add_hkdf_info(b"ki.webrtc.signing-key-custody.v1\0").map_err(|_| AuthorityError::UnsupportedProvider)?;
        context.add_hkdf_info(&sha512(aad)).map_err(|_| AuthorityError::UnsupportedProvider)?;
        let mut key = Zeroizing::new([0; 32]);
        if context.derive(Some(&mut *key)).map_err(|_| AuthorityError::UnsupportedProvider)? != key.len() {
            return Err(AuthorityError::UnsupportedProvider);
        }
        Ok(key)
    }

    fn custody_cipher(&self) -> Result<Cipher> {
        let cipher = Cipher::fetch(Some(&self.context), "AES-256-GCM", Some("provider=default"))
            .map_err(|_| AuthorityError::UnsupportedProvider)?;
        if unsafe { EVP_CIPHER_get0_provider(cipher.as_ptr()) } != self.provider.as_ptr().cast_const() {
            return Err(AuthorityError::UnsupportedProvider);
        }
        Ok(cipher)
    }

    fn public_key(self: &Arc<Self>, bytes: &[u8], algorithm: &CStr) -> Result<ProviderKey<Public>> {
        if bytes.is_empty() || bytes.len() > MAX_KEY_DER_BYTES {
            return Err(AuthorityError::InvalidKey);
        }
        let mut cursor = bytes.as_ptr();
        let pointer = unsafe {
            d2i_PUBKEY_ex(
                ptr::null_mut(),
                &mut cursor,
                bytes.len() as c_long,
                self.context.as_ptr(),
                PROVIDER_PROPERTIES.as_ptr(),
            )
        };
        if pointer.is_null() {
            return Err(AuthorityError::InvalidKey);
        }
        let key = unsafe { PKey::from_ptr(pointer) };
        let result = ProviderKey { key, provider: self.clone() };
        result.require_algorithm(algorithm)?;
        if cursor != unsafe { bytes.as_ptr().add(bytes.len()) }
            || result.public_der()?.as_slice() != bytes
        {
            return Err(AuthorityError::InvalidKey);
        }
        Ok(result)
    }

    fn private_key(self: &Arc<Self>, bytes: &[u8], algorithm: &CStr) -> Result<ProviderKey<Private>> {
        if bytes.is_empty() || bytes.len() > MAX_KEY_DER_BYTES {
            return Err(AuthorityError::InvalidKey);
        }
        let mut cursor = bytes.as_ptr();
        let pointer = unsafe {
            d2i_AutoPrivateKey_ex(
                ptr::null_mut(),
                &mut cursor,
                bytes.len() as c_long,
                self.context.as_ptr(),
                PROVIDER_PROPERTIES.as_ptr(),
            )
        };
        if pointer.is_null() {
            return Err(AuthorityError::InvalidKey);
        }
        let key = unsafe { PKey::from_ptr(pointer) };
        let result = ProviderKey { key, provider: self.clone() };
        result.require_algorithm(algorithm)?;
        if cursor != unsafe { bytes.as_ptr().add(bytes.len()) } {
            return Err(AuthorityError::InvalidKey);
        }
        Ok(result)
    }
}

struct ProviderKey<T> {
    key: PKey<T>,
    provider: Arc<AuthorityProvider>,
}

impl<T: HasPublic> ProviderKey<T> {
    fn require_algorithm(&self, algorithm: &CStr) -> Result<()> {
        let matches = unsafe { ffi::EVP_PKEY_is_a(self.key.as_ptr(), algorithm.as_ptr()) == 1 };
        let provider = unsafe { EVP_PKEY_get0_provider(self.key.as_ptr()) };
        if !matches || provider != self.provider.provider.as_ptr().cast_const() {
            return Err(AuthorityError::InvalidKey);
        }
        Ok(())
    }

    fn require_classical(&self, algorithm: ClassicalAlgorithm) -> Result<()> {
        self.require_algorithm(algorithm.key_name())?;
        if algorithm == ClassicalAlgorithm::EcdsaP384Sha384 {
            let ec = self.key.ec_key().map_err(|_| AuthorityError::InvalidKey)?;
            if ec.group().curve_name() != Some(Nid::SECP384R1) {
                return Err(AuthorityError::InvalidKey);
            }
        }
        Ok(())
    }

    fn public_der(&self) -> Result<Vec<u8>> {
        self.key.public_key_to_der().map_err(|_| AuthorityError::InvalidKey)
    }

    fn verify(&self, bytes: &[u8], signature: &[u8], digest: Option<&CStr>) -> Result<()> {
        if signature.is_empty() || signature.len() > MAX_SIGNATURE_BYTES {
            return Err(AuthorityError::InvalidSignature);
        }
        let context = MdCtx::new().map_err(|_| AuthorityError::UnsupportedProvider)?;
        let initialized = unsafe {
            EVP_DigestVerifyInit_ex(
                context.as_ptr(), ptr::null_mut(),
                digest.map_or(ptr::null(), CStr::as_ptr),
                self.provider.context.as_ptr(), PROVIDER_PROPERTIES.as_ptr(),
                self.key.as_ptr(), ptr::null(),
            )
        };
        if initialized != 1 {
            return Err(AuthorityError::UnsupportedProvider);
        }
        if unsafe {
            ffi::EVP_DigestVerify(context.as_ptr(), signature.as_ptr(), signature.len(), bytes.as_ptr(), bytes.len())
        } != 1 {
            return Err(AuthorityError::InvalidSignature);
        }
        Ok(())
    }
}

impl ProviderKey<Private> {
    fn private_der(&self) -> Result<Zeroizing<Vec<u8>>> {
        // Let OpenSSL encode directly into the zeroizing allocation. A memory
        // BIO or ordinary Vec would leave a second plaintext key copy behind.
        let length = unsafe { i2d_PrivateKey(self.key.as_ptr(), ptr::null_mut()) };
        if length <= 0 || length as usize > MAX_KEY_DER_BYTES { return Err(AuthorityError::InvalidKey); }
        let mut bytes = Zeroizing::new(vec![0; length as usize]);
        let mut cursor = bytes.as_mut_ptr();
        if unsafe { i2d_PrivateKey(self.key.as_ptr(), &mut cursor) } != length
            || cursor != unsafe { bytes.as_mut_ptr().add(bytes.len()) }
        { return Err(AuthorityError::InvalidKey); }
        Ok(bytes)
    }

    fn sign(&self, bytes: &[u8], digest: Option<&CStr>) -> Result<Vec<u8>> {
        let context = MdCtx::new().map_err(|_| AuthorityError::UnsupportedProvider)?;
        let initialized = unsafe {
            EVP_DigestSignInit_ex(
                context.as_ptr(), ptr::null_mut(),
                digest.map_or(ptr::null(), CStr::as_ptr),
                self.provider.context.as_ptr(), PROVIDER_PROPERTIES.as_ptr(),
                self.key.as_ptr(), ptr::null(),
            )
        };
        if initialized != 1 {
            return Err(AuthorityError::UnsupportedProvider);
        }
        let mut length = 0;
        if unsafe { ffi::EVP_DigestSign(context.as_ptr(), ptr::null_mut(), &mut length, bytes.as_ptr(), bytes.len()) } != 1
            || length == 0 || length > MAX_SIGNATURE_BYTES
        {
            return Err(AuthorityError::InvalidSignature);
        }
        let mut signature = vec![0; length];
        if unsafe { ffi::EVP_DigestSign(context.as_ptr(), signature.as_mut_ptr(), &mut length, bytes.as_ptr(), bytes.len()) } != 1
            || length > signature.len()
        {
            return Err(AuthorityError::InvalidSignature);
        }
        signature.truncate(length);
        Ok(signature)
    }
}

struct Canonical(Vec<u8>, usize);

impl Canonical {
    fn new(kind: u8) -> Self {
        let mut value = CANONICAL_DOMAIN.to_vec();
        value.push(kind);
        Self(value, MAX_CANONICAL_BYTES)
    }

    fn wire(kind: u8) -> Self {
        let mut value = Self::new(kind);
        value.1 = MAX_WIRE_BYTES;
        value
    }

    fn bytes(&mut self, value: &[u8]) -> Result<()> {
        let length = u32::try_from(value.len()).map_err(|_| AuthorityError::InvalidEncoding)?;
        if self.0.len().saturating_add(4).saturating_add(value.len()) > self.1 {
            return Err(AuthorityError::InvalidEncoding);
        }
        self.0.extend_from_slice(&length.to_be_bytes());
        self.0.extend_from_slice(value);
        Ok(())
    }

    fn identifier(&mut self, value: &str) -> Result<()> {
        valid_identifier(value)?;
        self.bytes(value.as_bytes())
    }

    fn integer(&mut self, value: u64) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    fn finish(self) -> Result<Vec<u8>> {
        if self.0.len() > self.1 {
            return Err(AuthorityError::InvalidEncoding);
        }
        Ok(self.0)
    }
}

struct Decoder<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Decoder<'a> {
    fn new(bytes: &'a [u8], kind: u8, maximum: usize) -> Result<Self> {
        if bytes.len() > maximum || bytes.len() <= CANONICAL_DOMAIN.len()
            || &bytes[..CANONICAL_DOMAIN.len()] != CANONICAL_DOMAIN
            || bytes[CANONICAL_DOMAIN.len()] != kind
        {
            return Err(AuthorityError::InvalidEncoding);
        }
        Ok(Self { bytes, position: CANONICAL_DOMAIN.len() + 1 })
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        let end = self.position.checked_add(length).ok_or(AuthorityError::InvalidEncoding)?;
        let value = self.bytes.get(self.position..end).ok_or(AuthorityError::InvalidEncoding)?;
        self.position = end;
        Ok(value)
    }

    fn integer(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().map_err(|_| AuthorityError::InvalidEncoding)?))
    }

    fn bytes(&mut self, maximum: usize) -> Result<&'a [u8]> {
        let length = u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| AuthorityError::InvalidEncoding)?) as usize;
        if length > maximum { return Err(AuthorityError::InvalidEncoding); }
        self.take(length)
    }

    fn identifier(&mut self) -> Result<String> {
        let value = std::str::from_utf8(self.bytes(MAX_ID_BYTES)?).map_err(|_| AuthorityError::InvalidEncoding)?;
        valid_identifier(value)?;
        Ok(value.to_owned())
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.bytes(N)?.try_into().map_err(|_| AuthorityError::InvalidEncoding)
    }

    fn count(&mut self, maximum: usize) -> Result<usize> {
        let value = self.integer()?;
        if value > maximum as u64 { return Err(AuthorityError::InvalidEncoding); }
        Ok(value as usize)
    }

    fn finish(self) -> Result<()> {
        if self.position != self.bytes.len() { return Err(AuthorityError::InvalidEncoding); }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerRole { Client, Server }

impl PeerRole {
    fn wire(self) -> u64 { if self == Self::Client { 1 } else { 2 } }
    fn opposite(self) -> Self { if self == Self::Client { Self::Server } else { Self::Client } }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PeerIdentity {
    pub issuer: String,
    pub subject: String,
}

impl PeerIdentity {
    fn encode(&self, value: &mut Canonical) -> Result<()> {
        value.identifier(&self.issuer)?;
        value.identifier(&self.subject)
    }
    fn decode(value: &mut Decoder<'_>) -> Result<Self> {
        Ok(Self { issuer: value.identifier()?, subject: value.identifier()? })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionExpectation {
    pub session_id: [u8; 32],
    pub tenant: String,
    pub audience: String,
    pub roster_sha512: [u8; 64],
    pub media_manifest_sha512: [u8; 64],
    pub client: PeerIdentity,
    pub server: PeerIdentity,
    pub payload_epoch: u64,
    pub trust_epoch: u64,
}

impl SessionExpectation {
    fn identity(&self, role: PeerRole) -> &PeerIdentity {
        if role == PeerRole::Client { &self.client } else { &self.server }
    }
    fn encode(&self, value: &mut Canonical) -> Result<()> {
        if !nonzero(&self.session_id) || !nonzero(&self.roster_sha512)
            || !nonzero(&self.media_manifest_sha512) || self.payload_epoch == 0 || self.trust_epoch == 0
            || self.client == self.server
        { return Err(AuthorityError::WrongContext); }
        value.identifier(CHANNEL_SUITE)?;
        value.identifier("webrtc-peer-session")?;
        value.integer(1);
        value.bytes(&self.session_id)?;
        value.identifier(&self.tenant)?;
        value.identifier(&self.audience)?;
        value.bytes(&self.roster_sha512)?;
        value.bytes(&self.media_manifest_sha512)?;
        self.client.encode(value)?;
        self.server.encode(value)?;
        value.integer(self.payload_epoch);
        value.integer(self.trust_epoch);
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionBinding {
    pub expectation: SessionExpectation,
    pub client_certificate_sha256: [u8; 32],
    pub server_certificate_sha256: [u8; 32],
    pub exporter_sha512: [u8; 64],
}

impl SessionBinding {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        if !nonzero(&self.client_certificate_sha256) || !nonzero(&self.server_certificate_sha256)
            || !nonzero(&self.exporter_sha512)
        { return Err(AuthorityError::WrongContext); }
        let mut value = Canonical::new(1);
        self.expectation.encode(&mut value)?;
        value.bytes(&self.client_certificate_sha256)?;
        value.bytes(&self.server_certificate_sha256)?;
        value.bytes(&self.exporter_sha512)?;
        value.finish()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyIdentifiers {
    pub classical: String,
    pub ml_dsa_87: String,
}

impl KeyIdentifiers {
    fn encode(&self, value: &mut Canonical) -> Result<()> {
        if self.classical == self.ml_dsa_87 { return Err(AuthorityError::InvalidKey); }
        value.identifier(&self.classical)?;
        value.identifier(&self.ml_dsa_87)
    }
    fn decode(value: &mut Decoder<'_>) -> Result<Self> {
        Ok(Self { classical: value.identifier()?, ml_dsa_87: value.identifier()? })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicSigningKeys {
    pub classical_algorithm: ClassicalAlgorithm,
    pub classical_spki_der: Vec<u8>,
    pub ml_dsa_87_spki_der: Vec<u8>,
}

impl PublicSigningKeys {
    fn encode(&self, value: &mut Canonical) -> Result<()> {
        if self.classical_spki_der.len() > MAX_KEY_DER_BYTES || self.ml_dsa_87_spki_der.len() > MAX_KEY_DER_BYTES {
            return Err(AuthorityError::InvalidKey);
        }
        value.identifier(self.classical_algorithm.name())?;
        value.identifier("ML-DSA-87")?;
        value.bytes(&self.classical_spki_der)?;
        value.bytes(&self.ml_dsa_87_spki_der)
    }
    fn decode(value: &mut Decoder<'_>) -> Result<Self> {
        let classical_algorithm = match value.identifier()?.as_str() {
            "Ed25519" => ClassicalAlgorithm::Ed25519,
            "ECDSA-P384-SHA384" => ClassicalAlgorithm::EcdsaP384Sha384,
            _ => return Err(AuthorityError::InvalidKey),
        };
        if value.identifier()? != "ML-DSA-87" { return Err(AuthorityError::InvalidKey); }
        Ok(Self { classical_algorithm, classical_spki_der: value.bytes(MAX_KEY_DER_BYTES)?.to_vec(), ml_dsa_87_spki_der: value.bytes(MAX_KEY_DER_BYTES)?.to_vec() })
    }
    fn parse(&self, provider: &Arc<AuthorityProvider>) -> Result<ParsedSigningKeys> {
        let classical = provider.public_key(&self.classical_spki_der, self.classical_algorithm.key_name())?;
        classical.require_classical(self.classical_algorithm)?;
        let ml_dsa_87 = provider.public_key(&self.ml_dsa_87_spki_der, PQ_ALGORITHM)?;
        Ok(ParsedSigningKeys { classical, ml_dsa_87, algorithm: self.classical_algorithm })
    }
}

struct ParsedSigningKeys {
    classical: ProviderKey<Public>,
    ml_dsa_87: ProviderKey<Public>,
    algorithm: ClassicalAlgorithm,
}

impl ParsedSigningKeys {
    fn verify(&self, bytes: &[u8], signatures: &DualSignatures) -> Result<()> {
        self.classical.verify(bytes, &signatures.classical, self.algorithm.digest())?;
        self.ml_dsa_87.verify(bytes, &signatures.ml_dsa_87, None)
    }
}

#[derive(Clone)]
struct DualSignatures {
    classical: Vec<u8>,
    ml_dsa_87: Vec<u8>,
}

impl DualSignatures {
    fn encode(&self, value: &mut Canonical) -> Result<()> {
        if self.classical.is_empty() || self.classical.len() > MAX_SIGNATURE_BYTES || self.ml_dsa_87.len() != 4627 {
            return Err(AuthorityError::InvalidSignature);
        }
        value.bytes(&self.classical)?;
        value.bytes(&self.ml_dsa_87)
    }
    fn decode(value: &mut Decoder<'_>) -> Result<Self> {
        let signatures = Self { classical: value.bytes(MAX_SIGNATURE_BYTES)?.to_vec(), ml_dsa_87: value.bytes(4627)?.to_vec() };
        if signatures.classical.is_empty() || signatures.ml_dsa_87.len() != 4627 { return Err(AuthorityError::InvalidSignature); }
        Ok(signatures)
    }
}

#[derive(Clone)]
struct OfflineSignatures { dual: DualSignatures, slh_dsa: Vec<u8> }

impl OfflineSignatures {
    fn encode(&self, value: &mut Canonical) -> Result<()> {
        self.dual.encode(value)?;
        if self.slh_dsa.len() != 29792 { return Err(AuthorityError::InvalidSignature); }
        value.bytes(&self.slh_dsa)
    }
    fn decode(value: &mut Decoder<'_>) -> Result<Self> {
        let dual = DualSignatures::decode(value)?;
        let slh_dsa = value.bytes(29792)?.to_vec();
        if slh_dsa.len() != 29792 { return Err(AuthorityError::InvalidSignature); }
        Ok(Self { dual, slh_dsa })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RootAnchor {
    pub root_id: String,
    pub tenant: String,
    pub audience: String,
    pub key_ids: KeyIdentifiers,
    pub keys: PublicSigningKeys,
    pub slh_dsa_key_id: String,
    pub slh_dsa_sha2_256s_spki_der: Vec<u8>,
}

impl RootAnchor {
    fn encode(&self, value: &mut Canonical) -> Result<()> {
        value.identifier(&self.root_id)?;
        value.identifier(&self.tenant)?;
        value.identifier(&self.audience)?;
        self.key_ids.encode(value)?;
        self.keys.encode(value)?;
        if self.slh_dsa_key_id == self.key_ids.classical || self.slh_dsa_key_id == self.key_ids.ml_dsa_87
            || self.slh_dsa_sha2_256s_spki_der.len() > MAX_KEY_DER_BYTES
        { return Err(AuthorityError::InvalidKey); }
        value.identifier("SLH-DSA-SHA2-256s")?;
        value.identifier(&self.slh_dsa_key_id)?;
        value.bytes(&self.slh_dsa_sha2_256s_spki_der)
    }
    fn decode(value: &mut Decoder<'_>) -> Result<Self> {
        let root_id = value.identifier()?;
        let tenant = value.identifier()?;
        let audience = value.identifier()?;
        let key_ids = KeyIdentifiers::decode(value)?;
        let keys = PublicSigningKeys::decode(value)?;
        if value.identifier()? != "SLH-DSA-SHA2-256s" { return Err(AuthorityError::InvalidKey); }
        Ok(Self { root_id, tenant, audience, key_ids, keys, slh_dsa_key_id: value.identifier()?, slh_dsa_sha2_256s_spki_der: value.bytes(MAX_KEY_DER_BYTES)?.to_vec() })
    }
    fn parse(&self, provider: &Arc<AuthorityProvider>) -> Result<ParsedRoot> {
        let mut canonical = Canonical::new(6);
        self.encode(&mut canonical)?;
        canonical.finish()?;
        Ok(ParsedRoot {
            anchor: self.clone(),
            keys: self.keys.parse(provider)?,
            slh_dsa: provider.public_key(&self.slh_dsa_sha2_256s_spki_der, OFFLINE_ALGORITHM)?,
        })
    }
}

struct ParsedRoot { anchor: RootAnchor, keys: ParsedSigningKeys, slh_dsa: ProviderKey<Public> }

impl ParsedRoot {
    fn verify(&self, bytes: &[u8], signatures: &OfflineSignatures) -> Result<()> {
        self.keys.verify(bytes, &signatures.dual)?;
        self.slh_dsa.verify(bytes, &signatures.slh_dsa, None)
    }
}

/// Provision these two anchors through the existing owner's independent root
/// store. Neither anchor is accepted from the peer-proof or checkpoint channel.
#[derive(Clone)]
pub struct TrustedRoots {
    pub authority: RootAnchor,
    pub recovery: RootAnchor,
}

impl TrustedRoots {
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if !independent_roots(&self.authority, &self.recovery)
            || self.authority.tenant != self.recovery.tenant
            || self.authority.audience != self.recovery.audience
        { return Err(AuthorityError::InvalidKey); }
        let mut value = Canonical::new(9);
        value.identifier("webrtc-independently-provisioned-roots")?;
        value.integer(1);
        self.authority.encode(&mut value)?;
        self.recovery.encode(&mut value)?;
        value.finish()
    }

    /// The expected digest is supplied by the owner's independent provisioning
    /// channel. Never take it from the same file, signaling message, or peer.
    pub fn from_pinned_bytes(bytes: &[u8], expected_sha512: &[u8; 64]) -> Result<Self> {
        if bytes.len() > MAX_CANONICAL_BYTES || !nonzero(expected_sha512)
            || sha512(bytes) != *expected_sha512
        { return Err(AuthorityError::InvalidKey); }
        let mut value = Decoder::new(bytes, 9, MAX_CANONICAL_BYTES)?;
        if value.identifier()? != "webrtc-independently-provisioned-roots" || value.integer()? != 1 {
            return Err(AuthorityError::InvalidEncoding);
        }
        let roots = Self { authority: RootAnchor::decode(&mut value)?, recovery: RootAnchor::decode(&mut value)? };
        value.finish()?;
        if roots.to_bytes()?.as_slice() != bytes { return Err(AuthorityError::InvalidEncoding); }
        Ok(roots)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerRecord {
    pub identity: PeerIdentity,
    pub key_ids: KeyIdentifiers,
    pub keys: PublicSigningKeys,
    pub not_before: u64,
    pub not_after: u64,
}

impl PeerRecord {
    fn encode(&self, value: &mut Canonical) -> Result<()> {
        if self.not_before >= self.not_after { return Err(AuthorityError::Expired); }
        self.identity.encode(value)?;
        self.key_ids.encode(value)?;
        self.keys.encode(value)?;
        value.integer(self.not_before);
        value.integer(self.not_after);
        Ok(())
    }
    fn decode(value: &mut Decoder<'_>) -> Result<Self> {
        Ok(Self { identity: PeerIdentity::decode(value)?, key_ids: KeyIdentifiers::decode(value)?, keys: PublicSigningKeys::decode(value)?, not_before: value.integer()?, not_after: value.integer()? })
    }
}

#[derive(Clone)]
pub struct RecoveryRootRotation {
    pub retired: RootAnchor,
    pub replacement: RootAnchor,
}

#[derive(Clone)]
pub struct AuthorityCheckpoint {
    pub root_id: String,
    pub root_key_ids: KeyIdentifiers,
    pub root_classical_algorithm: ClassicalAlgorithm,
    pub root_slh_dsa_key_id: String,
    pub tenant: String,
    pub audience: String,
    pub trust_epoch: u64,
    pub previous_state_sha512: [u8; 64],
    pub issued_at: u64,
    pub expires_at: u64,
    pub minimum_payload_epoch: u64,
    pub peers: Vec<PeerRecord>,
    pub revoked_key_ids: BTreeSet<String>,
    pub revoked_sessions: BTreeSet<[u8; 32]>,
    pub replacement_root: Option<RootAnchor>,
    pub recovery_rotation: Option<RecoveryRootRotation>,
    pub recovery: bool,
}

impl AuthorityCheckpoint {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        if self.trust_epoch == 0 || self.minimum_payload_epoch == 0 || self.issued_at >= self.expires_at
            || self.expires_at - self.issued_at > 366 * 86400 || self.peers.len() > MAX_ISSUERS
            || self.revoked_key_ids.len() > MAX_REVOCATIONS || self.revoked_sessions.len() > MAX_REVOCATIONS
            || (self.recovery && (self.replacement_root.is_none() || self.recovery_rotation.is_some()))
        { return Err(AuthorityError::InvalidEncoding); }
        let mut value = Canonical::new(4);
        value.identifier("webrtc-offline-authority-checkpoint")?;
        value.integer(1);
        value.identifier(&self.root_id)?;
        self.root_key_ids.encode(&mut value)?;
        value.identifier(self.root_classical_algorithm.name())?;
        value.identifier("ML-DSA-87")?;
        value.identifier("SLH-DSA-SHA2-256s")?;
        value.identifier(&self.root_slh_dsa_key_id)?;
        value.identifier(&self.tenant)?;
        value.identifier(&self.audience)?;
        value.integer(self.trust_epoch);
        value.bytes(&self.previous_state_sha512)?;
        value.integer(self.issued_at);
        value.integer(self.expires_at);
        value.integer(self.minimum_payload_epoch);
        value.integer(u64::from(self.recovery));
        let mut peers: Vec<_> = self.peers.iter().collect();
        peers.sort_by(|left, right| left.identity.cmp(&right.identity));
        value.integer(peers.len() as u64);
        let mut previous = None;
        for peer in peers {
            if previous == Some(&peer.identity) { return Err(AuthorityError::InvalidEncoding); }
            peer.encode(&mut value)?;
            previous = Some(&peer.identity);
        }
        value.integer(self.revoked_key_ids.len() as u64);
        for key in &self.revoked_key_ids { value.identifier(key)?; }
        value.integer(self.revoked_sessions.len() as u64);
        for session in &self.revoked_sessions {
            if !nonzero(session) { return Err(AuthorityError::InvalidEncoding); }
            value.bytes(session)?;
        }
        value.integer(u64::from(self.replacement_root.is_some()));
        if let Some(root) = &self.replacement_root { root.encode(&mut value)?; }
        value.integer(u64::from(self.recovery_rotation.is_some()));
        if let Some(rotation) = &self.recovery_rotation {
            rotation.retired.encode(&mut value)?;
            rotation.replacement.encode(&mut value)?;
        }
        value.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut value = Decoder::new(bytes, 4, MAX_CANONICAL_BYTES)?;
        if value.identifier()? != "webrtc-offline-authority-checkpoint" || value.integer()? != 1 { return Err(AuthorityError::InvalidEncoding); }
        let root_id = value.identifier()?;
        let root_key_ids = KeyIdentifiers::decode(&mut value)?;
        let root_classical_algorithm = match value.identifier()?.as_str() {
            "Ed25519" => ClassicalAlgorithm::Ed25519,
            "ECDSA-P384-SHA384" => ClassicalAlgorithm::EcdsaP384Sha384,
            _ => return Err(AuthorityError::InvalidKey),
        };
        if value.identifier()? != "ML-DSA-87" || value.identifier()? != "SLH-DSA-SHA2-256s" {
            return Err(AuthorityError::InvalidKey);
        }
        let root_slh_dsa_key_id = value.identifier()?;
        let tenant = value.identifier()?;
        let audience = value.identifier()?;
        let trust_epoch = value.integer()?;
        let previous_state_sha512 = value.fixed()?;
        let issued_at = value.integer()?;
        let expires_at = value.integer()?;
        let minimum_payload_epoch = value.integer()?;
        let recovery = value.count(1)? == 1;
        let count = value.count(MAX_ISSUERS)?;
        let mut peers = Vec::with_capacity(count);
        for _ in 0..count { peers.push(PeerRecord::decode(&mut value)?); }
        let count = value.count(MAX_REVOCATIONS)?;
        let mut revoked_key_ids = BTreeSet::new();
        for _ in 0..count { if !revoked_key_ids.insert(value.identifier()?) { return Err(AuthorityError::InvalidEncoding); } }
        let count = value.count(MAX_REVOCATIONS)?;
        let mut revoked_sessions = BTreeSet::new();
        for _ in 0..count { if !revoked_sessions.insert(value.fixed()?) { return Err(AuthorityError::InvalidEncoding); } }
        let replacement_root = if value.count(1)? == 1 { Some(RootAnchor::decode(&mut value)?) } else { None };
        let recovery_rotation = if value.count(1)? == 1 {
            Some(RecoveryRootRotation { retired: RootAnchor::decode(&mut value)?, replacement: RootAnchor::decode(&mut value)? })
        } else { None };
        value.finish()?;
        let checkpoint = Self { root_id, root_key_ids, root_classical_algorithm, root_slh_dsa_key_id, tenant, audience, trust_epoch, previous_state_sha512,
            issued_at, expires_at, minimum_payload_epoch, peers, revoked_key_ids, revoked_sessions, replacement_root, recovery_rotation, recovery };
        if checkpoint.canonical_bytes()?.as_slice() != bytes { return Err(AuthorityError::InvalidEncoding); }
        Ok(checkpoint)
    }
}

#[derive(Clone)]
pub struct SignedCheckpoint {
    checkpoint: AuthorityCheckpoint,
    signatures: OfflineSignatures,
    replacement_proof: Option<OfflineSignatures>,
    recovery_rotation_proofs: Option<(OfflineSignatures, OfflineSignatures)>,
}

impl SignedCheckpoint {
    pub fn checkpoint(&self) -> &AuthorityCheckpoint { &self.checkpoint }
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut value = Canonical::wire(5);
        value.bytes(&self.checkpoint.canonical_bytes()?)?;
        self.signatures.encode(&mut value)?;
        value.integer(u64::from(self.replacement_proof.is_some()));
        if let Some(proof) = &self.replacement_proof { proof.encode(&mut value)?; }
        value.integer(u64::from(self.recovery_rotation_proofs.is_some()));
        if let Some((retired, replacement)) = &self.recovery_rotation_proofs {
            retired.encode(&mut value)?;
            replacement.encode(&mut value)?;
        }
        // A simultaneous authority/recovery rotation has four triple signatures.
        if value.0.len() > MAX_WIRE_BYTES { return Err(AuthorityError::InvalidEncoding); }
        Ok(value.0)
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut value = Decoder::new(bytes, 5, MAX_WIRE_BYTES)?;
        let checkpoint = AuthorityCheckpoint::decode(value.bytes(MAX_CANONICAL_BYTES)?)?;
        let signatures = OfflineSignatures::decode(&mut value)?;
        let replacement_proof = if value.count(1)? == 1 { Some(OfflineSignatures::decode(&mut value)?) } else { None };
        let recovery_rotation_proofs = if value.count(1)? == 1 {
            Some((OfflineSignatures::decode(&mut value)?, OfflineSignatures::decode(&mut value)?))
        } else { None };
        value.finish()?;
        let signed = Self { checkpoint, signatures, replacement_proof, recovery_rotation_proofs };
        if signed.to_bytes()?.as_slice() != bytes { return Err(AuthorityError::InvalidEncoding); }
        Ok(signed)
    }
}

struct SigningPair {
    classical: ProviderKey<Private>,
    ml_dsa_87: ProviderKey<Private>,
    algorithm: ClassicalAlgorithm,
}

impl SigningPair {
    fn generate(provider: &Arc<AuthorityProvider>, algorithm: ClassicalAlgorithm) -> Result<Self> {
        let classical = provider.generate_key(algorithm.key_name(),
            if algorithm == ClassicalAlgorithm::EcdsaP384Sha384 { Some(Nid::SECP384R1) } else { None })?;
        classical.require_classical(algorithm)?;
        let ml_dsa_87 = provider.generate_key(PQ_ALGORITHM, None)?;
        Ok(Self { classical, ml_dsa_87, algorithm })
    }
    fn from_der(provider: &Arc<AuthorityProvider>, algorithm: ClassicalAlgorithm, classical: &[u8], pq: &[u8]) -> Result<Self> {
        let classical = provider.private_key(classical, algorithm.key_name())?;
        classical.require_classical(algorithm)?;
        let ml_dsa_87 = provider.private_key(pq, PQ_ALGORITHM)?;
        Ok(Self { classical, ml_dsa_87, algorithm })
    }
    fn public_keys(&self) -> Result<PublicSigningKeys> {
        Ok(PublicSigningKeys {
            classical_algorithm: self.algorithm,
            classical_spki_der: self.classical.public_der()?,
            ml_dsa_87_spki_der: self.ml_dsa_87.public_der()?,
        })
    }
    fn sign(&self, bytes: &[u8]) -> Result<DualSignatures> {
        Ok(DualSignatures { classical: self.classical.sign(bytes, self.algorithm.digest())?, ml_dsa_87: self.ml_dsa_87.sign(bytes, None)? })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignerCustodyScope {
    pub tenant: String,
    pub audience: String,
    pub trust_epoch: u64,
}

impl SignerCustodyScope {
    fn encode(&self, value: &mut Canonical) -> Result<()> {
        if self.trust_epoch == 0 { return Err(AuthorityError::StaleEpoch); }
        value.identifier(&self.tenant)?;
        value.identifier(&self.audience)?;
        value.integer(self.trust_epoch);
        Ok(())
    }
}

fn peer_custody_context(identity: &PeerIdentity, ids: &KeyIdentifiers, algorithm: ClassicalAlgorithm,
    scope: &SignerCustodyScope) -> Result<Vec<u8>>
{
    let mut value = Canonical::new(10);
    value.identifier("webrtc-peer-signing-key-custody")?;
    value.integer(1);
    value.identifier("HKDF-SHA512/AES-256-GCM")?;
    scope.encode(&mut value)?;
    identity.encode(&mut value)?;
    ids.encode(&mut value)?;
    value.identifier(algorithm.name())?;
    value.identifier("ML-DSA-87")?;
    value.finish()
}

fn offline_custody_context(anchor: &RootAnchor, scope: &SignerCustodyScope) -> Result<Vec<u8>> {
    if anchor.tenant != scope.tenant || anchor.audience != scope.audience { return Err(AuthorityError::WrongContext); }
    let mut value = Canonical::new(10);
    value.identifier("webrtc-offline-signing-key-custody")?;
    value.integer(1);
    value.identifier("HKDF-SHA512/AES-256-GCM")?;
    scope.encode(&mut value)?;
    anchor.encode(&mut value)?;
    value.finish()
}

fn private_bundle(keys: &[&ProviderKey<Private>]) -> Result<Zeroizing<Vec<u8>>> {
    if !(2..=3).contains(&keys.len()) { return Err(AuthorityError::InvalidKey); }
    // Reserve the complete bounded capacity before adding secret material so
    // Vec growth never leaves an unwiped previous allocation.
    let mut value = Zeroizing::new(Vec::with_capacity(MAX_PRIVATE_BUNDLE_BYTES));
    value.extend_from_slice(CANONICAL_DOMAIN);
    value.push(12);
    value.extend_from_slice(&(keys.len() as u64).to_be_bytes());
    for key in keys {
        let der = key.private_der()?;
        value.extend_from_slice(&(der.len() as u32).to_be_bytes());
        value.extend_from_slice(&der);
    }
    if value.len() > MAX_PRIVATE_BUNDLE_BYTES { return Err(AuthorityError::InvalidKey); }
    Ok(value)
}

fn capsule_aad(context: &[u8], salt: &[u8; 32], nonce: &[u8; 12]) -> Result<Vec<u8>> {
    let mut value = Canonical::new(13);
    value.identifier("webrtc-signing-key-capsule")?;
    value.integer(1);
    value.identifier("HKDF-SHA512/AES-256-GCM")?;
    value.bytes(context)?;
    value.bytes(salt)?;
    value.bytes(nonce)?;
    value.finish()
}

fn seal_private_bundle(provider: &AuthorityProvider, context: &[u8], bundle: &[u8], unlock: &[u8; 32]) -> Result<Vec<u8>> {
    if bundle.is_empty() || bundle.len() > MAX_PRIVATE_BUNDLE_BYTES { return Err(AuthorityError::InvalidKey); }
    let mut salt = [0; 32];
    let mut nonce = [0; 12];
    if unsafe { RAND_bytes_ex(provider.context.as_ptr(), salt.as_mut_ptr(), salt.len(), 256) } != 1
        || unsafe { RAND_bytes_ex(provider.context.as_ptr(), nonce.as_mut_ptr(), nonce.len(), 256) } != 1
    { return Err(AuthorityError::UnsupportedProvider); }
    let aad = capsule_aad(context, &salt, &nonce)?;
    let key = provider.wrapping_key(unlock, &salt, &aad)?;
    let cipher = provider.custody_cipher()?;
    let mut encryption = CipherCtx::new().map_err(|_| AuthorityError::UnsupportedProvider)?;
    encryption.encrypt_init(Some(&cipher), Some(&*key), Some(&nonce)).map_err(|_| AuthorityError::Custody)?;
    encryption.cipher_update(&aad, None).map_err(|_| AuthorityError::Custody)?;
    let mut ciphertext = vec![0; bundle.len() + 16];
    let written = encryption.cipher_update(bundle, Some(&mut ciphertext)).map_err(|_| AuthorityError::Custody)?;
    let remaining = encryption.cipher_final(&mut ciphertext[written..]).map_err(|_| AuthorityError::Custody)?;
    if written + remaining != bundle.len() { return Err(AuthorityError::Custody); }
    ciphertext.truncate(bundle.len());
    let mut tag = [0; 16];
    encryption.tag(&mut tag).map_err(|_| AuthorityError::Custody)?;
    let mut value = Canonical::new(11);
    value.bytes(&aad)?;
    value.bytes(&ciphertext)?;
    value.bytes(&tag)?;
    let capsule = value.finish()?;
    if capsule.len() > MAX_CAPSULE_BYTES { return Err(AuthorityError::InvalidEncoding); }
    Ok(capsule)
}

fn open_private_bundle(provider: &AuthorityProvider, expected_context: &[u8], capsule: &[u8], unlock: &[u8; 32])
    -> Result<Zeroizing<Vec<u8>>>
{
    let mut wire = Decoder::new(capsule, 11, MAX_CAPSULE_BYTES)?;
    let aad = wire.bytes(MAX_CAPSULE_BYTES)?;
    let ciphertext = wire.bytes(MAX_PRIVATE_BUNDLE_BYTES)?;
    let tag: [u8; 16] = wire.fixed()?;
    wire.finish()?;
    if ciphertext.is_empty() { return Err(AuthorityError::InvalidEncoding); }
    let mut header = Decoder::new(aad, 13, MAX_CAPSULE_BYTES)?;
    if header.identifier()? != "webrtc-signing-key-capsule" || header.integer()? != 1
        || header.identifier()? != "HKDF-SHA512/AES-256-GCM"
        || header.bytes(MAX_CAPSULE_BYTES)? != expected_context
    { return Err(AuthorityError::WrongContext); }
    let salt: [u8; 32] = header.fixed()?;
    let nonce: [u8; 12] = header.fixed()?;
    header.finish()?;
    if capsule_aad(expected_context, &salt, &nonce)?.as_slice() != aad { return Err(AuthorityError::InvalidEncoding); }
    let key = provider.wrapping_key(unlock, &salt, aad)?;
    let cipher = provider.custody_cipher()?;
    let mut decryption = CipherCtx::new().map_err(|_| AuthorityError::UnsupportedProvider)?;
    decryption.decrypt_init(Some(&cipher), Some(&*key), Some(&nonce)).map_err(|_| AuthorityError::Custody)?;
    decryption.cipher_update(aad, None).map_err(|_| AuthorityError::Custody)?;
    decryption.set_tag(&tag).map_err(|_| AuthorityError::Custody)?;
    let mut plaintext = Zeroizing::new(vec![0; ciphertext.len() + 16]);
    let written = decryption.cipher_update(ciphertext, Some(&mut plaintext)).map_err(|_| AuthorityError::Custody)?;
    let remaining = decryption.cipher_final(&mut plaintext[written..]).map_err(|_| AuthorityError::Custody)?;
    if written + remaining != ciphertext.len() { return Err(AuthorityError::Custody); }
    plaintext.truncate(ciphertext.len());
    Ok(plaintext)
}

/// Private keys stay with this non-serializable, non-Debug signer. DER entry
/// points import volatile memory; persisted keys use authenticated capsules.
pub struct PeerSigner {
    identity: PeerIdentity,
    key_ids: KeyIdentifiers,
    keys: SigningPair,
}

impl PeerSigner {
    pub fn generate(provider: Arc<AuthorityProvider>, identity: PeerIdentity, key_ids: KeyIdentifiers,
        algorithm: ClassicalAlgorithm) -> Result<Self>
    {
        let mut value = Canonical::new(7);
        identity.encode(&mut value)?;
        key_ids.encode(&mut value)?;
        let keys = SigningPair::generate(&provider, algorithm)?;
        Ok(Self { identity, key_ids, keys })
    }

    pub fn from_der(provider: Arc<AuthorityProvider>, identity: PeerIdentity, key_ids: KeyIdentifiers,
        algorithm: ClassicalAlgorithm, classical_private_der: &[u8], ml_dsa_87_private_der: &[u8]) -> Result<Self>
    {
        let mut encoding = Canonical::new(7);
        identity.encode(&mut encoding)?;
        key_ids.encode(&mut encoding)?;
        let keys = SigningPair::from_der(&provider, algorithm, classical_private_der, ml_dsa_87_private_der)?;
        Ok(Self { identity, key_ids, keys })
    }
    pub fn identity(&self) -> &PeerIdentity { &self.identity }
    pub fn key_ids(&self) -> &KeyIdentifiers { &self.key_ids }
    pub fn public_keys(&self) -> Result<PublicSigningKeys> { self.keys.public_keys() }

    pub fn seal(&self, scope: &SignerCustodyScope, unlock_key: &[u8; 32]) -> Result<Vec<u8>> {
        let context = peer_custody_context(&self.identity, &self.key_ids, self.keys.algorithm, scope)?;
        let bundle = private_bundle(&[&self.keys.classical, &self.keys.ml_dsa_87])?;
        seal_private_bundle(&self.keys.classical.provider, &context, &bundle, unlock_key)
    }

    pub fn open_sealed(provider: Arc<AuthorityProvider>, identity: PeerIdentity, key_ids: KeyIdentifiers,
        algorithm: ClassicalAlgorithm, scope: &SignerCustodyScope, capsule: &[u8], unlock_key: &[u8; 32]) -> Result<Self>
    {
        let context = peer_custody_context(&identity, &key_ids, algorithm, scope)?;
        let bundle = open_private_bundle(&provider, &context, capsule, unlock_key)?;
        let mut value = Decoder::new(&bundle, 12, MAX_PRIVATE_BUNDLE_BYTES)?;
        if value.count(3)? != 2 { return Err(AuthorityError::InvalidKey); }
        let classical = value.bytes(MAX_KEY_DER_BYTES)?;
        let ml_dsa_87 = value.bytes(MAX_KEY_DER_BYTES)?;
        value.finish()?;
        Self::from_der(provider, identity, key_ids, algorithm, classical, ml_dsa_87)
    }
}

pub struct OfflineSigner {
    anchor: RootAnchor,
    keys: SigningPair,
    slh_dsa: ProviderKey<Private>,
}

impl OfflineSigner {
    pub fn generate(provider: Arc<AuthorityProvider>, root_id: String, tenant: String, audience: String,
        key_ids: KeyIdentifiers, slh_dsa_key_id: String, algorithm: ClassicalAlgorithm) -> Result<Self>
    {
        valid_identifier(&root_id)?;
        valid_identifier(&tenant)?;
        valid_identifier(&audience)?;
        valid_identifier(&slh_dsa_key_id)?;
        let mut value = Canonical::new(7);
        key_ids.encode(&mut value)?;
        if slh_dsa_key_id == key_ids.classical || slh_dsa_key_id == key_ids.ml_dsa_87 { return Err(AuthorityError::InvalidKey); }
        let keys = SigningPair::generate(&provider, algorithm)?;
        let slh_dsa = provider.generate_key(OFFLINE_ALGORITHM, None)?;
        let anchor = RootAnchor { root_id, tenant, audience, key_ids, keys: keys.public_keys()?,
            slh_dsa_key_id, slh_dsa_sha2_256s_spki_der: slh_dsa.public_der()? };
        Ok(Self { anchor, keys, slh_dsa })
    }

    pub fn from_der(provider: Arc<AuthorityProvider>, anchor: RootAnchor, classical_private_der: &[u8],
        ml_dsa_87_private_der: &[u8], slh_dsa_sha2_256s_private_der: &[u8]) -> Result<Self>
    {
        anchor.parse(&provider)?;
        let keys = SigningPair::from_der(&provider, anchor.keys.classical_algorithm, classical_private_der, ml_dsa_87_private_der)?;
        let slh_dsa = provider.private_key(slh_dsa_sha2_256s_private_der, OFFLINE_ALGORITHM)?;
        if keys.public_keys()? != anchor.keys || slh_dsa.public_der()? != anchor.slh_dsa_sha2_256s_spki_der {
            return Err(AuthorityError::InvalidKey);
        }
        Ok(Self { anchor, keys, slh_dsa })
    }
    pub fn anchor(&self) -> &RootAnchor { &self.anchor }
    pub fn seal(&self, scope: &SignerCustodyScope, unlock_key: &[u8; 32]) -> Result<Vec<u8>> {
        let context = offline_custody_context(&self.anchor, scope)?;
        let bundle = private_bundle(&[&self.keys.classical, &self.keys.ml_dsa_87, &self.slh_dsa])?;
        seal_private_bundle(&self.keys.classical.provider, &context, &bundle, unlock_key)
    }

    pub fn open_sealed(provider: Arc<AuthorityProvider>, anchor: RootAnchor, scope: &SignerCustodyScope,
        capsule: &[u8], unlock_key: &[u8; 32]) -> Result<Self>
    {
        anchor.parse(&provider)?;
        let context = offline_custody_context(&anchor, scope)?;
        let bundle = open_private_bundle(&provider, &context, capsule, unlock_key)?;
        let mut value = Decoder::new(&bundle, 12, MAX_PRIVATE_BUNDLE_BYTES)?;
        if value.count(3)? != 3 { return Err(AuthorityError::InvalidKey); }
        let classical = value.bytes(MAX_KEY_DER_BYTES)?;
        let ml_dsa_87 = value.bytes(MAX_KEY_DER_BYTES)?;
        let slh_dsa = value.bytes(MAX_KEY_DER_BYTES)?;
        value.finish()?;
        Self::from_der(provider, anchor, classical, ml_dsa_87, slh_dsa)
    }

    fn sign(&self, bytes: &[u8]) -> Result<OfflineSignatures> {
        Ok(OfflineSignatures { dual: self.keys.sign(bytes)?, slh_dsa: self.slh_dsa.sign(bytes, None)? })
    }
    pub fn issue(&self, checkpoint: AuthorityCheckpoint, replacement: Option<&OfflineSigner>) -> Result<SignedCheckpoint> {
        self.issue_with_recovery_rotation(checkpoint, replacement, None, None)
    }

    pub fn issue_with_recovery_rotation(&self, checkpoint: AuthorityCheckpoint, replacement: Option<&OfflineSigner>,
        recovery: Option<&OfflineSigner>, replacement_recovery: Option<&OfflineSigner>) -> Result<SignedCheckpoint>
    {
        if checkpoint.root_id != self.anchor.root_id || checkpoint.root_key_ids != self.anchor.key_ids
            || checkpoint.root_classical_algorithm != self.anchor.keys.classical_algorithm
            || checkpoint.root_slh_dsa_key_id != self.anchor.slh_dsa_key_id || checkpoint.tenant != self.anchor.tenant
            || checkpoint.audience != self.anchor.audience
        { return Err(AuthorityError::WrongContext); }
        match (&checkpoint.replacement_root, replacement) {
            (Some(expected), Some(signer)) if expected == signer.anchor() => {},
            (None, None) => {},
            _ => return Err(AuthorityError::InvalidKey),
        }
        match (&checkpoint.recovery_rotation, recovery, replacement_recovery) {
            (Some(rotation), Some(retired), Some(next))
                if !checkpoint.recovery && &rotation.retired == retired.anchor() && &rotation.replacement == next.anchor() => {},
            (None, None, None) => {},
            _ => return Err(AuthorityError::InvalidKey),
        }
        let bytes = checkpoint.canonical_bytes()?;
        let signatures = self.sign(&bytes)?;
        let replacement_proof = replacement.map(|signer| signer.sign(&bytes)).transpose()?;
        let recovery_rotation_proofs = match (recovery, replacement_recovery) {
            (Some(retired), Some(next)) => Some((retired.sign(&bytes)?, next.sign(&bytes)?)),
            (None, None) => None,
            _ => return Err(AuthorityError::InvalidKey),
        };
        Ok(SignedCheckpoint { checkpoint, signatures, replacement_proof, recovery_rotation_proofs })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthorityHead {
    pub epoch: u64,
    pub state_sha512: [u8; 64],
}

impl Default for AuthorityHead {
    fn default() -> Self { Self { epoch: 0, state_sha512: [0; 64] } }
}

/// The existing owner-custody backend must durably compare-and-swap its head
/// together with the signed record. Errors disable the live store until reload.
pub trait AuthorityCustody: Send + Sync {
    fn load(&self) -> Result<(AuthorityHead, Vec<Vec<u8>>)>;
    fn commit(&self, expected: AuthorityHead, next: AuthorityHead, signed_record: &[u8]) -> Result<()>;
}

struct CustodyFiles {
    anchor: File,
    journal: File,
    head: AuthorityHead,
    committed_bytes: u64,
    faulted: bool,
}

/// Keep the independently opened anchor outside the journal's backup/recovery
/// domain. Both handles must originate in the owner's protected custody, never
/// in peer input. The lifetime locks exclude another cooperating writer.
pub struct FileAuthorityCustody { files: Mutex<CustodyFiles> }

/// Open an existing owner-custody file without following a link in any path
/// component. This never creates, truncates, or repairs provisioning material.
#[cfg(unix)]
pub fn open_owner_custody_file(path: &Path, write: bool, secret: bool) -> Result<File> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::path::Component;
    if !path.is_absolute() || path.as_os_str().as_bytes().len() > 4096 {
        return Err(AuthorityError::Custody);
    }
    let mut components = path.components();
    if components.next() != Some(Component::RootDir) { return Err(AuthorityError::Custody); }
    let names: Vec<_> = components.collect();
    if names.is_empty() || names.len() > 128 { return Err(AuthorityError::Custody); }
    let user = unsafe { libc::geteuid() };
    let descriptor = unsafe { libc::open(c"/".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if descriptor < 0 { return Err(AuthorityError::Custody); }
    let mut directory = unsafe { File::from_raw_fd(descriptor) };
    let trusted = |file: &File, is_directory: bool, is_secret: bool| -> Result<()> {
        let metadata = file.metadata().map_err(|_| AuthorityError::Custody)?;
        if (metadata.uid() != user && metadata.uid() != 0) || metadata.mode() & 0o022 != 0
            || (is_secret && metadata.mode() & 0o077 != 0)
            || (is_directory && !metadata.is_dir())
            || (!is_directory && (!metadata.is_file() || metadata.nlink() != 1))
        { return Err(AuthorityError::Custody); }
        Ok(())
    };
    trusted(&directory, true, false)?;
    for (index, component) in names.iter().enumerate() {
        let Component::Normal(name) = component else { return Err(AuthorityError::Custody); };
        let name = CString::new(name.as_bytes()).map_err(|_| AuthorityError::Custody)?;
        let final_file = index + 1 == names.len();
        let access = if final_file && write { libc::O_RDWR } else { libc::O_RDONLY };
        let flags = access | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NOCTTY | libc::O_NONBLOCK
            | if final_file { 0 } else { libc::O_DIRECTORY };
        let descriptor = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags) };
        if descriptor < 0 { return Err(AuthorityError::Custody); }
        let file = unsafe { File::from_raw_fd(descriptor) };
        trusted(&file, !final_file, final_file && secret)?;
        if final_file { return Ok(file); }
        directory = file;
    }
    Err(AuthorityError::Custody)
}

#[cfg(windows)]
pub fn open_owner_custody_file(path: &Path, write: bool, secret: bool) -> Result<File> {
    windows_custody::open(path, write, secret)
}

#[cfg(not(any(unix, windows)))]
pub fn open_owner_custody_file(_path: &Path, _write: bool, _secret: bool) -> Result<File> {
    Err(AuthorityError::Custody)
}

#[cfg(windows)]
mod windows_custody {
    use super::{AuthorityError, File, Path, Result};
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::{Component, PathBuf, Prefix};
    use std::ptr;
    use windows_sys::Win32::Foundation::{
        ERROR_INSUFFICIENT_BUFFER, ERROR_NO_TOKEN, GENERIC_ALL, GENERIC_READ, GENERIC_WRITE,
        GetLastError, INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows_sys::Win32::Security::*;
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Storage::FileSystem::*;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
    };

    struct Descriptor(PSECURITY_DESCRIPTOR);
    impl Drop for Descriptor {
        fn drop(&mut self) { unsafe { LocalFree(self.0); } }
    }

    struct Sid(Vec<u32>);
    impl Sid {
        fn pointer(&self) -> PSID { self.0.as_ptr().cast_mut().cast() }
        fn copy(pointer: PSID) -> Result<Self> {
            if pointer.is_null() || unsafe { IsValidSid(pointer) } == 0 { return Err(AuthorityError::Custody); }
            let length = unsafe { GetLengthSid(pointer) } as usize;
            if length < 8 || length > SECURITY_MAX_SID_SIZE as usize { return Err(AuthorityError::Custody); }
            let mut sid = Self(vec![0; length.div_ceil(4)]);
            unsafe { ptr::copy_nonoverlapping(pointer.cast::<u8>(), sid.0.as_mut_ptr().cast::<u8>(), length); }
            Ok(sid)
        }
        fn well_known(kind: WELL_KNOWN_SID_TYPE) -> Result<Self> {
            let mut sid = Self(vec![0; (SECURITY_MAX_SID_SIZE as usize).div_ceil(4)]);
            let mut length = SECURITY_MAX_SID_SIZE;
            if unsafe { CreateWellKnownSid(kind, ptr::null_mut(), sid.0.as_mut_ptr().cast(), &mut length) } == 0 {
                return Err(AuthorityError::Custody);
            }
            Ok(sid)
        }
        fn account(name: &str) -> Result<Self> {
            let name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
            let mut length = 0;
            let mut domain_length = 0;
            let mut kind = 0;
            unsafe { LookupAccountNameW(ptr::null(), name.as_ptr(), ptr::null_mut(), &mut length,
                ptr::null_mut(), &mut domain_length, &mut kind); }
            if unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER || length < 8
                || length > SECURITY_MAX_SID_SIZE || domain_length > 256
            { return Err(AuthorityError::Custody); }
            let mut sid = Self(vec![0; (length as usize).div_ceil(4)]);
            let mut domain = vec![0; domain_length as usize];
            if unsafe { LookupAccountNameW(ptr::null(), name.as_ptr(), sid.0.as_mut_ptr().cast(), &mut length,
                domain.as_mut_ptr(), &mut domain_length, &mut kind) } == 0
            { return Err(AuthorityError::Custody); }
            Self::copy(sid.pointer())
        }
    }

    fn current_user() -> Result<Sid> {
        let mut token = ptr::null_mut();
        if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } == 0 {
            if unsafe { GetLastError() } != ERROR_NO_TOKEN
                || unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0
            { return Err(AuthorityError::Custody); }
        }
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        let mut length = 0;
        unsafe { GetTokenInformation(token.as_raw_handle(), TokenUser, ptr::null_mut(), 0, &mut length); }
        if unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER
            || length < std::mem::size_of::<TOKEN_USER>() as u32 || length > 65536
        { return Err(AuthorityError::Custody); }
        let mut buffer = vec![0_usize; (length as usize).div_ceil(std::mem::size_of::<usize>())];
        if unsafe { GetTokenInformation(token.as_raw_handle(), TokenUser, buffer.as_mut_ptr().cast(), length, &mut length) } == 0 {
            return Err(AuthorityError::Custody);
        }
        let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
        Sid::copy(user.User.Sid)
    }

    fn trusted_sid(sid: PSID, trusted: &[Sid]) -> bool {
        !sid.is_null() && unsafe { IsValidSid(sid) } != 0
            && trusted.iter().any(|candidate| unsafe { EqualSid(sid, candidate.pointer()) } != 0)
    }

    fn check(file: &File, directory: bool, secret: bool, trusted: &[Sid]) -> Result<()> {
        let mut information = BY_HANDLE_FILE_INFORMATION::default();
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut information) } == 0
            || information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || (information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
            || (!directory && information.nNumberOfLinks != 1)
        { return Err(AuthorityError::Custody); }
        let mut owner = ptr::null_mut();
        let mut acl = ptr::null_mut();
        let mut descriptor = ptr::null_mut();
        if unsafe { GetSecurityInfo(file.as_raw_handle(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner, ptr::null_mut(), &mut acl, ptr::null_mut(), &mut descriptor) } != 0
        { return Err(AuthorityError::Custody); }
        let descriptor = Descriptor(descriptor);
        if descriptor.0.is_null() || !trusted_sid(owner, trusted) || acl.is_null() || unsafe { IsValidAcl(acl) } == 0 {
            return Err(AuthorityError::Custody);
        }
        let mut control = 0;
        let mut revision = 0;
        if unsafe { GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) } == 0
            || (!directory && control & SE_DACL_PROTECTED == 0)
        { return Err(AuthorityError::Custody); }
        // An unrelated account may create a different subdirectory on a shared
        // volume. It may not delete this held component, alter its ACL, write
        // file data/reparse metadata, or read a private signing key.
        let forbidden = GENERIC_ALL | GENERIC_WRITE | 0x0200_0000 | DELETE | WRITE_DAC | WRITE_OWNER
            | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA | FILE_DELETE_CHILD
            | if directory { 0 } else { FILE_APPEND_DATA }
            | if secret { GENERIC_READ | FILE_READ_DATA } else { 0 };
        for index in 0..u32::from(unsafe { (*acl).AceCount }) {
            let mut ace: *mut c_void = ptr::null_mut();
            if unsafe { GetAce(acl, index, &mut ace) } == 0 || ace.is_null() { return Err(AuthorityError::Custody); }
            let header = unsafe { &*ace.cast::<ACE_HEADER>() };
            if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 { continue; }
            match header.AceType {
                1 => continue, // ACCESS_DENIED_ACE_TYPE cannot grant a capability.
                0 => {},       // ACCESS_ALLOWED_ACE_TYPE.
                _ => return Err(AuthorityError::Custody),
            }
            if header.AceSize < 16 { return Err(AuthorityError::Custody); }
            let allowed = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
            let sid = ptr::addr_of!(allowed.SidStart).cast_mut().cast();
            let sid_length = unsafe { GetLengthSid(sid) } as usize;
            if sid_length < 8 || sid_length > SECURITY_MAX_SID_SIZE as usize
                || 8 + sid_length > usize::from(header.AceSize)
            { return Err(AuthorityError::Custody); }
            if allowed.Mask & forbidden != 0 && !trusted_sid(sid, trusted) { return Err(AuthorityError::Custody); }
        }
        Ok(())
    }

    pub(super) fn open(path: &Path, write: bool, secret: bool) -> Result<File> {
        let mut components = path.components();
        let Some(Component::Prefix(prefix)) = components.next() else { return Err(AuthorityError::Custody); };
        let Prefix::Disk(drive) = prefix.kind() else { return Err(AuthorityError::Custody); };
        if components.next() != Some(Component::RootDir) || !drive.is_ascii_alphabetic() {
            return Err(AuthorityError::Custody);
        }
        let names: Vec<_> = components.collect();
        if names.is_empty() || names.len() > 128 || path.as_os_str().encode_wide().count() > 32760 {
            return Err(AuthorityError::Custody);
        }
        let trusted = [current_user()?, Sid::well_known(WinLocalSystemSid)?,
            Sid::well_known(WinBuiltinAdministratorsSid)?, Sid::account(r"NT SERVICE\TrustedInstaller")?];
        let mut current = PathBuf::from(format!("\\\\?\\{}:\\", drive as char));
        let mut held_ancestors = Vec::new();
        for index in 0..=names.len() {
            if index != 0 {
                let Component::Normal(name) = names[index - 1] else { return Err(AuthorityError::Custody); };
                let encoded: Vec<_> = name.encode_wide().collect();
                if encoded.is_empty() || encoded.iter().any(|value| *value == 0 || *value == b':' as u16)
                    || matches!(encoded.last(), Some(&32) | Some(&46))
                { return Err(AuthorityError::Custody); }
                current.push(name);
            }
            let final_file = index == names.len();
            let encoded: Vec<_> = current.as_os_str().encode_wide().chain(Some(0)).collect();
            let access = READ_CONTROL | FILE_READ_ATTRIBUTES
                | if final_file { GENERIC_READ | if write { GENERIC_WRITE } else { 0 } } else { 0 };
            let share = FILE_SHARE_READ | if final_file { 0 } else { FILE_SHARE_WRITE };
            let handle = unsafe { CreateFileW(encoded.as_ptr(), access, share, ptr::null(), OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, ptr::null_mut()) };
            if handle == INVALID_HANDLE_VALUE { return Err(AuthorityError::Custody); }
            let file = unsafe { File::from_raw_handle(handle) };
            check(&file, !final_file, final_file && secret, &trusted)?;
            if final_file { return Ok(file); }
            // Excluding FILE_SHARE_DELETE holds every traversed directory in
            // place until the final file has been opened and checked.
            held_ancestors.push(file);
        }
        Err(AuthorityError::Custody)
    }
}

#[cfg(unix)]
fn custody_file_id(file: &File) -> Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let metadata = file.metadata().map_err(|_| AuthorityError::Custody)?;
    let user = unsafe { libc::geteuid() };
    if !metadata.is_file() || metadata.nlink() != 1 || metadata.mode() & 0o022 != 0
        || (metadata.uid() != user && metadata.uid() != 0)
    {
        return Err(AuthorityError::Custody);
    }
    Ok((metadata.dev(), metadata.ino()))
}

#[cfg(windows)]
fn custody_file_id(file: &File) -> Result<(u64, u64)> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, GetFileInformationByHandle,
    };
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut information) } == 0 {
        return Err(AuthorityError::Custody);
    }
    if information.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 || information.nNumberOfLinks != 1
        || !file.metadata().map_err(|_| AuthorityError::Custody)?.is_file()
    { return Err(AuthorityError::Custody); }
    Ok((u64::from(information.dwVolumeSerialNumber), (u64::from(information.nFileIndexHigh) << 32) | u64::from(information.nFileIndexLow)))
}

#[cfg(not(any(unix, windows)))]
fn custody_file_id(_file: &File) -> Result<(u64, u64)> { Err(AuthorityError::Custody) }

fn head_slot(head: AuthorityHead) -> [u8; HEAD_SLOT_BYTES] {
    let mut slot = [0; HEAD_SLOT_BYTES];
    slot[..8].copy_from_slice(HEAD_MAGIC);
    slot[8..16].copy_from_slice(&head.epoch.to_be_bytes());
    slot[16..80].copy_from_slice(&head.state_sha512);
    let checksum = sha512(&slot[..80]);
    slot[80..].copy_from_slice(&checksum);
    slot
}

fn decode_head_slot(slot: &[u8]) -> Option<AuthorityHead> {
    if slot.len() != HEAD_SLOT_BYTES || &slot[..8] != HEAD_MAGIC
        || sha512(&slot[..80]).as_slice() != &slot[80..]
    { return None; }
    let head = AuthorityHead {
        epoch: u64::from_be_bytes(slot[8..16].try_into().ok()?),
        state_sha512: slot[16..80].try_into().ok()?,
    };
    if head.epoch > MAX_CUSTODY_RECORDS || (head.epoch == 0) == nonzero(&head.state_sha512) { return None; }
    Some(head)
}

fn read_custody_head(anchor: &mut File) -> Result<AuthorityHead> {
    let length = anchor.metadata().map_err(|_| AuthorityError::Custody)?.len();
    if length < HEAD_SLOT_BYTES as u64 || length > (2 * HEAD_SLOT_BYTES) as u64 {
        return Err(AuthorityError::Custody);
    }
    anchor.seek(SeekFrom::Start(0)).map_err(|_| AuthorityError::Custody)?;
    let mut bytes = vec![0; length as usize];
    anchor.read_exact(&mut bytes).map_err(|_| AuthorityError::Custody)?;
    let first = decode_head_slot(&bytes[..HEAD_SLOT_BYTES]);
    let second = bytes.get(HEAD_SLOT_BYTES..2 * HEAD_SLOT_BYTES).and_then(decode_head_slot);
    match (first, second) {
        (Some(left), Some(right)) => {
            if left.epoch == right.epoch {
                if left != right { return Err(AuthorityError::Custody); }
                Ok(left)
            } else if left.epoch.abs_diff(right.epoch) == 1 {
                Ok(if left.epoch > right.epoch { left } else { right })
            } else { Err(AuthorityError::Custody) }
        },
        (Some(head), None) | (None, Some(head)) => Ok(head),
        (None, None) => Err(AuthorityError::Custody),
    }
}

fn read_custody_journal(journal: &mut File, head: AuthorityHead) -> Result<(Vec<Vec<u8>>, u64)> {
    let length = journal.metadata().map_err(|_| AuthorityError::Custody)?.len();
    if length > MAX_CUSTODY_BYTES || head.epoch > MAX_CUSTODY_RECORDS { return Err(AuthorityError::Custody); }
    journal.seek(SeekFrom::Start(0)).map_err(|_| AuthorityError::Custody)?;
    let mut records = Vec::with_capacity(head.epoch as usize);
    let mut position = 0_u64;
    let mut last_digest = [0; 64];
    for _ in 0..head.epoch {
        let mut encoded_length = [0; 4];
        journal.read_exact(&mut encoded_length).map_err(|_| AuthorityError::Custody)?;
        let record_length = u32::from_be_bytes(encoded_length) as usize;
        if record_length == 0 || record_length > MAX_WIRE_BYTES { return Err(AuthorityError::Custody); }
        position = position.checked_add(4 + record_length as u64).ok_or(AuthorityError::Custody)?;
        if position > length { return Err(AuthorityError::Custody); }
        let mut record = vec![0; record_length];
        journal.read_exact(&mut record).map_err(|_| AuthorityError::Custody)?;
        last_digest = sha512(&record);
        records.push(record);
    }
    if last_digest != head.state_sha512 { return Err(AuthorityError::StaleEpoch); }
    // A journal tail without a durable anchor is an interrupted commit. It is
    // never replayed or promoted; the next append truncates it under the lease.
    Ok((records, position))
}

impl FileAuthorityCustody {
    pub fn new(mut anchor: File, mut journal: File, independently_retained_minimum: AuthorityHead) -> Result<Self> {
        if custody_file_id(&anchor)? == custody_file_id(&journal)?
            || independently_retained_minimum.epoch > MAX_CUSTODY_RECORDS
            || (independently_retained_minimum.epoch == 0) == nonzero(&independently_retained_minimum.state_sha512)
        { return Err(AuthorityError::Custody); }
        anchor.try_lock().map_err(|_| AuthorityError::Custody)?;
        journal.try_lock().map_err(|_| AuthorityError::Custody)?;
        if anchor.metadata().map_err(|_| AuthorityError::Custody)?.len() == 0 {
            if independently_retained_minimum != AuthorityHead::default() { return Err(AuthorityError::StaleEpoch); }
            anchor.seek(SeekFrom::Start(0)).map_err(|_| AuthorityError::Custody)?;
            anchor.write_all(&head_slot(AuthorityHead::default())).map_err(|_| AuthorityError::Custody)?;
            anchor.sync_all().map_err(|_| AuthorityError::Custody)?;
        }
        let head = read_custody_head(&mut anchor)?;
        if head.epoch < independently_retained_minimum.epoch
            || (head.epoch == independently_retained_minimum.epoch && head != independently_retained_minimum)
        { return Err(AuthorityError::StaleEpoch); }
        let (_, committed_bytes) = read_custody_journal(&mut journal, head)?;
        Ok(Self { files: Mutex::new(CustodyFiles { anchor, journal, head, committed_bytes, faulted: false }) })
    }
}

impl AuthorityCustody for FileAuthorityCustody {
    fn load(&self) -> Result<(AuthorityHead, Vec<Vec<u8>>)> {
        let mut files = self.files.lock().map_err(|_| AuthorityError::Custody)?;
        if files.faulted || read_custody_head(&mut files.anchor)? != files.head { return Err(AuthorityError::Custody); }
        let head = files.head;
        let (records, committed_bytes) = read_custody_journal(&mut files.journal, head)?;
        if committed_bytes != files.committed_bytes { return Err(AuthorityError::Custody); }
        Ok((head, records))
    }

    fn commit(&self, expected: AuthorityHead, next: AuthorityHead, signed_record: &[u8]) -> Result<()> {
        let mut files = self.files.lock().map_err(|_| AuthorityError::Custody)?;
        if files.faulted || expected != files.head || read_custody_head(&mut files.anchor)? != expected {
            return Err(AuthorityError::StateConflict);
        }
        if next.epoch != expected.epoch.checked_add(1).ok_or(AuthorityError::StaleEpoch)?
            || next.epoch > MAX_CUSTODY_RECORDS || signed_record.is_empty() || signed_record.len() > MAX_WIRE_BYTES
            || next.state_sha512 != sha512(signed_record)
        { return Err(AuthorityError::InvalidEncoding); }
        let new_length = files.committed_bytes.checked_add(4 + signed_record.len() as u64).ok_or(AuthorityError::Custody)?;
        if new_length > MAX_CUSTODY_BYTES { return Err(AuthorityError::Custody); }
        // A partial durability failure poisons this handle. Reopening replays
        // whichever completely synced anchor is present before any use.
        files.faulted = true;
        let committed_bytes = files.committed_bytes;
        files.journal.set_len(committed_bytes).map_err(|_| AuthorityError::Custody)?;
        files.journal.seek(SeekFrom::Start(committed_bytes)).map_err(|_| AuthorityError::Custody)?;
        files.journal.write_all(&(signed_record.len() as u32).to_be_bytes()).map_err(|_| AuthorityError::Custody)?;
        files.journal.write_all(signed_record).map_err(|_| AuthorityError::Custody)?;
        files.journal.sync_all().map_err(|_| AuthorityError::Custody)?;
        files.anchor.seek(SeekFrom::Start((next.epoch % 2) * HEAD_SLOT_BYTES as u64)).map_err(|_| AuthorityError::Custody)?;
        files.anchor.write_all(&head_slot(next)).map_err(|_| AuthorityError::Custody)?;
        files.anchor.sync_all().map_err(|_| AuthorityError::Custody)?;
        files.head = next;
        files.committed_bytes = new_length;
        files.faulted = false;
        Ok(())
    }
}

struct ParsedPeer { record: PeerRecord, keys: ParsedSigningKeys }

struct AuthorityState {
    root: ParsedRoot,
    recovery: Arc<ParsedRoot>,
    head: AuthorityHead,
    issued_at: u64,
    expires_at: u64,
    minimum_payload_epoch: u64,
    peers: BTreeMap<PeerIdentity, Arc<ParsedPeer>>,
    revoked_key_ids: BTreeSet<String>,
    revoked_sessions: BTreeSet<[u8; 32]>,
    retired_key_digests: BTreeSet<[u8; 64]>,
}

fn independent_roots(left: &RootAnchor, right: &RootAnchor) -> bool {
    let left_ids = [&left.key_ids.classical, &left.key_ids.ml_dsa_87, &left.slh_dsa_key_id];
    let right_ids = [&right.key_ids.classical, &right.key_ids.ml_dsa_87, &right.slh_dsa_key_id];
    left.root_id != right.root_id && left_ids.iter().all(|key| !right_ids.contains(key))
        && left.keys.classical_spki_der != right.keys.classical_spki_der
        && left.keys.ml_dsa_87_spki_der != right.keys.ml_dsa_87_spki_der
        && left.slh_dsa_sha2_256s_spki_der != right.slh_dsa_sha2_256s_spki_der
}

/// Shared authority generations make revocation visible to already-established
/// transports. Every update, including recovery, retains all revoked keys and
/// advances the independently persisted minimum trust epoch.
pub struct AuthorityStore {
    provider: Arc<AuthorityProvider>,
    custody: Arc<dyn AuthorityCustody>,
    state: RwLock<AuthorityState>,
    faulted: AtomicBool,
}

impl AuthorityStore {
    pub fn open(provider: Arc<AuthorityProvider>, roots: TrustedRoots, custody: Arc<dyn AuthorityCustody>) -> Result<Arc<Self>> {
        if !independent_roots(&roots.authority, &roots.recovery) || roots.authority.tenant != roots.recovery.tenant
            || roots.authority.audience != roots.recovery.audience
        { return Err(AuthorityError::InvalidKey); }
        let mut state = AuthorityState {
            root: roots.authority.parse(&provider)?, recovery: Arc::new(roots.recovery.parse(&provider)?),
            head: AuthorityHead::default(), issued_at: 0, expires_at: 0, minimum_payload_epoch: 1,
            peers: BTreeMap::new(), revoked_key_ids: BTreeSet::new(), revoked_sessions: BTreeSet::new(),
            retired_key_digests: BTreeSet::new(),
        };
        let (head, records) = custody.load()?;
        if records.len() > MAX_CUSTODY_RECORDS as usize { return Err(AuthorityError::Custody); }
        for record in records {
            let signed = SignedCheckpoint::from_bytes(&record)?;
            state = Self::prepare(&provider, &state, &signed, &record, false)?;
        }
        if state.head != head { return Err(AuthorityError::StaleEpoch); }
        Ok(Arc::new(Self { provider, custody, state: RwLock::new(state), faulted: AtomicBool::new(false) }))
    }

    pub fn head(&self) -> Result<AuthorityHead> {
        if self.faulted.load(Ordering::Acquire) { return Err(AuthorityError::Custody); }
        Ok(self.state.read().map_err(|_| AuthorityError::Custody)?.head)
    }

    fn prepare(provider: &Arc<AuthorityProvider>, old: &AuthorityState, signed: &SignedCheckpoint,
        record: &[u8], fresh: bool) -> Result<AuthorityState>
    {
        let update = &signed.checkpoint;
        let root = if update.recovery { old.recovery.as_ref() } else { &old.root };
        if update.trust_epoch != old.head.epoch.checked_add(1).ok_or(AuthorityError::StaleEpoch)?
            || update.previous_state_sha512 != old.head.state_sha512
            || update.minimum_payload_epoch < old.minimum_payload_epoch
            || update.issued_at < old.issued_at
        { return Err(AuthorityError::StaleEpoch); }
        if update.root_id != root.anchor.root_id || update.root_key_ids != root.anchor.key_ids
            || update.root_classical_algorithm != root.anchor.keys.classical_algorithm
            || update.root_slh_dsa_key_id != root.anchor.slh_dsa_key_id || update.tenant != root.anchor.tenant
            || update.audience != root.anchor.audience
        { return Err(AuthorityError::WrongContext); }
        let bytes = update.canonical_bytes()?;
        root.verify(&bytes, &signed.signatures)?;
        if fresh {
            let current = now()?;
            if update.issued_at > current || update.expires_at <= current { return Err(AuthorityError::Expired); }
        }
        if !old.revoked_key_ids.is_subset(&update.revoked_key_ids) || !old.revoked_sessions.is_subset(&update.revoked_sessions) {
            return Err(AuthorityError::Revoked);
        }
        let mut retired_key_digests = old.retired_key_digests.clone();
        // Removing or rotating a peer also retires both key IDs and key material.
        for peer in old.peers.values() {
            if !update.peers.iter().any(|next| next.identity == peer.record.identity && next.key_ids == peer.record.key_ids && next.keys == peer.record.keys) {
                if !update.revoked_key_ids.contains(&peer.record.key_ids.classical) || !update.revoked_key_ids.contains(&peer.record.key_ids.ml_dsa_87) {
                    return Err(AuthorityError::Revoked);
                }
                retired_key_digests.insert(sha512(&peer.record.keys.classical_spki_der));
                retired_key_digests.insert(sha512(&peer.record.keys.ml_dsa_87_spki_der));
            }
        }
        let active_root = match (&update.replacement_root, &signed.replacement_proof) {
            (Some(anchor), Some(proof)) => {
                if !independent_roots(anchor, &old.root.anchor) || !independent_roots(anchor, &old.recovery.anchor)
                    || anchor.tenant != update.tenant || anchor.audience != update.audience
                { return Err(AuthorityError::InvalidKey); }
                for key in [&old.root.anchor.key_ids.classical, &old.root.anchor.key_ids.ml_dsa_87, &old.root.anchor.slh_dsa_key_id] {
                    if !update.revoked_key_ids.contains(key) { return Err(AuthorityError::Revoked); }
                }
                retired_key_digests.insert(sha512(&old.root.anchor.keys.classical_spki_der));
                retired_key_digests.insert(sha512(&old.root.anchor.keys.ml_dsa_87_spki_der));
                retired_key_digests.insert(sha512(&old.root.anchor.slh_dsa_sha2_256s_spki_der));
                let parsed = anchor.parse(provider)?;
                parsed.verify(&bytes, proof)?;
                parsed
            },
            (None, None) if !update.recovery => old.root.anchor.parse(provider)?,
            _ => return Err(AuthorityError::InvalidSignature),
        };
        let recovery_root = match (&update.recovery_rotation, &signed.recovery_rotation_proofs) {
            (Some(rotation), Some((retired_proof, replacement_proof))) if !update.recovery => {
                let anchor = &rotation.replacement;
                if rotation.retired != old.recovery.anchor || !independent_roots(anchor, &old.recovery.anchor)
                    || !independent_roots(anchor, &old.root.anchor) || !independent_roots(anchor, &active_root.anchor)
                    || anchor.tenant != update.tenant || anchor.audience != update.audience
                { return Err(AuthorityError::InvalidKey); }
                old.recovery.verify(&bytes, retired_proof)?;
                for key in [&old.recovery.anchor.key_ids.classical, &old.recovery.anchor.key_ids.ml_dsa_87, &old.recovery.anchor.slh_dsa_key_id] {
                    if !update.revoked_key_ids.contains(key) { return Err(AuthorityError::Revoked); }
                }
                retired_key_digests.insert(sha512(&old.recovery.anchor.keys.classical_spki_der));
                retired_key_digests.insert(sha512(&old.recovery.anchor.keys.ml_dsa_87_spki_der));
                retired_key_digests.insert(sha512(&old.recovery.anchor.slh_dsa_sha2_256s_spki_der));
                let parsed = anchor.parse(provider)?;
                parsed.verify(&bytes, replacement_proof)?;
                Arc::new(parsed)
            },
            (None, None) => old.recovery.clone(),
            _ => return Err(AuthorityError::InvalidSignature),
        };
        let mut peers = BTreeMap::new();
        let mut key_ids = BTreeSet::new();
        let mut key_digests = BTreeSet::new();
        for root in [&active_root.anchor, &recovery_root.anchor] {
            for key in [&root.key_ids.classical, &root.key_ids.ml_dsa_87, &root.slh_dsa_key_id] {
                if update.revoked_key_ids.contains(key) || !key_ids.insert(key.clone()) { return Err(AuthorityError::Revoked); }
            }
            for key in [&root.keys.classical_spki_der, &root.keys.ml_dsa_87_spki_der, &root.slh_dsa_sha2_256s_spki_der] {
                let digest = sha512(key);
                if retired_key_digests.contains(&digest) || !key_digests.insert(digest) { return Err(AuthorityError::Revoked); }
            }
        }
        if retired_key_digests.len() > MAX_REVOCATIONS { return Err(AuthorityError::InvalidEncoding); }
        for entry in &update.peers {
            if entry.not_after > update.expires_at
                || entry.not_before >= entry.not_after || update.revoked_key_ids.contains(&entry.key_ids.classical)
                || update.revoked_key_ids.contains(&entry.key_ids.ml_dsa_87)
                || !key_ids.insert(entry.key_ids.classical.clone()) || !key_ids.insert(entry.key_ids.ml_dsa_87.clone())
                || !key_digests.insert(sha512(&entry.keys.classical_spki_der)) || !key_digests.insert(sha512(&entry.keys.ml_dsa_87_spki_der))
                || retired_key_digests.contains(&sha512(&entry.keys.classical_spki_der)) || retired_key_digests.contains(&sha512(&entry.keys.ml_dsa_87_spki_der))
            { return Err(AuthorityError::InvalidKey); }
            let parsed = Arc::new(ParsedPeer { record: entry.clone(), keys: entry.keys.parse(provider)? });
            if peers.insert(entry.identity.clone(), parsed).is_some() { return Err(AuthorityError::InvalidEncoding); }
        }
        Ok(AuthorityState { root: active_root, recovery: recovery_root,
            head: AuthorityHead { epoch: update.trust_epoch, state_sha512: sha512(record) },
            issued_at: update.issued_at, expires_at: update.expires_at, minimum_payload_epoch: update.minimum_payload_epoch,
            peers, revoked_key_ids: update.revoked_key_ids.clone(), revoked_sessions: update.revoked_sessions.clone(), retired_key_digests })
    }

    pub fn apply(&self, signed: &SignedCheckpoint) -> Result<AuthorityHead> {
        if self.faulted.load(Ordering::Acquire) { return Err(AuthorityError::Custody); }
        let record = signed.to_bytes()?;
        let mut old = self.state.write().map_err(|_| AuthorityError::Custody)?;
        if signed.checkpoint.trust_epoch == old.head.epoch && sha512(&record) == old.head.state_sha512 {
            return Ok(old.head);
        }
        let next = Self::prepare(&self.provider, &old, signed, &record, true)?;
        if self.custody.commit(old.head, next.head, &record).is_err() {
            self.faulted.store(true, Ordering::Release);
            return Err(AuthorityError::Custody);
        }
        *old = next;
        Ok(old.head)
    }

    fn check_state<'a>(&self, state: &'a AuthorityState, expected: &SessionExpectation, current: u64)
        -> Result<(&'a Arc<ParsedPeer>, &'a Arc<ParsedPeer>)>
    {
        if self.faulted.load(Ordering::Acquire) { return Err(AuthorityError::Custody); }
        if expected.trust_epoch != state.head.epoch || expected.payload_epoch < state.minimum_payload_epoch {
            return Err(AuthorityError::StaleEpoch);
        }
        if expected.tenant != state.root.anchor.tenant || expected.audience != state.root.anchor.audience {
            return Err(AuthorityError::WrongContext);
        }
        if current < state.issued_at || current >= state.expires_at { return Err(AuthorityError::Expired); }
        if state.revoked_sessions.contains(&expected.session_id) { return Err(AuthorityError::Revoked); }
        let client = state.peers.get(&expected.client).ok_or(AuthorityError::UnknownIssuer)?;
        let server = state.peers.get(&expected.server).ok_or(AuthorityError::UnknownIssuer)?;
        for peer in [client, server] {
            if current < peer.record.not_before || current >= peer.record.not_after { return Err(AuthorityError::Expired); }
            if state.revoked_key_ids.contains(&peer.record.key_ids.classical) || state.revoked_key_ids.contains(&peer.record.key_ids.ml_dsa_87) {
                return Err(AuthorityError::Revoked);
            }
        }
        Ok((client, server))
    }
}

struct PeerProof {
    identity: PeerIdentity,
    key_ids: KeyIdentifiers,
    algorithm: ClassicalAlgorithm,
    role: PeerRole,
    issued_at: u64,
    expires_at: u64,
    binding: Vec<u8>,
    signatures: DualSignatures,
}

impl PeerProof {
    fn statement(&self) -> Result<Vec<u8>> {
        let mut value = Canonical::new(2);
        value.identifier("webrtc-hybrid-channel-possession")?;
        value.integer(1);
        self.identity.encode(&mut value)?;
        self.key_ids.encode(&mut value)?;
        value.identifier(self.algorithm.name())?;
        value.identifier("ML-DSA-87")?;
        value.integer(self.role.wire());
        value.integer(self.issued_at);
        value.integer(self.expires_at);
        value.bytes(&self.binding)?;
        value.finish()
    }
    fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut value = Canonical::new(3);
        value.bytes(&self.statement()?)?;
        self.signatures.encode(&mut value)?;
        let bytes = value.finish()?;
        if bytes.len() > MAX_PEER_PROOF_BYTES { return Err(AuthorityError::InvalidEncoding); }
        Ok(bytes)
    }
    fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut wire = Decoder::new(bytes, 3, MAX_PEER_PROOF_BYTES)?;
        let statement = wire.bytes(MAX_PEER_PROOF_BYTES)?;
        let mut value = Decoder::new(statement, 2, MAX_PEER_PROOF_BYTES)?;
        if value.identifier()? != "webrtc-hybrid-channel-possession" || value.integer()? != 1 { return Err(AuthorityError::InvalidEncoding); }
        let identity = PeerIdentity::decode(&mut value)?;
        let key_ids = KeyIdentifiers::decode(&mut value)?;
        let algorithm = match value.identifier()?.as_str() {
            "Ed25519" => ClassicalAlgorithm::Ed25519,
            "ECDSA-P384-SHA384" => ClassicalAlgorithm::EcdsaP384Sha384,
            _ => return Err(AuthorityError::InvalidKey),
        };
        if value.identifier()? != "ML-DSA-87" { return Err(AuthorityError::InvalidKey); }
        let role = match value.integer()? { 1 => PeerRole::Client, 2 => PeerRole::Server, _ => return Err(AuthorityError::WrongContext) };
        let issued_at = value.integer()?;
        let expires_at = value.integer()?;
        let binding = value.bytes(MAX_PEER_PROOF_BYTES)?.to_vec();
        value.finish()?;
        let signatures = DualSignatures::decode(&mut wire)?;
        wire.finish()?;
        let proof = Self { identity, key_ids, algorithm, role, issued_at, expires_at, binding, signatures };
        if proof.statement()?.as_slice() != statement || proof.to_bytes()?.as_slice() != bytes { return Err(AuthorityError::InvalidEncoding); }
        Ok(proof)
    }
}

/// An embedding runtime's independently admitted parent authority. The fence
/// retains its read lease across exactly one bounded synchronous effect and
/// never across an await. It adds a local custody requirement to the existing
/// peer authorization without changing the peer proof or its wire encoding.
pub trait AuthorityEffectFence: Send + Sync {
    fn with_effect(&self, effect: &mut dyn FnMut()) -> Result<()>;
}

fn with_external_effect<T>(fence: Option<&Arc<dyn AuthorityEffectFence>>, effect: impl FnOnce() -> Result<T>) -> Result<T> {
    let Some(fence) = fence else { return effect(); };
    let mut operation = Some(effect);
    let mut result = None;
    let mut repeated = false;
    fence.with_effect(&mut || {
        if let Some(operation) = operation.take() { result = Some(operation()); }
        else { repeated = true; }
    })?;
    if repeated { return Err(AuthorityError::Custody); }
    result.ok_or(AuthorityError::Custody)?
}

/// A purpose-bound leaf signer held by the embedding authority. The signer
/// receives the unchanged canonical bilateral possession statement; it never
/// releases private material to the transport adapter.
pub trait ExternalPeerSigner: Send + Sync {
    fn sign(&self, statement: &[u8]) -> Result<(Vec<u8>, Vec<u8>)>;
}

/// These records are selected from independently retained authority, rather
/// than from an offer or possession proof. The lifetime is that of one current
/// authority read lease, and cannot escape the callback below.
pub struct ExternalPeerEnrollment<'a> {
    pub client: &'a PeerRecord,
    pub server: &'a PeerRecord,
    pub issued_at: u64,
    pub expires_at: u64,
    pub local_signer: &'a dyn ExternalPeerSigner,
}

pub trait ExternalPeerAuthority: Send + Sync {
    /// Validate the exact session/tenant/audience/roster/plan, both dedicated
    /// leaf chains, current epochs and revocation before invoking the effect.
    /// Keep that short read lease until the synchronous effect returns.
    fn with_current(&self, expected: &SessionExpectation, local_role: PeerRole,
        effect: &mut dyn FnMut(&ExternalPeerEnrollment<'_>) -> Result<()>) -> Result<()>;
}

#[derive(Clone)]
enum EnrollmentSource {
    Canonical(Arc<AuthorityStore>),
    External { provider: Arc<AuthorityProvider>, authority: Arc<dyn ExternalPeerAuthority> },
}

impl EnrollmentSource {
    fn with_current<T>(&self, expected: &SessionExpectation, role: PeerRole,
        effect: impl FnOnce(&ParsedPeer, &ParsedPeer, u64, u64, Option<&dyn ExternalPeerSigner>) -> Result<T>) -> Result<T>
    {
        match self {
            Self::Canonical(store) => {
                let state = store.state.read().map_err(|_| AuthorityError::Custody)?;
                let current = now()?;
                let (client, server) = store.check_state(&state, expected, current)?;
                effect(client, server, current, state.expires_at, None)
            }
            Self::External { provider, authority } => {
                let mut operation = Some(effect);
                let mut result = None;
                let mut repeated = false;
                authority.with_current(expected, role, &mut |enrollment| {
                    let Some(operation) = operation.take() else {
                        repeated = true;
                        return Err(AuthorityError::Custody);
                    };
                    let current = now()?;
                    if enrollment.client.identity != expected.client || enrollment.server.identity != expected.server ||
                        enrollment.issued_at > current || enrollment.expires_at <= current ||
                        enrollment.issued_at >= enrollment.expires_at {
                        return Err(AuthorityError::WrongContext);
                    }
                    let mut canonical = Canonical::new(8);
                    expected.encode(&mut canonical)?;
                    for peer in [enrollment.client, enrollment.server] {
                        peer.encode(&mut canonical)?;
                        if current < peer.not_before || current >= peer.not_after {
                            return Err(AuthorityError::Expired);
                        }
                    }
                    let client = ParsedPeer { record: enrollment.client.clone(), keys: enrollment.client.keys.parse(provider)? };
                    let server = ParsedPeer { record: enrollment.server.clone(), keys: enrollment.server.keys.parse(provider)? };
                    result = Some(operation(&client, &server, current, enrollment.expires_at, Some(enrollment.local_signer)));
                    Ok(())
                })?;
                if repeated { return Err(AuthorityError::Custody); }
                result.ok_or(AuthorityError::Custody)?
            }
        }
    }
}

pub struct PeerAuthenticator {
    source: EnrollmentSource,
    signer: Option<PeerSigner>,
    expected: SessionExpectation,
    local_role: PeerRole,
    external_fence: Option<Arc<dyn AuthorityEffectFence>>,
}

impl PeerAuthenticator {
    pub fn new(store: Arc<AuthorityStore>, signer: PeerSigner, expected: SessionExpectation, local_role: PeerRole) -> Result<Self> {
        let mut canonical = Canonical::new(8);
        expected.encode(&mut canonical)?;
        if signer.identity != *expected.identity(local_role) { return Err(AuthorityError::WrongContext); }
        let result = Self { source: EnrollmentSource::Canonical(store), signer: Some(signer), expected, local_role, external_fence: None };
        result.check()?;
        Ok(result)
    }
    /// Explicit embedding authority only. This does not install a trust root or
    /// admit keys carried by a remote proof. Its lease is re-entered for every
    /// handshake, application, media, and retained receipt effect.
    pub fn from_external(provider: Arc<AuthorityProvider>, authority: Arc<dyn ExternalPeerAuthority>,
        expected: SessionExpectation, local_role: PeerRole) -> Result<Self>
    {
        let mut canonical = Canonical::new(8);
        expected.encode(&mut canonical)?;
        let result = Self { source: EnrollmentSource::External { provider, authority }, signer: None,
            expected, local_role, external_fence: None };
        result.check()?;
        Ok(result)
    }
    pub fn expected(&self) -> &SessionExpectation { &self.expected }
    pub fn local_role(&self) -> PeerRole { self.local_role }
    pub fn with_external_fence(mut self, fence: Arc<dyn AuthorityEffectFence>) -> Result<Self> {
        if self.external_fence.is_some() { return Err(AuthorityError::Custody); }
        self.external_fence = Some(fence);
        self.check()?;
        Ok(self)
    }
    pub fn check(&self) -> Result<()> { self.with_enrolled(|| ()) }

    /// Run one bounded synchronous handshake or control I/O effect while the
    /// current enrollment and local signing custody remain admitted. Acquire a
    /// fresh lease for each actual I/O poll; do not return deferred work or
    /// reenter an authority update from this closure.
    pub fn with_enrolled<T>(&self, effect: impl FnOnce() -> T) -> Result<T> {
        self.with_enrollment_state(|_, _, _, _, _| Ok(effect()))
    }
    fn with_enrollment_state<T>(&self,
        effect: impl FnOnce(&ParsedPeer, &ParsedPeer, u64, u64, Option<&dyn ExternalPeerSigner>) -> Result<T>) -> Result<T>
    {
        with_external_effect(self.external_fence.as_ref(), || {
            self.source.with_current(&self.expected, self.local_role, |client, server, current, expires, external| {
                let enrolled = if self.local_role == PeerRole::Client { client } else { server };
                if let Some(signer) = self.signer.as_ref() {
                    if enrolled.record.identity != signer.identity || enrolled.record.key_ids != signer.key_ids ||
                        enrolled.record.keys != signer.keys.public_keys()? { return Err(AuthorityError::InvalidKey); }
                } else if external.is_none() { return Err(AuthorityError::Custody); }
                effect(client, server, current, expires, external)
            })
        })
    }
    pub fn binding_from_channel(&self, client_certificate_sha256: [u8; 32], server_certificate_sha256: [u8; 32],
        authentication_exporter: &[u8]) -> Result<SessionBinding>
    {
        if authentication_exporter.len() != 64 || !nonzero(authentication_exporter) { return Err(AuthorityError::WrongContext); }
        self.check()?;
        let binding = SessionBinding { expectation: self.expected.clone(), client_certificate_sha256,
            server_certificate_sha256, exporter_sha512: sha512(authentication_exporter) };
        binding.canonical_bytes()?;
        Ok(binding)
    }
    pub fn issue(&self, binding: &SessionBinding) -> Result<Vec<u8>> {
        if binding.expectation != self.expected { return Err(AuthorityError::WrongContext); }
        self.with_enrollment_state(|client, server, current, expires, external| {
        let enrolled = if self.local_role == PeerRole::Client { client } else { server };
        let mut proof = PeerProof { identity: enrolled.record.identity.clone(), key_ids: enrolled.record.key_ids.clone(),
            algorithm: enrolled.record.keys.classical_algorithm, role: self.local_role, issued_at: current,
            expires_at: current.checked_add(PEER_PROOF_SECONDS).ok_or(AuthorityError::Expired)?.min(enrolled.record.not_after).min(expires),
            binding: binding.canonical_bytes()?, signatures: DualSignatures { classical: Vec::new(), ml_dsa_87: Vec::new() } };
        let statement = proof.statement()?;
        proof.signatures = if let Some(signer) = self.signer.as_ref() { signer.keys.sign(&statement)? }
        else {
            let (classical, ml_dsa_87) = external.ok_or(AuthorityError::Custody)?.sign(&statement)?;
            DualSignatures { classical, ml_dsa_87 }
        };
        enrolled.keys.verify(&statement, &proof.signatures)?;
        proof.to_bytes()
        })
    }
    pub fn authorize(&self, binding: &SessionBinding, remote_proof: &[u8]) -> Result<PeerAuthorization> {
        if binding.expectation != self.expected { return Err(AuthorityError::WrongContext); }
        self.with_enrollment_state(|client, server, current, expires, _| {
        let remote = if self.local_role == PeerRole::Client { server } else { client };
        let proof = PeerProof::from_bytes(remote_proof)?;
        let canonical = binding.canonical_bytes()?;
        if proof.identity != remote.record.identity || proof.key_ids != remote.record.key_ids
            || proof.algorithm != remote.record.keys.classical_algorithm || proof.role != self.local_role.opposite()
            || proof.binding != canonical
        { return Err(AuthorityError::WrongContext); }
        if proof.issued_at > current || proof.expires_at <= current || proof.issued_at >= proof.expires_at
            || proof.expires_at - proof.issued_at > PEER_PROOF_SECONDS
            || proof.issued_at < remote.record.not_before || proof.expires_at > remote.record.not_after
        { return Err(AuthorityError::Expired); }
        remote.keys.verify(&proof.statement()?, &proof.signatures)?;
        let expires_at = proof.issued_at.checked_add(AUTHORIZATION_SECONDS).ok_or(AuthorityError::Expired)?
            .min(client.record.not_after).min(server.record.not_after).min(expires);
        let deadline = Instant::now().checked_add(Duration::from_secs(expires_at.checked_sub(current).ok_or(AuthorityError::Expired)?))
            .ok_or(AuthorityError::Expired)?;
        Ok(PeerAuthorization { inner: Arc::new(AuthorizationInner { source: self.source.clone(), binding: binding.clone(),
            canonical, local_role: self.local_role, expires_at, deadline, revoked: RwLock::new(false),
            external_fence: self.external_fence.clone() }) })
        })
    }
}

struct AuthorizationInner {
    source: EnrollmentSource,
    binding: SessionBinding,
    canonical: Vec<u8>,
    local_role: PeerRole,
    expires_at: u64,
    deadline: Instant,
    revoked: RwLock<bool>,
    external_fence: Option<Arc<dyn AuthorityEffectFence>>,
}

#[derive(Clone)]
pub struct PeerAuthorization { inner: Arc<AuthorizationInner> }

impl PeerAuthorization {
    pub fn check(&self) -> Result<()> { self.with_authorized(|| ()) }
    pub fn with_authorized<T>(&self, effect: impl FnOnce() -> T) -> Result<T> {
        with_external_effect(self.inner.external_fence.as_ref(), || {
        // Keep effects bounded and synchronous. They must not reenter apply()
        // or revoke(), whose exclusive leases intentionally wait for this use.
        let revoked = self.inner.revoked.read().map_err(|_| AuthorityError::Custody)?;
        if *revoked { return Err(AuthorityError::Revoked); }
        let current = now()?;
        if current >= self.inner.expires_at || Instant::now() >= self.inner.deadline { return Err(AuthorityError::Expired); }
        self.inner.source.with_current(&self.inner.binding.expectation, self.inner.local_role, |_, _, _, _, _| Ok(effect()))
        })
    }
    pub fn revoke(&self) {
        match self.inner.revoked.write() {
            Ok(mut revoked) => *revoked = true,
            Err(poisoned) => *poisoned.into_inner() = true,
        }
    }
    pub fn binding(&self) -> &[u8] { &self.inner.canonical }
    pub fn epoch(&self) -> u64 { self.inner.binding.expectation.payload_epoch }
    pub fn trust_epoch(&self) -> u64 { self.inner.binding.expectation.trust_epoch }
    pub fn local_is_client(&self) -> bool { self.inner.local_role == PeerRole::Client }
    pub fn exporter_sha512(&self) -> &[u8; 64] { &self.inner.binding.exporter_sha512 }
    pub fn media_manifest_sha512(&self) -> &[u8; 64] { &self.inner.binding.expectation.media_manifest_sha512 }
}
