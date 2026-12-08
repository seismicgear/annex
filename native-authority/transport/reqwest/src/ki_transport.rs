//! MABOS Cloud policy on the maintained HTTP client's actual TLS connections.
use std::net::IpAddr;

/// Construct the provider used by every origin and HTTPS proxy connection.
/// A process-global provider cannot replace this owned configuration.
#[cfg(feature = "__rustls")]
pub(crate) fn rustls_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    provider.cipher_suites.retain(|suite| matches!(suite.suite(),
        rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
        | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256));
    std::sync::Arc::new(provider)
}

/// Admission happens on the completed socket before HTTP, proxy credentials,
/// or a streaming body can reach it, and again on its I/O polling boundaries.
#[cfg(feature = "__rustls")]
pub(crate) fn admit_tls(connection: &rustls::ClientConnection) -> std::io::Result<()> {
    if connection.is_handshaking()
        || connection.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
        || connection.negotiated_key_exchange_group().map(|group| group.name())
            != Some(rustls::NamedGroup::X25519MLKEM768)
        || !matches!(connection.negotiated_cipher_suite().map(|suite| suite.suite()),
            Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256))
        || !matches!(connection.handshake_kind(),
            Some(rustls::HandshakeKind::Full | rustls::HandshakeKind::FullWithHelloRetryRequest))
        || !connection.peer_certificates().is_some_and(|certificates| !certificates.is_empty())
    {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied,
            "MABOS Cloud HTTP requires an authenticated full TLS 1.3 X25519MLKEM768 handshake"));
    }
    Ok(())
}

pub(crate) fn loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

pub(crate) fn admit_url(url: &url::Url) -> Result<(), &'static str> {
    let host = url.host_str().ok_or("Cortex HTTP requires an explicit host")?;
    match url.scheme() {
        "https" => Ok(()),
        "http" if loopback_host(host) => Ok(()),
        _ => Err("Cortex remote HTTP requires admitted hybrid TLS before application bytes"),
    }
}

pub(crate) fn admit_redirect(previous: &url::Url, next: &url::Url) -> Result<(), &'static str> {
    admit_url(next)?;
    if previous.scheme() == "https" && next.scheme() != "https" {
        return Err("Cortex HTTP redirects cannot downgrade TLS");
    }
    let local = previous.host_str().is_some_and(loopback_host);
    let next_local = next.host_str().is_some_and(loopback_host);
    if local != next_local || local && previous.origin() != next.origin() {
        return Err("Cortex redirects must preserve the local endpoint boundary");
    }
    Ok(())
}

pub(crate) fn admit_uri(uri: &http::Uri) -> Result<(), &'static str> {
    let host = uri.host().ok_or("Cortex HTTP requires an explicit host")?;
    match uri.scheme_str() {
        Some("https") => Ok(()),
        Some("http") if loopback_host(host) => Ok(()),
        _ => Err("Cortex remote HTTP requires admitted hybrid TLS before application bytes"),
    }
}

/// Retained application authority for this client's actual transport effects.
///
/// Implementations validate current authority before invoking `effect` exactly
/// once while holding their synchronous read lease. The callback must not
/// reenter that authority. No lease or callback may escape this method.
/// Revoked authority returns an error without invoking the callback.
pub trait TransportEffectGuard: Send + Sync + 'static {
    /// Admit one socket/connection poll under current application authority.
    fn with_current(&self, effect: &mut dyn FnMut()) -> std::io::Result<()>;
}

pub(crate) fn with_effect<T>(
    guard: Option<&dyn TransportEffectGuard>,
    effect: impl FnOnce() -> T,
) -> std::io::Result<T> {
    let Some(guard) = guard else { return Ok(effect()); };
    let mut effect = Some(effect);
    let mut result = None;
    guard.with_current(&mut || {
        if let Some(effect) = effect.take() {
            result = Some(effect());
        }
    })?;
    result.ok_or_else(|| std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "transport authority did not admit the effect",
    ))
}
