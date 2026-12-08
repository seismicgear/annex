//! Authenticated native transport and encoded-payload custody.

pub mod authority;
pub mod payload;
pub mod record_transport;
pub(crate) mod engine;

use authority::PeerAuthorization;
use rtc::peer_connection::security::AuthenticatedDtlsSession;
use rtc::shared::error::{Error, Result};
use zeroize::Zeroizing;

/// Only the native engine can create the session consumed here. The proof
/// exporter and payload exporter have separate labels and binding contexts.
pub(crate) struct AuthenticatedPayloadEpoch {
    authorization: PeerAuthorization,
    exporter: Zeroizing<[u8; 64]>,
}

impl AuthenticatedPayloadEpoch {
    pub(crate) fn from_native_session(
        authorization: PeerAuthorization,
        session: AuthenticatedDtlsSession,
    ) -> Result<Self> {
        authorization.check().map_err(engine::authority_error)?;
        if authorization.binding() != session.binding()
            || authorization.exporter_sha512() != session.authentication_exporter_sha512()
        {
            return Err(Error::Other("native DTLS authorization binding changed".to_owned()));
        }
        let exporter = session.into_payload_exporter()?;
        authorization.check().map_err(engine::authority_error)?;
        Ok(Self { authorization, exporter })
    }

    pub(crate) fn into_parts(self) -> (PeerAuthorization, Zeroizing<[u8; 64]>) {
        (self.authorization, self.exporter)
    }
}
