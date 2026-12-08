use super::AuthenticatedPayloadEpoch;
use super::authority::{AuthorityError, PeerAuthenticator, PeerAuthorization, PeerRole, SessionBinding};
use super::payload::PayloadSession;
use rtc::peer_connection::security::{
    AuthenticatedDtlsSession, DtlsChannelBinding, DtlsPeerAuthenticator, DtlsPeerAuthorization,
};
use rtc::shared::error::{Error, Result};
use std::sync::Arc;

pub(crate) fn authority_error(_: AuthorityError) -> Error {
    Error::Other("post-quantum peer authority refused this operation".to_owned())
}

pub(crate) struct EngineAuthenticator {
    authority: Arc<PeerAuthenticator>,
    payload: PayloadSession,
    generation: u64,
}

impl EngineAuthenticator {
    pub(crate) fn new(authority: Arc<PeerAuthenticator>, payload: PayloadSession) -> Result<Self> {
        let generation = payload.generation()?;
        Ok(Self { authority, payload, generation })
    }

    fn bind(&self, channel: &DtlsChannelBinding) -> Result<SessionBinding> {
        self.payload.check_generation(self.generation)?;
        // These are negotiated facts from the native engine, not SDP claims.
        if channel.protocol_version() != 0xfefc
            || channel.named_group() != 0x11ec
            || channel.srtp_profile() != 0x0008
            || channel.local_is_client() != (self.authority.local_role() == PeerRole::Client)
        {
            return Err(Error::Other("native DTLS security floor was not established".to_owned()));
        }
        self.authority.binding_from_channel(
            channel.client_certificate_sha256(),
            channel.server_certificate_sha256(),
            channel.authentication_exporter(),
        ).map_err(authority_error)
    }
}

impl DtlsPeerAuthenticator for EngineAuthenticator {
    fn issue(&self, channel: &DtlsChannelBinding) -> Result<Vec<u8>> {
        let binding = self.bind(channel)?;
        let proof = self.authority.issue(&binding).map_err(authority_error)?;
        self.payload.check_generation(self.generation)?;
        Ok(proof)
    }

    fn authorize(
        &self,
        channel: &DtlsChannelBinding,
        proof: &[u8],
    ) -> Result<Arc<dyn DtlsPeerAuthorization>> {
        let binding = self.bind(channel)?;
        let authorization = self.authority.authorize(&binding, proof).map_err(authority_error)?;
        self.payload.check_generation(self.generation)?;
        Ok(Arc::new(EngineAuthorization {
            authorization, payload: self.payload.clone(), generation: self.generation,
        }))
    }
}

struct EngineAuthorization {
    authorization: PeerAuthorization,
    payload: PayloadSession,
    generation: u64,
}

impl DtlsPeerAuthorization for EngineAuthorization {
    fn check(&self) -> Result<()> {
        self.payload.check_generation(self.generation)?;
        self.authorization.check().map_err(authority_error)
    }

    fn binding(&self) -> &[u8] {
        self.authorization.binding()
    }

    fn activate(&self, session: AuthenticatedDtlsSession) -> Result<()> {
        self.payload.check_generation(self.generation)?;
        let epoch = AuthenticatedPayloadEpoch::from_native_session(self.authorization.clone(), session)?;
        self.payload.install_authenticated_for_generation(epoch, self.generation)
    }

    fn revoke(&self) {
        self.authorization.revoke();
        self.payload.invalidate_generation(self.generation);
    }
}
