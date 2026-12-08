use crate::peer_connection::configuration::setting_engine::SctpMaxMessageSize;
use crate::peer_connection::transport::dtls::role::RTCDtlsRole;
use crate::peer_connection::transport::sctp::capabilities::SCTPTransportCapabilities;
use crate::peer_connection::transport::sctp::state::RTCSctpTransportState;
use sctp::{Association, AssociationHandle};
use shared::error::{Error, Result};
use shared::{TransportContext, TransportProtocol};
use std::collections::HashMap;

pub(crate) mod capabilities;
pub(crate) mod state;

const SCTP_MAX_CHANNELS: u16 = u16::MAX;

/// RFC 9605 maximum header, AES-256-GCM tag, and encrypted text/binary byte.
pub(crate) const SFRAME_MESSAGE_OVERHEAD: usize = 17 + 16 + 1;
pub(crate) const MAX_PROTECTED_PLAINTEXT: usize = 16 * 1024 * 1024;
// The native DTLS provider admits at most 1100 plaintext application bytes in
// each 1200-byte datagram. The authenticated application framing consumes its
// own bytes; SCTP owns message fragmentation below the remaining boundary.
const PROTECTED_SCTP_MTU: u32 = (::dtls::native::MAX_APPLICATION_DATAGRAM_BYTES
    - crate::peer_connection::security::DTLS_APPLICATION_HEADER_BYTES) as u32;
const SCTP_COMMON_AND_DATA_HEADERS: u32 = 12 + 16;

pub(crate) fn protected_wire_limit(plaintext: usize) -> Result<u32> {
    if plaintext == 0 || plaintext > MAX_PROTECTED_PLAINTEXT {
        return Err(Error::Other("protected SCTP plaintext limit is outside its supported bound".into()));
    }
    plaintext.checked_add(SFRAME_MESSAGE_OVERHEAD)
        .and_then(|limit| u32::try_from(limit).ok())
        .ok_or_else(|| Error::Other("protected SCTP wire limit overflow".into()))
}

/// SCTPTransport provides details about the SCTP transport.
#[derive(Default)]
pub(crate) struct RTCSctpTransport {
    pub(crate) sctp_endpoint: Option<::sctp::Endpoint>,
    pub(crate) sctp_transport_config: Option<::sctp::TransportConfig>,
    pub(crate) sctp_associations: HashMap<AssociationHandle, Association>,

    // State represents the current state of the SCTP transport.
    pub(crate) state: RTCSctpTransportState,

    // SCTPTransportState doesn't have an enum to distinguish between New/Connecting
    // so we need a dedicated field
    pub(crate) is_started: bool,
    is_stopped: bool,

    // max_message_size represents the maximum size of data that can be passed to
    // RTCDataChannel's send() method. The attribute MUST, on getting,
    // return the value of the [[MaxMessageSize]] slot.
    pub(crate) max_message_size: SctpMaxMessageSize,
    negotiated_plaintext_limit: Option<usize>,
    restart_parameters: Option<RestartParameters>,

    // max_channels represents the maximum amount of DataChannel's that can
    // be used simultaneously.
    pub(crate) max_channels: u16,

    pub(crate) internal_buffer: Vec<u8>,
}

#[derive(Clone, Copy)]
struct RestartParameters {
    role: RTCDtlsRole,
    remote_caps: SCTPTransportCapabilities,
    local_port: u16,
    remote_port: u16,
}

impl RTCSctpTransport {
    pub(crate) fn new(max_message_size: SctpMaxMessageSize) -> Self {
        Self {
            sctp_endpoint: None,
            sctp_transport_config: None,
            sctp_associations: HashMap::new(),

            state: RTCSctpTransportState::Connecting,
            is_started: false,
            is_stopped: false,
            max_message_size,
            negotiated_plaintext_limit: None,
            restart_parameters: None,
            max_channels: SCTP_MAX_CHANNELS,
            internal_buffer: vec![],
        }
    }

    pub(crate) fn calc_message_size(remote_max_message_size: u32, can_send_size: u32) -> u32 {
        if remote_max_message_size == 0 && can_send_size == 0 {
            u32::MAX
        } else if remote_max_message_size == 0 {
            can_send_size
        } else if can_send_size == 0 || can_send_size > remote_max_message_size {
            remote_max_message_size
        } else {
            can_send_size
        }
    }

    pub(crate) fn max_channels(&self) -> u16 {
        self.max_channels
    }

    pub(crate) fn plaintext_limit(&self) -> usize {
        self.negotiated_plaintext_limit.unwrap_or_else(|| self.max_message_size.as_usize())
    }

    pub(crate) fn suspend_for_rekey(&mut self) -> Result<()> {
        if self.is_stopped {
            return Err(Error::Other("SCTP transport is permanently closed".into()));
        }
        self.sctp_associations.clear();
        self.sctp_endpoint = None;
        self.sctp_transport_config = None;
        self.internal_buffer.fill(0);
        self.internal_buffer.clear();
        self.state = RTCSctpTransportState::Connecting;
        self.is_started = false;
        Ok(())
    }

    pub(crate) fn restart_after_rekey(&mut self) -> Result<()> {
        if self.is_stopped {
            return Err(Error::Other("SCTP transport is permanently closed".into()));
        }
        if self.is_started { return Ok(()); }
        if let Some(parameters) = self.restart_parameters {
            self.start(parameters.role, parameters.remote_caps,
                parameters.local_port, parameters.remote_port)?;
        }
        Ok(())
    }

    pub(crate) fn stop(&mut self) -> Result<()> {
        self.is_stopped = true;
        self.sctp_associations.clear();
        self.sctp_endpoint = None;
        self.sctp_transport_config = None;
        self.internal_buffer.fill(0);
        self.internal_buffer.clear();
        self.restart_parameters = None;
        self.negotiated_plaintext_limit = None;
        self.is_started = false;
        self.state = RTCSctpTransportState::Closed;
        Ok(())
    }

    /// Start the SCTPTransport. Since both local and remote parties must mutually
    /// create an SCTPTransport, SCTP SO (Simultaneous Open) is used to establish
    /// a connection over SCTP.
    pub(crate) fn start(
        &mut self,
        dtls_role: RTCDtlsRole,
        remote_caps: SCTPTransportCapabilities,
        local_port: u16,
        remote_port: u16,
    ) -> Result<()> {
        if self.is_stopped {
            return Err(Error::Other("SCTP transport is permanently closed".into()));
        }
        if local_port == 0 || remote_port == 0 {
            return Err(Error::Other("protected SCTP requires nonzero negotiated ports".into()));
        }
        if self.is_started {
            if self.restart_parameters.is_some_and(|parameters|
                parameters.role != dtls_role || parameters.local_port != local_port
                    || parameters.remote_port != remote_port
                    || parameters.remote_caps.max_message_size != remote_caps.max_message_size)
            {
                return Err(Error::Other("SCTP parameter changes require a fresh authenticated association".into()));
            }
            return Ok(());
        }
        let local_wire_limit = protected_wire_limit(self.max_message_size.as_usize())?;
        let max_message_size = RTCSctpTransport::calc_message_size(
            remote_caps.max_message_size,
            local_wire_limit,
        );
        let plaintext_limit = (max_message_size as usize).checked_sub(SFRAME_MESSAGE_OVERHEAD)
            .filter(|limit| *limit > 0 && *limit <= MAX_PROTECTED_PLAINTEXT)
            .ok_or_else(|| Error::Other("remote SCTP wire cap cannot carry the protected profile".into()))?;
        self.internal_buffer.try_reserve_exact((max_message_size as usize)
            .saturating_sub(self.internal_buffer.len()))
            .map_err(|_| Error::Other("protected SCTP receive allocation refused".into()))?;
        self.internal_buffer.resize(max_message_size as usize, 0u8);

        let mut sctp_endpoint_config = ::sctp::EndpointConfig::default();
        sctp_endpoint_config.max_payload_size(PROTECTED_SCTP_MTU - SCTP_COMMON_AND_DATA_HEADERS);
        let sctp_transport_config = ::sctp::TransportConfig::default()
            .with_max_message_size(max_message_size)
            .with_max_receive_buffer_size(
                ::sctp::TransportConfig::default().max_receive_buffer_size().max(max_message_size)
            )
            .with_sctp_port(local_port)
            .with_remote_sctp_port(remote_port);

        if dtls_role == RTCDtlsRole::Client {
            self.sctp_endpoint = Some(sctp::Endpoint::new(
                TransportContext::default().local_addr, // local_addr doesn't matter
                TransportProtocol::UDP,                 // TransportProtocol doesn't matter
                sctp_endpoint_config.into(),
                None,
            ));
            self.sctp_transport_config = Some(sctp_transport_config);
        } else {
            self.sctp_endpoint = Some(::sctp::Endpoint::new(
                TransportContext::default().local_addr, // local_addr doesn't matter
                TransportProtocol::UDP,                 // TransportProtocol doesn't matter
                sctp_endpoint_config.into(),
                Some(::sctp::ServerConfig::new(sctp_transport_config)
                    .with_max_associations(1).into()),
            ));
        }

        self.negotiated_plaintext_limit = Some(plaintext_limit);
        self.restart_parameters = Some(RestartParameters {
            role: dtls_role, remote_caps, local_port, remote_port,
        });
        self.is_started = true;
        Ok(())
    }
}

