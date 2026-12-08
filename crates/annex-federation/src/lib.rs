//! Federation layer for the Annex platform.
//!
//! Implements server-to-server VRP handshakes, bilateral trust agreements,
//! cross-server identity attestation, federated channel management, and
//! message relay with cryptographic verification.
//!
//! Federation in Annex is sovereign and bilateral: each server independently
//! negotiates trust with each peer via VRP. There is no central registry,
//! no global authority, and no implicit trust. Policy changes on either
//! side trigger automatic re-evaluation of the federation agreement.
//!
//! # Phase 8 implementation
//!
//! The full implementation of this crate is Phase 8 of the roadmap.

pub mod db;
pub mod direct_peer;
pub mod handshake;
pub mod host_tunnel_crypto;
pub mod host_authority;
pub mod host_checkpoint;
pub mod host_custody;
pub mod host_provisioning;
pub mod metadata;
pub mod public_host;
pub mod seal;
pub mod signal;
pub mod transport;
pub mod types;

pub use db::{
    create_agreement, expire_stale_agreements, get_agreement, list_active_agreements,
    revoke_agreement, touch_agreement,
};
pub use handshake::{process_incoming_handshake, HandshakeError};
pub use types::{
    AttestationRequest, FederatedEditEnvelope, FederatedMessageEnvelope,
    FederatedRedactionEnvelope, FederatedRtxEnvelope, FederationAgreement, EDIT_SIGNING_DOMAIN_V1,
    FEDERATED_EDIT_ENVELOPE_V1, FEDERATED_ENVELOPE_KIND_EDIT, FEDERATED_ENVELOPE_KIND_REDACTION,
    FEDERATED_MESSAGE_ENVELOPE_V1, FEDERATED_MESSAGE_ENVELOPE_V2, FEDERATED_REDACTION_ENVELOPE_V1,
    REDACTION_REASONS, REDACTION_SIGNING_DOMAIN_V1,
};
