//! RTX (Recursive Thought Exchange) knowledge exchange for the Annex platform.
//!
//! Implements structured agent-to-agent knowledge transfer: reflection
//! summary bundles, publish/subscribe, transfer scope enforcement,
//! cross-server relay, and governance-mediated auditing.
//!
//! RTX enables distributed cognition across the Annex federation. An agent
//! on one server can package a reflection, publish it, and have it delivered
//! to aligned agents on federated servers — gated at every step by VRP
//! transfer scope and capability contracts.
//!
//! # Core types
//!
//! - [`ReflectionSummaryBundle`] — the atomic unit of knowledge transfer
//! - [`BundleProvenance`] — tracks relay path across federated servers
//! - [`RtxSubscription`] — agent subscription filters for bundle delivery
//!
//! # Transfer scope enforcement
//!
//! Every bundle delivery is gated by the VRP transfer scope negotiated
//! between sender and receiver (or their respective servers):
//!
//! - `NoTransfer` — bundle is not delivered
//! - `ReflectionSummariesOnly` — `reasoning_chain` is stripped before delivery
//! - `FullKnowledgeBundle` — all fields delivered intact
//!
//! # Redacted topics
//!
//! Agents may have redacted topics in their capability contracts. Bundles
//! whose `domain_tags` overlap with redacted topics are blocked from transfer.

pub mod author;
pub mod contract;
pub mod error;
pub mod types;
pub use contract::{
    bundle_content_size, bundle_wire_size, check_bundle_contract, origin_attestation_payload_v3, provenance_contract,
    relay_hop_payload_with_contract,
};
pub mod validation;

pub use error::RtxError;
pub use types::{
    BundleProvenance, OriginAttestation, ReflectionSummaryBundle, RelayHop, RtxSubscription,
};
pub use validation::{
    author_signing_payload, bundle_signing_payload, chain_digest, check_redacted_topics,
    enforce_transfer_scope, hop_payloads, origin_attestation_payload,
    origin_attestation_payload_v2, reasoning_commitment, relay_hop_payload,
    scope_invariant_content_digest, scope_invariant_content_digest_v2, validate_bundle_structure,
    validate_provenance_structure, MAX_CAVEATS, MAX_CAVEAT_BYTES, MAX_DOMAIN_TAGS,
    MAX_DOMAIN_TAG_BYTES, MAX_IDENTIFIER_BYTES, MAX_REASONING_CHAIN_BYTES, MAX_SUMMARY_BYTES,
    RTX_HOP_CEILING,
};

#[cfg(test)]
mod tests {
    use super::*;
    use annex_vrp::VrpTransferScope;

    /// Creates a test bundle with all fields populated.
    fn make_test_bundle() -> ReflectionSummaryBundle {
        ReflectionSummaryBundle {
            bundle_id: "bundle-001".to_string(),
            source_pseudonym: "agent-alpha".to_string(),
            source_server: "http://server-a.example.com".to_string(),
            domain_tags: vec!["rust".to_string(), "cryptography".to_string()],
            summary: "Poseidon hash performance can be improved with precomputed round constants."
                .to_string(),
            reasoning_chain: Some(
                "Observed Poseidon benchmarks → analyzed round constant table → identified \
                 caching opportunity → validated with 10K iterations."
                    .to_string(),
            ),
            caveats: vec!["Benchmark results are hardware-dependent.".to_string()],
            created_at: 1700000000000,
            signature: "abcdef0123456789".to_string(),
            vrp_handshake_ref: "1:10:42".to_string(),
        }
    }

    // -----------------------------------------------------------------------
    // Serialization tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_bundle_serialization_round_trip() {
        let bundle = make_test_bundle();
        let json = serde_json::to_string(&bundle).unwrap();
        let deserialized: ReflectionSummaryBundle = serde_json::from_str(&json).unwrap();
        assert_eq!(bundle, deserialized);
    }

    #[test]
    fn test_bundle_serialization_without_reasoning_chain() {
        let mut bundle = make_test_bundle();
        bundle.reasoning_chain = None;
        let json = serde_json::to_string(&bundle).unwrap();
        let deserialized: ReflectionSummaryBundle = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.reasoning_chain, None);
    }

    #[test]
    fn test_bundle_json_fields_present() {
        let bundle = make_test_bundle();
        let value: serde_json::Value = serde_json::to_value(&bundle).unwrap();
        assert_eq!(value["bundle_id"], "bundle-001");
        assert_eq!(value["source_pseudonym"], "agent-alpha");
        assert_eq!(value["source_server"], "http://server-a.example.com");
        assert_eq!(value["domain_tags"][0], "rust");
        assert_eq!(value["domain_tags"][1], "cryptography");
        assert!(value["reasoning_chain"].is_string());
        assert_eq!(
            value["caveats"][0],
            "Benchmark results are hardware-dependent."
        );
        assert_eq!(value["created_at"].as_u64().unwrap(), 1700000000000u64);
        assert_eq!(value["signature"], "abcdef0123456789");
        assert_eq!(value["vrp_handshake_ref"], "1:10:42");
    }

    // -----------------------------------------------------------------------
    // Transfer scope enforcement tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_enforce_full_knowledge_bundle_preserves_reasoning_chain() {
        let bundle = make_test_bundle();
        let result = enforce_transfer_scope(&bundle, VrpTransferScope::FullKnowledgeBundle);
        let scoped = result.unwrap();
        assert!(scoped.reasoning_chain.is_some());
        assert_eq!(scoped, bundle);
    }

    #[test]
    fn test_enforce_reflection_summaries_only_strips_reasoning_chain() {
        let bundle = make_test_bundle();
        assert!(bundle.reasoning_chain.is_some());

        let result = enforce_transfer_scope(&bundle, VrpTransferScope::ReflectionSummariesOnly);
        let scoped = result.unwrap();
        assert!(scoped.reasoning_chain.is_none());
        // All other fields preserved
        assert_eq!(scoped.bundle_id, bundle.bundle_id);
        assert_eq!(scoped.summary, bundle.summary);
        assert_eq!(scoped.source_pseudonym, bundle.source_pseudonym);
        assert_eq!(scoped.domain_tags, bundle.domain_tags);
        assert_eq!(scoped.caveats, bundle.caveats);
        assert_eq!(scoped.signature, bundle.signature);
    }

    #[test]
    fn test_enforce_no_transfer_returns_error() {
        let bundle = make_test_bundle();
        let result = enforce_transfer_scope(&bundle, VrpTransferScope::NoTransfer);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, RtxError::TransferDenied(_)));
    }

    #[test]
    fn test_enforce_reflection_summaries_on_bundle_without_reasoning_chain() {
        let mut bundle = make_test_bundle();
        bundle.reasoning_chain = None;
        let result = enforce_transfer_scope(&bundle, VrpTransferScope::ReflectionSummariesOnly);
        let scoped = result.unwrap();
        assert!(scoped.reasoning_chain.is_none());
    }

    // -----------------------------------------------------------------------
    // Redacted topics tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_no_redacted_topics_passes() {
        let bundle = make_test_bundle();
        let redacted: Vec<String> = vec![];
        assert!(check_redacted_topics(&bundle, &redacted).is_ok());
    }

    #[test]
    fn test_non_overlapping_redacted_topics_passes() {
        let bundle = make_test_bundle();
        let redacted = vec!["politics".to_string(), "finance".to_string()];
        assert!(check_redacted_topics(&bundle, &redacted).is_ok());
    }

    #[test]
    fn test_overlapping_redacted_topic_blocked() {
        let bundle = make_test_bundle();
        let redacted = vec!["cryptography".to_string()];
        let result = check_redacted_topics(&bundle, &redacted);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, RtxError::RedactedTopic(ref t) if t == "cryptography"));
    }

    #[test]
    fn test_first_matching_redacted_topic_is_reported() {
        let bundle = make_test_bundle();
        // "rust" appears before "cryptography" in domain_tags
        let redacted = vec!["rust".to_string(), "cryptography".to_string()];
        let result = check_redacted_topics(&bundle, &redacted);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, RtxError::RedactedTopic(ref t) if t == "rust"));
    }

    // -----------------------------------------------------------------------
    // Bundle validation tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_valid_bundle_passes_validation() {
        let bundle = make_test_bundle();
        assert!(validate_bundle_structure(&bundle).is_ok());
    }

    #[test]
    fn test_empty_bundle_id_fails() {
        let mut bundle = make_test_bundle();
        bundle.bundle_id = String::new();
        let result = validate_bundle_structure(&bundle);
        assert!(result.is_err());
        assert!(
            matches!(result.unwrap_err(), RtxError::InvalidBundle(ref m) if m.contains("bundle_id"))
        );
    }

    #[test]
    fn test_empty_source_pseudonym_fails() {
        let mut bundle = make_test_bundle();
        bundle.source_pseudonym = String::new();
        let result = validate_bundle_structure(&bundle);
        assert!(result.is_err());
        assert!(
            matches!(result.unwrap_err(), RtxError::InvalidBundle(ref m) if m.contains("source_pseudonym"))
        );
    }

    #[test]
    fn test_empty_source_server_fails() {
        let mut bundle = make_test_bundle();
        bundle.source_server = String::new();
        let result = validate_bundle_structure(&bundle);
        assert!(result.is_err());
    }

    #[test]
    fn test_empty_summary_fails() {
        let mut bundle = make_test_bundle();
        bundle.summary = String::new();
        let result = validate_bundle_structure(&bundle);
        assert!(result.is_err());
    }

    #[test]
    fn test_empty_signature_fails() {
        let mut bundle = make_test_bundle();
        bundle.signature = String::new();
        let result = validate_bundle_structure(&bundle);
        assert!(result.is_err());
    }

    #[test]
    fn test_empty_vrp_handshake_ref_fails() {
        let mut bundle = make_test_bundle();
        bundle.vrp_handshake_ref = String::new();
        let result = validate_bundle_structure(&bundle);
        assert!(result.is_err());
    }

    #[test]
    fn test_zero_created_at_fails() {
        let mut bundle = make_test_bundle();
        bundle.created_at = 0;
        let result = validate_bundle_structure(&bundle);
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // Bundle size cap tests (DOS defence)
    // -----------------------------------------------------------------------

    #[test]
    fn oversized_summary_is_rejected() {
        let mut bundle = make_test_bundle();
        bundle.summary = "x".repeat(MAX_SUMMARY_BYTES + 1);
        let err = validate_bundle_structure(&bundle).unwrap_err();
        assert!(matches!(err, RtxError::InvalidBundle(ref m) if m.contains("summary")));
    }

    #[test]
    fn summary_at_cap_is_accepted() {
        let mut bundle = make_test_bundle();
        bundle.summary = "x".repeat(MAX_SUMMARY_BYTES);
        assert!(validate_bundle_structure(&bundle).is_ok());
    }

    #[test]
    fn oversized_reasoning_chain_is_rejected() {
        let mut bundle = make_test_bundle();
        bundle.reasoning_chain = Some("x".repeat(MAX_REASONING_CHAIN_BYTES + 1));
        let err = validate_bundle_structure(&bundle).unwrap_err();
        assert!(matches!(err, RtxError::InvalidBundle(ref m) if m.contains("reasoning_chain")));
    }

    #[test]
    fn reasoning_chain_at_cap_is_accepted() {
        let mut bundle = make_test_bundle();
        bundle.reasoning_chain = Some("x".repeat(MAX_REASONING_CHAIN_BYTES));
        assert!(validate_bundle_structure(&bundle).is_ok());
    }

    #[test]
    fn missing_reasoning_chain_is_accepted() {
        let mut bundle = make_test_bundle();
        bundle.reasoning_chain = None;
        assert!(validate_bundle_structure(&bundle).is_ok());
    }

    #[test]
    fn too_many_domain_tags_is_rejected() {
        let mut bundle = make_test_bundle();
        bundle.domain_tags = (0..(MAX_DOMAIN_TAGS + 1))
            .map(|i| format!("tag{i}"))
            .collect();
        let err = validate_bundle_structure(&bundle).unwrap_err();
        assert!(matches!(err, RtxError::InvalidBundle(ref m) if m.contains("domain_tags")));
    }

    #[test]
    fn oversized_domain_tag_is_rejected() {
        let mut bundle = make_test_bundle();
        bundle.domain_tags = vec!["x".repeat(MAX_DOMAIN_TAG_BYTES + 1)];
        let err = validate_bundle_structure(&bundle).unwrap_err();
        assert!(matches!(err, RtxError::InvalidBundle(ref m) if m.contains("domain_tag")));
    }

    #[test]
    fn too_many_caveats_is_rejected() {
        let mut bundle = make_test_bundle();
        bundle.caveats = (0..(MAX_CAVEATS + 1))
            .map(|i| format!("caveat{i}"))
            .collect();
        let err = validate_bundle_structure(&bundle).unwrap_err();
        assert!(matches!(err, RtxError::InvalidBundle(ref m) if m.contains("caveats")));
    }

    #[test]
    fn oversized_caveat_is_rejected() {
        let mut bundle = make_test_bundle();
        bundle.caveats = vec!["x".repeat(MAX_CAVEAT_BYTES + 1)];
        let err = validate_bundle_structure(&bundle).unwrap_err();
        assert!(matches!(err, RtxError::InvalidBundle(ref m) if m.contains("caveat")));
    }

    #[test]
    fn oversized_bundle_id_is_rejected() {
        let mut bundle = make_test_bundle();
        bundle.bundle_id = "x".repeat(MAX_IDENTIFIER_BYTES + 1);
        let err = validate_bundle_structure(&bundle).unwrap_err();
        assert!(matches!(err, RtxError::InvalidBundle(ref m) if m.contains("bundle_id")));
    }

    #[test]
    fn oversized_source_pseudonym_is_rejected() {
        let mut bundle = make_test_bundle();
        bundle.source_pseudonym = "x".repeat(MAX_IDENTIFIER_BYTES + 1);
        let err = validate_bundle_structure(&bundle).unwrap_err();
        assert!(matches!(err, RtxError::InvalidBundle(ref m) if m.contains("source_pseudonym")));
    }

    #[test]
    fn oversized_signature_is_rejected() {
        let mut bundle = make_test_bundle();
        bundle.signature = "x".repeat(MAX_IDENTIFIER_BYTES + 1);
        let err = validate_bundle_structure(&bundle).unwrap_err();
        assert!(matches!(err, RtxError::InvalidBundle(ref m) if m.contains("signature")));
    }

    // -----------------------------------------------------------------------
    // Signing payload tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_signing_payload_deterministic() {
        let bundle = make_test_bundle();
        let payload1 = bundle_signing_payload(&bundle);
        let payload2 = bundle_signing_payload(&bundle);
        assert_eq!(payload1, payload2);
    }

    #[test]
    fn test_signing_payload_changes_with_fields() {
        let bundle = make_test_bundle();
        let payload_original = bundle_signing_payload(&bundle);

        let mut modified = bundle.clone();
        modified.summary = "Different summary".to_string();
        let payload_modified = bundle_signing_payload(&modified);

        assert_ne!(payload_original, payload_modified);
    }

    #[test]
    fn test_signing_payload_includes_all_required_fields() {
        let bundle = make_test_bundle();
        let payload = bundle_signing_payload(&bundle);
        assert!(payload.contains(&bundle.bundle_id));
        assert!(payload.contains(&bundle.source_pseudonym));
        assert!(payload.contains(&bundle.source_server));
        assert!(payload.contains(&bundle.summary));
        assert!(payload.contains(&bundle.created_at.to_string()));
    }

    // -----------------------------------------------------------------------
    // Provenance tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_provenance_serialization() {
        let provenance = BundleProvenance {
            origin_server: "http://server-a.example.com".to_string(),
            relay_path: vec![
                "http://server-b.example.com".to_string(),
                "http://server-c.example.com".to_string(),
            ],
            bundle_id: "bundle-001".to_string(),
            hops: vec![],
            origin: None,
        };

        let json = serde_json::to_string(&provenance).unwrap();
        let deserialized: BundleProvenance = serde_json::from_str(&json).unwrap();
        assert_eq!(provenance, deserialized);
        assert_eq!(deserialized.relay_path.len(), 2);
    }

    // -----------------------------------------------------------------------
    // Subscription tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_subscription_serialization() {
        let sub = RtxSubscription {
            subscriber_pseudonym: "agent-beta".to_string(),
            domain_filters: vec!["rust".to_string(), "security".to_string()],
            accept_federated: true,
        };

        let json = serde_json::to_string(&sub).unwrap();
        let deserialized: RtxSubscription = serde_json::from_str(&json).unwrap();
        assert_eq!(sub, deserialized);
    }

    // -----------------------------------------------------------------------
    // Integration: scope enforcement + validation combined
    // -----------------------------------------------------------------------

    #[test]
    fn test_validate_then_enforce_full_scope() {
        let bundle = make_test_bundle();
        validate_bundle_structure(&bundle).unwrap();
        let scoped =
            enforce_transfer_scope(&bundle, VrpTransferScope::FullKnowledgeBundle).unwrap();
        assert!(scoped.reasoning_chain.is_some());
    }

    #[test]
    fn test_validate_then_enforce_reflection_scope() {
        let bundle = make_test_bundle();
        validate_bundle_structure(&bundle).unwrap();
        let scoped =
            enforce_transfer_scope(&bundle, VrpTransferScope::ReflectionSummariesOnly).unwrap();
        assert!(scoped.reasoning_chain.is_none());
        // Scoped bundle should still pass validation
        validate_bundle_structure(&scoped).unwrap();
    }

    #[test]
    fn test_validate_then_check_redacted_then_enforce() {
        let bundle = make_test_bundle();
        validate_bundle_structure(&bundle).unwrap();
        check_redacted_topics(&bundle, &["finance".to_string()]).unwrap();
        let scoped =
            enforce_transfer_scope(&bundle, VrpTransferScope::ReflectionSummariesOnly).unwrap();
        assert!(scoped.reasoning_chain.is_none());
    }
}
