use annex_identity::zk::{
    parse_proof, parse_public_signals, proof_descriptor, verify_proof, verify_stark_proof, Circuit,
};
use serde_json::json;

#[test]
fn test_stark_descriptors_and_strict_envelope_validation() {
    let circuits = [
        Circuit::MembershipV2,
        Circuit::ChannelEligibility,
        Circuit::LinkPseudonyms,
        Circuit::FederationAttestation,
    ];
    let mut hashes = std::collections::BTreeSet::new();
    for circuit in circuits {
        let desc = proof_descriptor(circuit).expect("descriptor should build");
        assert_eq!(desc.protocol, annex_membership_proof::PROTOCOL);
        assert_eq!(desc.suite, annex_membership_proof::SUITE);
        assert_eq!(desc.circuit, circuit);
        assert_eq!(desc.program_sha256.len(), 64);
        assert!(hashes.insert(desc.program_sha256));
    }

    let desc = proof_descriptor(Circuit::LinkPseudonyms).expect("link_pseudonyms descriptor");
    let forged_envelope = json!({
        "protocol": desc.protocol,
        "suite": desc.suite,
        "circuit": "link_pseudonyms",
        "program_sha256": desc.program_sha256,
        "proof": "AAAA"
    });
    let signals_json = json!(["1", "2", "3", "4"]);

    let proof = parse_proof(&forged_envelope.to_string()).expect("well-formed STARK envelope parses");
    let signals = parse_public_signals(&signals_json.to_string()).expect("canonical signals parse");
    assert_eq!(signals.len(), Circuit::LinkPseudonyms.public_count());

    // Forged proof bytes must never verify.
    assert!(!matches!(verify_proof(&desc, &proof, &signals), Ok(true)));
    assert!(!matches!(
        verify_stark_proof(
            &forged_envelope,
            &["1".into(), "2".into(), "3".into(), "4".into()],
            Circuit::LinkPseudonyms,
        ),
        Ok(true)
    ));

    // Wrong circuit or wrong signal count must fail closed.
    assert!(verify_stark_proof(
        &forged_envelope,
        &["1".into(), "2".into(), "3".into()],
        Circuit::LinkPseudonyms,
    )
    .is_err());
    assert!(verify_stark_proof(
        &forged_envelope,
        &["1".into(), "2".into(), "3".into(), "4".into()],
        Circuit::ChannelEligibility,
    )
    .is_err());

    // Legacy Groth16 envelope must be rejected.
    let legacy_groth16 = json!({
        "pi_a": ["1", "2", "1"],
        "pi_b": [["1", "2"], ["3", "4"], ["1", "0"]],
        "pi_c": ["5", "6", "1"],
        "protocol": "groth16",
        "curve": "bn128"
    });
    assert!(parse_proof(&legacy_groth16.to_string()).is_err());
    assert!(verify_stark_proof(
        &legacy_groth16,
        &["1".into(), "2".into(), "3".into(), "4".into()],
        Circuit::LinkPseudonyms,
    )
    .is_err());

    // Non-canonical public signal must be rejected.
    assert!(parse_public_signals(r#"["01"]"#).is_err());
}
