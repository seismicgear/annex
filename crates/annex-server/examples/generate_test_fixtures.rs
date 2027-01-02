//! Reproducible generator for the PQ + STARK test fixtures in
//! `crates/annex-server/tests/fixtures/`.
//!
//! Run with:
//!   cargo run --locked --example generate_test_fixtures -p annex-server
//!
//! Every device certificate, STARK membership proof, authority checkpoint,
//! manifest event, and wrap authorization is produced with the real current
//! signing and proving code in `annex-pq`, `annex-membership-proof`, and
//! `annex-server`.

use annex_identity::zk::{fr_to_canonical_hex, parse_fr, parse_fr_from_hex, topic_hash_for_v2, Circuit};
use annex_identity::{generate_commitment, MerkleTree, RoleCode};
use annex_pq::signatures::{DualSigner, TripleSigner};
use annex_server::device_authority::{
    self as da, DeviceAuthorityChain, DeviceCheckpoint, PURPOSES,
};
use annex_server::device_certificates::{
    self as dc, DeviceCertificate, ProofReference, PURPOSE, SUITE as CERT_SUITE,
};
use annex_server::services::channel_manifest::{
    self as cm, JoinPolicy, Operation, Role, SignedManifestEvent, WrapReceipt, SUITE as MANIFEST_SUITE,
};
use annex_server::services::e2e_service;
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::PathBuf;

struct TestAuthority {
    server_ed25519_seed: [u8; 32],
    server_ed25519_pub_hex: String,
    server_identity: String,
    root_public_hex: String,
    root_sha256: String,
    issuer_secret_hex: String,
    checkpoint: DeviceCheckpoint,
    chain: DeviceAuthorityChain,
    issuer: DualSigner,
}

impl TestAuthority {
    fn generate(server_seed: u8, issuer_seed: u8, tenant: &str) -> Self {
        let server_ed25519_seed = [server_seed; 32];
        let server_sk = SigningKey::from_bytes(&server_ed25519_seed);
        let server_ed25519_pub_hex = hex::encode(server_sk.verifying_key().to_bytes());
        let server_identity = format!(
            "annex-server:{}",
            hex::encode(Sha256::digest(server_sk.verifying_key().to_bytes()))
        );

        let root = TripleSigner::generate().expect("generate TripleSigner root");
        let root_pub_bytes = root.public().to_bytes();
        let root_public_hex = hex::encode(&root_pub_bytes);
        let root_sha256 = da::root_fingerprint(&root_pub_bytes);

        let issuer_secret = [issuer_seed; 64];
        let issuer = DualSigner::from_secret_bytes(&issuer_secret).expect("DualSigner issuer");
        let issuer_pub_bytes = issuer.public().to_bytes();
        let issuer_public_hex = hex::encode(&issuer_pub_bytes);
        let issuer_key_id = hex::encode(Sha256::digest(&issuer_pub_bytes));

        let now = da::now().expect("system clock");
        let mut purposes: Vec<String> = PURPOSES.iter().map(|s| (*s).to_string()).collect();
        purposes.sort();

        let mut checkpoint = DeviceCheckpoint {
            version: 2,
            suite: da::SUITE.to_string(),
            purpose: da::PURPOSE.to_string(),
            server_identity: server_identity.clone(),
            tenant: tenant.to_string(),
            audience: server_identity.clone(),
            trust_epoch: 1,
            previous_sha256: None,
            not_before: now - 60,
            expires_at: now + 30 * 86400,
            operation: "issue".to_string(),
            issuer_public_hex,
            issuer_key_id,
            authorized_purposes: purposes,
            accepted_epochs: vec![1],
            revoked_certificates: vec![],
            next_root_public_hex: None,
            signature_hex: String::new(),
            next_root_signature_hex: None,
        };
        let input = da::checkpoint_input(&checkpoint);
        checkpoint.signature_hex = hex::encode(root.sign(&input).expect("sign checkpoint"));
        let chain = DeviceAuthorityChain {
            version: 2,
            checkpoints: vec![checkpoint.clone()],
        };
        let trust = da::DeviceAuthorityTrust::new(
            server_identity.clone(),
            root_public_hex.clone(),
            root_sha256.clone(),
            1,
        )
        .expect("trust");
        da::verify_chain_for_trust(&trust, &chain, 1).expect("chain must verify");

        Self {
            server_ed25519_seed,
            server_ed25519_pub_hex,
            server_identity,
            root_public_hex,
            root_sha256,
            issuer_secret_hex: hex::encode(issuer_secret),
            checkpoint,
            chain,
            issuer,
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "version": 2,
            "server_identity": self.server_identity,
            "server_ed25519_seed_hex": hex::encode(self.server_ed25519_seed),
            "server_ed25519_pub_hex": self.server_ed25519_pub_hex,
            "root_public_hex": self.root_public_hex,
            "root_sha256": self.root_sha256,
            "issuer_secret_hex": self.issuer_secret_hex,
            "checkpoint_sha256": da::checkpoint_digest(&self.checkpoint),
            "chain": self.chain,
        })
    }
}

struct CertifiedDevice {
    cert: DeviceCertificate,
    proof_json: Value,
    dual_secret: [u8; 64],
    x25519_byte: u8,
}

impl CertifiedDevice {
    fn signer(&self) -> DualSigner {
        DualSigner::from_secret_bytes(&self.dual_secret).expect("device dual signer")
    }

    fn sign_manifest(
        &self,
        authority_identity: &str,
        channel_id: &str,
        seq: i64,
        previous_hash: &str,
        operation: Operation,
    ) -> SignedManifestEvent {
        let mut ev = SignedManifestEvent {
            version: 2,
            suite: MANIFEST_SUITE.to_string(),
            authority_identity: authority_identity.to_string(),
            channel_id: channel_id.to_string(),
            seq,
            previous_hash: previous_hash.to_string(),
            operation,
            signer_pseudonym_id: self.cert.pseudonym_id.clone(),
            signer_device_id: self.cert.device_id.clone(),
            signer_certificate_sha256: dc::certificate_digest(&self.cert),
            signer_trust_epoch: self.cert.trust_epoch,
            event_hash: String::new(),
            signature_hex: String::new(),
            ml_dsa87_signature_hex: String::new(),
        };
        let input = cm::signing_input(&ev);
        ev.event_hash = hex::encode(Sha256::digest(&input));
        let sig = self.signer().sign(&input).expect("dual sign manifest");
        ev.signature_hex = hex::encode(&sig[..64]);
        ev.ml_dsa87_signature_hex = hex::encode(&sig[64..]);
        ev
    }
}

fn mint_device(
    auth: &TestAuthority,
    tree: &MerkleTree,
    sk_hex: &str,
    node_id: u64,
    leaf_index: usize,
    topic: &str,
    x25519_byte: u8,
    dual_seed: u8,
    generation: u64,
    previous_certificate_sha256: Option<String>,
) -> CertifiedDevice {
    let commitment_hex = generate_commitment(sk_hex, RoleCode::Human, node_id).expect("commitment");
    let root_hex = tree.root_hex();
    let (path_elements_fr, path_indices) = tree.get_proof(leaf_index).expect("merkle path");
    let path_elements: Vec<String> = path_elements_fr.into_iter().map(fr_to_canonical_hex).collect();

    let x_secret = x25519_dalek::StaticSecret::from([x25519_byte; 32]);
    let x_pub_hex = hex::encode(x25519_dalek::PublicKey::from(&x_secret).as_bytes());
    let device_id = e2e_service::device_id(&x_pub_hex).expect("device_id");
    let ml_kem768_pub_hex = hex::encode(vec![x25519_byte.wrapping_add(1); 1184]);

    let dual_secret = [dual_seed; 64];
    let dual = DualSigner::from_secret_bytes(&dual_secret).expect("DualSigner");
    let dual_pub = dual.public().to_bytes();
    let ed25519_pub_hex = hex::encode(&dual_pub[..32]);
    let ml_dsa87_pub_hex = hex::encode(&dual_pub[32..]);

    let descriptor = annex_membership_proof::descriptor(Circuit::MembershipV2).expect("descriptor");
    let topic_hash = topic_hash_for_v2(topic).expect("topic hash");

    // Step 1: compute nullifier & pseudonym by running a quick challenge=0 witness or deriving from Fr
    // Note: canonical_body does NOT depend on proof/signature, ONLY on nullifier_hex & pseudonym_id.
    // Let's compute nullifier using Poseidon via annex_identity::zk or a dummy proof? No, we can compute
    // nullifier directly via annex_membership_proof::prove? Even simpler: compute challenge after we know
    // nullifier_hex! Let's compute nullifier_hex via light-poseidon / annex_identity::zk::poseidon_hash_3?
    // Wait: let's check if annex_identity exports derive_nullifier_v2!
    let link_witness = json!({
        "sk": format!("0x{sk_hex}"),
        "topicHashA": topic_hash.to_string(),
        "topicHashB": topic_hash.to_string(),
    });
    let link_proved = annex_membership_proof::prove(Circuit::LinkPseudonyms, &link_witness)
        .expect("derive v2 nullifier via LinkPseudonyms");
    let nullifier_hex = fr_to_canonical_hex(parse_fr(&link_proved.public_signals[0]).unwrap());
    let pseudonym_id = annex_identity::derive_pseudonym_id(topic, &nullifier_hex).expect("pseudonym");

    let mut cert = DeviceCertificate {
        version: 2,
        suite: CERT_SUITE.to_string(),
        server_identity: auth.server_identity.clone(),
        tenant: auth.checkpoint.tenant.clone(),
        audience: auth.server_identity.clone(),
        purpose: PURPOSE.to_string(),
        trust_epoch: auth.checkpoint.trust_epoch,
        issuer_key_id: auth.checkpoint.issuer_key_id.clone(),
        authority_checkpoint_sha256: da::checkpoint_digest(&auth.checkpoint),
        topic: topic.to_string(),
        pseudonym_id,
        device_id,
        x25519_pub_hex: x_pub_hex,
        ml_kem768_pub_hex,
        ed25519_pub_hex,
        ml_dsa87_pub_hex,
        root_hex: root_hex.clone(),
        commitment_hex: commitment_hex.clone(),
        nullifier_hex,
        generation,
        previous_certificate_sha256,
        proof: ProofReference {
            protocol: descriptor.protocol.clone(),
            suite: descriptor.suite.clone(),
            circuit: "membership_v2".to_string(),
            program_sha256: descriptor.program_sha256.clone(),
            sha256: String::new(),
        },
        public_signals: vec![],
        signature_hex: String::new(),
        ml_dsa87_signature_hex: String::new(),
        issuer_signature_hex: String::new(),
    };

    let challenge_fr = dc::certificate_challenge(&cert);
    let witness = json!({
        "sk": format!("0x{sk_hex}"),
        "roleCode": (RoleCode::Human as u8).to_string(),
        "nodeId": node_id.to_string(),
        "leafIndex": leaf_index.to_string(),
        "pathElements": path_elements.iter().map(|s| format!("0x{s}")).collect::<Vec<_>>(),
        "pathIndexBits": path_indices.iter().map(|b| b.to_string()).collect::<Vec<_>>(),
        "topicHash": topic_hash.to_string(),
        "challenge": challenge_fr.to_string(),
    });
    let proved = annex_membership_proof::prove(Circuit::MembershipV2, &witness)
        .expect("STARK prove MembershipV2");
    assert_eq!(proved.public_signals.len(), 5);
    assert_eq!(
        fr_to_canonical_hex(parse_fr(&proved.public_signals[2]).unwrap()),
        cert.nullifier_hex
    );

    let proof_json = serde_json::to_value(&proved.proof).expect("proof json");
    cert.proof.sha256 = dc::proof_digest(&proof_json).expect("proof digest");
    cert.public_signals = proved
        .public_signals
        .iter()
        .map(|s| fr_to_canonical_hex(parse_fr(s).unwrap()))
        .collect();

    let pos_sig = dual.sign(&dc::possession_payload(&cert)).expect("possession sign");
    cert.signature_hex = hex::encode(&pos_sig[..64]);
    cert.ml_dsa87_signature_hex = hex::encode(&pos_sig[64..]);

    let iss_sig = auth
        .issuer
        .sign(&dc::issuance_payload(&cert))
        .expect("issuer sign");
    cert.issuer_signature_hex = hex::encode(&iss_sig);

    CertifiedDevice {
        cert,
        proof_json,
        dual_secret,
        x25519_byte,
    }
}

fn build_hybrid_wrap(
    authority_identity: &str,
    channel_id: &str,
    epoch: i64,
    key_id: &str,
    manifest_hash: &str,
    sender_cert: &DeviceCertificate,
    recipient_cert: &DeviceCertificate,
    fill_byte: u8,
) -> String {
    let mut bytes = vec![fill_byte; 1228];
    bytes[..8].copy_from_slice(b"ANXWRP3\0");
    bytes[8..10].copy_from_slice(&[0, 1]);
    bytes[10] = 1;
    bytes[11..16].fill(0);
    let composite = hex::decode(format!(
        "{}{}",
        recipient_cert.ml_kem768_pub_hex, recipient_cert.x25519_pub_hex
    ))
    .unwrap();
    let metadata = json!([
        "annex-key-wrap-v3",
        MANIFEST_SUITE,
        authority_identity,
        channel_id,
        epoch,
        key_id,
        recipient_cert.pseudonym_id,
        recipient_cert.device_id,
        manifest_hash,
        dc::certificate_digest(sender_cert),
        dc::certificate_digest(recipient_cert),
        hex::encode(Sha256::digest(&composite))
    ]);
    let digest = Sha256::digest(metadata.to_string().as_bytes());
    bytes[16..48].copy_from_slice(&digest);
    STANDARD.encode(&bytes)
}

fn build_authorization(
    sender: &CertifiedDevice,
    recipients: &[&CertifiedDevice],
    authority_identity: &str,
    channel_id: &str,
    manifest_seq: i64,
    manifest_hash: &str,
    expected_revision: i64,
    epoch: i64,
    cek_byte: u8,
) -> Value {
    let mut kh = Sha256::new();
    kh.update(b"annex-channel-key-v2\0");
    kh.update([cek_byte; 32]);
    let key_id = hex::encode(kh.finalize());

    let mut wraps = Vec::new();
    let mut digests = Vec::new();
    for (i, r) in recipients.iter().enumerate() {
        let wb64 = build_hybrid_wrap(
            authority_identity,
            channel_id,
            epoch,
            &key_id,
            manifest_hash,
            &sender.cert,
            &r.cert,
            cek_byte.wrapping_add(i as u8),
        );
        let wbytes = STANDARD.decode(&wb64).unwrap();
        digests.push((
            r.cert.pseudonym_id.clone(),
            r.cert.device_id.clone(),
            dc::certificate_digest(&r.cert),
            hex::encode(Sha256::digest(&wbytes)),
        ));
        wraps.push(json!({
            "recipient_pseudonym_id": r.cert.pseudonym_id,
            "recipient_device_id": r.cert.device_id,
            "wrapped_key_b64": wb64,
        }));
    }
    digests.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));

    let mut receipt = WrapReceipt {
        version: 2,
        suite: MANIFEST_SUITE.to_string(),
        authority_identity: authority_identity.to_string(),
        channel_id: channel_id.to_string(),
        sender_pseudonym_id: sender.cert.pseudonym_id.clone(),
        sender_device_id: sender.cert.device_id.clone(),
        sender_certificate_sha256: dc::certificate_digest(&sender.cert),
        sender_trust_epoch: sender.cert.trust_epoch,
        manifest_seq,
        manifest_hash: manifest_hash.to_string(),
        operation: "commit_epoch".to_string(),
        expected_revision,
        epoch,
        key_id,
        wrap_digests: digests,
        signature_hex: String::new(),
        ml_dsa87_signature_hex: String::new(),
        authorization_sha256: String::new(),
    };
    let sig = sender
        .signer()
        .sign(&cm::wrap_signing_input(&receipt))
        .expect("sign wrap receipt");
    receipt.signature_hex = hex::encode(&sig[..64]);
    receipt.ml_dsa87_signature_hex = hex::encode(&sig[64..]);
    receipt.authorization_sha256 = cm::authorization_digest(&receipt);

    json!({
        "receipt": receipt,
        "wraps": wraps,
    })
}

fn main() {
    std::thread::Builder::new().stack_size(16 * 1024 * 1024).spawn(run).unwrap().join().unwrap();
}
fn run() {
    let fixtures_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let topic = "annex:server:v1";
    let descriptor = annex_membership_proof::descriptor(Circuit::MembershipV2).unwrap();

    let alice_sk = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    let bob_sk = "101112131415161718191a1b1c1d1e1f000102030405060708090a0b0c0d0e0f";

    let mut tree = MerkleTree::new(20).unwrap();
    let alice_c = generate_commitment(alice_sk, RoleCode::Human, 1).unwrap();
    let bob_c = generate_commitment(bob_sk, RoleCode::Human, 2).unwrap();
    let alice_leaf = tree.insert(parse_fr_from_hex(&alice_c).unwrap()).unwrap();
    let bob_leaf = tree.insert(parse_fr_from_hex(&bob_c).unwrap()).unwrap();

    let reuse = std::env::args().any(|a| a == "--reuse-proofs");
    let (auth55, alice1, bob1, alice2, bob2) = if reuse {
        println!("Reusing existing STARK proofs & PQ certificates from device-epoch-public.json...");
        let existing: Value = serde_json::from_str(
            &std::fs::read_to_string(fixtures_dir.join("device-epoch-public.json")).expect("read existing device-epoch-public.json"),
        ).expect("parse existing device-epoch-public.json");
        let a = &existing["authority"];
        let seed_vec = hex::decode(a["server_ed25519_seed_hex"].as_str().unwrap()).unwrap();
        let server_ed25519_seed: [u8; 32] = seed_vec.try_into().unwrap();
        let chain: DeviceAuthorityChain = serde_json::from_value(a["chain"].clone()).unwrap();
        let checkpoint = chain.checkpoints.last().unwrap().clone();
        let issuer_secret_hex = a["issuer_secret_hex"].as_str().unwrap().to_string();
        let issuer = DualSigner::from_secret_bytes(&hex::decode(&issuer_secret_hex).unwrap()).unwrap();
        let auth55 = TestAuthority {
            server_ed25519_seed,
            server_ed25519_pub_hex: a["server_ed25519_pub_hex"].as_str().unwrap().to_string(),
            server_identity: a["server_identity"].as_str().unwrap().to_string(),
            root_public_hex: a["root_public_hex"].as_str().unwrap().to_string(),
            root_sha256: a["root_sha256"].as_str().unwrap().to_string(),
            issuer_secret_hex,
            checkpoint,
            chain,
            issuer,
        };
        let load_dev = |idx: usize| -> CertifiedDevice {
            let e = &existing["entries"][idx];
            let cert: DeviceCertificate = serde_json::from_value(e["certificate"].clone()).unwrap();
            let proof_json = existing["proofs"][&cert.proof.sha256].clone();
            let dual_vec = hex::decode(e["public_test_dual_secret_hex"].as_str().unwrap()).unwrap();
            let dual_secret: [u8; 64] = dual_vec.try_into().unwrap();
            let x25519_byte = e["public_test_x25519_byte"].as_u64().unwrap() as u8;
            CertifiedDevice { cert, proof_json, dual_secret, x25519_byte }
        };
        (auth55, load_dev(0), load_dev(2), load_dev(1), load_dev(3))
    } else {
        let auth55 = TestAuthority::generate(0x55, 0x71, "test-tenant");
        println!("Generating STARK proofs and PQ certificates...");
        let alice1 = mint_device(&auth55, &tree, alice_sk, 1, alice_leaf, topic, 0x11, 0x21, 1, None);
        let bob1 = mint_device(&auth55, &tree, bob_sk, 2, bob_leaf, topic, 0x12, 0x22, 1, None);
        let alice2 = mint_device(&auth55, &tree, alice_sk, 1, alice_leaf, topic, 0x13, 0x23, 1, None);
        let bob2 = mint_device(&auth55, &tree, bob_sk, 2, bob_leaf, topic, 0x14, 0x24, 1, None);
        (auth55, alice1, bob1, alice2, bob2)
    };
    let auth66 = TestAuthority::generate(0x66, 0x72, "remote-tenant");

    let mut proofs55 = BTreeMap::new();
    for d in [&alice1, &bob1, &alice2, &bob2] {
        proofs55.insert(d.cert.proof.sha256.clone(), d.proof_json.clone());
    }

    // --- Fixture 1: device-certificate-public.json ---
    let dev_cert_doc = json!({
        "version": 2,
        "certificate": alice1.cert,
        "proof": alice1.proof_json,
        "verifier": descriptor,
        "authority": auth55.to_json(),
        "context": {
            "version": 2,
            "server_identity": auth55.server_identity,
            "server_ed25519_pub_hex": auth55.server_ed25519_pub_hex,
            "topic": topic,
            "commitment_hex": alice1.cert.commitment_hex,
            "nullifier_hex": alice1.cert.nullifier_hex,
            "verifier_sha256": descriptor.program_sha256,
        },
        "provenance": {
            "generator": "crates/annex-server/examples/generate_test_fixtures.rs",
            "kind": "PQ dual signatures (Ed25519+ML-DSA-87, TripleSigner root) + real Plonky3 STARK MembershipV2 proof",
        }
    });
    std::fs::write(
        fixtures_dir.join("device-certificate-public.json"),
        serde_json::to_string_pretty(&dev_cert_doc).unwrap(),
    )
    .unwrap();
    println!("Wrote device-certificate-public.json");

    // --- Fixture 2: signed-manifest-public.json ---
    let ch = "actual-proof-signed-manifest-fixture";
    let aid = &auth55.server_identity;
    let e1 = alice1.sign_manifest(aid, ch, 1, "", Operation::Genesis {
        join_policy: JoinPolicy::EligibleSelfJoin,
        history_policy: "all_members".into(),
        certificate: alice1.cert.clone(),
    });
    let e2 = bob1.sign_manifest(aid, ch, 2, &e1.event_hash, Operation::Join {
        certificate: bob1.cert.clone(),
    });
    let e3 = alice1.sign_manifest(aid, ch, 3, &e2.event_hash, Operation::SetRole {
        pseudonym_id: bob1.cert.pseudonym_id.clone(),
        role: Role::Moderator,
    });
    let e4 = alice1.sign_manifest(aid, ch, 4, &e3.event_hash, Operation::Leave);
    let e5 = alice1.sign_manifest(aid, ch, 5, &e4.event_hash, Operation::Join {
        certificate: alice1.cert.clone(),
    });
    let e6 = bob1.sign_manifest(aid, ch, 6, &e5.event_hash, Operation::SetPolicy {
        join_policy: JoinPolicy::ModeratorAdmission,
    });
    let e7 = bob1.sign_manifest(aid, ch, 7, &e6.event_hash, Operation::RemoveMember {
        pseudonym_id: alice1.cert.pseudonym_id.clone(),
    });
    let e8 = bob1.sign_manifest(aid, ch, 8, &e7.event_hash, Operation::AdmitMember {
        certificate: alice1.cert.clone(),
    });
    let e9 = alice1.sign_manifest(aid, ch, 9, &e8.event_hash, Operation::RevokeDevice {
        device_id: alice1.cert.device_id.clone(),
    });

    let inv_non_mod = bob1.sign_manifest(aid, ch, 3, &e2.event_hash, Operation::RemoveMember {
        pseudonym_id: alice1.cert.pseudonym_id.clone(),
    });
    let inv_private_join = alice1.sign_manifest(aid, ch, 8, &e7.event_hash, Operation::Join {
        certificate: alice1.cert.clone(),
    });
    let inv_revoked_rec = alice1.sign_manifest(aid, ch, 10, &e9.event_hash, Operation::RecoverDevice {
        certificate: alice1.cert.clone(),
    });

    let authz0 = build_authorization(&alice1, &[&alice1, &bob1], aid, ch, 2, &e2.event_hash, 2, 1, 0x31);
    let authz1 = build_authorization(&bob1, &[&alice1, &bob1], aid, ch, 2, &e2.event_hash, 2, 1, 0x32);

    let signed_manifest_doc = json!({
        "version": 2,
        "authority_identity": aid,
        "authority_server": "http://127.0.0.1:3000",
        "channel_id": ch,
        "verifier": descriptor,
        "authority": auth55.to_json(),
        "proofs": {
            alice1.cert.proof.sha256.clone(): alice1.proof_json,
            bob1.cert.proof.sha256.clone(): bob1.proof_json,
        },
        "contexts": [
            {
                "version": 2,
                "server_identity": aid,
                "server_ed25519_pub_hex": auth55.server_ed25519_pub_hex,
                "topic": topic,
                "commitment_hex": alice1.cert.commitment_hex,
                "nullifier_hex": alice1.cert.nullifier_hex,
                "verifier_sha256": descriptor.program_sha256,
            },
            {
                "version": 2,
                "server_identity": aid,
                "server_ed25519_pub_hex": auth55.server_ed25519_pub_hex,
                "topic": topic,
                "commitment_hex": bob1.cert.commitment_hex,
                "nullifier_hex": bob1.cert.nullifier_hex,
                "verifier_sha256": descriptor.program_sha256,
            }
        ],
        "certificates": [alice1.cert, bob1.cert],
        "events": [e1, e2, e3, e4, e5, e6, e7, e8, e9],
        "authorizations": [authz0, authz1],
        "invalid_events": {
            "non_moderator_removal": inv_non_mod,
            "private_self_join": inv_private_join,
            "revoked_device_recovery": inv_revoked_rec,
        },
        "provenance": {
            "generator": "crates/annex-server/examples/generate_test_fixtures.rs",
            "kind": "two registered identities, real Plonky3 STARK MembershipV2 proofs, Ed25519+ML-DSA-87 dual signatures, ANXWRP3 hybrid wraps",
        }
    });
    std::fs::write(
        fixtures_dir.join("signed-manifest-public.json"),
        serde_json::to_string_pretty(&signed_manifest_doc).unwrap(),
    )
    .unwrap();
    println!("Wrote signed-manifest-public.json");

    // --- Fixture 3: attachment-certified-public.json ---
    let g1 = alice1.sign_manifest(aid, "general", 1, "", Operation::Genesis {
        join_policy: JoinPolicy::EligibleSelfJoin,
        history_policy: "all_members".into(),
        certificate: alice1.cert.clone(),
    });
    let g2 = bob1.sign_manifest(aid, "general", 2, &g1.event_hash, Operation::Join {
        certificate: bob1.cert.clone(),
    });
    let r1 = alice1.sign_manifest(aid, "room", 1, "", Operation::Genesis {
        join_policy: JoinPolicy::EligibleSelfJoin,
        history_policy: "all_members".into(),
        certificate: alice1.cert.clone(),
    });
    let r2 = bob1.sign_manifest(aid, "room", 2, &r1.event_hash, Operation::Join {
        certificate: bob1.cert.clone(),
    });
    let attach_cert_doc = json!({
        "version": 2,
        "authority_identity": aid,
        "authority_public_key": auth55.server_ed25519_pub_hex,
        "verifier": descriptor,
        "authority": auth55.to_json(),
        "proofs": {
            alice1.cert.proof.sha256.clone(): alice1.proof_json,
            bob1.cert.proof.sha256.clone(): bob1.proof_json,
        },
        "certificates": [alice1.cert, bob1.cert],
        "channels": {
            "general": [g1, g2],
            "room": [r1, r2],
        },
        "provenance": {
            "generator": "crates/annex-server/examples/generate_test_fixtures.rs",
            "kind": "PQ dual signatures + real Plonky3 STARK MembershipV2 proofs for attachment component tests",
        }
    });
    std::fs::write(
        fixtures_dir.join("attachment-certified-public.json"),
        serde_json::to_string_pretty(&attach_cert_doc).unwrap(),
    )
    .unwrap();
    println!("Wrote attachment-certified-public.json");

    // --- Fixture 4: attachment-remote-reader-public.json ---
    let aid66 = &auth66.server_identity;
    let rg1 = alice1.sign_manifest(aid66, "general", 1, "", Operation::Genesis {
        join_policy: JoinPolicy::EligibleSelfJoin,
        history_policy: "all_members".into(),
        certificate: alice1.cert.clone(),
    });
    let rg2 = bob1.sign_manifest(aid66, "general", 2, &rg1.event_hash, Operation::Join {
        certificate: bob1.cert.clone(),
    });
    let attach_remote_doc = json!({
        "version": 2,
        "authority_identity": aid66,
        "authority_public_key": auth66.server_ed25519_pub_hex,
        "authority": auth66.to_json(),
        "channels": {
            "general": [rg1, rg2],
        },
        "provenance": {
            "generator": "crates/annex-server/examples/generate_test_fixtures.rs",
            "source_certificate_fixture": "attachment-certified-public.json",
            "kind": "PQ dual-signed member manifest events at distinct authority66; issuer55 device certificates unchanged",
        }
    });
    std::fs::write(
        fixtures_dir.join("attachment-remote-reader-public.json"),
        serde_json::to_string_pretty(&attach_remote_doc).unwrap(),
    )
    .unwrap();
    println!("Wrote attachment-remote-reader-public.json");

    // --- Fixture 5: device-epoch-public.json ---
    let dev_epoch_doc = json!({
        "version": 2,
        "public_test_authority_seed": hex::encode(auth55.server_ed25519_seed),
        "verifier": descriptor,
        "authority": auth55.to_json(),
        "proofs": proofs55,
        "entries": [
            { "name": "alice", "public_test_x25519_byte": alice1.x25519_byte, "public_test_ed25519_seed": hex::encode(&alice1.dual_secret[..32]), "public_test_dual_secret_hex": hex::encode(alice1.dual_secret), "certificate": alice1.cert },
            { "name": "alice", "public_test_x25519_byte": alice2.x25519_byte, "public_test_ed25519_seed": hex::encode(&alice2.dual_secret[..32]), "public_test_dual_secret_hex": hex::encode(alice2.dual_secret), "certificate": alice2.cert },
            { "name": "bob",   "public_test_x25519_byte": bob1.x25519_byte,   "public_test_ed25519_seed": hex::encode(&bob1.dual_secret[..32]),   "public_test_dual_secret_hex": hex::encode(bob1.dual_secret),   "certificate": bob1.cert },
            { "name": "bob",   "public_test_x25519_byte": bob2.x25519_byte,   "public_test_ed25519_seed": hex::encode(&bob2.dual_secret[..32]),   "public_test_dual_secret_hex": hex::encode(bob2.dual_secret),   "certificate": bob2.cert },
        ],
        "provenance": {
            "generator": "crates/annex-server/examples/generate_test_fixtures.rs",
            "kind": "4 PQ+STARK device certificates for e2e_device_epochs & human_federation tests",
        }
    });
    std::fs::write(
        fixtures_dir.join("device-epoch-public.json"),
        serde_json::to_string_pretty(&dev_epoch_doc).unwrap(),
    )
    .unwrap();
    println!("Wrote device-epoch-public.json");
    println!("ALICE={}", alice1.cert.pseudonym_id);
    println!("ALICE_DEVICE={}", alice1.cert.device_id);
    println!("BOB={}", bob1.cert.pseudonym_id);
    println!("BOB_DEVICE={}", bob1.cert.device_id);
}
