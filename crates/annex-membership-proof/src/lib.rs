//! The original Annex BN254/Poseidon relations proved by maintained hiding Plonky3.
//! Public program metadata is deterministic. Private commitment masks and salts are freshly seeded.
mod air;
mod backend;
mod program;
pub mod resources;
#[cfg(target_arch = "wasm32")]
mod wasm;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use program::Program;

pub const PROTOCOL: &str = "annex-membership-stark-v3";
pub const SUITE: &str = "plonky3-0.8.0-hiding-fri-goldilocks5-sha512";
pub const MAX_PROOF_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_PROOF_WIRE_BYTES: usize = MAX_PROOF_BYTES.div_ceil(3) * 4 + 4096;
pub const MAX_WITNESS_BYTES: usize = 32 * 1024;
pub const MAX_PUBLIC_SIGNALS: usize = 5;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Circuit {
    MembershipV2,
    ChannelEligibility,
    LinkPseudonyms,
    FederationAttestation,
}
impl Circuit {
    pub const fn public_count(self) -> usize {
        match self { Self::MembershipV2 => 5, Self::ChannelEligibility | Self::LinkPseudonyms => 4, Self::FederationAttestation => 3 }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProofDescriptor {
    pub protocol: String,
    pub suite: String,
    pub circuit: Circuit,
    pub program_sha256: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    pub protocol: String,
    pub suite: String,
    pub circuit: Circuit,
    pub program_sha256: String,
    pub proof: String,
}
#[derive(Serialize)]
pub struct Proved {
    pub proof: Proof,
    #[serde(rename = "publicSignals")]
    pub public_signals: Vec<String>,
    pub verifier: ProofDescriptor,
}
#[derive(Debug, Clone)]
pub struct Error(pub &'static str);
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(self.0) }
}
impl std::error::Error for Error {}
impl Error { pub fn is_busy(&self) -> bool { self.0 == "proof memory is busy" } }
pub type Result<T> = std::result::Result<T, Error>;

// One lease covers the complete allocation lifetime of either operation, for
// every native entry point (login, certificate, assertion, CLI and direct API).
// Admission never queues jobs or blocks a thread holding another authority.
static PROOF_MEMORY_IN_USE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
struct ProofMemoryLease;
impl ProofMemoryLease {
    fn acquire() -> Result<Self> {
        PROOF_MEMORY_IN_USE.compare_exchange(false, true,
            std::sync::atomic::Ordering::AcqRel, std::sync::atomic::Ordering::Acquire)
            .map_err(|_| Error("proof memory is busy"))?;
        Ok(Self)
    }
}
impl Drop for ProofMemoryLease {
    fn drop(&mut self) { PROOF_MEMORY_IN_USE.store(false, std::sync::atomic::Ordering::Release); }
}

pub fn descriptor(circuit: Circuit) -> Result<ProofDescriptor> {
    let program = Program::new(circuit)?;
    Ok(program.descriptor()?)
}
pub fn program_description(circuit: Circuit) -> Result<serde_json::Value> {
    Program::new(circuit)?.description()
}
pub fn prove(circuit: Circuit, input: &serde_json::Value) -> Result<Proved> {
    let _memory = ProofMemoryLease::acquire()?;
    let encoded = zeroize::Zeroizing::new(serde_json::to_vec(input).map_err(|_| Error("invalid witness"))?);
    if encoded.len() > MAX_WITNESS_BYTES { return Err(Error("witness exceeds bound")); }
    drop(encoded);
    let program = Program::new(circuit)?;
    let verifier = program.descriptor()?;
    let witness = program.evaluate(input)?;
    let signals = program.public_values(&witness)?;
    let encoded = backend::prove(&program, &witness, &signals)?;
    if encoded.len() > MAX_PROOF_BYTES { return Err(Error("proof exceeds bound")); }
    Ok(Proved {
        proof: Proof { protocol: PROTOCOL.into(), suite: SUITE.into(), circuit,
            program_sha256: verifier.program_sha256.clone(), proof: STANDARD.encode(encoded) },
        public_signals: signals.iter().map(|v| v.to_str_radix(10)).collect(), verifier,
    })
}
pub fn verify(proof: &Proof, public_signals: &[String]) -> Result<bool> {
    let _memory = ProofMemoryLease::acquire()?;
    if proof.protocol != PROTOCOL || proof.suite != SUITE || public_signals.len() != proof.circuit.public_count()
        || proof.proof.is_empty() || proof.proof.len() > MAX_PROOF_BYTES.div_ceil(3) * 4 {
        return Err(Error("unsupported proof"));
    }
    let program = Program::new(proof.circuit)?;
    if proof.program_sha256 != program.descriptor()?.program_sha256 { return Err(Error("unadmitted proof program")); }
    let bytes = STANDARD.decode(&proof.proof).map_err(|_| Error("invalid proof encoding"))?;
    if bytes.len() > MAX_PROOF_BYTES || STANDARD.encode(&bytes) != proof.proof { return Err(Error("noncanonical proof")); }
    let values = public_signals.iter().map(|s| program::parse_decimal(s)).collect::<Result<Vec<_>>>()?;
    backend::verify(&program, &bytes, &values)
}
pub(crate) fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}
