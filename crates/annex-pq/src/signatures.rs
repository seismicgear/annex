//! Ed25519 AND ML-DSA-87; independent offline roots also require SLH-DSA-SHA2-256s.
//! All components sign identical caller-canonical, domain-separated bytes.
use crate::{Error, Result};
use ed25519_dalek::{SigningKey as EdSigner, VerifyingKey as EdPublic};
use ml_dsa::{MlDsa87, SigningKey as MlSigner, VerifyingKey as MlPublic};
use signature::{Keypair, Signer, Verifier};
use slh_dsa::{Sha2_256s, SigningKey as SlhSigner, VerifyingKey as SlhPublic};
use zeroize::{Zeroize, Zeroizing};

pub const DUAL_PUBLIC_BYTES: usize = 32 + 2592;
pub const DUAL_SIGNATURE_BYTES: usize = 64 + 4627;
pub const TRIPLE_PUBLIC_BYTES: usize = DUAL_PUBLIC_BYTES + 64;
pub const TRIPLE_SIGNATURE_BYTES: usize = DUAL_SIGNATURE_BYTES + 29792;
// A bounded offline manifest snapshot may carry the complete retained roster.
// Callers retain their narrower operation limits before entering the provider.
pub const MAX_SIGNED_BYTES: usize = 32 * 1024 * 1024;

fn bounded(bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() || bytes.len() > MAX_SIGNED_BYTES { return Err(Error::Invalid("signature input exceeds its domain bound")); }
    Ok(())
}

#[derive(Clone)]
pub struct DualPublic { ed: EdPublic, ml: MlPublic<MlDsa87> }
impl std::fmt::Debug for DualPublic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("DualPublic(Ed25519, ML-DSA-87)") }
}
impl PartialEq for DualPublic { fn eq(&self, other: &Self) -> bool { self.to_bytes() == other.to_bytes() } }
impl Eq for DualPublic {}
impl DualPublic {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != DUAL_PUBLIC_BYTES { return Err(Error::Invalid("invalid dual public key")); }
        let ed = EdPublic::from_bytes(bytes[..32].try_into().map_err(|_| Error::Invalid("invalid Ed25519 key"))?)
            .map_err(|_| Error::Invalid("invalid Ed25519 key"))?;
        let encoded = ml_dsa::EncodedVerifyingKey::<MlDsa87>::try_from(&bytes[32..])
            .map_err(|_| Error::Invalid("invalid ML-DSA-87 key"))?;
        Ok(Self { ed, ml: MlPublic::decode(&encoded) })
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        [self.ed.as_bytes().as_slice(), self.ml.encode().as_slice()].concat()
    }
    pub fn verify(&self, bytes: &[u8], signature: &[u8]) -> Result<()> {
        bounded(bytes)?;
        if signature.len() != DUAL_SIGNATURE_BYTES { return Err(Error::Invalid("both signatures are required")); }
        let ed = ed25519_dalek::Signature::from_slice(&signature[..64]).map_err(|_| Error::Invalid("invalid dual signature"))?;
        let ml = ml_dsa::Signature::<MlDsa87>::try_from(&signature[64..]).map_err(|_| Error::Invalid("invalid dual signature"))?;
        // Evaluate both maintained verifiers. There is no accept-either branch.
        let ed_ok = self.ed.verify_strict(bytes, &ed).is_ok();
        let ml_ok = self.ml.verify(bytes, &ml).is_ok();
        if !ed_ok || !ml_ok { return Err(Error::Invalid("dual signature verification failed")); }
        Ok(())
    }
    pub fn spki_der_components(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        use ed25519_dalek::pkcs8::EncodePublicKey as _;
        let ed = self.ed.to_public_key_der().map_err(|_| Error::Invalid("Ed25519 public encoding failed"))?;
        let ml = ml_dsa::pkcs8::EncodePublicKey::to_public_key_der(&self.ml)
            .map_err(|_| Error::Invalid("ML-DSA-87 public encoding failed"))?;
        Ok((ed.as_bytes().to_vec(), ml.as_bytes().to_vec()))
    }
}

pub struct DualSigner { ed: EdSigner, ml: MlSigner<MlDsa87> }
impl std::fmt::Debug for DualSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("DualSigner([protected])") }
}
impl DualSigner {
    pub fn generate() -> Result<Self> {
        let mut bytes = Zeroizing::new(vec![0u8; 64]);
        getrandom::fill(&mut bytes).map_err(|_| Error::Invalid("system entropy unavailable"))?;
        Self::from_secret_bytes(&bytes)
    }
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 64 { return Err(Error::Invalid("invalid dual signing custody")); }
        let ed = EdSigner::from_bytes(bytes[..32].try_into().map_err(|_| Error::Invalid("invalid Ed25519 custody"))?);
        let mut seed = ml_dsa::Seed::try_from(&bytes[32..]).map_err(|_| Error::Invalid("invalid ML-DSA custody"))?;
        let ml = MlSigner::from_seed(&seed);
        seed.zeroize();
        Ok(Self { ed, ml })
    }
    pub fn secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut seed = self.ml.to_seed();
        let result = Zeroizing::new([self.ed.as_bytes().as_slice(), seed.as_slice()].concat());
        seed.zeroize(); result
    }
    pub fn public(&self) -> DualPublic { DualPublic { ed: self.ed.verifying_key(), ml: self.ml.verifying_key() } }
    pub fn sign(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        bounded(bytes)?;
        let ed: ed25519_dalek::Signature = self.ed.try_sign(bytes).map_err(|_| Error::Invalid("Ed25519 signing failed"))?;
        let ml: ml_dsa::Signature<MlDsa87> = self.ml.try_sign(bytes).map_err(|_| Error::Invalid("ML-DSA-87 signing failed"))?;
        let output = [ed.to_bytes().as_slice(), ml.encode().as_slice()].concat();
        self.public().verify(bytes, &output)?;
        Ok(output)
    }
}

#[derive(Clone)]
pub struct TriplePublic { dual: DualPublic, slh: SlhPublic<Sha2_256s> }
impl std::fmt::Debug for TriplePublic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("TriplePublic(Ed25519, ML-DSA-87, SLH-DSA-SHA2-256s)") }
}
impl PartialEq for TriplePublic { fn eq(&self, other: &Self) -> bool { self.to_bytes() == other.to_bytes() } }
impl Eq for TriplePublic {}
impl TriplePublic {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != TRIPLE_PUBLIC_BYTES { return Err(Error::Invalid("invalid offline root key")); }
        Ok(Self {
            dual: DualPublic::from_bytes(&bytes[..DUAL_PUBLIC_BYTES])?,
            slh: SlhPublic::try_from(&bytes[DUAL_PUBLIC_BYTES..]).map_err(|_| Error::Invalid("invalid SLH-DSA key"))?,
        })
    }
    pub fn to_bytes(&self) -> Vec<u8> { [self.dual.to_bytes().as_slice(), self.slh.to_bytes().as_slice()].concat() }
    pub fn verify(&self, bytes: &[u8], signature: &[u8]) -> Result<()> {
        bounded(bytes)?;
        if signature.len() != TRIPLE_SIGNATURE_BYTES { return Err(Error::Invalid("all three offline signatures are required")); }
        let slh = slh_dsa::Signature::<Sha2_256s>::try_from(&signature[DUAL_SIGNATURE_BYTES..])
            .map_err(|_| Error::Invalid("invalid offline root signature"))?;
        let dual_ok = self.dual.verify(bytes, &signature[..DUAL_SIGNATURE_BYTES]).is_ok();
        let slh_ok = self.slh.verify(bytes, &slh).is_ok();
        if !dual_ok || !slh_ok { return Err(Error::Invalid("offline root signature verification failed")); }
        Ok(())
    }
}

pub struct TripleSigner { dual: DualSigner, slh: SlhSigner<Sha2_256s> }
impl std::fmt::Debug for TripleSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("TripleSigner([offline protected])") }
}
impl TripleSigner {
    pub fn generate() -> Result<Self> {
        let dual = DualSigner::generate()?;
        let mut rng = signature::rand_core::UnwrapErr(getrandom::SysRng);
        Ok(Self { dual, slh: SlhSigner::new(&mut rng) })
    }
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 192 { return Err(Error::Invalid("invalid offline signing custody")); }
        Ok(Self {
            dual: DualSigner::from_secret_bytes(&bytes[..64])?,
            slh: SlhSigner::try_from(&bytes[64..]).map_err(|_| Error::Invalid("invalid offline SLH-DSA custody"))?,
        })
    }
    pub fn secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let dual = self.dual.secret_bytes();
        let mut slh = self.slh.to_bytes();
        let out = Zeroizing::new([dual.as_slice(), slh.as_slice()].concat());
        slh.zeroize(); out
    }
    pub fn public(&self) -> TriplePublic { TriplePublic { dual: self.dual.public(), slh: self.slh.verifying_key() } }
    pub fn sign(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        bounded(bytes)?;
        let dual = self.dual.sign(bytes)?;
        let slh: slh_dsa::Signature<Sha2_256s> = self.slh.try_sign(bytes).map_err(|_| Error::Invalid("offline SLH-DSA signing failed"))?;
        let output = [dual.as_slice(), slh.to_bytes().as_slice()].concat();
        self.public().verify(bytes, &output)?;
        Ok(output)
    }
}
