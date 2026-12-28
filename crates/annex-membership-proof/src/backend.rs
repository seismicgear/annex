//! Plonky3 0.8.0 integration. No witness is entrusted to a non-hiding commitment.
use crate::{Error, Result};
use crate::air::{airs,traces,RelationAir};
use crate::program::{Program,Witness,limbs};
use num_bigint::BigUint;
use p3_batch_stark::{BatchProof,ProverData,StarkInstance,prove_batch,verify_batch};
use p3_challenger::{HashChallenger,SerializingChallenger64};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2Dit;
use p3_field::{PrimeCharacteristicRing,extension::BinomialExtensionField};
use p3_fri::{FriParameters,HidingFriPcs};
use p3_goldilocks::Goldilocks;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher,CryptographicHasher,SerializingHasher};
use p3_uni_stark::StarkConfig;
use rand::{SeedableRng,rngs::StdRng};
use sha2::{Digest,Sha256,Sha512};
use std::sync::Arc;
use zeroize::Zeroize;

pub const QUERIES:usize=384;
pub const LOG_BLOWUP:usize=3;
pub const RANDOM_CODEWORDS:usize=5;
pub const LOOKUP_PACKING_BUDGET:usize=4;
pub const SALT_ELEMENTS:usize=8;
type Val=Goldilocks;
type Challenge=BinomialExtensionField<Val,5>;

#[derive(Clone,Copy,Debug)]
struct Sha512Hash;
impl CryptographicHasher<u8,[u8;64]> for Sha512Hash {
    fn hash_iter<I:IntoIterator<Item=u8>>(&self,input:I)->[u8;64] {
        let mut hash=Sha512::new();let mut block=[0u8;1024];let mut n=0;
        for byte in input {block[n]=byte;n+=1;if n==block.len(){hash.update(block);n=0;}}
        hash.update(&block[..n]);hash.finalize().into()
    }
}
impl CryptographicHasher<u64,[u64;8]> for Sha512Hash {
    fn hash_iter<I:IntoIterator<Item=u64>>(&self,input:I)->[u64;8] {
        let mut hash=Sha512::new();let mut block=[0u8;1024];let mut n=0;
        for word in input {
            block[n..n+8].copy_from_slice(&word.to_le_bytes());
            n+=8;
            if n==block.len(){hash.update(block);n=0;}
        }
        hash.update(&block[..n]);
        let digest:[u8;64]=hash.finalize().into();
        let mut out=[0u64;8];
        for i in 0..8 {
            out[i]=u64::from_le_bytes(digest[i*8..(i+1)*8].try_into().unwrap());
        }
        out
    }
}
type FieldHash=SerializingHasher<Sha512Hash>;
type Compress=CompressionFunctionFromHasher<Sha512Hash,2,8>;
type ValMmcs=MerkleTreeHidingMmcs<Val,u64,FieldHash,Compress,StdRng,2,8,SALT_ELEMENTS>;
type ChallengeMmcs=ExtensionMmcs<Val,Challenge,ValMmcs>;
type Challenger=SerializingChallenger64<Val,HashChallenger<u8,Sha512Hash,64>>;
type Pcs=HidingFriPcs<Val,Radix2Dit<Val>,ValMmcs,ChallengeMmcs,StdRng>;
type Config=StarkConfig<Pcs,Challenge,Challenger>;

fn configuration(program:&Program,mut salts:[u8;32],mut masks:[u8;32])->Result<Config> {
    let mmcs=ValMmcs::new(FieldHash::new(Sha512Hash),Compress::new(Sha512Hash),0,StdRng::from_seed(salts));
    let fri=FriParameters {
        log_blowup:LOG_BLOWUP,log_final_poly_len:0,max_log_arity:1,num_queries:QUERIES,
        batch_proof_of_work_bits:0,commit_proof_of_work_bits:0,query_proof_of_work_bits:0,
        mmcs:ChallengeMmcs::new(mmcs.clone()),
    };
    let pcs=Pcs::new(Radix2Dit::default(),mmcs,fri,RANDOM_CODEWORDS,StdRng::from_seed(masks));
    salts.zeroize();masks.zeroize();
    let mut domain=b"annex-membership-stark-v3/plonky3-0.8.0/".to_vec();
    domain.extend_from_slice(program.descriptor()?.program_sha256.as_bytes());
    Ok(Config::new(pcs,Challenger::new(HashChallenger::new(domain,Sha512Hash))))
}
/// Only fixed, public AIR preprocessing is committed using these public seeds.
/// This configuration is never passed to prove_batch.
fn public_configuration(program:&Program)->Result<Config> {
    configuration(program,
        Sha256::digest(b"annex-public-preprocessing-salts-v3").into(),
        Sha256::digest(b"annex-public-preprocessing-masks-v3").into())
}
/// Private traces, auxiliary polynomials, quotient masks and their Merkle salts
/// use a distinct fresh configuration. No publicly seeded RNG reaches this path.
fn private_configuration(program:&Program)->Result<Config> {
    let mut entropy=[0u8;64];
    getrandom::fill(&mut entropy).map_err(|_|Error("operating-system entropy unavailable"))?;
    let mut salts=[0;32];let mut masks=[0;32];
    salts.copy_from_slice(&entropy[..32]);masks.copy_from_slice(&entropy[32..]);entropy.zeroize();
    let result=configuration(program,salts,masks);salts.zeroize();masks.zeroize();result
}
fn preprocessing(config:&Config,airs:&[RelationAir])->Result<ProverData<Config>> {
    // Every main/auxiliary commitment is at least1024rows, exceeding
    // 2*(384+5*2)=788 for its two-point opening schedule. Four fixed16-bit
    // range shards cover exactly0..65535 with no witness-selected gap.
    let degrees=airs.iter().map(|air|air.rows().trailing_zeros() as usize+1).collect::<Vec<_>>();
    let data = ProverData::from_airs_and_degrees_with_lookup_budgets(
        config,airs,&degrees,&vec![LOOKUP_PACKING_BUDGET;airs.len()],LOG_BLOWUP,
    ).map_err(|_|Error("public preprocessing failed"))?;
    crate::resources::admit_lookup_shape(data.common.lookups.iter().map(|v|v.len()))?;
    Ok(data)
}
fn public_inputs(signals:&[BigUint],count:usize)->Result<Vec<Vec<Val>>> {
    let mut fields=Vec::with_capacity(signals.len()*16);
    for signal in signals {fields.extend(limbs(signal)?.map(Val::from_u16));}
    let mut values=vec![Vec::new();count];values[0]=fields;Ok(values)
}
pub fn prove(program:&Program,witness:&Witness,signals:&[BigUint])->Result<Vec<u8>> {
    let program=Arc::new(program.clone());let airs=airs(program.clone());
    let prep_config=public_configuration(&program)?;
    let data=preprocessing(&prep_config,&airs)?;
    drop(prep_config);
    let config=private_configuration(&program)?;
    let traces=traces(&program,witness)?;
    let public=public_inputs(signals,airs.len())?;
    let instances=airs.iter().zip(traces.0.iter()).zip(public)
        .map(|((air,trace),public_values)|StarkInstance{air,trace,public_values}).collect::<Vec<_>>();
    let proof=prove_batch(&config,&instances,&data).map_err(|_|Error("membership proof construction failed"))?;
    let bytes=postcard::to_allocvec(&proof).map_err(|_|Error("proof encoding failed"))?;
    if bytes.len()>crate::MAX_PROOF_BYTES{return Err(Error("proof exceeds bound"));}
    Ok(bytes)
}
pub fn verify(program:&Program,encoded:&[u8],signals:&[BigUint])->Result<bool> {
    let (proof,remainder):(BatchProof<Config>,&[u8])=
        postcard::take_from_bytes(encoded).map_err(|_|Error("invalid proof encoding"))?;
    if !remainder.is_empty(){return Err(Error("trailing proof data"));}
    let program=Arc::new(program.clone());let airs=airs(program.clone());
    let expected=airs.iter().map(|air|air.rows().trailing_zeros() as usize+1).collect::<Vec<_>>();
    if proof.degree_bits!=expected{return Err(Error("proof trace shape differs from admitted program"));}
    let config=public_configuration(&program)?;
    let data=preprocessing(&config,&airs)?;
    let public=public_inputs(signals,airs.len())?;
    Ok(verify_batch(&config,&airs,&proof,&public,&data.common).is_ok())
}
