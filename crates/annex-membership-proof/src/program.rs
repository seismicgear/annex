use crate::{Circuit, Error, ProofDescriptor, Result, PROTOCOL, SUITE};
use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};
use light_poseidon::parameters::bn254_x5::get_poseidon_parameters;
use num_bigint::BigUint;
use serde::Serialize;
use std::collections::BTreeSet;
use zeroize::Zeroize;

pub const LIMBS: usize = 16;
pub const BASE: u64 = 1 << 16;
pub const DEPTH: usize = 20;
pub const MIN_ROWS: usize = 1024;
pub const MAX_ROWS: usize = 16384;
pub const WIRE_COLUMNS: usize = 48;
pub const ARITH_COLUMNS: usize = 158;
pub const CARRY_BITS: u32 = 24;
pub const CARRY_BIAS: i128 = 1 << (CARRY_BITS - 1);
pub const RANGE_SHARDS: usize = 4;
pub const RANGE_ROWS: usize = 16384;

pub fn modulus() -> BigUint {
    BigUint::parse_bytes(b"21888242871839275222246405745257275088548364400416034343698204186575808495617",10).expect("fixed modulus")
}
pub fn limbs(n: &BigUint) -> Result<[u16; LIMBS]> {
    let bytes = n.to_bytes_le();
    if bytes.len() > 32 { return Err(Error("limb overflow")); }
    let mut out = [0; LIMBS];
    for (i, b) in bytes.iter().enumerate() { out[i / 2] |= (*b as u16) << (8 * (i % 2)); }
    Ok(out)
}
pub fn from_limbs(n: &[u16]) -> BigUint {
    BigUint::from_bytes_le(&n.iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<_>>())
}
pub fn parse_decimal(s: &str) -> Result<BigUint> {
    if s.is_empty() || s.len() > 77 || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error("noncanonical field"));
    }
    let n = BigUint::parse_bytes(s.as_bytes(),10).ok_or(Error("invalid field"))?;
    if n >= modulus() { return Err(Error("field out of range")); }
    Ok(n)
}
fn parse_input(v: &serde_json::Value) -> Result<BigUint> {
    let s = v.as_str().ok_or(Error("witness field must be a string"))?;
    if let Some(hex) = s.strip_prefix("0x") {
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) { return Err(Error("invalid witness field")); }
        let n = BigUint::parse_bytes(hex.as_bytes(),16).ok_or(Error("invalid field"))?;
        if n >= modulus() { return Err(Error("field out of range")); }
        Ok(n)
    } else { parse_decimal(s) }
}

#[derive(Clone, Serialize)]
pub enum Source { Input(String), Constant([u16;LIMBS]), Derived }
#[derive(Clone, Serialize)]
pub struct Wire { pub source: Source, pub public: Option<usize>, pub boolean: bool }
#[derive(Clone, Copy, Debug, Serialize)]
#[repr(u8)]
pub enum Opcode { Add=0, Multiply=1, AddConstant=2, Dot4=3, Select=4, Equal=5 }
#[derive(Clone, Serialize)]
pub struct Instruction {
    pub opcode: Opcode, pub inputs: [usize;4], pub output: usize,
    pub coefficients: [[u16;LIMBS];4],
}
#[derive(Clone, Serialize)]
pub struct Program {
    pub circuit: Circuit, pub wires: Vec<Wire>, pub instructions: Vec<Instruction>,
    pub public: Vec<usize>, pub wire_counts: Vec<u32>,
}
/// Fixed-size limb storage is erased on every prover exit. No witness is serialized into a proof.
pub struct Witness(pub Vec<[u16;LIMBS]>);
impl Drop for Witness { fn drop(&mut self) { self.0.zeroize(); } }

impl Program {
    fn wire(&mut self, source: Source) -> usize {
        let index = self.wires.len(); self.wires.push(Wire {source,public:None,boolean:false}); index
    }
    fn input(&mut self, name: &str) -> usize { self.wire(Source::Input(name.into())) }
    fn constant(&mut self, value: u64) -> usize { self.wire(Source::Constant(limbs(&BigUint::from(value)).expect("u64"))) }
    fn emit(&mut self, opcode: Opcode, inputs:[usize;4], coefficients:[[u16;LIMBS];4]) -> usize {
        let output = self.wire(Source::Derived);
        self.instructions.push(Instruction {opcode,inputs,output,coefficients}); output
    }
    fn add(&mut self,a:usize,b:usize)->usize { self.emit(Opcode::Add,[a,b,0,0],[[0;LIMBS];4]) }
    fn mul(&mut self,a:usize,b:usize)->usize { self.emit(Opcode::Multiply,[a,b,0,0],[[0;LIMBS];4]) }
    fn equal(&mut self,a:usize,b:usize) { self.emit(Opcode::Equal,[a,b,0,0],[[0;LIMBS];4]); }
    fn poseidon(&mut self, input:&[usize])->Result<usize> {
        let width=input.len()+1;
        if !(3..=4).contains(&width) { return Err(Error("invalid Poseidon width")); }
        let params=get_poseidon_parameters::<Fr>(width as u8).map_err(|_| Error("Poseidon parameters unavailable"))?;
        if params.width!=width || params.alpha!=5 || params.full_rounds!=8 { return Err(Error("unexpected Poseidon parameters")); }
        let mut state=vec![0usize];state.extend_from_slice(input);
        for round in 0..params.full_rounds+params.partial_rounds {
            for j in 0..width {
                let mut coefficients=[[0u16;LIMBS];4];
                coefficients[0]=limbs(&BigUint::from_bytes_le(&params.ark[round*width+j].into_bigint().to_bytes_le()))?;
                state[j]=self.emit(Opcode::AddConstant,[state[j],0,0,0],coefficients);
            }
            let full=round<params.full_rounds/2 || round>=params.full_rounds/2+params.partial_rounds;
            for j in 0..if full {width} else {1} {
                let a=state[j];let a2=self.mul(a,a);let a4=self.mul(a2,a2);state[j]=self.mul(a4,a);
            }
            let old=state.clone();
            for row in 0..width {
                let mut inputs=[0;4];let mut coefficients=[[0;LIMBS];4];
                for col in 0..width {
                    inputs[col]=old[col];
                    coefficients[col]=limbs(&BigUint::from_bytes_le(&params.mds[row][col].into_bigint().to_bytes_le()))?;
                }
                state[row]=self.emit(Opcode::Dot4,inputs,coefficients);
            }
        }
        Ok(state[0])
    }
    fn merkle(&mut self,leaf:usize)->Result<usize> {
        let index=self.input("leafIndex");let mut sum=0;let mut current=leaf;
        for level in 0..DEPTH {
            let sibling=self.input(&format!("pathElements.{level}"));
            let bit=self.input(&format!("pathIndexBits.{level}"));self.wires[bit].boolean=true;
            let left=self.emit(Opcode::Select,[current,sibling,bit,0],[[0;LIMBS];4]);
            let right=self.emit(Opcode::Select,[sibling,current,bit,0],[[0;LIMBS];4]);
            current=self.poseidon(&[left,right])?;
            let mut coefficients=[[0;LIMBS];4];coefficients[0]=limbs(&BigUint::from(1u64<<level))?;
            coefficients[1][0]=1;
            sum=self.emit(Opcode::Dot4,[bit,sum,0,0],coefficients);
        }
        self.equal(index,sum);Ok(current)
    }
    pub fn new(circuit:Circuit)->Result<Self> {
        let mut p=Self {circuit,wires:Vec::new(),instructions:Vec::new(),public:Vec::new(),wire_counts:Vec::new()};
        p.constant(0);
        let sk=p.input("sk");
        let domain=p.constant(match circuit {Circuit::ChannelEligibility=>2,Circuit::FederationAttestation=>3,_=>1});
        if circuit==Circuit::LinkPseudonyms {
            let a=p.input("topicHashA");let b=p.input("topicHashB");
            let na=p.poseidon(&[sk,a,domain])?;let nb=p.poseidon(&[sk,b,domain])?;
            p.public=vec![na,nb,a,b];
        } else {
            let role=p.input("roleCode");let node=p.input("nodeId");
            let commitment=p.poseidon(&[sk,role,node])?;let root=p.merkle(commitment)?;
            let topic=p.input(match circuit {Circuit::MembershipV2=>"topicHash",Circuit::ChannelEligibility=>"channelTopicHash",_=>"federationContextHash"});
            let nullifier=p.poseidon(&[sk,topic,domain])?;
            p.public=match circuit {
                Circuit::MembershipV2=>{let challenge=p.input("challenge");p.mul(challenge,challenge);vec![root,commitment,nullifier,topic,challenge]},
                Circuit::ChannelEligibility=>{let required=p.input("requiredRoleCode");p.equal(role,required);vec![root,nullifier,required,topic]},
                Circuit::FederationAttestation=>vec![root,nullifier,topic],
                Circuit::LinkPseudonyms=>unreachable!(),
            };
        }
        for (i,&wire) in p.public.iter().enumerate(){p.wires[wire].public=Some(i);}
        p.wire_counts=vec![0;p.wires.len()];
        for instruction in &p.instructions {
            for &wire in instruction.inputs.iter().chain(std::iter::once(&instruction.output)) {
                p.wire_counts[wire]=p.wire_counts[wire].checked_add(1).ok_or(Error("wire count overflow"))?;
            }
        }
        if p.wires.len()>MAX_ROWS || p.instructions.len()>MAX_ROWS {return Err(Error("program exceeds admitted trace"));}
        Ok(p)
    }
    pub fn wire_rows(&self)->usize {self.wires.len().max(MIN_ROWS).next_power_of_two()}
    pub fn arithmetic_rows(&self)->usize {self.instructions.len().max(MIN_ROWS).next_power_of_two()}
    pub fn description(&self)->Result<serde_json::Value> {
        Ok(serde_json::json!({
            "protocol":PROTOCOL,"suite":SUITE,"circuit":self.circuit,"depth":DEPTH,
            "provider_commit":"a21e3ed42905040ad49c519e402f018381c12d0c",
            "field":"goldilocks","extension_degree":5,"hash":"sha512","queries":384,"log_blowup":3,
            "random_codewords":5,"hiding_salt_elements":8,"lookup_packing_budget":4,
            "wire_columns":WIRE_COLUMNS,"arithmetic_columns":ARITH_COLUMNS,"limbs":LIMBS,"limb_bits":16,
            "carry_bits":CARRY_BITS,"carry_bias":CARRY_BIAS,"range_shards":RANGE_SHARDS,"range_rows":RANGE_ROWS,
            "opcodes":["add","multiply","add_constant","dot4","select","equal"],
            "wire_rows":self.wire_rows(),"arithmetic_rows":self.arithmetic_rows(),
            "memory_profile":crate::resources::profile(),
            "modulus":modulus().to_str_radix(10),"program":self
        }))
    }
    pub fn descriptor(&self)->Result<ProofDescriptor> {
        let bytes=canonical_json(&self.description()?)?;
        Ok(ProofDescriptor{protocol:PROTOCOL.into(),suite:SUITE.into(),circuit:self.circuit,program_sha256:crate::digest(&bytes)})
    }
    pub fn evaluate(&self,input:&serde_json::Value)->Result<Witness> {
        let object=input.as_object().ok_or(Error("invalid witness object"))?;
        let expected=self.wires.iter().filter_map(|w|if let Source::Input(name)=&w.source {Some(name.split('.').next().unwrap())}else{None}).collect::<BTreeSet<_>>();
        if object.len()!=expected.len() || object.keys().any(|key|!expected.contains(key.as_str())) {return Err(Error("unknown or missing witness field"));}
        for key in ["pathElements","pathIndexBits"] {
            if expected.contains(key) && object.get(key).and_then(|v|v.as_array()).is_none_or(|a|a.len()!=DEPTH) {return Err(Error("invalid Merkle path depth"));}
        }
        let mut witness=Witness(vec![[0;LIMBS];self.wires.len()]);
        for (i,wire) in self.wires.iter().enumerate() {
            let value=match &wire.source {
                Source::Constant(value)=>*value,
                Source::Input(name)=>{
                    let (key,index)=name.split_once('.').map_or((name.as_str(),None),|(a,b)|(a,Some(b)));
                    let mut v=object.get(key).ok_or(Error("missing witness"))?;
                    if let Some(index)=index {v=v.as_array().and_then(|a|a.get(index.parse::<usize>().ok()?)).ok_or(Error("invalid path"))?;}
                    limbs(&parse_input(v)?)?
                }
                Source::Derived=>continue,
            };
            if wire.boolean && (value[0]>1 || value[1..].iter().any(|&v|v!=0)) {return Err(Error("nonboolean path"));}
            witness.0[i]=value;
        }
        let modulus=modulus();
        for instruction in &self.instructions {
            let values=instruction.inputs.map(|i|from_limbs(&witness.0[i]));
            let value=match instruction.opcode {
                Opcode::Add=>&values[0]+&values[1],
                Opcode::Multiply=>&values[0]*&values[1],
                Opcode::AddConstant=>&values[0]+from_limbs(&instruction.coefficients[0]),
                Opcode::Dot4=>(0..4).map(|i|&values[i]*from_limbs(&instruction.coefficients[i])).fold(BigUint::from(0u8),|a,b|a+b),
                Opcode::Select=>if values[2]==BigUint::from(0u8){values[0].clone()}else if values[2]==BigUint::from(1u8){values[1].clone()}else{return Err(Error("nonboolean selection"));},
                Opcode::Equal=>{if values[0]!=values[1]{return Err(Error("witness relation failed"));}BigUint::from(0u8)},
            };
            witness.0[instruction.output]=limbs(&(value % &modulus))?;
        }
        Ok(witness)
    }
    pub fn public_values(&self,witness:&Witness)->Result<Vec<BigUint>> {
        Ok(self.public.iter().map(|&index|from_limbs(&witness.0[index])).collect())
    }
}

/// Sort every object key explicitly. Native feature unification and a standalone
/// wasm build therefore bind the identical program, even with preserve_order.
fn canonical_json(value: &serde_json::Value) -> Result<Vec<u8>> {
    fn write(value: &serde_json::Value, out: &mut Vec<u8>) -> Result<()> {
        match value {
            serde_json::Value::Object(map) => {
                out.push(b'{');
                let mut keys = map.keys().collect::<Vec<_>>(); keys.sort();
                for (index, key) in keys.into_iter().enumerate() {
                    if index != 0 { out.push(b','); }
                    out.extend(serde_json::to_vec(key).map_err(|_| Error("program encoding failed"))?);
                    out.push(b':'); write(&map[key], out)?;
                }
                out.push(b'}');
            }
            serde_json::Value::Array(values) => {
                out.push(b'[');
                for (index, item) in values.iter().enumerate() {
                    if index != 0 { out.push(b','); } write(item, out)?;
                }
                out.push(b']');
            }
            _ => out.extend(serde_json::to_vec(value).map_err(|_| Error("program encoding failed"))?),
        }
        Ok(())
    }
    let mut bytes = Vec::new(); write(value, &mut bytes)?; Ok(bytes)
}
