//! Constraint encoding only. All cryptographic proof operations are delegated to Plonky3.
use crate::{Error, Result};
use crate::program::*;
use num_bigint::BigUint;
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_goldilocks::Goldilocks as F;
use p3_lookup::{Count, InteractionBuilder, LookupBus};
use p3_matrix::dense::RowMajorMatrix;
use std::sync::Arc;

pub const WIRE_PREPROCESSED: usize = 26;
pub const ARITH_PREPROCESSED: usize = 76;
pub const RANGE_PREPROCESSED: usize = 2;
const W_ACTIVE: usize = 25;
const W_PUBLIC: usize = 20;
const A_INDEX: usize = 7;
const A_COEFFICIENT: usize = 12;
const Q: usize = 80;
const CARRY: usize = 96;

#[derive(Clone)]
pub enum RelationAir { Wires(Arc<Program>), Arithmetic(Arc<Program>), Range(usize) }
impl RelationAir {
    pub fn rows(&self) -> usize {
        match self {Self::Wires(p)=>p.wire_rows(),Self::Arithmetic(p)=>p.arithmetic_rows(),Self::Range(_)=>RANGE_ROWS}
    }
}
impl BaseAir<F> for RelationAir {
    fn width(&self)->usize {match self {Self::Wires(_)=>WIRE_COLUMNS,Self::Arithmetic(_)=>ARITH_COLUMNS,Self::Range(_)=>2}}
    fn num_public_values(&self)->usize {match self {Self::Wires(p)=>p.public.len()*LIMBS,_=>0}}
    fn main_next_row_columns(&self)->Vec<usize>{vec![]}
    fn preprocessed_next_row_columns(&self)->Vec<usize>{vec![]}
    fn preprocessed_width(&self)->usize {
        match self {Self::Wires(_)=>WIRE_PREPROCESSED,Self::Arithmetic(_)=>ARITH_PREPROCESSED,Self::Range(_)=>RANGE_PREPROCESSED}
    }
    fn preprocessed_trace(&self)->Option<RowMajorMatrix<F>> {
        let width=self.preprocessed_width();
        let mut matrix=RowMajorMatrix::new(F::zero_vec(self.rows()*width),width);
        for (index,row) in matrix.values.chunks_exact_mut(width).enumerate() {
            match self {
                Self::Wires(p)=>{
                    if let Some(wire)=p.wires.get(index) {
                        row[0]=F::from_usize(index);row[1]=F::from_u32(p.wire_counts[index]);
                        row[2]=F::from_bool(wire.boolean);row[W_ACTIVE]=F::ONE;
                        if let Source::Constant(value)=wire.source {
                            row[3]=F::ONE;
                            for i in 0..LIMBS {row[4+i]=F::from_u16(value[i]);}
                        }
                        if let Some(i)=wire.public {row[W_PUBLIC+i]=F::ONE;}
                    }
                }
                Self::Arithmetic(p)=>{
                    if let Some(op)=p.instructions.get(index) {
                        row[0]=F::ONE;row[1+op.opcode as usize]=F::ONE;
                        for i in 0..4 {row[A_INDEX+i]=F::from_usize(op.inputs[i]);}
                        row[A_INDEX+4]=F::from_usize(op.output);
                        for j in 0..4 {for i in 0..LIMBS {row[A_COEFFICIENT+j*LIMBS+i]=F::from_u16(op.coefficients[j][i]);}}
                    }
                }
                Self::Range(shard)=>{
                    let value=shard*RANGE_ROWS+index;
                    row[0]=F::from_usize(value);row[1]=F::from_bool(value<256);
                }
            }
        }
        Some(matrix)
    }
}
fn range16<AB:InteractionBuilder<F=F>>(builder:&mut AB,value:AB::Expr,active:AB::Expr) {
    LookupBus::new("annex-bn254-range16-v3").lookup_key(builder,[value],Count::bounded(active,1));
}
fn range8<AB:InteractionBuilder<F=F>>(builder:&mut AB,value:AB::Expr,active:AB::Expr) {
    LookupBus::new("annex-bn254-range8-v3").lookup_key(builder,[value],Count::bounded(active,1));
}
impl<AB:InteractionBuilder<F=F>> Air<AB> for RelationAir {
    fn eval(&self,builder:&mut AB) {
        let window=builder.main();let row=window.current_slice().to_vec();
        let pp=builder.preprocessed().current_slice().to_vec();
        let base=F::from_u64(BASE);
        match self {
            Self::Wires(program)=>{
                let public=builder.public_values().to_vec();
                let pm1=limbs(&(modulus()-BigUint::from(1u8))).expect("fixed modulus");
                for i in 0..LIMBS {
                    let incoming:AB::Expr=if i==0 {AB::Expr::ZERO}else{row[32+i-1].into()};
                    builder.assert_bool(row[32+i]);
                    builder.assert_zero(row[i]+row[16+i]+incoming-F::from_u16(pm1[i])-row[32+i]*base);
                    range16(builder,row[i].into(),AB::Expr::ONE);
                    range16(builder,row[16+i].into(),AB::Expr::ONE);
                    builder.assert_zero(pp[3]*(row[i]-pp[4+i]));
                    if i==0 {builder.assert_zero(pp[2]*(row[0]*(row[0]-F::ONE)));}
                    else {builder.assert_zero(pp[2]*row[i]);}
                    for j in 0..program.public.len() {
                        builder.assert_zero(pp[W_PUBLIC+j]*(row[i]-public[j*LIMBS+i].into()));
                    }
                    builder.assert_zero((AB::Expr::ONE-pp[W_ACTIVE])*row[i]);
                }
                builder.assert_zero(row[47]);
                let mut key=vec![pp[0].into()];key.extend(row[..LIMBS].iter().map(|&x|x.into()));
                LookupBus::new("annex-bn254-wires-v3").table_entry(builder,key,pp[1]);
            }
            Self::Arithmetic(_)=>{
                let active:AB::Expr=pp[0].into();
                for j in 0..5 {
                    let mut key=vec![pp[A_INDEX+j].into()];
                    key.extend(row[j*LIMBS..(j+1)*LIMBS].iter().map(|&x|x.into()));
                    LookupBus::new("annex-bn254-wires-v3").lookup_key(builder,key,Count::bounded(active.clone(),1));
                }
                for i in 0..LIMBS {
                    range16(builder,row[Q+i].into(),active.clone());
                    builder.assert_zero((pp[1]+pp[3])*if i==0 {
                        row[Q]*(row[Q]-F::ONE)
                    } else {row[Q+i].into()});
                    builder.assert_zero((pp[5]+pp[6])*row[Q+i]);
                    builder.assert_zero(pp[6]*(row[i]-row[LIMBS+i]));
                }
                for i in 0..31 {
                    let whole:AB::Expr=row[CARRY+2*i].into();
                    let low:AB::Expr=row[CARRY+2*i+1].into();
                    range16(builder,low.clone(),active.clone());
                    // The high byte is derived from the same committed carry and low limb.
                    // A separate fixed 0..255 lookup makes this exactly a 24-bit range.
                    let inv=F::from_u64(BASE).inverse();
                    range8(builder,(whole-low)*inv,active.clone());
                }
                let p=limbs(&modulus()).expect("fixed modulus");
                for k in 0..32 {
                    let mut mul=AB::Expr::ZERO;let mut dot=AB::Expr::ZERO;let mut qp=AB::Expr::ZERO;
                    for i in 0..LIMBS {
                        if k>=i && k-i<LIMBS {
                            mul+=row[i]*row[LIMBS+k-i];
                            qp+=row[Q+i]*F::from_u16(p[k-i]);
                            for j in 0..4 {dot+=row[j*LIMBS+i]*pp[A_COEFFICIENT+j*LIMBS+k-i];}
                        }
                    }
                    let (add,add_constant,select,output)=if k<LIMBS {
                        (row[k]+row[LIMBS+k],row[k]+pp[A_COEFFICIENT+k],
                         row[k]+row[2*LIMBS]*(row[LIMBS+k]-row[k]),row[4*LIMBS+k].into())
                    } else {(AB::Expr::ZERO,AB::Expr::ZERO,AB::Expr::ZERO,AB::Expr::ZERO)};
                    let incoming=if k==0 {AB::Expr::ZERO}else{row[CARRY+2*(k-1)]-F::from_u64(CARRY_BIAS as u64)};
                    let outgoing=if k==31 {AB::Expr::ZERO}else{row[CARRY+2*k]-F::from_u64(CARRY_BIAS as u64)};
                    let left=pp[1]*add+pp[2]*mul+pp[3]*add_constant+pp[4]*dot+pp[5]*select;
                    builder.assert_zero(active.clone()*(left+incoming-qp-output-outgoing*base));
                }
                for (i,&value) in row.iter().enumerate() {
                    let zero=if i>=CARRY && (i-CARRY)%2==0 {F::from_u64(CARRY_BIAS as u64)}else{F::ZERO};
                    builder.assert_zero((AB::Expr::ONE-active.clone())*(value-zero));
                }
            }
            Self::Range(_)=>{
                LookupBus::new("annex-bn254-range16-v3").table_entry(builder,[pp[0]],row[0]);
                LookupBus::new("annex-bn254-range8-v3").table_entry(builder,[pp[0]],row[1]*pp[1]);
                builder.assert_zero((AB::Expr::ONE-pp[1])*row[1]);
            }
        }
    }
}

pub fn airs(program:Arc<Program>)->Vec<RelationAir> {
    let mut result=vec![RelationAir::Wires(program.clone()),RelationAir::Arithmetic(program)];
    result.extend((0..RANGE_SHARDS).map(RelationAir::Range));result
}
fn coefficient_product(a:&[u16;16],b:&[u16;16],k:usize)->i128 {
    (0..16).filter(|&i|k>=i && k-i<16).map(|i|i128::from(a[i])*i128::from(b[k-i])).sum()
}
fn integer_value(op:&Instruction,values:&[[u16;16];4])->Result<BigUint> {
    let n=values.map(|v|from_limbs(&v));
    Ok(match op.opcode {
        Opcode::Add=>&n[0]+&n[1],Opcode::Multiply=>&n[0]*&n[1],
        Opcode::AddConstant=>&n[0]+from_limbs(&op.coefficients[0]),
        Opcode::Dot4=>(0..4).map(|i|&n[i]*from_limbs(&op.coefficients[i])).fold(BigUint::from(0u8),|a,b|a+b),
        Opcode::Select=>if n[2]==BigUint::from(0u8){n[0].clone()}else if n[2]==BigUint::from(1u8){n[1].clone()}else{return Err(Error("nonboolean selection"))},
        Opcode::Equal=>BigUint::from(0u8),
    })
}
pub struct Traces(pub Vec<RowMajorMatrix<F>>);
impl Drop for Traces {
    fn drop(&mut self) {
        for trace in &mut self.0 { for value in &mut trace.values {
            // Valid, uniquely borrowed initialized field elements. Volatile
            // writes prevent dead-store removal of this owned trace erasure.
            unsafe { core::ptr::write_volatile(value, F::ZERO); }
        }}
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}
pub fn traces(program:&Program,witness:&Witness)->Result<Traces> {
    let mut range=vec![0u64;65536];let mut small=vec![0u64;256];
    let mut wire=RowMajorMatrix::new(F::zero_vec(program.wire_rows()*WIRE_COLUMNS),WIRE_COLUMNS);
    let p=modulus();let pm1=&p-BigUint::from(1u8);let pm1_l=limbs(&pm1)?;
    for (index,row) in wire.values.chunks_exact_mut(WIRE_COLUMNS).enumerate() {
        let value=witness.0.get(index).copied().unwrap_or([0;16]);
        let difference=limbs(&(&pm1-from_limbs(&value)))?;let mut carry=0u64;
        for i in 0..LIMBS {
            row[i]=F::from_u16(value[i]);row[16+i]=F::from_u16(difference[i]);
            let sum=u64::from(value[i])+u64::from(difference[i])+carry;
            if sum%BASE!=u64::from(pm1_l[i]) {return Err(Error("canonical limb failure"));}
            carry=sum/BASE;row[32+i]=F::from_u64(carry);
            range[value[i] as usize]+=1;range[difference[i] as usize]+=1;
        }
        if carry!=0 {return Err(Error("canonical overflow"));}
    }
    let mut arithmetic=RowMajorMatrix::new(F::zero_vec(program.arithmetic_rows()*ARITH_COLUMNS),ARITH_COLUMNS);
    let p_l=limbs(&p)?;
    for (index,row) in arithmetic.values.chunks_exact_mut(ARITH_COLUMNS).enumerate() {
        for k in 0..31 {row[CARRY+2*k]=F::from_u64(CARRY_BIAS as u64);}
        let Some(op)=program.instructions.get(index) else {continue;};
        let values=op.inputs.map(|i|witness.0[i]);let output=witness.0[op.output];
        for j in 0..4 {for i in 0..16 {row[j*16+i]=F::from_u16(values[j][i]);}}
        for i in 0..16 {row[64+i]=F::from_u16(output[i]);}
        let total=integer_value(op,&values)?;let out=from_limbs(&output);
        if &total<&out || (&total-&out)%&p!=BigUint::from(0u8) {return Err(Error("arithmetic witness mismatch"));}
        let quotient=limbs(&((&total-out)/&p))?;
        for i in 0..16 {row[Q+i]=F::from_u16(quotient[i]);range[quotient[i] as usize]+=1;}
        let mut carry=0i128;
        for k in 0..32 {
            let left=match op.opcode {
                Opcode::Add=>if k<16 {i128::from(values[0][k])+i128::from(values[1][k])}else{0},
                Opcode::Multiply=>coefficient_product(&values[0],&values[1],k),
                Opcode::AddConstant=>if k<16 {i128::from(values[0][k])+i128::from(op.coefficients[0][k])}else{0},
                Opcode::Dot4=>(0..4).map(|j|coefficient_product(&values[j],&op.coefficients[j],k)).sum(),
                Opcode::Select=>if k<16 {i128::from(values[0][k])+i128::from(values[2][0])*(i128::from(values[1][k])-i128::from(values[0][k]))}else{0},
                Opcode::Equal=>0,
            };
            let sum=left+carry-coefficient_product(&quotient,&p_l,k)-if k<16 {i128::from(output[k])}else{0};
            if sum%i128::from(BASE)!=0 {return Err(Error("nonintegral carry"));}
            carry=sum/i128::from(BASE);
            if k<31 {
                let encoded=carry+CARRY_BIAS;
                if !(0..(1<<CARRY_BITS)).contains(&encoded) {return Err(Error("carry exceeds admitted range"));}
                let low=(encoded as u64%BASE) as usize;let high=(encoded as u64/BASE) as usize;
                row[CARRY+2*k]=F::from_u64(encoded as u64);row[CARRY+2*k+1]=F::from_usize(low);
                range[low]+=1;small[high]+=1;
            }else if carry!=0 {return Err(Error("final carry mismatch"));}
        }
    }
    let mut result=vec![wire,arithmetic];
    for shard in 0..RANGE_SHARDS {
        let mut table=RowMajorMatrix::new(F::zero_vec(RANGE_ROWS*2),2);
        for (index,row) in table.values.chunks_exact_mut(2).enumerate() {
            let value=shard*RANGE_ROWS+index;row[0]=F::from_u64(range[value]);
            if value<256 {row[1]=F::from_u64(small[value]);}
        }
        result.push(table);
    }
    Ok(Traces(result))
}
