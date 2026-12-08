//! Allocation accounting for the pinned, serial Plonky3 0.8.0 implementation.
//! These are source-derived ceilings, not executed measurements. Failure to
//! allocate retires the entire one-shot worker; there is no smaller/weaker proof.
use crate::{Error, Result};
pub const MAX_WASM_MEMORY_BYTES: u64 = 4_294_901_760; // 65535 WASM pages
pub const SOURCE_DERIVED_PEAK_BYTES: u64 = 3_988_004_864;
pub const MAX_AUX_COLUMNS: [usize;6] = [13,30,3,3,3,3];
pub const MAX_QUOTIENT_CHUNKS: [usize;6] = [8,8,4,4,4,4];
#[derive(serde::Serialize)]
pub struct ResourceProfile {
    pub schema: &'static str,
    pub serial: bool,
    pub maximum_trace_rows: usize,
    pub maximum_aux_columns: [usize;6],
    pub maximum_quotient_chunks: [usize;6],
    pub allocation_terms: [(&'static str,u64);13],
    pub source_derived_peak_bytes: u64,
    pub wasm_maximum_bytes: u64,
}
pub fn profile() -> ResourceProfile {
    // N=16384, hiding degree2N, FRI rate1/8 => H=262144.
    // Base elements8bytes; extension elements5*8; SHA512 digest64bytes.
    // Lookup packing degree4 gives one accumulator plus 12/29/2/2/2/2
    // fractions. Each fixed range shard covers16384 distinct u16 values.
    ResourceProfile {
        schema:"annex-membership-memory-v3",serial:true,maximum_trace_rows:16384,
        maximum_aux_columns:MAX_AUX_COLUMNS,maximum_quotient_chunks:MAX_QUOTIENT_CHUNKS,
        allocation_terms:[
            ("main_trace_214_columns",28_049_408),
            ("preprocessing_110_columns",14_417_920),
            ("main_lde_masks_and_salts",612_368_384),
            ("public_preprocessing_lde_and_salts",331_350_016),
            ("lookup_lde_masks_and_salts",740_294_656),
            ("32_quotient_ldes_masks_and_salts",1_207_959_552),
            ("randomization_ldes_and_salts",226_492_416),
            ("five_batched_merkle_trees",167_771_840),
            ("fri_fold_matrices_and_trees",88_080_384),
            ("largest_serial_dft_copy",341_835_776),
            ("trace_and_quotient_mask_scratch",27_525_120),
            ("bounded_proof_wire_and_decoding",50_331_648),
            ("allocator_symbolic_program_and_stack_reserve",151_527_744),
        ],
        source_derived_peak_bytes:SOURCE_DERIVED_PEAK_BYTES,
        wasm_maximum_bytes:MAX_WASM_MEMORY_BYTES,
    }
}
pub fn admit_lookup_shape(lengths:impl IntoIterator<Item=usize>)->Result<()> {
    let lengths=lengths.into_iter().collect::<Vec<_>>();
    if lengths.len()!=6 || lengths.iter().zip(MAX_AUX_COLUMNS).any(|(&n,limit)|n+1>limit) {
        return Err(Error("provider lookup layout exceeds admitted memory profile"));
    }
    Ok(())
}

