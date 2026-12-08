#[path = "../rtc/tools/release/build_gate.rs"]
mod release_gate;

fn main() {
    let source = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    // Build products must remain outside the independently signed source closure.
    let output = std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("Cargo output directory"));
    let source = source.canonicalize().expect("source directory");
    let output = output.canonicalize().expect("output directory");
    assert!(!output.starts_with(&source), "set CARGO_TARGET_DIR outside the admitted source directory");
    release_gate::admit_annex_source(&source.join("../.."));
}
