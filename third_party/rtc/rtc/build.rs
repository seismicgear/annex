#[path = "../tools/release/build_gate.rs"]
mod release_gate;

fn main() {
    release_gate::admit_annex_source(&std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.."));
}
