//! Explicit protected release custody; no implicit key generation or network.
use std::io::Read;
fn main() {
    let args: Vec<_> = std::env::args_os().collect();
    let result = if args.len() == 3 && args[1] == "--input" {
        annex_pq::release::operate_from_file(std::path::Path::new(&args[2]))
    } else if args.len() == 3 && args[1] == "--publisher" {
        let mut request=Vec::new();
        match std::io::stdin().take(annex_pq::release::MAX_PROVENANCE_BYTES as u64+1).read_to_end(&mut request) {
            Ok(_) => annex_pq::release::publish_from_file(std::path::Path::new(&args[2]),&request),
            Err(_) => Err(annex_pq::Error::new("release input unavailable")),
        }
    } else { Err(annex_pq::Error::new("expected --input or --publisher protected-selection.json")) };
    match result {
        Ok(value) => println!("{}",value),
        Err(error) => { eprintln!("Release authority refused: {}",error.code);std::process::exit(1); }
    }
}
