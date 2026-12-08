//! Fixed one-shot native prover for the existing owner/live-client build path.
//! No witness is accepted on argv or written to a temporary file.
use std::io::{Read, Write};
use annex_membership_proof::{Circuit, MAX_PROOF_WIRE_BYTES, MAX_WITNESS_BYTES};
fn selected(value: &str) -> Result<Circuit, &'static str> {
    match value {
        "membership_v2" => Ok(Circuit::MembershipV2),
        "channel_eligibility" => Ok(Circuit::ChannelEligibility),
        "link_pseudonyms" => Ok(Circuit::LinkPseudonyms),
        "federation_attestation" => Ok(Circuit::FederationAttestation),
        _ => Err("unsupported proof circuit"),
    }
}
fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.len() != 2 { return Err("expected descriptor|prove|verify and exact circuit".into()); }
    let circuit = selected(&args[1])?;
    let output = match args[0].as_str() {
        "resources" => serde_json::to_vec(&annex_membership_proof::resources::profile())?,
        "descriptor" => serde_json::to_vec(&annex_membership_proof::descriptor(circuit)?)?,
        "prove" => {
            let mut bytes = zeroize::Zeroizing::new(Vec::new());
            std::io::stdin().take(MAX_WITNESS_BYTES as u64 + 1).read_to_end(&mut bytes)?;
            if bytes.len() > MAX_WITNESS_BYTES { return Err("witness exceeds bound".into()); }
            let mut input: serde_json::Value = serde_json::from_slice(&bytes)?;
            let proved = annex_membership_proof::prove(circuit, &input);
            erase(&mut input);
            serde_json::to_vec(&proved?)?
        },
        "verify" => {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Request { proof: annex_membership_proof::Proof, #[serde(rename="publicSignals")] signals: Vec<String> }
            let mut bytes = Vec::new();
            std::io::stdin().take(MAX_PROOF_WIRE_BYTES as u64 + 2049).read_to_end(&mut bytes)?;
            if bytes.len() > MAX_PROOF_WIRE_BYTES + 2048 { return Err("proof exceeds bound".into()); }
            let input: Request = serde_json::from_slice(&bytes)?;
            if input.proof.circuit != circuit { return Err("proof circuit differs".into()); }
            serde_json::to_vec(&serde_json::json!({"valid":annex_membership_proof::verify(&input.proof,&input.signals)?}))?
        },
        _ => return Err("unsupported proof operation".into()),
    };
    std::io::stdout().lock().write_all(&output)?;
    Ok(())
}
fn erase(value: &mut serde_json::Value) {
    use zeroize::Zeroize;
    match value {
        serde_json::Value::String(value) => value.zeroize(),
        serde_json::Value::Array(values) => values.iter_mut().for_each(erase),
        serde_json::Value::Object(values) => values.values_mut().for_each(erase),
        _ => {}
    }
}
fn main() {
    if run().is_err() {
        // The proof provider's private witness and internal diagnostic text are
        // deliberately absent from the command's observable failure channel.
        eprintln!("membership proof operation refused");
        std::process::exit(1);
    }
}

