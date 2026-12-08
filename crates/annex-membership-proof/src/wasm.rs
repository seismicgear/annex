//! One-shot WASM boundary. The browser owns the worker and memory lease lifetime.
use wasm_bindgen::prelude::*;
use crate::{Circuit, Error};
fn circuit(value: &str) -> Result<Circuit, JsValue> {
    match value {
        "membership_v2" => Ok(Circuit::MembershipV2),
        "channel_eligibility" => Ok(Circuit::ChannelEligibility),
        "link_pseudonyms" => Ok(Circuit::LinkPseudonyms),
        "federation_attestation" => Ok(Circuit::FederationAttestation),
        _ => Err(JsValue::from_str("unsupported proof circuit")),
    }
}
fn refused(_: impl std::fmt::Display) -> JsValue { JsValue::from_str("membership proof rejected") }
#[wasm_bindgen(js_name = descriptor)]
pub fn descriptor(name: &str) -> Result<String, JsValue> {
    serde_json::to_string(&crate::descriptor(circuit(name)?).map_err(refused)?).map_err(refused)
}
#[wasm_bindgen(js_name = prove)]
pub fn prove(name: &str, input: &str) -> Result<String, JsValue> {
    if input.len() > crate::MAX_WITNESS_BYTES { return Err(refused(Error("witness exceeds bound"))); }
    let mut input: serde_json::Value = serde_json::from_str(input).map_err(refused)?;
    let result = crate::prove(circuit(name)?, &input);
    erase(&mut input);
    serde_json::to_string(&result.map_err(refused)?).map_err(refused)
}
#[wasm_bindgen(js_name = verify)]
pub fn verify(proof: &str, signals: &str) -> Result<bool, JsValue> {
    if proof.len() > crate::MAX_PROOF_WIRE_BYTES || signals.len() > 1024 { return Err(refused(Error("proof exceeds bound"))); }
    let proof = serde_json::from_str(proof).map_err(refused)?;
    let signals: Vec<String> = serde_json::from_str(signals).map_err(refused)?;
    crate::verify(&proof, &signals).map_err(refused)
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

