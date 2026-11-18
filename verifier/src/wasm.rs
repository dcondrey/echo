use wasm_bindgen::prelude::*;

#[wasm_bindgen(js_name = verifyR8)]
pub fn verify_r8(
    public_json: &[u8],
    proof: Vec<u8>,
    expected_device_key: &[u8],
) -> Result<String, JsValue> {
    let key = expected_device_key
        .try_into()
        .map_err(|_| JsValue::from_str("expected device key must be 32 bytes"))?;
    let report = crate::api::verify_r8(public_json, proof, key)
        .map_err(|error| JsValue::from_str(&format!("{error:#}")))?;
    Ok(serde_json::json!({
        "accepted": true,
        "profile": "r8",
        "log_elems": report.log_elems,
        "statement_bytes": report.statement_len,
        "n_claims": report.n_claims,
        "checkpoints": report.checkpoints,
        "description_sha256": report.description.iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
    })
    .to_string())
}
