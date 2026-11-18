use anyhow::{Context, Result, ensure};
use serde_json::Value;

use crate::{derive, export, verify};

/// Checks the current r8 relation and proof against a caller-selected device key.
/// The caller must obtain that key from its trust policy, not from this export.
pub fn verify_r8(
    public_json: &[u8],
    proof: Vec<u8>,
    expected_device_key: &[u8; 32],
) -> Result<verify::Report> {
    ensure!(
        public_json.len() <= export::MAX_EXPORT_BYTES,
        "public input exceeds the export byte limit"
    );
    ensure!(
        proof.len() <= export::MAX_PROOF_BYTES,
        "proof exceeds the supported proof byte limit"
    );
    let doc: Value = serde_json::from_slice(public_json).context("public input JSON")?;
    let shape = derive::Shape::from_json(&doc["shape"]).context("shape")?;
    ensure!(
        doc["step_budget"].as_u64() == Some(shape.k),
        "export and shape step budgets differ"
    );
    let supplied = export::parse(&doc).context("public input")?;
    ensure!(
        supplied.device.public_key == *expected_device_key,
        "unexpected device public key"
    );
    let mut derived = derive::derive(&shape);
    derived.bind_statement(&supplied, &shape)?;
    derive::compare(&derived, &supplied)?;
    drop(supplied);
    drop(doc);
    verify::verify(&derived.rel, proof)
}
