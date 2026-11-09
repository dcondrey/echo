//! Writes the composite toy vectors: statement bytes and proofs with their expected verdicts.
//! Usage: echo-vectors OUT.json

use anyhow::{Context, Result};
use echo_wave61_native_prover::{
    SECURITY_BITS,
    composite::{Fault, observe_statement, prove, toy_layout, toy_oracle, toy_statement, verify},
};
use rand::{SeedableRng, rngs::StdRng};
use serde_json::json;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() -> Result<()> {
    let out = std::env::args()
        .nth(1)
        .context("usage: echo-vectors OUT.json")?;
    let layout = toy_layout()?;
    let st = toy_statement();
    let mut vectors = Vec::new();
    let mut valid = Vec::new();
    for (name, fault) in [
        ("valid", Fault::None),
        ("multiset-fault", Fault::Multiset),
        ("constraint-fault", Fault::Constraint),
    ] {
        let t = toy_oracle(&layout, 1, fault)?;
        let proof = prove(&layout, &t, &st, StdRng::seed_from_u64(2))?;
        let verdict = verify(&layout, &st, proof.clone())
            .map_or_else(|e| format!("reject: {e}"), |()| "accept".into());
        if fault == Fault::None {
            valid = proof.clone();
        }
        vectors.push(json!({"name": name, "proof_len": proof.len(), "proof_hex": hex(&proof), "verdict": verdict}));
    }
    for at in [32, valid.len() / 2, valid.len() - 1] {
        let mut proof = valid.clone();
        proof[at] ^= 1;
        let verdict = verify(&layout, &st, proof.clone())
            .map_or_else(|e| format!("reject: {e}"), |()| "accept".into());
        vectors.push(json!({"name": format!("valid-with-byte-{at}-flipped"), "flip": at, "verdict": verdict}));
    }
    let doc = json!({
        "profile": "ECHO wave61 composite toy",
        "upstream": "binius64 ca91c46c24d8",
        "layout": {"log_elems": layout.log_elems, "log_inv_rate": layout.log_inv_rate,
                   "extra_cells": layout.extra_cells, "security_bits": SECURITY_BITS},
        "statement_hex": hex(&observe_statement(&layout, &st)),
        "vectors": vectors,
    });
    std::fs::write(&out, serde_json::to_string_pretty(&doc)?)?;
    Ok(())
}
