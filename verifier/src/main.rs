//! Usage: echo-wave62-verifier EXPORT.json PROOF.bin [--flip BYTE] [--any-description]
//!
//! Verifies the proof against the export's public part and prints one JSON line. With `--flip`,
//! one proof byte is XORed with 1 first, so the expected outcome is rejection. The relation's
//! description digest must be one of the recognised digests below (draft, "Proof Format": a
//! verifier never takes the description from the prover) unless `--any-description` is given.
//! Exit status 0 is acceptance, 1 rejection, 2 a usage or input error.

use std::{path::Path, time::Instant};

use anyhow::{bail, Context, Result};
use echo_wave62_verifier::{export, statement, verify};
use sha2::{Digest, Sha256};

/// Description digests (tag `ECHO-wave62-packed-relation-5`) of the published fixtures: the
/// worst-case single event (w1), the mixed fixture and the 100,000-event typing fixture.
const RECOGNISED: [&str; 3] = [
    "47969411166484697426d55a23e1459fd444260c1672050205e732d59b820df7",
    "a203ee360bdd93b835e00e8373269fb0cede115df5b5ed49853e08dbdb4940f6",
    "6e10c09a97b73f23e147f95c146dce565b14dfabacd1cde6a6e29dc0835f04da",
];

fn run() -> Result<i32> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        bail!("usage: echo-wave62-verify EXPORT.json PROOF.bin [--flip BYTE]");
    }
    let rel = export::load(Path::new(&args[1])).context("export")?;
    let mut proof = std::fs::read(&args[2]).context("proof")?;
    let flipped = match args.iter().position(|a| a == "--flip") {
        Some(i) => {
            let at: usize = args
                .get(i + 1)
                .context("--flip needs a byte index")?
                .parse()?;
            if at >= proof.len() {
                bail!("--flip {at} beyond the {}-byte proof", proof.len());
            }
            proof[at] ^= 1;
            Some(at)
        }
        None => None,
    };
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let digest = hex(&Sha256::digest(statement::description_bytes(&rel)));
    let recognised = RECOGNISED.contains(&digest.as_str());
    let t0 = Instant::now();
    let outcome = if recognised || args.iter().any(|a| a == "--any-description") {
        verify::verify(&rel, proof.clone())
    } else {
        Err(anyhow::anyhow!("description digest {digest} not recognised"))
    };
    let ms = t0.elapsed().as_secs_f64() * 1e3;
    let (accepted, error, report) = match &outcome {
        Ok(r) => (true, None, Some(r)),
        Err(e) => (false, Some(format!("{e:#}")), None),
    };
    println!(
        "{}",
        serde_json::json!({
            "export": args[1],
            "proof_bytes": proof.len(),
            "flipped_byte": flipped,
            "accepted": accepted,
            "error": error,
            "verify_ms": (ms * 100.0).round() / 100.0,
            "log_elems": report.map(|r| r.log_elems),
            "statement_bytes": report.map(|r| r.statement_len),
            "n_claims": report.map(|r| r.n_claims),
            "description_digest": digest,
            "description_recognised": recognised,
            "checkpoints": report.map(|r| r.checkpoints),
        })
    );
    Ok(if accepted { 0 } else { 1 })
}

fn main() {
    match run() {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("error: {e:#}");
            std::process::exit(2);
        }
    }
}
