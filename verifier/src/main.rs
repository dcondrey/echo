//! Usage: echo-wave62-verifier EXPORT.json PROOF.bin [--flip BYTE] [--any-description]
//!        echo-wave62-verifier EXPORT.json --digest-only
//!
//! Verifies the proof against the export's public part and prints one JSON line. With `--flip`,
//! one proof byte is XORed with 1 first, so the expected outcome is rejection. The relation's
//! description digest must be one of the recognised digests below (draft, "Proof Format": a
//! verifier never takes the description from the prover) unless `--any-description` is given.
//! Exit status 0 is acceptance, 1 rejection, 2 a usage or input error. `--digest-only` loads the
//! export, prints its description digest and whether it is recognised, and exits 0: the way the
//! recognised list below is produced.

use std::{path::Path, time::Instant};

use anyhow::{bail, Context, Result};
use echo_wave62_verifier::{export, statement, verify};
use sha2::{Digest, Sha256};

/// Description digests (tag `ECHO-wave62-packed-relation-6`) of the published fixtures: the
/// worst-case single event (w1), the mixed fixture and the 100,000-event typing fixture.
const RECOGNISED: [&str; 5] = [
    // w1 (E = 1, k = 9)
    "7a9eed96ad12d7ded7f8274e7e1f0211e7c11d4d8a6b9c393b55db3347d30d55",
    // mixed (E = 1,000, k = 9)
    "533cf597ff67f580946e5a90418c8adbf2cc8db3e1c1dcc7e07f976138edca9b",
    // mixed (E = 1,000, k = 5)
    "a34c2524cd61ef430bf26c2f4b4ffebf1d9491affd1e28adaab0c1ec53fed11e",
    // typing-100k (E = 100,000, k = 9)
    "d7f5400232c3efe308c7626fbfdc6bc98b2fe055674887951b173b7bd1962963",
    // typing-100k (E = 100,000, k = 5)
    "d9521193cdf842057406a91a6918a9e868aa86e492cde166a9686089283222f2",
];

fn run() -> Result<i32> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        bail!("usage: echo-wave62-verifier EXPORT.json PROOF.bin [--flip BYTE] [--any-description] | EXPORT.json --digest-only");
    }
    let rel = export::load(Path::new(&args[1])).context("export")?;
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let digest = hex(&Sha256::digest(statement::description_bytes(&rel)));
    let recognised = RECOGNISED.contains(&digest.as_str());
    if args[2] == "--digest-only" {
        println!(
            "{}",
            serde_json::json!({
                "export": args[1],
                "description_digest": digest,
                "description_recognised": recognised,
            })
        );
        return Ok(0);
    }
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
