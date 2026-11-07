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
const RECOGNISED: [&str; 5] = [
    // w1 (E = 1, k = 9)
    "1fe242df1ec4f99438ecee20b6d5db6fb500fad53b514d48287d5fdca53a3151",
    // mixed (E = 1,000, k = 9)
    "7f829917dd08c227acf5970292bcbc28026e2fb7d8362325ca20088399ce416c",
    // mixed (E = 1,000, k = 5)
    "ce48bd984343a237b4a84bd767298ef770be388ef1254e0fed9794b37e65c1cb",
    // typing-100k (E = 100,000, k = 9)
    "bad87a4a5913a96f26aefd5396bd6cad689377dd512c36e76a661af0982c6741",
    // typing-100k (E = 100,000, k = 5)
    "e58c68cf08bf9e9c8cab27114e11b569ad6baa3f6061e47b97d27693d00e4c82",
];

fn run() -> Result<i32> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        bail!("usage: echo-wave62-verifier EXPORT.json PROOF.bin [--flip BYTE] [--any-description]");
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
