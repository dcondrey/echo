//! Usage: echo-wave62-verify EXPORT.json PROOF.bin [--flip BYTE]
//!
//! Verifies the proof against the export's public part and prints one JSON line. With `--flip`,
//! one proof byte is XORed with 1 first, so the expected outcome is rejection. Exit status 0 is
//! acceptance, 1 rejection, 2 a usage or input error.

use std::{path::Path, time::Instant};

use anyhow::{bail, Context, Result};
use echo_wave62_verifier::{export, verify};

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
    let t0 = Instant::now();
    let outcome = verify::verify(&rel, proof.clone());
    let ms = t0.elapsed().as_secs_f64() * 1e3;
    let (accepted, error, report) = match &outcome {
        Ok(r) => (true, None, Some(r)),
        Err(e) => (false, Some(format!("{e:#}")), None),
    };
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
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
            "description_digest": report.map(|r| hex(&r.description)),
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
