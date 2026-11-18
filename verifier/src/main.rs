//! Usage: echo-wave62-verifier EXPORT.json PROOF.bin [--flip BYTE] [--any-description]
//!        echo-wave62-verifier EXPORT.json --digest-only
//!        echo-wave62-verifier --shape SHAPE.json
//! `--legacy-r7` explicitly selects the archived relation without trailer constraints or
//! repeated lookups. It must not be enabled by an untrusted export or a production policy.
//!
//! Verifies the proof against the export's public part and prints one JSON line. The verifier
//! derives the relation description and the instance data from the export's declared inputs
//! (`shape`, draft "Relation Description") and accepts only if they equal what the export claims
//! (draft, "Proof Format": a verifier never takes the description from the prover); the proof is
//! then verified against the derived relation. With `--flip`, one proof byte is XORed with 1
//! first, so the expected outcome is rejection. `--any-description` is a diagnostic that skips the
//! derivation and verifies against the description the export carries: it checks that some
//! relation holds, not this one, and must not be used to accept a statement.
//! Exit status 0 is acceptance, 1 rejection, 2 a usage or input error. `--digest-only` derives
//! the description for the export's shape, prints the export's digest, the derived digest and
//! whether they agree (exit 0 if so, 1 if not). `--shape SHAPE.json` prints the digest of a
//! shape alone.

use std::{path::Path, time::Instant};

use anyhow::{Context, Result, bail, ensure};
use echo_wave62_verifier::{derive, export, statement, verify};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn ms(t: Instant) -> f64 {
    (t.elapsed().as_secs_f64() * 1e5).round() / 100.0
}

fn read_json(path: &str) -> Result<Value> {
    let bytes = export::read_bounded(Path::new(path), export::MAX_EXPORT_BYTES)?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// A rejection: one JSON line with the reason, exit status 1.
fn reject(name: &str, reason: String, extra: Value) -> Result<i32> {
    let mut out = json!({"export": name, "accepted": false, "error": reason});
    if let (Some(o), Some(e)) = (out.as_object_mut(), extra.as_object()) {
        o.extend(e.clone());
    }
    println!("{out}");
    Ok(1)
}

fn validate_args(raw: &[String]) -> Result<()> {
    ensure!(
        raw.iter().filter(|a| a.as_str() == "--legacy-r7").count() <= 1,
        "duplicate option --legacy-r7"
    );
    let args: Vec<&str> = raw
        .iter()
        .map(String::as_str)
        .filter(|a| *a != "--legacy-r7")
        .collect();
    if args.get(1) == Some(&"--shape") {
        ensure!(
            args.len() == 3 && !args[2].starts_with("--"),
            "--shape needs exactly one path"
        );
        return Ok(());
    }
    ensure!(
        args.len() >= 3 && !args[1].starts_with("--"),
        "expected EXPORT.json and proof or --digest-only"
    );
    if args[2] == "--digest-only" {
        ensure!(args.len() == 3, "--digest-only takes no other options");
        return Ok(());
    }
    ensure!(!args[2].starts_with("--"), "expected proof path");
    let (mut flip, mut any) = (false, false);
    let mut i = 3;
    while i < args.len() {
        match args[i] {
            "--any-description" => {
                ensure!(!any, "duplicate option --any-description");
                any = true;
            }
            "--flip" => {
                ensure!(!flip, "duplicate option --flip");
                let value = args.get(i + 1).context("--flip needs a byte index")?;
                value
                    .parse::<usize>()
                    .context("--flip needs a byte index")?;
                flip = true;
                i += 1;
            }
            other => bail!("unknown option or argument {other}"),
        }
        i += 1;
    }
    Ok(())
}

fn run() -> Result<i32> {
    let raw_args: Vec<String> = std::env::args().collect();
    validate_args(&raw_args)?;
    let legacy_r7 = raw_args.iter().any(|a| a == "--legacy-r7");
    let args: Vec<String> = raw_args
        .into_iter()
        .filter(|a| a != "--legacy-r7")
        .collect();
    if args.len() == 3 && args[1] == "--shape" {
        let v = read_json(&args[2])?;
        let sh = derive::Shape::from_json(if v.get("shape").is_some() {
            &v["shape"]
        } else {
            &v
        })
        .context("shape")?;
        let d = derive::derive_with_profile(&sh, legacy_r7);
        println!("{}", hex(&d.description_digest()));
        return Ok(0);
    }
    if args.len() < 3 {
        bail!(
            "usage: echo-wave62-verifier EXPORT.json PROOF.bin [--flip BYTE] [--any-description] | EXPORT.json --digest-only | --shape SHAPE.json"
        );
    }
    let name = args[1].as_str();
    let doc = read_json(name).context("export")?;
    let any = args.iter().any(|a| a == "--any-description");
    let digest_only = args[2] == "--digest-only";

    // the declared inputs, validated before anything is sized from them
    let mut derived = None;
    let mut derive_ms = None;
    if !any {
        let t0 = Instant::now();
        let sh = match derive::Shape::from_json(&doc["shape"]) {
            Ok(sh) => sh,
            Err(e) => return reject(name, format!("shape rejected: {e:#}"), json!({})),
        };
        if doc["step_budget"].as_u64() != Some(sh.k) {
            return reject(
                name,
                format!(
                    "export step_budget {} differs from shape step_budget {}",
                    doc["step_budget"], sh.k
                ),
                json!({}),
            );
        }
        let d = derive::derive_with_profile(&sh, legacy_r7);
        derive_ms = Some(ms(t0));
        derived = Some((sh, d));
    }
    let rel = export::parse(&doc).context("export")?;
    let export_digest = hex(&Sha256::digest(statement::description_bytes(&rel)));
    let derived_digest = derived.as_ref().map(|(_, d)| hex(&d.description_digest()));
    let agrees = derived_digest.as_deref() == Some(export_digest.as_str());
    let digests = json!({
        "profile": if legacy_r7 { "legacy-r7" } else { "r8" },
        "description_digest": export_digest,
        "description_derived_digest": derived_digest,
        "description_agrees": if any { Value::Null } else { Value::Bool(agrees) },
        "description_checked": !any,
        "diagnostic": if any { json!("--any-description: the relation was not derived from the declared inputs; not an acceptance of the statement") } else { Value::Null },
        "derive_ms": derive_ms,
    });
    if digest_only {
        let mut out = digests;
        out["export"] = json!(name);
        println!("{out}");
        return Ok(if agrees { 0 } else { 1 });
    }

    // the relation the proof is verified against: the derived one, once it equals the export's
    let mut compare_ms = None;
    let rel = match derived {
        None => rel,
        Some((sh, mut d)) => {
            let t0 = Instant::now();
            let checked = d
                .bind_statement(&rel, &sh)
                .and_then(|()| derive::compare(&d, &rel));
            compare_ms = Some(ms(t0));
            if let Err(e) = checked {
                let mut extra = digests;
                extra["compare_ms"] = json!(compare_ms);
                return reject(
                    name,
                    format!("description or instance differs from the derivation: {e:#}"),
                    extra,
                );
            }
            d.rel
        }
    };
    let mut proof =
        export::read_bounded(Path::new(&args[2]), export::MAX_PROOF_BYTES).context("proof")?;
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
    let outcome = verify::verify_profile(&rel, proof.clone(), !legacy_r7);
    let verify_ms = ms(t0);
    let (accepted, error, report) = match &outcome {
        Ok(r) => (true, None, Some(r)),
        Err(e) => (false, Some(format!("{e:#}")), None),
    };
    let mut out = json!({
        "export": name,
        "proof_bytes": proof.len(),
        "flipped_byte": flipped,
        "accepted": accepted,
        "error": error,
        "verify_ms": verify_ms,
        "compare_ms": compare_ms,
        "log_elems": report.map(|r| r.log_elems),
        "statement_bytes": report.map(|r| r.statement_len),
        "n_claims": report.map(|r| r.n_claims),
        "checkpoints": report.map(|r| r.checkpoints),
    });
    out.as_object_mut()
        .expect("object")
        .extend(digests.as_object().expect("object").clone());
    println!("{out}");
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

#[cfg(test)]
mod argument_tests {
    use super::*;

    #[test]
    fn validates_modes_and_rejects_duplicate_or_unknown_options() {
        let check =
            |v: &[&str]| validate_args(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        for args in [
            vec!["bin", "export", "proof"],
            vec![
                "bin",
                "export",
                "proof",
                "--flip",
                "0",
                "--any-description",
                "--legacy-r7",
            ],
            vec!["bin", "export", "--digest-only"],
            vec!["bin", "--shape", "shape"],
        ] {
            assert!(check(&args).is_ok());
        }
        for args in [
            vec!["bin", "export", "proof", "--flp"],
            vec!["bin", "export", "proof", "--flip", "0", "--flip", "1"],
            vec!["bin", "export", "proof", "--flip", "--legacy-r7"],
            vec!["bin", "export", "--digest-only", "--any-description"],
            vec!["bin", "--shape", "shape", "extra"],
            vec!["bin", "export", "proof", "--legacy-r7", "--legacy-r7"],
        ] {
            assert!(check(&args).is_err());
        }
    }
}
