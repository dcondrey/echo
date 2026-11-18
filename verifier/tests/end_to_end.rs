//! End to end on the r7s exports: the derivation accepts the seed-1 proofs, and the rejections
//! name their reason. Ignored by default (they read the exports under /Volumes/C/echo-export and
//! verify real proofs): `cargo test --release -- --ignored`.

use std::{path::PathBuf, process::Command};

use serde_json::Value;

const EXPORTS: &str = "/Volumes/C/echo-export/r7s";
const PROOFS: &str = "/Volumes/C/echo-export/r7/p3-head";

/// Runs the verifier; returns the exit code and the JSON line.
fn run(args: &[&str]) -> (i32, Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_echo-wave62-verifier"))
        .args(args)
        .arg("--legacy-r7")
        .output()
        .expect("run");
    let line = String::from_utf8_lossy(&out.stdout);
    let json = serde_json::from_str(line.trim()).unwrap_or_else(|e| {
        panic!(
            "no JSON from {args:?}: {e}\nstdout: {line}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code().expect("exit code"), json)
}

fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

#[test]
#[ignore]
fn derivation_accepts_the_r7s_proofs() {
    for name in ["w1", "mixed", "mixed-k5", "typing-100k", "typing-100k-k5"] {
        let export = format!("{EXPORTS}/{name}.json");
        let proof = format!("{PROOFS}/{name}.proof");
        let (code, out) = run(&[&export, &proof]);
        assert_eq!(code, 0, "{name}: {out}");
        assert_eq!(out["accepted"], true, "{name}: {out}");
        assert_eq!(out["description_agrees"], true, "{name}: {out}");
        assert_eq!(out["description_checked"], true, "{name}: {out}");
        eprintln!(
            "{name}: derive_ms {} compare_ms {} verify_ms {}",
            out["derive_ms"], out["compare_ms"], out["verify_ms"]
        );
    }
}

#[test]
#[ignore]
fn the_empty_export_derives_correctly() {
    let (code, out) = run(&[&format!("{EXPORTS}/empty/empty.json"), "--digest-only"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["description_agrees"], true, "{out}");
    assert_eq!(out["description_digest"], out["description_derived_digest"]);
}

/// A copy of an export with one change; the verifier must reject it with a reason containing
/// `why`.
fn rejected(name: &str, tag: &str, edit: impl FnOnce(&mut Value), why: &str) {
    let mut doc: Value =
        serde_json::from_slice(&std::fs::read(format!("{EXPORTS}/{name}.json")).unwrap()).unwrap();
    edit(&mut doc);
    let copy = scratch(&format!("{name}-{tag}.json"));
    std::fs::write(&copy, serde_json::to_vec(&doc).unwrap()).unwrap();
    let proof = format!("{PROOFS}/{name}.proof");
    let (code, out) = run(&[copy.to_str().unwrap(), &proof]);
    assert_eq!(code, 1, "{name} {tag}: {out}");
    assert_eq!(out["accepted"], false, "{name} {tag}: {out}");
    let reason = out["error"].as_str().unwrap();
    assert!(reason.contains(why), "{name} {tag}: {reason}");
    eprintln!("{name} {tag}: {reason}");
    // --digest-only says the same
    let (code, out) = run(&[copy.to_str().unwrap(), "--digest-only"]);
    assert_eq!(code, 1, "{name} {tag}: {out}");
    let _ = std::fs::remove_file(copy);
}

#[test]
#[ignore]
fn declared_inputs_that_differ_are_rejected() {
    // mixed stays inside the bounds under each change, so the derivation itself differs
    rejected(
        "mixed",
        "nb",
        |d| d["shape"]["live_pieces"] = (d["shape"]["live_pieces"].as_u64().unwrap() + 1).into(),
        "differs from the derivation",
    );
    rejected(
        "mixed",
        "rb",
        |d| d["shape"]["record_rows"] = (d["shape"]["record_rows"].as_u64().unwrap() * 2).into(),
        "differs from the derivation",
    );
    rejected(
        "mixed",
        "focused",
        |d| d["shape"]["focused"] = (1 - d["shape"]["focused"].as_u64().unwrap()).into(),
        "constant bit",
    );
    // w1 at its bounds: nb + 1 leaves them
    rejected(
        "w1",
        "nb",
        |d| d["shape"]["live_pieces"] = (d["shape"]["live_pieces"].as_u64().unwrap() + 1).into(),
        "shape rejected",
    );
    rejected(
        "w1",
        "k",
        |d| d["shape"]["step_budget"] = 8.into(),
        "step_budget",
    );
}

#[test]
#[ignore]
fn a_flipped_constant_bit_in_the_description_is_rejected() {
    for dom in ["step", "event", "final", "rblk"] {
        rejected(
            "mixed",
            &format!("const-{dom}"),
            |d| {
                let rels = d["domains"][dom]["relations"].as_array_mut().unwrap();
                let mid = rels.len() / 2;
                let r = &mut rels[mid]["c"]["k"];
                *r = (1 - r.as_u64().unwrap()).into();
            },
            "constant bit differs",
        );
    }
}

#[test]
fn bounded_file_read_accepts_limit_and_rejects_larger() {
    let path = scratch("bounded-file-read.bin");
    for size in [15, 16, 17] {
        std::fs::write(&path, vec![7u8; size]).unwrap();
        let result = echo_wave62_verifier::export::read_bounded(&path, 16);
        if size <= 16 {
            assert_eq!(result.unwrap(), vec![7u8; size]);
        } else {
            assert!(result.is_err());
        }
    }
    std::fs::remove_file(path).unwrap();
}
