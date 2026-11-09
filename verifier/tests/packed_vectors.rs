use std::{path::PathBuf, process::Command};

use serde_json::Value;
use sha2::{Digest, Sha256};

fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

#[test]
fn committed_packed_vectors_verify_against_the_derived_relation() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/ietf/vectors/packed");
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(dir.join("manifest.json")).unwrap()).unwrap();
    let mut checked = 0;
    for vector in manifest["vectors"].as_array().unwrap() {
        if vector["committed"] != true {
            continue;
        }
        let name = vector["name"].as_str().unwrap();
        let proof = dir.join(format!("{name}.proof"));
        let public = dir.join(format!("{name}.public.json"));
        let bytes = std::fs::read(&proof).unwrap();
        assert_eq!(bytes.len() as u64, vector["proof_bytes"].as_u64().unwrap());
        assert_eq!(digest(&bytes), vector["proof_sha256"], "{name}");
        assert_eq!(
            digest(&std::fs::read(&public).unwrap()),
            vector["public_sha256"],
            "{name} public input"
        );
        let out = Command::new(env!("CARGO_BIN_EXE_echo-wave62-verifier"))
            .args([&public, &proof])
            .arg("--legacy-r7")
            .output()
            .unwrap();
        assert!(out.status.success(), "{name}: {:?}", out);
        let result: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(result["accepted"], true, "{name}: {result}");
        assert_eq!(result["description_agrees"], true, "{name}: {result}");
        assert_eq!(result["description_checked"], true, "{name}: {result}");
        assert_eq!(result["profile"], "legacy-r7");
        assert_eq!(result["description_digest"], vector["description_sha256"]);
        let current = Command::new(env!("CARGO_BIN_EXE_echo-wave62-verifier"))
            .args([&public, &proof])
            .output()
            .unwrap();
        assert_eq!(
            current.status.code(),
            Some(1),
            "legacy profile must not be selected by input"
        );
        checked += 1;
    }
    assert_eq!(checked, 3);
}

#[test]
fn independent_opening_rejects_corruption_and_length_changes() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/ietf/vectors/packed");
    let public = dir.join("w1.public.json");
    let proof = dir.join("w1.proof");
    for offset in [0, 1000, 200_000, 447_775] {
        let out = Command::new(env!("CARGO_BIN_EXE_echo-wave62-verifier"))
            .args([&public, &proof])
            .args(["--legacy-r7", "--flip", &offset.to_string()])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "offset {offset}");
    }
    let original = std::fs::read(&proof).unwrap();
    let scratch = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("opening-length-control.proof");
    std::fs::create_dir_all(scratch.parent().unwrap()).unwrap();
    for size in [original.len() - 1, original.len() + 1] {
        let mut bytes = original.clone();
        bytes.resize(size, 0);
        std::fs::write(&scratch, bytes).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_echo-wave62-verifier"))
            .args([&public, &scratch])
            .arg("--legacy-r7")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "size {size}");
    }
    std::fs::remove_file(scratch).unwrap();
}

#[test]
fn salted_r8_vector_verifies_and_binds_every_salt_byte() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/ietf/vectors/packed-r8");
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(dir.join("manifest.json")).unwrap()).unwrap();
    for vector in manifest["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["committed"] == true)
    {
        let name = vector["name"].as_str().unwrap();
        let public = dir.join(format!("{name}.public.json"));
        let proof = dir.join(format!("{name}.proof"));
        assert_eq!(
            digest(&std::fs::read(&proof).unwrap()),
            vector["proof_sha256"]
        );
        assert_eq!(
            digest(&std::fs::read(&public).unwrap()),
            vector["public_sha256"]
        );
        let out = Command::new(env!("CARGO_BIN_EXE_echo-wave62-verifier"))
            .args([&public, &proof])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let result: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(result["description_agrees"], true);
        assert_eq!(result["profile"], "r8");
    }
    let vector = &manifest["vectors"][0];
    let public = dir.join("w1.public.json");
    let proof = dir.join("w1.proof");
    let salt = vector["transcript_checks"]["message_bytes"]
        .as_u64()
        .unwrap()
        + 256 * 32
        + 32;
    for offset in [salt, salt + 15, salt + 16, salt + 31] {
        let out = Command::new(env!("CARGO_BIN_EXE_echo-wave62-verifier"))
            .args([&public, &proof])
            .args(["--flip", &offset.to_string()])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "salt offset {offset}");
        let result: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(
            result["error"].as_str().unwrap().contains("Merkle path"),
            "{result}"
        );
    }
}
