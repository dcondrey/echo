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
