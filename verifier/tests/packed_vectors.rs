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
fn constant_only_false_relation_is_rejected_before_the_proof() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/ietf/vectors/packed-r8");
    let mut doc: Value =
        serde_json::from_slice(&std::fs::read(dir.join("w1.public.json")).unwrap()).unwrap();
    doc["row0"] = serde_json::json!({"terms": [], "konst": [0]});
    let rel = echo_wave62_verifier::export::parse(&doc).unwrap();
    for salted in [false, true] {
        let err = echo_wave62_verifier::verify::verify_profile(&rel, vec![], salted)
            .err()
            .expect("a constant-only false equation must reject");
        assert!(
            err.to_string()
                .contains("inconsistent constant-only equation")
        );
    }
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
        let public_bytes = std::fs::read(&public).unwrap();
        let doc: Value = serde_json::from_slice(&public_bytes).unwrap();
        let key = echo_wave62_verifier::device::parse(&doc["device"])
            .unwrap()
            .public_key;
        let report = echo_wave62_verifier::api::verify_r8(
            &public_bytes,
            std::fs::read(&proof).unwrap(),
            &key,
        )
        .unwrap();
        assert_eq!(
            report.description.as_slice(),
            hex_bytes(vector["description_sha256"].as_str().unwrap())
        );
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

fn hex_bytes(s: &str) -> Vec<u8> {
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn r8_api_rejects_untrusted_keys_descriptions_and_legacy_proofs() {
    use echo_wave62_verifier::{api::verify_r8, device};
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/ietf/vectors");
    let current = root.join("packed-r8");
    let public = std::fs::read(current.join("w1.public.json")).unwrap();
    let proof = std::fs::read(current.join("w1.proof")).unwrap();
    let mut doc: Value = serde_json::from_slice(&public).unwrap();
    let key = device::parse(&doc["device"]).unwrap().public_key;
    let mut wrong_key = key;
    wrong_key[0] ^= 1;
    let error = verify_r8(&public, proof.clone(), &wrong_key).err().unwrap();
    assert!(error.to_string().contains("unexpected device public key"));

    let bit = &mut doc["domains"]["step"]["relations"][0]["c"]["k"];
    *bit = (1 - bit.as_u64().unwrap()).into();
    assert!(verify_r8(&serde_json::to_vec(&doc).unwrap(), proof, &key).is_err());

    let legacy = root.join("packed");
    assert!(
        verify_r8(
            &std::fs::read(legacy.join("w1.public.json")).unwrap(),
            std::fs::read(legacy.join("w1.proof")).unwrap(),
            &key,
        )
        .is_err()
    );
}
