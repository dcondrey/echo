use std::path::PathBuf;

use echo_wave62_verifier::transcript::Challenger;
use serde_json::Value;

fn decode(value: &str) -> Vec<u8> {
    assert!(value.len().is_multiple_of(2));
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn shared_compression_model_matches_the_actual_buffered_challenger() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../spec/ietf/vectors/shared-compression-r8.json");
    let fixture: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    for case in fixture["boundaries"].as_array().unwrap() {
        let mut challenger = Challenger::default();
        for operation in case["operations"].as_array().unwrap() {
            if let Some(value) = operation["absorb"].as_str() {
                challenger.absorb(&decode(value));
            } else {
                let count = operation["squeeze"].as_u64().unwrap() as usize;
                let output = match count {
                    0 => challenger.squeeze::<0>().to_vec(),
                    1 => challenger.squeeze::<1>().to_vec(),
                    4 => challenger.squeeze::<4>().to_vec(),
                    15 => challenger.squeeze::<15>().to_vec(),
                    16 => challenger.squeeze::<16>().to_vec(),
                    17 => challenger.squeeze::<17>().to_vec(),
                    31 => challenger.squeeze::<31>().to_vec(),
                    32 => challenger.squeeze::<32>().to_vec(),
                    33 => challenger.squeeze::<33>().to_vec(),
                    63 => challenger.squeeze::<63>().to_vec(),
                    64 => challenger.squeeze::<64>().to_vec(),
                    65 => challenger.squeeze::<65>().to_vec(),
                    _ => panic!("unexpected fixture squeeze size"),
                };
                assert_eq!(
                    output,
                    decode(operation["output"].as_str().unwrap()),
                    "{case}"
                );
            }
        }
    }
}
