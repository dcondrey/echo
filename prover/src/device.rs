//! The capture device's checkpoint signatures (draft, "Checkpoint Signatures"): Ed25519 over
//! `"echo-bind-v2/checkpoint" || 0x00 || session || u32le(k) || u8(final) || h_k || g_k`, checked
//! natively before the proof. The session identifier and the checkpoint values are read from the
//! CKPT domain's public fields exactly as the statement carries them, and the number of
//! checkpoints from its VALID range column, so a list the device did not sign as a whole (a
//! prefix, a reordering, another session) fails here whatever the proof says.

use anyhow::{Context, Result, anyhow, ensure};
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::Value;

use crate::relation::{Domain, Relation};
use crate::transparent::Transparent;

/// The domain separation prefix of the signed message.
pub const TAG: &[u8] = b"echo-bind-v2/checkpoint\0";
/// The domain whose fields carry the session and the checkpoint values.
pub const CKPT: &str = "ckpt";

/// The device's public key and one signature per checkpoint, in checkpoint order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub public_key: [u8; 32],
    pub signatures: Vec<[u8; 64]>,
}

fn hex_bytes(v: &Value, what: &str) -> Result<Vec<u8>> {
    let s = v.as_str().with_context(|| format!("device: {what}"))?;
    ensure!(s.len() % 2 == 0, "device: {what}: odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16).with_context(|| format!("device: {what}: hex"))
        })
        .collect()
}

impl Device {
    /// `{"algorithm": "Ed25519", "public_key": hex, "signatures": [hex]}`.
    pub fn parse(v: &Value) -> Result<Self> {
        ensure!(
            v["algorithm"] == "Ed25519",
            "device: algorithm {} (only Ed25519 is defined)",
            v["algorithm"]
        );
        let public_key = hex_bytes(&v["public_key"], "public key")?
            .try_into()
            .map_err(|_| anyhow!("device: public key is not 32 bytes"))?;
        let signatures = v["signatures"]
            .as_array()
            .context("device: signatures")?
            .iter()
            .map(|s| {
                hex_bytes(s, "signature")?
                    .try_into()
                    .map_err(|_| anyhow!("device: signature is not 64 bytes"))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            public_key,
            signatures,
        })
    }
}

/// The signed message of checkpoint `k`; `last` marks the final checkpoint of the session.
pub fn message(session: &[u8; 32], k: u32, last: bool, h: &[u8; 32], g: &[u8; 32]) -> Vec<u8> {
    let mut m = Vec::with_capacity(TAG.len() + 32 + 4 + 1 + 64);
    m.extend_from_slice(TAG);
    m.extend_from_slice(session);
    m.extend_from_slice(&k.to_le_bytes());
    m.push(u8::from(last));
    m.extend_from_slice(h);
    m.extend_from_slice(g);
    m
}

/// A 32-byte value from the four 64-bit little-endian word fields `prefix0 .. prefix3` at index
/// `k`; a value past the field's data run is zero, as the field semantics say.
fn value(d: &Domain, prefix: &str, k: usize) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    for i in 0..4 {
        let name = format!("{prefix}{i}");
        let at = d
            .field_names
            .iter()
            .position(|n| *n == name)
            .with_context(|| format!("{CKPT}: no field {name}"))?;
        let f = &d.fields[at];
        ensure!(
            f.offset == 0 && f.upto == 0 && f.start == 0 && f.constant.is_none(),
            "{CKPT}: field {name} is not a plain value list"
        );
        let v = f.values.get(k).copied().unwrap_or(0);
        out[8 * i..8 * i + 8].copy_from_slice(&v.to_le_bytes());
    }
    Ok(out)
}

/// The session identifier and the checkpoint values `(h_k, g_k)`, `k = 0 .. m`.
pub type Checkpoints = ([u8; 32], Vec<([u8; 32], [u8; 32])>);

/// The session identifier and the checkpoint values `(h_k, g_k)`, `k = 0 .. m`, from the CKPT
/// domain: `m + 1` is the end of its VALID column, the range `[0, m + 1)`.
pub fn checkpoints(rel: &Relation) -> Result<Checkpoints> {
    let d = rel
        .domains
        .iter()
        .find(|d| d.name == CKPT)
        .with_context(|| format!("no {CKPT} domain"))?;
    let n = d
        .transparent
        .iter()
        .flatten()
        .filter_map(|t| match t {
            Transparent::Range {
                lo: 0,
                hi,
                neg: false,
            } => Some(*hi as usize),
            _ => None,
        })
        .max()
        .with_context(|| format!("{CKPT}: no VALID range column"))?;
    ensure!(n >= 1 && n <= 64 << d.lb, "{CKPT}: {n} checkpoints");
    for prefix in ["h", "g"] {
        for i in 0..4 {
            let name = format!("{prefix}{i}");
            let at = d
                .field_names
                .iter()
                .position(|x| *x == name)
                .with_context(|| format!("{CKPT}: no field {name}"))?;
            ensure!(
                d.fields[at].values.len() <= n,
                "{CKPT}: field {name} has more values than checkpoints"
            );
        }
    }
    let session = value(d, "sess", 0)?;
    let values = (0..n)
        .map(|k| Ok((value(d, "h", k)?, value(d, "g", k)?)))
        .collect::<Result<Vec<_>>>()?;
    Ok((session, values))
}

/// Verifies `signatures` over `values` under `public_key`: one signature per checkpoint, index
/// bound, the last one and only the last one marked final. RFC 8032 verification with the strict
/// checks (canonical `S`, no small-order `A` or `R`).
pub fn verify_list(
    public_key: &[u8; 32],
    session: &[u8; 32],
    values: &[([u8; 32], [u8; 32])],
    signatures: &[[u8; 64]],
) -> Result<()> {
    ensure!(!values.is_empty(), "no checkpoints");
    ensure!(
        signatures.len() == values.len(),
        "{} signatures for {} checkpoints",
        signatures.len(),
        values.len()
    );
    let key = VerifyingKey::from_bytes(public_key).map_err(|e| anyhow!("device key: {e}"))?;
    let m = values.len() - 1;
    for (k, ((h, g), sig)) in values.iter().zip(signatures).enumerate() {
        let sig = Signature::from_bytes(sig);
        key.verify_strict(&message(session, k as u32, k == m, h, g), &sig)
            .map_err(|_| anyhow!("checkpoint {k}: signature rejected"))?;
    }
    Ok(())
}

/// Verifies the relation's checkpoint signatures; returns the number of checkpoints.
pub fn verify(rel: &Relation) -> Result<usize> {
    let (session, values) = checkpoints(rel)?;
    verify_list(
        &rel.device.public_key,
        &session,
        &values,
        &rel.device.signatures,
    )?;
    Ok(values.len())
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};

    use super::*;

    fn signed(n: usize) -> ([u8; 32], Checkpoints, Vec<[u8; 64]>) {
        let key = SigningKey::from_bytes(&[7; 32]);
        let session = [0x11; 32];
        let values: Vec<_> = (0..n)
            .map(|k| ([k as u8; 32], [0x80 | k as u8; 32]))
            .collect();
        let sigs = values
            .iter()
            .enumerate()
            .map(|(k, (h, g))| {
                key.sign(&message(&session, k as u32, k + 1 == n, h, g))
                    .to_bytes()
            })
            .collect();
        (key.verifying_key().to_bytes(), (session, values), sigs)
    }

    #[test]
    fn an_honest_list_verifies_and_every_tampering_is_rejected() {
        let (pk, (session, values), sigs) = signed(3);
        verify_list(&pk, &session, &values, &sigs).expect("honest");
        // a prefix: the new last checkpoint is not marked final
        assert!(verify_list(&pk, &session, &values[..2], &sigs[..2]).is_err());
        // a reordering
        let mut v = values.clone();
        v.swap(0, 1);
        assert!(verify_list(&pk, &session, &v, &sigs).is_err());
        // another session
        let mut s = session;
        s[5] ^= 1;
        assert!(verify_list(&pk, &s, &values, &sigs).is_err());
        // a flipped signature byte, a flipped value byte, a missing signature
        let mut t = sigs.clone();
        t[1][10] ^= 1;
        assert!(verify_list(&pk, &session, &values, &t).is_err());
        let mut v = values.clone();
        v[2].1[0] ^= 1;
        assert!(verify_list(&pk, &session, &v, &sigs).is_err());
        assert!(verify_list(&pk, &session, &values, &sigs[..2]).is_err());
        // another key
        let other = SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes();
        assert!(verify_list(&other, &session, &values, &sigs).is_err());
    }

    #[test]
    fn the_message_is_the_documented_encoding() {
        let m = message(&[1; 32], 0x0302_0100, true, &[2; 32], &[3; 32]);
        assert_eq!(m.len(), 24 + 32 + 4 + 1 + 64);
        assert_eq!(&m[..24], b"echo-bind-v2/checkpoint\0");
        assert_eq!(&m[56..60], &[0, 1, 2, 3]);
        assert_eq!(m[60], 1);
        assert_eq!(&m[61..93], &[2; 32]);
        assert_eq!(&m[93..], &[3; 32]);
    }
}
