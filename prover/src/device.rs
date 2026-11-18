//! The capture device's checkpoint signatures (draft, "Checkpoint Signatures"): Ed25519 over
//! `"echo-bind-v3/checkpoint" || 0x00 || session || u32le(k) || u8(final) || h_k || g_k`, checked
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
pub const TAG: &[u8] = b"echo-bind-v3/checkpoint\0";
/// The domain whose fields carry the session and the checkpoint values.
pub const CKPT: &str = "ckpt";

/// The device's public key and one signature per checkpoint, in checkpoint order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub public_key: [u8; 32],
    pub signatures: Vec<[u8; 64]>,
}

fn hex_array<const N: usize>(v: &Value, what: &str) -> Result<[u8; N]> {
    let bytes = v
        .as_str()
        .with_context(|| format!("device: {what}"))?
        .as_bytes();
    ensure!(bytes.len() == N * 2, "device: {what}: incorrect length");
    let nibble = |c: u8| -> Result<u8> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(anyhow!("device: {what}: invalid hex")),
        }
    };
    let mut out = [0; N];
    for (dst, pair) in out.iter_mut().zip(bytes.as_chunks::<2>().0) {
        *dst = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Ok(out)
}

impl Device {
    /// `{"algorithm": "Ed25519", "public_key": hex, "signatures": [hex]}`.
    pub fn parse(v: &Value) -> Result<Self> {
        ensure!(
            v["algorithm"] == "Ed25519",
            "device: algorithm {} (only Ed25519 is defined)",
            v["algorithm"]
        );
        let public_key = hex_array::<32>(&v["public_key"], "public key")?;
        let signatures = v["signatures"]
            .as_array()
            .context("device: signatures")?
            .iter()
            .map(|s| hex_array::<64>(s, "signature"))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            public_key,
            signatures,
        })
    }
}

/// The signed message of checkpoint `k`: the final checkpoint, and only it, carries the content
/// value `g`, and its final byte is set.
pub fn message(session: &[u8; 32], k: u32, h: &[u8; 32], g: Option<&[u8; 32]>) -> Vec<u8> {
    let mut m = Vec::with_capacity(TAG.len() + 32 + 4 + 1 + 64);
    m.extend_from_slice(TAG);
    m.extend_from_slice(session);
    m.extend_from_slice(&k.to_le_bytes());
    m.push(u8::from(g.is_some()));
    m.extend_from_slice(h);
    if let Some(g) = g {
        m.extend_from_slice(g);
    }
    m
}

/// A 32-byte value from the four 64-bit little-endian word fields `prefix0 .. prefix3` at row
/// `k`; a field's values run starts at row `start`, and a row outside it holds zero, as the field
/// semantics say.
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
            f.offset == 0 && f.upto == 0 && f.constant.is_none(),
            "{CKPT}: field {name} is not a plain value list"
        );
        let v = k
            .checked_sub(f.start as usize)
            .and_then(|i| f.values.get(i))
            .copied()
            .unwrap_or(0);
        out[8 * i..8 * i + 8].copy_from_slice(&v.to_le_bytes());
    }
    Ok(out)
}

/// The session identifier, the checkpoint values `h_0 .. h_m` and the final content value `g`.
pub type Checkpoints = ([u8; 32], Vec<[u8; 32]>, [u8; 32]);

/// The session identifier, the checkpoint values `h_k`, `k = 0 .. m`, and the content value `g`
/// of the final checkpoint, from the CKPT domain: `m + 1` is the end of its VALID column, the
/// range `[0, m + 1)`; `h` is read at every checkpoint row and `g` at the last, where the gadget
/// binds it, and a content value listed at an earlier row is rejected.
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
                d.fields[at].start as usize + d.fields[at].values.len() <= n,
                "{CKPT}: field {name} has values past the last checkpoint"
            );
        }
    }
    let session = value(d, "sess", 0)?;
    let hs = (0..n)
        .map(|k| value(d, "h", k))
        .collect::<Result<Vec<_>>>()?;
    for k in 0..n - 1 {
        ensure!(
            value(d, "g", k)? == [0; 32],
            "{CKPT}: a content value before the final checkpoint"
        );
    }
    let g = value(d, "g", n - 1)?;
    Ok((session, hs, g))
}

/// Verifies `signatures` over the checkpoint values `hs` and the final content value `g` under
/// `public_key`: one signature per checkpoint, index bound, the last one and only the last one
/// marked final and carrying `g`. RFC 8032 verification with the strict checks (canonical `S`, no
/// small-order `A` or `R`).
pub fn verify_list(
    public_key: &[u8; 32],
    session: &[u8; 32],
    hs: &[[u8; 32]],
    g: &[u8; 32],
    signatures: &[[u8; 64]],
) -> Result<()> {
    ensure!(!hs.is_empty(), "no checkpoints");
    ensure!(
        signatures.len() == hs.len(),
        "{} signatures for {} checkpoints",
        signatures.len(),
        hs.len()
    );
    let key = VerifyingKey::from_bytes(public_key).map_err(|e| anyhow!("device key: {e}"))?;
    let m = hs.len() - 1;
    for (k, (h, sig)) in hs.iter().zip(signatures).enumerate() {
        let sig = Signature::from_bytes(sig);
        key.verify_strict(&message(session, k as u32, h, (k == m).then_some(g)), &sig)
            .map_err(|_| anyhow!("checkpoint {k}: signature rejected"))?;
    }
    Ok(())
}

/// Verifies the relation's checkpoint signatures; returns the number of checkpoints.
pub fn verify(rel: &Relation) -> Result<usize> {
    let (session, hs, g) = checkpoints(rel)?;
    verify_list(
        &rel.device.public_key,
        &session,
        &hs,
        &g,
        &rel.device.signatures,
    )?;
    Ok(hs.len())
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};

    use super::*;

    fn signed(n: usize) -> ([u8; 32], Checkpoints, Vec<[u8; 64]>) {
        let key = SigningKey::from_bytes(&[7; 32]);
        let session = [0x11; 32];
        let hs: Vec<[u8; 32]> = (0..n).map(|k| [k as u8; 32]).collect();
        let g = [0x80; 32];
        let sigs = hs
            .iter()
            .enumerate()
            .map(|(k, h)| {
                key.sign(&message(&session, k as u32, h, (k + 1 == n).then_some(&g)))
                    .to_bytes()
            })
            .collect();
        (key.verifying_key().to_bytes(), (session, hs, g), sigs)
    }

    #[test]
    fn fixed_hex_rejects_bad_length_and_non_ascii() {
        for size in [63, 65] {
            assert!(hex_array::<32>(&Value::String("0".repeat(size)), "key").is_err());
        }
        assert!(hex_array::<32>(&Value::String("Aa".repeat(32)), "key").is_ok());
        assert!(hex_array::<32>(&Value::String(format!("aéa{}", "0".repeat(60))), "key").is_err());
        assert!(hex_array::<64>(&Value::String("g0".repeat(64)), "signature").is_err());
    }

    #[test]
    fn an_honest_list_verifies_and_every_tampering_is_rejected() {
        let (pk, (session, hs, g), sigs) = signed(3);
        verify_list(&pk, &session, &hs, &g, &sigs).expect("honest");
        // a prefix: the new last checkpoint is not marked final and carries no content value
        assert!(verify_list(&pk, &session, &hs[..2], &g, &sigs[..2]).is_err());
        // a reordering
        let mut v = hs.clone();
        v.swap(0, 1);
        assert!(verify_list(&pk, &session, &v, &g, &sigs).is_err());
        // another session
        let mut s = session;
        s[5] ^= 1;
        assert!(verify_list(&pk, &s, &hs, &g, &sigs).is_err());
        // a flipped signature byte, a flipped checkpoint value byte, a flipped content value
        // byte, a missing signature
        let mut t = sigs.clone();
        t[1][10] ^= 1;
        assert!(verify_list(&pk, &session, &hs, &g, &t).is_err());
        let mut v = hs.clone();
        v[2][0] ^= 1;
        assert!(verify_list(&pk, &session, &v, &g, &sigs).is_err());
        let mut g2 = g;
        g2[31] ^= 1;
        assert!(verify_list(&pk, &session, &hs, &g2, &sigs).is_err());
        assert!(verify_list(&pk, &session, &hs, &g, &sigs[..2]).is_err());
        // another key
        let other = SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes();
        assert!(verify_list(&other, &session, &hs, &g, &sigs).is_err());
    }

    #[test]
    fn the_message_is_the_documented_encoding() {
        let m = message(&[1; 32], 0x0302_0100, &[2; 32], Some(&[3; 32]));
        assert_eq!(m.len(), 24 + 32 + 4 + 1 + 64);
        assert_eq!(&m[..24], b"echo-bind-v3/checkpoint\0");
        assert_eq!(&m[24..56], &[1; 32]);
        assert_eq!(&m[56..60], &[0, 1, 2, 3]);
        assert_eq!(m[60], 1);
        assert_eq!(&m[61..93], &[2; 32]);
        assert_eq!(&m[93..], &[3; 32]);
        let m = message(&[1; 32], 7, &[2; 32], None);
        assert_eq!(m.len(), 24 + 32 + 4 + 1 + 32);
        assert_eq!(&m[56..61], &[7, 0, 0, 0, 0]);
        assert_eq!(&m[61..], &[2; 32]);
    }
}
