//! Verification step 1: the capture device's checkpoint signatures (draft, "Checkpoint
//! Signatures"). Ed25519 over `"echo-bind-v2/checkpoint" || 0x00 || session || u32le(k) ||
//! u8(final) || h_k || g_k`; the session and the values are the CKPT domain's public fields, the
//! checkpoint count is the end of its VALID range column.

use anyhow::{Context, Result, anyhow, ensure};
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::Value;

use crate::export::{Descriptor, Domain, Relation};

const TAG: &[u8] = b"echo-bind-v2/checkpoint\0";
const CKPT: &str = "ckpt";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Device {
    pub public_key: [u8; 32],
    pub signatures: Vec<[u8; 64]>,
}

fn unhex(v: &Value, what: &str) -> Result<Vec<u8>> {
    let s = v.as_str().with_context(|| format!("device: {what}"))?;
    ensure!(s.len() % 2 == 0, "device: {what}: odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).with_context(|| format!("device: {what}")))
        .collect()
}

pub fn parse(v: &Value) -> Result<Device> {
    ensure!(
        v["algorithm"] == "Ed25519",
        "device: algorithm {}",
        v["algorithm"]
    );
    let public_key = unhex(&v["public_key"], "public key")?
        .try_into()
        .map_err(|_| anyhow!("device: public key length"))?;
    let signatures = v["signatures"]
        .as_array()
        .context("device: signatures")?
        .iter()
        .map(|s| {
            unhex(s, "signature")?
                .try_into()
                .map_err(|_| anyhow!("device: signature length"))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Device {
        public_key,
        signatures,
    })
}

pub fn message(session: &[u8; 32], k: u32, last: bool, h: &[u8; 32], g: &[u8; 32]) -> Vec<u8> {
    [TAG, session, &k.to_le_bytes(), &[u8::from(last)], h, g].concat()
}

/// The 32-byte value whose little-endian 64-bit words are value `k` of the fields `name0 ..
/// name3`; a value past a field's list is zero.
fn value(d: &Domain, name: &str, k: usize) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    for i in 0..4 {
        let f = d
            .fields
            .iter()
            .find(|f| f.name == format!("{name}{i}"))
            .with_context(|| format!("{CKPT}: no field {name}{i}"))?;
        ensure!(
            f.offset == 0 && f.upto == 0 && f.start == 0,
            "{CKPT}: field {name}{i} is not a value list"
        );
        out[8 * i..8 * i + 8].copy_from_slice(&f.values.get(k).copied().unwrap_or(0).to_le_bytes());
    }
    Ok(out)
}

/// The session identifier and the `m + 1` checkpoint values `(h_k, g_k)`.
pub type Checkpoints = ([u8; 32], Vec<([u8; 32], [u8; 32])>);

/// The session and the `m + 1` checkpoint values of the statement.
pub fn checkpoints(rel: &Relation) -> Result<Checkpoints> {
    let d = rel
        .domains
        .iter()
        .find(|d| d.name == CKPT)
        .with_context(|| format!("no {CKPT} domain"))?;
    // VALID is the range [0, m + 1); FIRST, [0, 1), also starts at 0
    let n = d
        .transparent
        .iter()
        .flatten()
        .filter_map(|t| match *t {
            Descriptor::Range {
                lo: 0,
                hi,
                neg: false,
            } => Some(hi as usize),
            _ => None,
        })
        .max()
        .with_context(|| format!("{CKPT}: no range column from row 0"))?;
    ensure!(n >= 1 && (n as u64) <= d.rows(), "{CKPT}: {n} checkpoints");
    for name in ["h0", "h1", "h2", "h3", "g0", "g1", "g2", "g3"] {
        let f = d
            .fields
            .iter()
            .find(|f| f.name == name)
            .with_context(|| format!("{CKPT}: no field {name}"))?;
        ensure!(
            f.values.len() <= n,
            "{CKPT}: {name} lists more than {n} values"
        );
    }
    let session = value(d, "sess", 0)?;
    let values = (0..n)
        .map(|k| Ok((value(d, "h", k)?, value(d, "g", k)?)))
        .collect::<Result<Vec<_>>>()?;
    Ok((session, values))
}

/// Checks one signature per checkpoint in order, the last and only the last marked final, with
/// RFC 8032 verification plus the strict checks on `S`, `A` and `R`.
pub fn verify(rel: &Relation) -> Result<usize> {
    let (session, values) = checkpoints(rel)?;
    let dev = &rel.device;
    ensure!(
        dev.signatures.len() == values.len(),
        "{} signatures for {} checkpoints",
        dev.signatures.len(),
        values.len()
    );
    let key = VerifyingKey::from_bytes(&dev.public_key).map_err(|e| anyhow!("device key: {e}"))?;
    let last = values.len() - 1;
    for (k, ((h, g), sig)) in values.iter().zip(&dev.signatures).enumerate() {
        key.verify_strict(
            &message(&session, k as u32, k == last, h, g),
            &Signature::from_bytes(sig),
        )
        .map_err(|_| anyhow!("checkpoint {k}: signature rejected"))?;
    }
    Ok(values.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_message_layout_is_fixed() {
        let m = message(&[9; 32], 5, false, &[1; 32], &[2; 32]);
        assert_eq!(m.len(), 125);
        assert_eq!(&m[..24], b"echo-bind-v2/checkpoint\0");
        assert_eq!(&m[24..56], &[9; 32]);
        assert_eq!(&m[56..61], &[5, 0, 0, 0, 0]);
        assert_eq!(&m[61..93], &[1; 32]);
        assert_eq!(&m[93..125], &[2; 32]);
    }
}
