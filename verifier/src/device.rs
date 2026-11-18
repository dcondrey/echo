//! Verification step 1: the capture device's checkpoint signatures (draft, "Checkpoint
//! Signatures"). Ed25519 over `"echo-bind-v3/checkpoint" || 0x00 || session || u32le(k) ||
//! u8(final) || h_k || g_k`; the session and the values are the CKPT domain's public fields, the
//! checkpoint count is the end of its VALID range column.

use anyhow::{Context, Result, anyhow, ensure};
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::Value;

use crate::export::{Descriptor, Domain, Relation};

const TAG: &[u8] = b"echo-bind-v3/checkpoint\0";
const CKPT: &str = "ckpt";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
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

pub fn parse(v: &Value) -> Result<Device> {
    ensure!(
        v["algorithm"] == "Ed25519",
        "device: algorithm {}",
        v["algorithm"]
    );
    let public_key = hex_array::<32>(&v["public_key"], "public key")?;
    let signatures = v["signatures"]
        .as_array()
        .context("device: signatures")?
        .iter()
        .map(|s| hex_array::<64>(s, "signature"))
        .collect::<Result<Vec<_>>>()?;
    Ok(Device {
        public_key,
        signatures,
    })
}

/// The signed message of checkpoint `k`: the final checkpoint, and only it, carries the content
/// value `g`, and its final byte is set.
pub fn message(session: &[u8; 32], k: u32, h: &[u8; 32], g: Option<&[u8; 32]>) -> Vec<u8> {
    let tail: &[u8] = g.map_or(&[], |g| g);
    [
        TAG,
        session,
        &k.to_le_bytes(),
        &[u8::from(g.is_some())],
        h,
        tail,
    ]
    .concat()
}

/// The 32-byte value whose little-endian 64-bit words are row `k` of the fields `name0 ..
/// name3`; a field's values run starts at row `start`, and a row outside it is zero.
fn value(d: &Domain, name: &str, k: usize) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    for i in 0..4 {
        let f = d
            .fields
            .iter()
            .find(|f| f.name == format!("{name}{i}"))
            .with_context(|| format!("{CKPT}: no field {name}{i}"))?;
        ensure!(
            f.offset == 0 && f.upto == 0,
            "{CKPT}: field {name}{i} is not a value list"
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

/// The session identifier, the `m + 1` checkpoint values `h_k` and the final content value `g`.
pub type Checkpoints = ([u8; 32], Vec<[u8; 32]>, [u8; 32]);

/// The session, the `m + 1` checkpoint values and the final content value of the statement: `h`
/// at every checkpoint row of CKPT, `g` at the last row, where the gadget binds it; a content
/// value listed at an earlier row is rejected.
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
            f.start as usize + f.values.len() <= n,
            "{CKPT}: {name} lists values past checkpoint {}",
            n - 1
        );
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

/// Checks one signature per checkpoint in order, the last and only the last marked final and
/// carrying the content value, with RFC 8032 verification plus the strict checks on `S`, `A` and
/// `R`.
pub fn verify(rel: &Relation) -> Result<usize> {
    let (session, hs, g) = checkpoints(rel)?;
    let dev = &rel.device;
    ensure!(
        dev.signatures.len() == hs.len(),
        "{} signatures for {} checkpoints",
        dev.signatures.len(),
        hs.len()
    );
    let key = VerifyingKey::from_bytes(&dev.public_key).map_err(|e| anyhow!("device key: {e}"))?;
    let last = hs.len() - 1;
    for (k, (h, sig)) in hs.iter().zip(&dev.signatures).enumerate() {
        key.verify_strict(
            &message(&session, k as u32, h, (k == last).then_some(&g)),
            &Signature::from_bytes(sig),
        )
        .map_err(|_| anyhow!("checkpoint {k}: signature rejected"))?;
    }
    Ok(hs.len())
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn the_message_layout_is_fixed() {
        let m = message(&[9; 32], 5, &[1; 32], Some(&[2; 32]));
        assert_eq!(m.len(), 125);
        assert_eq!(&m[..24], b"echo-bind-v3/checkpoint\0");
        assert_eq!(&m[24..56], &[9; 32]);
        assert_eq!(&m[56..61], &[5, 0, 0, 0, 1]);
        assert_eq!(&m[61..93], &[1; 32]);
        assert_eq!(&m[93..125], &[2; 32]);
        let m = message(&[9; 32], 5, &[1; 32], None);
        assert_eq!(m.len(), 93);
        assert_eq!(&m[56..61], &[5, 0, 0, 0, 0]);
        assert_eq!(&m[61..], &[1; 32]);
    }
}
