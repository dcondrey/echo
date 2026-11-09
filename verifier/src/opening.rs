use anyhow::{Result, ensure};
use sha2::{Digest, Sha256};

use crate::transcript::{IPVerifierChannel, Reader};
use crate::{B128, eq_index, mask_weights};

pub const QUERIES: usize = 232;
pub const SALTED_DOMAIN: &[u8] = b"ECHO-r8-salted-opening-1";

pub fn bind_statement(statement: &mut Vec<u8>) {
    let padding = (16 - (statement.len() + SALTED_DOMAIN.len()) % 16) % 16;
    statement.resize(statement.len() + padding, 0);
    statement.extend_from_slice(SALTED_DOMAIN);
}

pub fn arities(l: usize) -> &'static [usize] {
    match l {
        14..=15 => &[3, 3],
        16..=17 => &[4, 3],
        18..=19 => &[4, 3, 3],
        20..=21 => &[4, 4, 3],
        22..=23 => &[4, 4, 3, 3],
        24..=25 => &[4, 4, 4, 3],
        26 => &[4, 4, 4, 3, 3],
        _ => panic!("unsupported oracle size"),
    }
}

const SHA_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];
const IV: [u32; 8] = [
    0x16684ff5, 0x53a717d2, 0x1d4154c8, 0x574f1b56, 0xa37e524e, 0xf12dfd41, 0x6303f932, 0x3754018c,
];

pub fn compress(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut words = [0u32; 64];
    for (word, bytes) in words.iter_mut().zip(
        left.as_chunks::<4>()
            .0
            .iter()
            .chain(right.as_chunks::<4>().0.iter()),
    ) {
        *word = u32::from_be_bytes(*bytes);
    }
    for i in 16..64 {
        let (a, b) = (words[i - 15], words[i - 2]);
        words[i] = words[i - 16]
            .wrapping_add(a.rotate_right(7) ^ a.rotate_right(18) ^ (a >> 3))
            .wrapping_add(words[i - 7])
            .wrapping_add(b.rotate_right(17) ^ b.rotate_right(19) ^ (b >> 10));
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = IV;
    for (&k, &word) in SHA_K.iter().zip(&words) {
        let t1 = h
            .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
            .wrapping_add((e & f) ^ (!e & g))
            .wrapping_add(k)
            .wrapping_add(word);
        let t2 = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22))
            .wrapping_add((a & b) ^ (a & c) ^ (b & c));
        (a, b, c, d, e, f, g, h) = (t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g);
    }
    let mut out = [0; 32];
    for ((chunk, &iv), value) in out
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(&IV)
        .zip([a, b, c, d, e, f, g, h])
    {
        chunk.copy_from_slice(&iv.wrapping_add(value).to_le_bytes());
    }
    out
}

fn root(mut nodes: Vec<[u8; 32]>) -> [u8; 32] {
    assert!(nodes.len().is_power_of_two());
    while nodes.len() > 1 {
        nodes = nodes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| compress(&p[0], &p[1]))
            .collect();
    }
    nodes[0]
}

fn fields(bytes: &[u8]) -> Vec<B128> {
    assert!(bytes.len().is_multiple_of(16));
    bytes
        .as_chunks::<16>()
        .0
        .iter()
        .map(|x| B128::new(u128::from_le_bytes(*x)))
        .collect()
}

fn open_tree(
    reader: &mut Reader,
    expected: [u8; 32],
    depth: usize,
    leaf_size: usize,
    positions: &[usize],
) -> Result<Vec<Vec<B128>>> {
    let layer_bits = depth.min(8);
    let layer = (0..1 << layer_bits)
        .map(|_| Ok(reader.read(32)?.try_into()?))
        .collect::<Result<Vec<[u8; 32]>>>()?;
    ensure!(root(layer.clone()) == expected, "decommitted layer root");
    positions
        .iter()
        .map(|&position| {
            ensure!(position < 1 << depth, "query position");
            let raw = reader.read(16 * leaf_size)?;
            let mut node: [u8; 32] = Sha256::digest(raw).into();
            let leaf = fields(raw);
            let mut index = position;
            for _ in 0..depth - layer_bits {
                let sibling = reader.read(32)?.try_into()?;
                node = if index & 1 != 0 {
                    compress(&sibling, &node)
                } else {
                    compress(&node, &sibling)
                };
                index >>= 1;
            }
            ensure!(node == layer[index], "Merkle path");
            Ok(leaf)
        })
        .collect()
}

pub fn mle(mut values: Vec<B128>, point: &[B128]) -> B128 {
    assert_eq!(values.len(), 1 << point.len());
    for &r in point {
        for i in 0..values.len() / 2 {
            values[i] = values[2 * i] + r * (values[2 * i] + values[2 * i + 1]);
        }
        values.truncate(values.len() / 2);
    }
    values[0]
}

fn transpose(values: &[B128]) -> Vec<B128> {
    assert_eq!(values.len(), 128);
    (0..128)
        .map(|i| {
            B128::new(
                values
                    .iter()
                    .enumerate()
                    .fold(0, |a, (j, &x)| a | (((u128::from(x) >> i) & 1) << j)),
            )
        })
        .collect()
}

fn ring_transparent(z: &[B128], point: &[B128], r: &[B128]) -> B128 {
    let mut e = vec![B128::ZERO; 128];
    e[0] = B128::ONE;
    for (&a, &b) in z.iter().zip(point) {
        let horizontal = transpose(&transpose(&e).iter().map(|&v| v * b).collect::<Vec<_>>());
        for (v, h) in e.iter_mut().zip(horizontal) {
            *v += *v * a + h;
        }
    }
    mle(transpose(&e), r)
}

fn mask_transparent(batch_point: &[B128], point: &[B128]) -> B128 {
    let logical = crate::verify::logical_coords(point);
    let weights = mask_weights(batch_point, 2);
    let inner: B128 = weights
        .iter()
        .enumerate()
        .map(|(j, &w)| w * eq_index(&logical[..12], j as u64))
        .sum();
    inner * eq_index(&logical[12..], (1 << (point.len() - 12)) - 2)
}

pub fn cantor_basis() -> [B128; 128] {
    let mut beta = [B128::ZERO; 128];
    beta[127] = B128::new(1 << 121);
    for i in (1..128).rev() {
        beta[i - 1] = beta[i].square() + beta[i];
    }
    beta
}

fn bitsum(basis: &[B128], value: usize) -> B128 {
    basis
        .iter()
        .enumerate()
        .filter_map(|(j, &x)| (value >> j & 1 != 0).then_some(x))
        .sum()
}

fn fold_coset(
    mut values: Vec<B128>,
    chunk: usize,
    challenges: &[B128],
    beta: &[B128; 128],
) -> B128 {
    for &c in challenges {
        let half = values.len() / 2;
        let width = half.trailing_zeros() as usize;
        let base = bitsum(
            &beta[1 + width..(1 + width + usize::BITS as usize).min(128)],
            chunk,
        );
        for i in 0..half {
            let t = base + bitsum(&beta[1..1 + width], i);
            let v = values[2 * i] + values[2 * i + 1];
            let u = values[2 * i] + t * v;
            values[i] = u + c * (v + u);
        }
        values.truncate(half);
    }
    assert_eq!(values.len(), 1);
    values[0]
}

pub fn verify(
    reader: &mut Reader,
    first_root: [u8; 32],
    batch_point: &[B128],
    t: B128,
    beta: B128,
) -> Result<()> {
    verify_profile(reader, first_root, batch_point, t, beta, false)
}

pub fn verify_profile(
    reader: &mut Reader,
    first_root: [u8; 32],
    batch_point: &[B128],
    t: B128,
    beta: B128,
    salted: bool,
) -> Result<()> {
    let l = batch_point.len() - 7;
    ensure!((14..=26).contains(&l), "oracle size");
    let values = reader.recv_many(128)?;
    ensure!(
        mle(values.clone(), &batch_point[..7]) == t,
        "ring-switch value"
    );
    let r = reader.sample_many(7);
    let claim = mle(transpose(&values), &r);
    let z = crate::verify::committed_coords(&batch_point[7..]);
    let eta = reader.sample();
    let sigma = reader.recv_one()?;
    let psi = reader.sample();
    let mut current = (B128::ONE + psi) * (claim + eta * beta) + psi * sigma;
    let mut u = Vec::with_capacity(l);
    for _ in 0..l {
        let a0 = reader.recv_one()?;
        let a1 = reader.recv_one()?;
        let c = reader.sample();
        current = a0 + a1 * c + (current + a1) * c.square();
        u.push(c);
    }
    let v = reader.recv_one()?;
    let point: Vec<_> = u.iter().rev().copied().collect();
    let q = ring_transparent(&z, &point, &r) + eta * mask_transparent(batch_point, &point);
    ensure!(current == v * q, "opening transparent evaluation");
    let mut commit_rounds = vec![1];
    for &a in arities(l) {
        commit_rounds.push(commit_rounds.last().unwrap() + a);
    }
    current = v;
    let mut challenges = Vec::with_capacity(l);
    let mut roots = vec![first_root];
    for (j, &uj) in u.iter().enumerate() {
        let b = reader.recv_one()?;
        if commit_rounds.contains(&(j + 1)) {
            roots.push(reader.root()?);
        }
        let c = reader.sample();
        current += (uj + c) * b;
        challenges.push(c);
    }
    let positions: Vec<_> = (0..QUERIES).map(|_| reader.query(l + 1)).collect();
    if salted {
        crate::pad_guard::verify(&batch_point[7..], &positions)?;
    }
    let leaves = open_tree(
        reader,
        roots[0],
        l + 1,
        if salted { 4 } else { 2 },
        &positions,
    )?;
    let mut claims: Vec<_> = leaves.iter().map(|x| x[0] + psi * (x[0] + x[1])).collect();
    let (mut theta, chain_beta) = (0, cantor_basis());
    for (k, &a) in arities(l).iter().enumerate() {
        let indices: Vec<_> = positions.iter().map(|&i| i >> (theta + a)).collect();
        let leaves = open_tree(reader, roots[k + 1], l + 1 - theta - a, 1 << a, &indices)?;
        for (s, leaf) in leaves.into_iter().enumerate() {
            ensure!(
                leaf[(positions[s] >> theta) & ((1 << a) - 1)] == claims[s],
                "FRI coset entry"
            );
            claims[s] = fold_coset(leaf, indices[s], &challenges[theta..theta + a], &chain_beta);
        }
        theta += a;
    }
    let lt = l - theta;
    let raw = reader.read(16 << (lt + 1))?;
    let (left, right) = raw.split_at(raw.len() / 2);
    ensure!(
        compress(&Sha256::digest(left).into(), &Sha256::digest(right).into())
            == *roots.last().unwrap(),
        "terminal root"
    );
    let terminal = fields(raw);
    for (&i, &claim) in positions.iter().zip(&claims) {
        ensure!(terminal[i >> theta] == claim, "terminal query");
    }
    for coset in 0..2 {
        let values = terminal[coset << lt..(coset + 1) << lt].to_vec();
        ensure!(
            fold_coset(values, coset, &challenges[theta..], &chain_beta) == current,
            "terminal fold"
        );
    }
    reader.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statement_padding_separates_transcript_hash_inputs_from_leaves() {
        for n in [0, 1, 15, 16, 17, 255, 256, 257] {
            let mut bytes = vec![0xa5; n];
            bind_statement(&mut bytes);
            assert!(bytes.len().is_multiple_of(16));
            assert!(bytes.ends_with(SALTED_DOMAIN));
            assert_eq!(&bytes[..n], vec![0xa5; n]);
            assert!(
                bytes[n..bytes.len() - SALTED_DOMAIN.len()]
                    .iter()
                    .all(|&b| b == 0)
            );
            assert!(bytes.len() - n - SALTED_DOMAIN.len() < 16);
            assert_eq!((40 + bytes.len()) % 16, 8);
        }
    }

    #[test]
    fn custom_compression_byte_order() {
        let right = std::array::from_fn(|i| i as u8);
        let got = compress(&[0; 32], &right);
        let hex: String = got.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "4731c4e3a3190d19dace68db5752af1b4ecf26305e75e85db86217662bbeff74"
        );
    }

    #[test]
    fn transpose_is_involutive() {
        let values: Vec<_> = (0..128).map(|i| B128::new((i + 1) << i)).collect();
        assert_eq!(transpose(&transpose(&values)), values);
    }
}
