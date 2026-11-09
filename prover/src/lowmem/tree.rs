//! Merkle trees that keep only the layers a proof needs, built block by block from the hash
//! suite's own primitives so digests equal `BinaryMerkleTree`'s.
//!
//! A tree over `2^log_len` leaves is built in blocks of `2^b` consecutive leaves. Every block's
//! levels are folded and dropped except those at depth `<= keep`, where depth counts from the root.
//! `keep` is raised to at least the block-root depth (so the layers above the blocks exist) and at
//! least the decommitted layer. Siblings deeper than `keep` are rebuilt from the leaf digests of
//! the one block that contains them.

use std::{collections::HashMap, mem::MaybeUninit};

use binius_hash::{StdHashSuite, sha256::Sha256Compression};
use binius_hash_prover::{
    ParallelDigest, ParallelHashSuite, ParallelPseudoCompression,
    sha256::portable::{compress256_multi, sha256_multi},
};
use binius_iop::merkle_tree::MerkleTreeScheme;
use binius_iop_prover::merkle_tree::{ProverDigest, prover::BinaryMerkleTreeProver};
use binius_utils::rayon::prelude::*;

use crate::B128;

pub type Digest = ProverDigest<B128, BinaryMerkleTreeProver<B128, StdHashSuite>>;
type Compression = <StdHashSuite as ParallelHashSuite>::ParCompression;
type LeafHash = <StdHashSuite as ParallelHashSuite>::ParLeafHash;

/// The decommitted layer's depth, as the scheme (and so the verifier) chooses it.
pub fn verify_layer(n_queries: usize, log_len: usize) -> usize {
    binius_iop::merkle_tree::BinaryMerkleTreeScheme::<B128, StdHashSuite>::new()
        .optimal_verify_layer(n_queries, log_len)
}

fn collect_digests(n: usize, f: impl FnOnce(&mut [MaybeUninit<Digest>])) -> Vec<Digest> {
    let mut out = Vec::<Digest>::with_capacity(n);
    f(&mut out.spare_capacity_mut()[..n]);
    // SAFETY: `f` initialised all `n` slots.
    unsafe { out.set_len(n) };
    out
}

/// Leaf digests of consecutive runs of `leaf_len` scalars.
pub fn hash_leaves(values: &[B128], leaf_len: usize) -> Vec<Digest> {
    let n = values.len() / leaf_len;
    collect_digests(n, |out| {
        LeafHash::default().digest_with_const_len(
            leaf_len,
            values.par_chunks(leaf_len).map(|c| c.iter().copied()),
            out,
        )
    })
}

/// Leaf digests of the interleaved pairs `(a[i], b[i])`.
pub fn hash_pairs(a: &[B128], b: &[B128]) -> Vec<Digest> {
    collect_digests(a.len(), |out| {
        LeafHash::default().digest_with_const_len(
            2,
            (0..a.len()).into_par_iter().map(|i| [a[i], b[i]]),
            out,
        )
    })
}

pub fn hash_salted_pairs(
    a: &[B128],
    b: &[B128],
    salt: &super::mask::MaskSource,
    start: usize,
) -> Vec<Digest> {
    let mut salts = vec![B128::default(); 2 * a.len()];
    salts
        .par_chunks_mut(512)
        .enumerate()
        .for_each(|(i, chunk)| salt.fill(2 * start + 512 * i, chunk));
    collect_digests(a.len(), |out| {
        LeafHash::default().digest_with_const_len(
            4,
            (0..a.len())
                .into_par_iter()
                .map(|i| [a[i], b[i], salts[2 * i], salts[2 * i + 1]]),
            out,
        )
    })
}

pub fn fold_level(cur: &[Digest]) -> Vec<Digest> {
    collect_digests(cur.len() / 2, |out| {
        Compression::default().parallel_compress(cur, out)
    })
}

const LANES: usize = 4;
const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

fn digest_of(bytes: [u8; 32]) -> Digest {
    bytes.into()
}

/// The digests of `2^k` leaves folded to their subtree root, entirely on the calling thread and
/// in the same node format as [`fold_level`].
fn fold_to_root(mut level: Vec<[u8; 32]>, init: &[u32; 8]) -> Digest {
    while level.len() > 1 {
        let half = level.len() / 2;
        for start in (0..half).step_by(LANES) {
            let n = LANES.min(half - start);
            let mut blocks = [[0u8; 64]; LANES];
            for (j, block) in blocks.iter_mut().enumerate().take(n) {
                block[..32].copy_from_slice(&level[2 * (start + j)]);
                block[32..].copy_from_slice(&level[2 * (start + j) + 1]);
            }
            let mut states = [*init; LANES];
            compress256_multi(&mut states, &blocks);
            for (j, state) in states.iter().enumerate().take(n) {
                for (c, w) in level[start + j]
                    .as_chunks_mut::<4>()
                    .0
                    .iter_mut()
                    .zip(state)
                {
                    c.copy_from_slice(&w.to_ne_bytes());
                }
            }
        }
        level.truncate(half);
    }
    digest_of(level[0])
}

/// Roots of the `2^k`-leaf subtrees over the consecutive (pi, omega) leaves of each chunk, all
/// chunks in one parallel region.
pub fn pair_group_roots(chunks: &[(&[B128], &[B128])], k: usize) -> Vec<Vec<Digest>> {
    let init = *Sha256Compression::default().initial_state();
    let n = 1usize << k;
    let per = chunks.first().map_or(0, |c| c.0.len() >> k);
    let flat: Vec<Digest> = (0..chunks.len() * per)
        .into_par_iter()
        .map(|i| {
            let (pi, om) = chunks[i / per];
            let (p, o) = (&pi[(i % per) * n..][..n], &om[(i % per) * n..][..n]);
            let mut level = vec![[0u8; 32]; n];
            for (lv, (p, o)) in level
                .chunks_mut(LANES)
                .zip(p.chunks(LANES).zip(o.chunks(LANES)))
            {
                // One 64-byte block per leaf: the two scalars, then the SHA-256 padding for 32 bytes.
                let mut blocks = [[0u8; 64]; LANES];
                for (j, block) in blocks.iter_mut().enumerate() {
                    block[32] = 0x80;
                    block[56..].copy_from_slice(&256u64.to_be_bytes());
                    if j < p.len() {
                        block[..16].copy_from_slice(&u128::from(p[j]).to_le_bytes());
                        block[16..32].copy_from_slice(&u128::from(o[j]).to_le_bytes());
                    }
                }
                let mut states = [IV; LANES];
                compress256_multi(&mut states, &blocks);
                for (slot, state) in lv.iter_mut().zip(&states) {
                    for (c, w) in slot.as_chunks_mut::<4>().0.iter_mut().zip(state) {
                        c.copy_from_slice(&w.to_be_bytes());
                    }
                }
            }
            fold_to_root(level, &init)
        })
        .collect();
    flat.chunks(per.max(1)).map(<[Digest]>::to_vec).collect()
}

/// Roots of the `2^k`-leaf subtrees over consecutive leaves of `leaf_len` scalars in each chunk,
/// all chunks in one parallel region.
pub fn leaf_group_roots(chunks: &[&[B128]], leaf_len: usize, k: usize) -> Vec<Vec<Digest>> {
    let init = *Sha256Compression::default().initial_state();
    let n = 1usize << k;
    let per = chunks.first().map_or(0, |c| c.len() / (n * leaf_len));
    let flat: Vec<Digest> = (0..chunks.len() * per)
        .into_par_iter()
        .map(|i| {
            let vals = &chunks[i / per][(i % per) * n * leaf_len..][..n * leaf_len];
            let mut level = vec![[0u8; 32]; n];
            let mut bufs = vec![vec![0u8; leaf_len * 16]; LANES];
            for (lv, group) in level.chunks_mut(LANES).zip(vals.chunks(LANES * leaf_len)) {
                for (j, buf) in bufs.iter_mut().enumerate() {
                    if let Some(leaf) = group.chunks(leaf_len).nth(j) {
                        for (c, x) in buf.as_chunks_mut::<16>().0.iter_mut().zip(leaf) {
                            c.copy_from_slice(&u128::from(*x).to_le_bytes());
                        }
                    }
                }
                let out = sha256_multi::<LANES>(std::array::from_fn(|j| &bufs[j][..]));
                for (slot, d) in lv.iter_mut().zip(out) {
                    *slot = d;
                }
            }
            fold_to_root(level, &init)
        })
        .collect();
    flat.chunks(per.max(1)).map(<[Digest]>::to_vec).collect()
}

pub struct Tree {
    pub log_len: usize,
    pub keep: usize,
    layers: Vec<Vec<Digest>>,
    pub root: Digest,
}

impl Tree {
    pub fn layer(&self, depth: usize) -> &[Digest] {
        &self.layers[depth]
    }

    /// A tree over all of `leaves`, fully retained.
    pub fn full(leaves: Vec<Digest>) -> Self {
        let log_len = leaves.len().trailing_zeros() as usize;
        let mut b = TreeBuilder::new(log_len, log_len, log_len);
        b.push(leaves);
        b.finish()
    }
}

pub struct TreeBuilder {
    log_len: usize,
    b: usize,
    keep: usize,
    layers: Vec<Vec<Digest>>,
    next: usize,
}

impl TreeBuilder {
    pub fn new(log_len: usize, b: usize, keep: usize) -> Self {
        assert!(b <= log_len);
        let keep = keep.max(log_len - b).min(log_len);
        let layers = (0..=keep)
            .map(|d| vec![Digest::default(); 1 << d])
            .collect();
        Self {
            log_len,
            b,
            keep,
            layers,
            next: 0,
        }
    }

    pub fn keep(&self) -> usize {
        self.keep
    }

    /// The next block of `2^b` leaf digests.
    pub fn push(&mut self, leaves: Vec<Digest>) {
        assert_eq!(leaves.len(), 1 << self.b);
        let blk = self.next;
        self.next += 1;
        let mut cur = leaves;
        for t in 0..=self.b {
            let depth = self.log_len - t;
            if depth <= self.keep {
                let start = blk << (self.b - t);
                self.layers[depth][start..start + cur.len()].clone_from_slice(&cur);
            }
            if t < self.b {
                cur = fold_level(&cur);
            }
        }
    }

    /// A block given as the roots of its `2^k`-leaf subtrees, `k <= log_len - keep` so that no
    /// retained layer lies below them.
    pub fn push_roots(&mut self, k: usize, roots: Vec<Digest>) {
        assert!(k <= self.log_len - self.keep && k <= self.b);
        assert_eq!(roots.len(), 1 << (self.b - k));
        let blk = self.next;
        self.next += 1;
        let mut cur = roots;
        for t in k..=self.b {
            let depth = self.log_len - t;
            if depth <= self.keep {
                let start = blk << (self.b - t);
                self.layers[depth][start..start + cur.len()].clone_from_slice(&cur);
            }
            if t < self.b {
                cur = fold_level(&cur);
            }
        }
    }

    pub fn finish(mut self) -> Tree {
        assert_eq!(self.next, 1 << (self.log_len - self.b));
        let d0 = self.log_len - self.b;
        for d in (1..=d0).rev() {
            self.layers[d - 1] = fold_level(&self.layers[d]);
        }
        let root = self.layers[0][0];
        Tree {
            log_len: self.log_len,
            keep: self.keep,
            layers: self.layers,
            root,
        }
    }
}

/// Sibling digests deeper than the tree's retained layers, collected per block while the block's
/// leaf digests are at hand.
pub struct Probe {
    log_len: usize,
    b: usize,
    keep: usize,
    pub nodes: HashMap<(usize, usize), Digest>,
}

impl Probe {
    pub fn new(log_len: usize, b: usize, keep: usize) -> Self {
        Self {
            log_len,
            b,
            keep,
            nodes: HashMap::new(),
        }
    }

    /// Records every sibling `(depth, index)` of `queries` (leaf indices) that lies in block `blk`
    /// and below the retained layers, from that block's leaf digests.
    pub fn ingest(&mut self, blk: usize, leaves: Vec<Digest>, queries: &[usize], vl: usize) {
        let mut want: HashMap<usize, Vec<usize>> = HashMap::new();
        for &idx in queries {
            for j in 0..self.log_len - vl {
                let depth = self.log_len - j;
                if depth > self.keep {
                    want.entry(depth).or_default().push((idx >> j) ^ 1);
                }
            }
        }
        let mut cur = leaves;
        for t in 0..=self.b {
            let depth = self.log_len - t;
            let start = blk << (self.b - t);
            for &k in want.get(&depth).into_iter().flatten() {
                if (start..start + cur.len()).contains(&k) {
                    self.nodes.insert((depth, k), cur[k - start]);
                }
            }
            if t < self.b {
                cur = fold_level(&cur);
            }
        }
    }

    pub fn sub_log(&self) -> usize {
        self.b
    }

    pub fn branch(&self, tree: &Tree, idx: usize, vl: usize) -> Vec<Digest> {
        (0..self.log_len - vl)
            .map(|j| {
                let depth = self.log_len - j;
                let k = (idx >> j) ^ 1;
                if depth <= tree.keep {
                    tree.layers[depth][k]
                } else {
                    self.nodes[&(depth, k)]
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use binius_field::Random;
    use rand::{SeedableRng, rngs::StdRng};

    fn root_of(leaves: Vec<Digest>) -> Digest {
        Tree::full(leaves).root
    }

    /// The fused hashing reproduces the library's leaf digests and folds, for pair leaves and
    /// for multi-block leaves, at subtree sizes that do and do not fill a lane batch.
    #[test]
    fn fused_roots_equal_library_roots() {
        let mut rng = StdRng::seed_from_u64(9);
        let vals: Vec<B128> = (0..1usize << 12).map(|_| B128::random(&mut rng)).collect();
        for k in [1usize, 2, 3, 6] {
            let (pi, om) = vals.split_at(1 << 11);
            let fused = pair_group_roots(&[(pi, om)], k).pop().unwrap();
            let leaves = hash_pairs(pi, om);
            let expect: Vec<Digest> = leaves.chunks(1 << k).map(|c| root_of(c.to_vec())).collect();
            assert_eq!(fused, expect, "pairs k={k}");
            for leaf_len in [4usize, 16] {
                let fused = leaf_group_roots(&[&vals], leaf_len, k).pop().unwrap();
                let leaves = hash_leaves(&vals, leaf_len);
                let expect: Vec<Digest> =
                    leaves.chunks(1 << k).map(|c| root_of(c.to_vec())).collect();
                assert_eq!(fused, expect, "leaves len={leaf_len} k={k}");
            }
        }
    }
}
