//! Merkle trees that keep only the layers a proof needs, built block by block from the hash
//! suite's own primitives so digests equal `BinaryMerkleTree`'s.
//!
//! A tree over `2^log_len` leaves is built in blocks of `2^b` consecutive leaves. Every block's
//! levels are folded and dropped except those at depth `<= keep`, where depth counts from the root.
//! `keep` is raised to at least the block-root depth (so the layers above the blocks exist) and at
//! least the decommitted layer. Siblings deeper than `keep` are rebuilt from the leaf digests of
//! the one block that contains them.

use std::{collections::HashMap, mem::MaybeUninit};

use binius_hash::StdHashSuite;
use binius_hash_prover::{ParallelDigest, ParallelHashSuite, ParallelPseudoCompression};
use binius_iop::merkle_tree::MerkleTreeScheme;
use binius_iop_prover::merkle_tree::{prover::BinaryMerkleTreeProver, ProverDigest};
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

pub fn fold_level(cur: &[Digest]) -> Vec<Digest> {
    collect_digests(cur.len() / 2, |out| {
        Compression::default().parallel_compress(cur, out)
    })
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

    pub fn finish(mut self) -> Tree {
        assert_eq!(self.next, 1 << (self.log_len - self.b));
        let d0 = self.log_len - self.b;
        for d in (1..=d0).rev() {
            self.layers[d - 1] = fold_level(&self.layers[d]);
        }
        let root = self.layers[0][0].clone();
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
                    self.nodes.insert((depth, k), cur[k - start].clone());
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
                    tree.layers[depth][k].clone()
                } else {
                    self.nodes[&(depth, k)].clone()
                }
            })
            .collect()
    }
}
