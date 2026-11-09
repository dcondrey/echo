//! Build-order step 2: one Libra-masked sumcheck batches bit-level claims on `T` to one point.
//!
//! A claim is a sum of rank-one terms, each `a(x_bits) * eq(elem_point, x_elem - offset)` on one
//! aligned block of elements and zero elsewhere, with a public value. Column evaluations, field
//! elements stored in cells (masks, `delta`) and plain bit evaluations all have this shape.
//! [`check_terms`] keeps every block below the top slice, so no batched transparent reads the
//! batching mask or the pad on the cube; off the cube the summand meets the slice only through one
//! functional (see the crate documentation). With `mu^i` weights the batch is
//! `S = sum_x T_bits(x) * W(x)` over the `ell + 7` bit variables.
//!
//! The sumcheck binds the 7 bit coordinates first, low to high, from one 128-entry row fold per
//! term. `T` is then folded once to `T'(r) = T_bits(r_bits, r)` and the element rounds run on `T'`
//! and the element part of `W`; no table over the whole bit cube is built. Its staircase mask
//! ([`crate::sumcheck`]) sits in the first cells of the batch block. The verifier derives
//! `T_bits(P) = (final - rho * beta) / W(P)` and checks it with one ring-switch; `beta = g(P)` is a
//! second, L-linear relation on the batch block. Both go to the one ZK BaseFold opening.

use std::ops::Range;

use binius_field::{
    BinaryField1b, ExtensionField, arithmetic_traits::InvertOrZero, packed_extension,
};
use binius_iop::channel::IOPVerifierChannel;
use binius_iop_prover::channel::IOPProverChannel;
use binius_prover::bit_matrix::{ColumnSums, RowFoldTables};
use binius_utils::rayon::prelude::*;

use super::*;
use crate::sumcheck::{self, Mask, RoundProver};

/// Degree of each univariate of the batching mask, that of the summand `T_bits * W`.
pub const MASK_DEGREE: usize = 2;
const DOMAIN_BATCH: &[u8] = b"ECHO-wave61-native-batch";

/// An aligned block of elements `[index * 2^log_len, (index + 1) * 2^log_len)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClaimSpec {
    pub log_len: usize,
    pub index: usize,
}

impl ClaimSpec {
    pub const fn range(&self) -> Range<usize> {
        self.index << self.log_len..(self.index + 1) << self.log_len
    }

    /// The single element `cell`.
    pub const fn cell(cell: usize) -> Self {
        Self {
            log_len: 0,
            index: cell,
        }
    }
}

/// The bit part `a(x_bits)` of a term, over the 128 bit positions of an element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BitPart {
    /// `eq(point, x_bits)`, a bit-level evaluation.
    Eq(Vec<B128>),
    /// `scale * basis(x_bits)`: `scale` times the element itself, `e = sum_b bit_b(e) basis(b)`.
    Basis(B128),
    /// Any weights.
    Table(Vec<B128>),
}

impl BitPart {
    fn table(&self) -> Vec<B128> {
        match self {
            Self::Eq(p) => eq_scalars(p),
            Self::Basis(s) => basis_table().iter().map(|&b| *s * b).collect(),
            Self::Table(t) => t.clone(),
        }
    }

    /// The multilinear extension at `r_bits`, given `eq_bits = eq(r_bits, ·)` and
    /// `xi = sum_b basis(b) eq(r_bits, b)`.
    fn evaluate(&self, r_bits: &[B128], eq_bits: &[B128], xi: B128) -> B128 {
        match self {
            Self::Eq(p) => eq(p, r_bits),
            Self::Basis(s) => *s * xi,
            Self::Table(t) => t.iter().zip(eq_bits).map(|(&a, &e)| a * e).sum(),
        }
    }
}

/// `basis(b)` of GF(2^128) over GF(2), in the bit order of the packing.
pub fn basis_table() -> [B128; 128] {
    std::array::from_fn(<B128 as ExtensionField<BinaryField1b>>::basis)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Term {
    pub block: ClaimSpec,
    pub bit: BitPart,
    /// `block.log_len` coordinates, low first.
    pub elem_point: Vec<B128>,
    /// One coefficient per consecutive block from `block`: the term is
    /// `sum_c coeffs[c] * a(x_bits) * eq(elem_point, x_elem - (block.index + c) * 2^log_len)`.
    pub coeffs: Vec<B128>,
}

impl Term {
    pub fn cell(cell: usize, scale: B128) -> Self {
        Self {
            block: ClaimSpec::cell(cell),
            bit: BitPart::Basis(scale),
            elem_point: Vec::new(),
            coeffs: vec![B128::ONE],
        }
    }

    /// A term on the single block `block`.
    pub fn single(block: ClaimSpec, bit: BitPart, elem_point: Vec<B128>) -> Self {
        Self {
            block,
            bit,
            elem_point,
            coeffs: vec![B128::ONE],
        }
    }

    /// The blocks with nonzero coefficients.
    pub fn blocks(&self) -> impl Iterator<Item = (ClaimSpec, B128)> + '_ {
        self.coeffs
            .iter()
            .enumerate()
            .filter(|(_, k)| **k != B128::ZERO)
            .map(|(c, &k)| {
                (
                    ClaimSpec {
                        log_len: self.block.log_len,
                        index: self.block.index + c,
                    },
                    k,
                )
            })
    }

    /// The elements spanned by all of the term's blocks.
    pub fn span(&self) -> Range<usize> {
        self.block.range().start..(self.block.index + self.coeffs.len()) << self.block.log_len
    }

    /// `sum_x T_bits(x) * term(x)`, by definition.
    pub fn evaluate(&self, oracle: &FieldBuffer<P>) -> B128 {
        let a = self.bit.table();
        let eqs = eq_scalars(&self.elem_point);
        self.blocks()
            .map(|(block, k)| {
                k * block
                    .range()
                    .zip(&eqs)
                    .map(|(i, e)| {
                        let bits = u128::from(oracle.get(i));
                        *e * (0..128)
                            .filter(|b| bits >> b & 1 == 1)
                            .map(|b| a[b])
                            .sum::<B128>()
                    })
                    .sum::<B128>()
            })
            .sum()
    }
}

/// `sum_terms <T_bits, term> = value`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    pub terms: Vec<Term>,
    pub value: B128,
}

impl Claim {
    pub fn holds_on(&self, oracle: &FieldBuffer<P>) -> bool {
        self.terms.iter().map(|t| t.evaluate(oracle)).sum::<B128>() == self.value
    }
}

/// Every term is well formed and its block lies below the batching mask.
pub fn check_terms(layout: &Layout, claims: &[Claim]) -> Result<()> {
    ensure!(!claims.is_empty(), "no claims to batch");
    for term in claims.iter().flat_map(|c| &c.terms) {
        let b = term.block;
        ensure!(
            b.log_len <= layout.log_elems,
            "claim block 2^{} too large",
            b.log_len
        );
        ensure!(
            term.elem_point.len() == b.log_len,
            "element point does not match its block"
        );
        ensure!(!term.coeffs.is_empty(), "term without blocks");
        let extra = layout.extra_offset()..layout.extra_offset() + layout.extra_cells;
        let r = term.span();
        ensure!(
            r.end <= layout.mask_offset() || (extra.start <= r.start && r.end <= extra.end),
            "claim block {r:?} reaches the batching mask or pad"
        );
        match &term.bit {
            BitPart::Eq(p) => ensure!(p.len() == LOG_PACKING, "bit point length"),
            BitPart::Table(t) => ensure!(t.len() == 128, "bit table length"),
            BitPart::Basis(_) => {}
        }
    }
    Ok(())
}

/// The batching mask over `n_bit_vars` variables, in the first cells of the batch block.
pub fn batch_mask(layout: &Layout, oracle: &FieldBuffer<P>) -> Mask {
    let cells: Vec<B128> = (0..layout.n_batch())
        .map(|j| oracle.get(layout.batch_offset() + j))
        .collect();
    Mask::from_cells(&cells, layout.n_bit_vars(), MASK_DEGREE)
}

/// `eq(a, b) = prod_j (a_j b_j + (1 - a_j)(1 - b_j))`.
pub fn eq(a: &[B128], b: &[B128]) -> B128 {
    a.iter()
        .zip(b)
        .map(|(&x, &y)| x * y + (B128::ONE - x) * (B128::ONE - y))
        .product()
}

/// `eq(point, bits(index))` for many indices: two half-tables, so each index costs one product
/// after `2 * 2^(len / 2)` products of setup.
pub struct EqIndex {
    lo: Vec<B128>,
    hi: Vec<B128>,
    half: usize,
}

impl EqIndex {
    pub fn new(point: &[B128]) -> Self {
        let half = point.len() / 2;
        Self {
            lo: eq_scalars(&point[..half]),
            hi: eq_scalars(&point[half..]),
            half,
        }
    }

    pub fn at(&self, index: usize) -> B128 {
        self.lo[index & ((1 << self.half) - 1)] * self.hi[index >> self.half]
    }
}

/// `eq(point, bits(index))`, bit `j` of `index` against `point[j]`.
pub fn eq_index(point: &[B128], index: usize) -> B128 {
    point
        .iter()
        .enumerate()
        .map(|(j, &r)| {
            if index >> j & 1 == 1 {
                r
            } else {
                B128::ONE - r
            }
        })
        .product()
}

/// `k eq(point, r)` for every `r`, bit `j` of `r` against `point[j]`.
fn scaled_eq(point: &[B128], k: B128) -> Vec<B128> {
    let mut out = vec![B128::ZERO; 1 << point.len()];
    out[0] = k;
    for (j, &r) in point.iter().enumerate() {
        let (lo, hi) = out[..2 << j].split_at_mut(1 << j);
        for (l, h) in lo.iter_mut().zip(hi.iter_mut()) {
            *h = *l * r;
            *l += *h;
        }
    }
    out
}

/// Subset-sum tables per 128-element chunk: one per eight rows.
const N_ROW_TABLES: usize = 1 << (LOG_PACKING - 3);

/// A Boolean coordinate (0 or 1) restricts the elements a term reads to half.
fn is_bit(x: B128) -> bool {
    x == B128::ZERO || x == B128::ONE
}

/// `s[b] += k sum_r eq(elem_point, r) bit_b(block_r)` for the 128 bit positions, on one thread,
/// so the pass over the terms parallelises without nesting (upstream's `fold_1b_rows_for_b128_split`
/// is itself parallel and keeps 64 KiB of tables per frame: nested, it overflowed worker stacks;
/// unnested, its 25,000 fork-joins stalled under load). Dense terms use upstream's sequential
/// subset-sum tables over the low seven coordinates and skip the 128-element chunks whose high
/// weight is zero; blocks under one chunk and terms with four or more Boolean low coordinates
/// (the word-crossing carry terms, which read every 2^t-th element) scatter over their nonzero
/// weights instead. Never inlined: its 66 KiB of tables must sit in one leaf frame, not in
/// every level of rayon's splitting recursion (that overflowed the 2 MiB worker stacks).
#[inline(never)]
fn row_fold(
    oracle: &FieldBuffer<P>,
    block: &ClaimSpec,
    elem_point: &[B128],
    k: B128,
    s: &mut [B128],
) {
    let lo_len = elem_point.len().min(LOG_PACKING);
    let fixed_lo = elem_point[..lo_len].iter().filter(|&&x| is_bit(x)).count();
    if block.log_len < LOG_PACKING || fixed_lo >= 4 {
        return row_fold_scatter(oracle, block, elem_point, k, s);
    }
    let (lo, hi) = elem_point.split_at(lo_len);
    let tables = RowFoldTables::<B128, N_ROW_TABLES>::new(&eq_scalars(lo));
    let start = block.range().start;
    for (c, w_hi) in scaled_eq(hi, k).into_iter().enumerate() {
        if w_hi == B128::ZERO {
            continue;
        }
        let base = start + (c << LOG_PACKING);
        let mut sums = ColumnSums::zero();
        tables.fold_into(
            (0..N_ROW_TABLES).map(|g| {
                std::array::from_fn(|j| {
                    packed_extension::cast_base::<BinaryField1b, _>(oracle.get(base + 8 * g + j))
                })
            }),
            &mut sums,
        );
        sums.add_scaled_to(w_hi, s);
    }
}

/// [`row_fold`] over the elements whose Boolean coordinates match, each weight added into the
/// positions of the element's set bits.
#[inline(never)]
fn row_fold_scatter(
    oracle: &FieldBuffer<P>,
    block: &ClaimSpec,
    elem_point: &[B128],
    k: B128,
    s: &mut [B128],
) {
    let (mut fixed, mut free, mut free_pos) = (0usize, Vec::new(), Vec::new());
    for (j, &x) in elem_point.iter().enumerate() {
        if x == B128::ONE {
            fixed |= 1 << j;
        } else if x != B128::ZERO {
            free.push(x);
            free_pos.push(j);
        }
    }
    let start = block.range().start;
    for (m, ke) in scaled_eq(&free, k).into_iter().enumerate() {
        let e = free_pos
            .iter()
            .enumerate()
            .fold(fixed, |e, (i, &j)| e | ((m >> i) & 1) << j);
        let mut bits = u128::from(oracle.get(start + e));
        while bits != 0 {
            s[bits.trailing_zeros() as usize] += ke;
            bits &= bits - 1;
        }
    }
}

/// 16 byte-indexed tables of `T'(r) = sum_b eq(r_bits, b) * bit_b(T_r)`.
fn bit_fold_tables(r_bits: &[B128]) -> Vec<[B128; 256]> {
    let weights = eq_scalars(r_bits);
    (0..16)
        .map(|j| {
            let mut t = [B128::ZERO; 256];
            for v in 1..256usize {
                let low = v.isolate_lowest_one();
                t[v] = t[v ^ low] + weights[8 * j + low.trailing_zeros() as usize];
            }
            t
        })
        .collect()
}

/// Scratch buffers shared by the workers of the passes: a worker takes one (making it if none is
/// free) for a chunk and puts it back, so a pass allocates at most one per concurrent worker and
/// later passes none.
pub(crate) struct Pool<T> {
    free: std::sync::Mutex<Vec<T>>,
    make: Box<dyn Fn() -> T + Send + Sync>,
}

impl<T> Pool<T> {
    pub(crate) fn new(make: impl Fn() -> T + Send + Sync + 'static) -> Self {
        Self {
            free: std::sync::Mutex::new(Vec::new()),
            make: Box::new(make),
        }
    }

    pub(crate) fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        let taken = self.free.lock().expect("scratch pool").pop();
        let mut item = taken.unwrap_or_else(|| (self.make)());
        let out = f(&mut item);
        self.free.lock().expect("scratch pool").push(item);
        out
    }
}

/// A hash key of a bit part's content: `tag`, then the elements.
fn tagged_key(tag: u128, v: &[B128]) -> Vec<u128> {
    std::iter::once(tag)
        .chain(v.iter().map(|&x| u128::from(x)))
        .collect()
}

/// Tables of at least this many elements fold and sum in parallel.
const LOG_PAR: usize = 14;

/// `(sum a0 b0, sum a1 b1, sum (a0 + a1)(b0 + b1))` over the pairs of `a` and `b`.
fn product_sums(a: &[B128], b: &[B128]) -> [B128; 3] {
    let (mut c0, mut p1, mut c2) = (B128::ZERO, B128::ZERO, B128::ZERO);
    for (pa, pb) in a.as_chunks::<2>().0.iter().zip(b.as_chunks::<2>().0) {
        c0 += pa[0] * pb[0];
        p1 += pa[1] * pb[1];
        c2 += (pa[0] + pa[1]) * (pb[0] + pb[1]);
    }
    [c0, p1, c2]
}

/// The oracle's `spec` block as an owned buffer (test reference).
#[cfg(test)]
pub(crate) fn block_buffer(oracle: &FieldBuffer<P>, spec: &ClaimSpec) -> FieldBuffer<P> {
    let values = spec.range().map(|i| oracle.get(i)).collect::<Vec<_>>();
    FieldBuffer::from_values(&values)
}

/// `[c0, c1, c2]` of `sum_pairs (a0 + X(a0 + a1)) * (b0 + X(b0 + b1))`, binding the lowest variable.
fn product_round(a: &[B128], b: &[B128]) -> [B128; 3] {
    let [c0, p1, c2] = if a.len() < 1 << LOG_PAR {
        product_sums(a, b)
    } else {
        a.par_chunks(1 << 12)
            .zip(b.par_chunks(1 << 12))
            .map(|(pa, pb)| product_sums(pa, pb))
            .reduce(|| [B128::ZERO; 3], add3)
    };
    [c0, c0 + c2 + p1, c2]
}

fn add3(a: [B128; 3], b: [B128; 3]) -> [B128; 3] {
    [a[0] + b[0], a[1] + b[1], a[2] + b[2]]
}

fn fold_low(t: &mut Vec<B128>, r: B128) {
    let f = |p: &[B128]| p[0] + r * (p[0] + p[1]);
    *t = if t.len() < 1 << LOG_PAR {
        t.as_chunks::<2>().0.iter().map(|p| f(p)).collect()
    } else {
        t.par_chunks_exact(2).with_min_len(1 << 12).map(f).collect()
    };
}

/// The summand's tables, by phase.
enum Tables {
    /// Bit rounds: per group of terms sharing a bit part, that table `a` and the weighted row fold
    /// `s` of the group's terms (see [`BatchProver::new`]).
    Bits {
        groups: Vec<(Vec<B128>, Vec<B128>)>,
        bound: Vec<B128>,
    },
    /// The first element rounds, streamed: `T'` and `W` are recomputed per chunk of elements.
    Stream(ElemStream),
    /// Element rounds: `T'` and the element part of `W`.
    Elems { t: Vec<B128>, w: Vec<B128> },
    /// Test reference: `T_bits` and `W` over the whole bit cube.
    #[cfg(test)]
    Cube { t: Vec<B128>, w: Vec<B128> },
}

/// Which batch prover runs: the split one, or the whole-cube test reference.
#[derive(Clone, Copy)]
enum Kind {
    Split,
    #[cfg(test)]
    Cube,
}

struct BatchProver<'a> {
    layout: &'a Layout,
    oracle: &'a FieldBuffer<P>,
    /// Each term with its claim's `mu^i`.
    terms: Vec<(&'a Term, B128)>,
    /// Per term, its bit-part group and its scalar on that group's table (`mu^i`, times the scale
    /// of a [`BitPart::Basis`]).
    info: Vec<(usize, B128)>,
    tables: Tables,
    /// `T'` and `W` are streamed until they have at most `2^log_table` rows, in chunks of
    /// `2^log_chunk` elements.
    log_table: usize,
    log_chunk: usize,
}

impl<'a> BatchProver<'a> {
    /// Terms with the same bit part `a` (one per distinct evaluation point, table, or all cell
    /// terms) are one summand: `sum_t kappa_t a * s_t = a * sum_t kappa_t s_t`. This keeps the bit
    /// rounds' state at two 128-entry tables per distinct bit part, not per term.
    fn new(layout: &'a Layout, oracle: &'a FieldBuffer<P>, terms: Vec<(&'a Term, B128)>) -> Self {
        let mut index: std::collections::HashMap<Vec<u128>, usize> = Default::default();
        let mut members: Vec<Vec<usize>> = Vec::new();
        let mut groups: Vec<(Vec<B128>, Vec<B128>)> = Vec::new();
        let mut info = Vec::with_capacity(terms.len());
        for (i, (t, w)) in terms.iter().enumerate() {
            let (key, scale) = match &t.bit {
                BitPart::Eq(p) => (tagged_key(0, p), B128::ONE),
                BitPart::Basis(scale) => (vec![1], *scale),
                BitPart::Table(a) => (tagged_key(2, a), B128::ONE),
            };
            let g = *index.entry(key).or_insert_with(|| {
                let a = match &t.bit {
                    BitPart::Basis(_) => BitPart::Basis(B128::ONE).table(),
                    bit => bit.table(),
                };
                members.push(Vec::new());
                groups.push((a, vec![B128::ZERO; 128]));
                members.len() - 1
            });
            members[g].push(i);
            info.push((g, *w * scale));
        }
        drop(index);
        const TASK: usize = 64;
        let fill = |s: &mut [B128], ms: &[usize]| {
            for &i in ms {
                let t = terms[i].0;
                for (block, k) in t.blocks() {
                    row_fold(oracle, &block, &t.elem_point, k * info[i].1, s);
                }
            }
        };
        groups
            .par_iter_mut()
            .zip(members.par_iter())
            .filter(|(_, m)| m.len() <= TASK)
            .for_each(|((_, s), m)| fill(s, m));
        for (g, m) in members.iter().enumerate().filter(|(_, m)| m.len() > TASK) {
            groups[g].1 = m
                .par_chunks(TASK)
                .map(|c| {
                    let mut s = vec![B128::ZERO; 128];
                    fill(&mut s, c);
                    s
                })
                .reduce(
                    || vec![B128::ZERO; 128],
                    |mut x, y| {
                        x.iter_mut().zip(y).for_each(|(u, v)| *u += v);
                        x
                    },
                );
        }
        Self {
            layout,
            oracle,
            terms,
            info,
            tables: Tables::Bits {
                groups,
                bound: Vec::new(),
            },
            log_table: LOG_ELEM_TABLE,
            log_chunk: LOG_ELEM_CHUNK,
        }
    }

    #[cfg(test)]
    fn cube(layout: &'a Layout, oracle: &'a FieldBuffer<P>, terms: Vec<(&'a Term, B128)>) -> Self {
        let n = layout.n_bit_vars();
        let t = (0..1usize << n)
            .map(|x| {
                if u128::from(oracle.get(x >> LOG_PACKING)) >> (x & 127) & 1 == 1 {
                    B128::ONE
                } else {
                    B128::ZERO
                }
            })
            .collect();
        let mut w = vec![B128::ZERO; 1 << n];
        for (term, weight) in &terms {
            let a = term.bit.table();
            let eqs = eq_scalars(&term.elem_point);
            for (block, k) in term.blocks() {
                for (r, e) in block.range().zip(&eqs) {
                    for (b, &ab) in a.iter().enumerate() {
                        w[r << LOG_PACKING | b] += *weight * k * ab * *e;
                    }
                }
            }
        }
        Self {
            layout,
            oracle,
            terms,
            info: Vec::new(),
            tables: Tables::Cube { t, w },
            log_table: LOG_ELEM_TABLE,
            log_chunk: LOG_ELEM_CHUNK,
        }
    }
}

impl RoundProver for BatchProver<'_> {
    fn round(&mut self) -> Vec<B128> {
        match &self.tables {
            Tables::Bits { groups, .. } => groups
                .par_iter()
                .map(|(a, s)| product_round(a, s))
                .reduce(|| [B128::ZERO; 3], add3)
                .to_vec(),
            Tables::Stream(st) => st.round(self.oracle).to_vec(),
            Tables::Elems { t, w } => product_round(t, w).to_vec(),
            #[cfg(test)]
            Tables::Cube { t, w } => product_round(t, w).to_vec(),
        }
    }

    fn bind(&mut self, r: B128) {
        match &mut self.tables {
            Tables::Bits { groups, bound } => {
                groups.par_iter_mut().for_each(|(a, s)| {
                    fold_low(a, r);
                    fold_low(s, r);
                });
                bound.push(r);
                if bound.len() == LOG_PACKING {
                    let n_stream = self.layout.log_elems.saturating_sub(self.log_table);
                    let stream = ElemStream::new(
                        self.layout.log_elems,
                        self.log_chunk,
                        n_stream,
                        &self.terms,
                        &self.info,
                        groups,
                        bound,
                    );
                    self.tables = if n_stream == 0 {
                        stream.materialize(self.oracle)
                    } else {
                        Tables::Stream(stream)
                    };
                }
            }
            Tables::Stream(st) => {
                st.cs.push(r);
                if st.cs.len() == st.n_stream {
                    self.tables = st.materialize(self.oracle);
                }
            }
            Tables::Elems { t, w } => {
                fold_low(t, r);
                fold_low(w, r);
            }
            #[cfg(test)]
            Tables::Cube { t, w } => {
                fold_low(t, r);
                fold_low(w, r);
            }
        }
    }
}

/// Elements per chunk of the streamed element rounds.
const LOG_ELEM_CHUNK: usize = 12;
/// The element rounds stream `T'` and `W` until each has at most this many rows.
const LOG_ELEM_TABLE: usize = 19;

/// The element rounds before `T'` and `W` fit in memory. Both are recomputed per chunk of
/// elements, from `T` and from the terms' blocks, and folded by the challenges bound so far:
/// `T'_k(i) = sum_s eq(c, s) T'(s + 2^k i)`, and alike for `W`, whose value at element `i` is
/// `sum_terms a[0] k eq(elem_point, i - block start)` over the blocks holding `i`.
struct ElemStream {
    log_elems: usize,
    log_chunk: usize,
    fold_t: Vec<[B128; 256]>,
    /// Per term; none for a single element.
    eqs: Vec<Option<EqIndex>>,
    /// Per chunk: (term, block start, block end, `a[0] k`).
    buckets: Vec<Vec<(usize, usize, usize, B128)>>,
    /// Rounds to stream, and the challenges bound by them so far.
    n_stream: usize,
    cs: Vec<B128>,
    /// Chunk buffers for `T'` and `W`.
    pool: Pool<(Vec<B128>, Vec<B128>)>,
}

impl ElemStream {
    fn new(
        log_elems: usize,
        log_chunk: usize,
        n_stream: usize,
        terms: &[(&Term, B128)],
        info: &[(usize, B128)],
        groups: &[(Vec<B128>, Vec<B128>)],
        r_bits: &[B128],
    ) -> Self {
        let log_chunk = log_chunk.min(log_elems);
        assert!(
            n_stream <= log_chunk,
            "a chunk cannot stream {n_stream} rounds"
        );
        let eqs = terms
            .par_iter()
            .map(|(t, _)| (!t.elem_point.is_empty()).then(|| EqIndex::new(&t.elem_point)))
            .collect();
        let mut buckets: Vec<Vec<(usize, usize, usize, B128)>> =
            vec![Vec::new(); 1 << (log_elems - log_chunk)];
        for (ti, ((t, _), &(g, kappa))) in terms.iter().zip(info).enumerate() {
            let a0 = kappa * groups[g].0[0];
            for (block, k) in t.blocks() {
                let r = block.range();
                for bucket in &mut buckets[r.start >> log_chunk..=(r.end - 1) >> log_chunk] {
                    bucket.push((ti, r.start, r.end, a0 * k));
                }
            }
        }
        let n = 1usize << log_chunk;
        Self {
            log_elems,
            log_chunk,
            pool: Pool::new(move || (vec![B128::ZERO; n], vec![B128::ZERO; n])),
            fold_t: bit_fold_tables(r_bits),
            eqs,
            buckets,
            n_stream,
            cs: Vec::new(),
        }
    }

    /// `T'` and `W` on chunk `c`, folded by `cs` into `t[..m]` and `w[..m]`; returns `m`.
    fn folded(
        &self,
        oracle: &FieldBuffer<P>,
        c: usize,
        cs: &[B128],
        t: &mut [B128],
        w: &mut [B128],
    ) -> usize {
        let base = c << self.log_chunk;
        for (i, v) in t.iter_mut().enumerate() {
            let u = u128::from(oracle.get(base + i));
            *v = self
                .fold_t
                .iter()
                .enumerate()
                .map(|(j, tab)| tab[(u >> (8 * j)) as usize & 0xff])
                .sum();
        }
        w.fill(B128::ZERO);
        for &(ti, start, end, ak) in &self.buckets[c] {
            for i in start.max(base)..end.min(base + w.len()) {
                w[i - base] += self.eqs[ti].as_ref().map_or(ak, |e| ak * e.at(i - start));
            }
        }
        let mut len = t.len();
        for &r in cs {
            for i in 0..len / 2 {
                t[i] = t[2 * i] + r * (t[2 * i] + t[2 * i + 1]);
                w[i] = w[2 * i] + r * (w[2 * i] + w[2 * i + 1]);
            }
            len /= 2;
        }
        len
    }

    fn round(&self, oracle: &FieldBuffer<P>) -> [B128; 3] {
        let [c0, p1, c2] = (0..1usize << (self.log_elems - self.log_chunk))
            .into_par_iter()
            .with_min_len(8)
            .map(|c| {
                self.pool.with(|(t, w)| {
                    let m = self.folded(oracle, c, &self.cs, t, w);
                    product_sums(&t[..m], &w[..m])
                })
            })
            .reduce(|| [B128::ZERO; 3], add3);
        [c0, c0 + c2 + p1, c2]
    }

    /// `T'` and `W` folded by the challenges bound so far, whole.
    fn materialize(&self, oracle: &FieldBuffer<P>) -> Tables {
        let n = 1usize << self.log_chunk;
        let k = self.cs.len();
        let mut t = vec![B128::ZERO; 1 << (self.log_elems - k)];
        let mut w = vec![B128::ZERO; 1 << (self.log_elems - k)];
        t.par_chunks_mut(n >> k)
            .zip(w.par_chunks_mut(n >> k))
            .enumerate()
            .with_min_len(8)
            .for_each(|(c, (to, wo))| {
                self.pool.with(|(ts, ws)| {
                    let m = self.folded(oracle, c, &self.cs, ts, ws);
                    to.copy_from_slice(&ts[..m]);
                    wo.copy_from_slice(&ws[..m]);
                })
            });
        Tables::Elems { t, w }
    }
}

fn weighted_terms(claims: &[Claim], mu: B128) -> (Vec<(&Term, B128)>, B128) {
    let mut weight = B128::ONE;
    let mut batched = B128::ZERO;
    let mut terms = Vec::new();
    for c in claims {
        terms.extend(c.terms.iter().map(|t| (t, weight)));
        batched += weight * c.value;
        weight *= mu;
    }
    (terms, batched)
}

/// The mask relation's transparent: the weights of `g(point)` on the batching mask, zero elsewhere.
#[cfg(test)]
pub(crate) fn mask_transparent(layout: &Layout, point: &[B128]) -> FieldBuffer<P> {
    let mut values = vec![B128::ZERO; 1 << layout.log_elems];
    for (j, w) in Mask::weights(point, MASK_DEGREE).into_iter().enumerate() {
        values[layout.batch_offset() + j] = w;
    }
    FieldBuffer::from_values_in(&GlobalAllocator, &values)
}

/// [`mask_transparent`] in commitment order, written sparsely (no full permutation pass).
pub(crate) fn mask_transparent_committed(layout: &Layout, point: &[B128]) -> FieldBuffer<P> {
    let mut values = vec![B128::ZERO; 1 << layout.log_elems];
    for (j, w) in Mask::weights(point, MASK_DEGREE).into_iter().enumerate() {
        values[commit_index(layout.log_elems, layout.batch_offset() + j)] = w;
    }
    FieldBuffer::from_values_in(&GlobalAllocator, &values)
}

/// Proves `claims` on the committed `T`: the batching sumcheck, one ring-switch, and the two
/// relations queued on `handle`. The caller runs the BaseFold opening (`finish`).
pub fn prove_claims<C: IOPProverChannel<P, GlobalAllocator>>(
    channel: &mut C,
    handle: C::Oracle,
    layout: &Layout,
    oracle: &FieldBuffer<P>,
    claims: &[Claim],
) -> Result<Vec<B128>> {
    prove_claims_with(
        channel,
        handle,
        layout,
        oracle,
        None,
        claims,
        Kind::Split,
        &mut Vec::new(),
    )
}

/// [`prove_claims`] with `committed`, the commitment-order `T` the caller already built for
/// `send_oracle`, appending each step's wall seconds and the peak RSS (MiB) at its end.
pub fn prove_claims_timed<C: IOPProverChannel<P, GlobalAllocator>>(
    channel: &mut C,
    handle: C::Oracle,
    layout: &Layout,
    oracle: &FieldBuffer<P>,
    committed: &FieldBuffer<P>,
    claims: &[Claim],
    phases: &mut Vec<(String, f64, f64)>,
) -> Result<Vec<B128>> {
    prove_claims_with(
        channel,
        handle,
        layout,
        oracle,
        Some(committed),
        claims,
        Kind::Split,
        phases,
    )
}

// the phase log is the eighth parameter; folding it into a struct would only rename the arguments
#[allow(clippy::too_many_arguments)]
fn prove_claims_with<'a, C: IOPProverChannel<P, GlobalAllocator>>(
    channel: &mut C,
    handle: C::Oracle,
    layout: &'a Layout,
    oracle: &'a FieldBuffer<P>,
    committed: Option<&FieldBuffer<P>>,
    claims: &'a [Claim],
    kind: Kind,
    phases: &mut Vec<(String, f64, f64)>,
) -> Result<Vec<B128>> {
    let mut clock = std::time::Instant::now();
    let mut lap = |phases: &mut Vec<(String, f64, f64)>, name: &str| {
        phases.push((
            name.to_string(),
            clock.elapsed().as_secs_f64(),
            crate::rusage().1,
        ));
        clock = std::time::Instant::now();
    };
    check_terms(layout, claims)?;
    let mu = channel.sample();
    let (terms, _) = weighted_terms(claims, mu);
    let mut prover = match kind {
        Kind::Split => BatchProver::new(layout, oracle, terms),
        #[cfg(test)]
        Kind::Cube => BatchProver::cube(layout, oracle, terms),
    };
    let mask = batch_mask(layout, oracle);
    lap(phases, "batch: tables");
    let bound = sumcheck::prove(channel, &mut prover, &mask, layout.n_bit_vars());
    drop(prover);
    lap(phases, "batch: sumcheck");
    let own;
    let committed = match committed {
        Some(c) => c,
        None => {
            own = commit_order(oracle);
            &own
        }
    };
    lap(phases, "batch: commit order");
    channel.send_one(bound.mask_at_point);

    let ring_switch::RingSwitchOutput {
        rs_eq_ind,
        sumcheck_claim,
    } = ring_switch::prove(
        &GlobalAllocator,
        committed.as_view(),
        &committed_point(&bound.point),
        channel,
    );
    lap(phases, "batch: ring switch");
    channel.prove_oracle_relation(handle.clone(), rs_eq_ind, sumcheck_claim);
    channel.prove_oracle_relation(
        handle,
        mask_transparent_committed(layout, &bound.point),
        bound.mask_at_point,
    );
    lap(phases, "batch: relations");
    Ok(bound.point)
}

/// [`prove_claims_timed`] on the bounded-memory opening channel: the same batching sumcheck and
/// messages, then the ring switch and the sparse mask relation queued on `channel`, whose
/// `finish` runs the opening.
pub fn prove_claims_lowmem(
    channel: &mut crate::lowmem::Channel<'_>,
    layout: &Layout,
    oracle: &FieldBuffer<P>,
    claims: &[Claim],
    phases: &mut Vec<(String, f64, f64)>,
) -> Result<Vec<B128>> {
    let mut clock = std::time::Instant::now();
    let mut lap = |phases: &mut Vec<(String, f64, f64)>, name: &str| {
        phases.push((
            name.to_string(),
            clock.elapsed().as_secs_f64(),
            crate::rusage().1,
        ));
        clock = std::time::Instant::now();
    };
    check_terms(layout, claims)?;
    crate::vector_event!(
        "batch",
        crate::transcript_vectors::fields(&claims.iter().map(|c| c.value).collect::<Vec<_>>())
    );
    let mu = IPProverChannel::sample(channel);
    let (terms, _) = weighted_terms(claims, mu);
    let mut prover = BatchProver::new(layout, oracle, terms);
    let mask = batch_mask(layout, oracle);
    lap(phases, "batch: tables");
    let bound = sumcheck::prove(channel, &mut prover, &mask, layout.n_bit_vars());
    drop(prover);
    lap(phases, "batch: sumcheck");
    IPProverChannel::send_one(channel, bound.mask_at_point);
    channel.ring_switch(oracle, &bound.point);
    lap(phases, "batch: ring switch");
    channel.queue_mask_relation(
        Mask::weights(&bound.point, MASK_DEGREE)
            .into_iter()
            .enumerate()
            .map(|(j, w)| (layout.batch_offset() + j, w))
            .collect(),
    );
    Ok(bound.point)
}

/// Verifies [`prove_claims`]. Returns the batched point and `T_bits` there.
pub fn verify_claims<C: IOPVerifierChannel<B128, Elem = B128>>(
    channel: &mut C,
    handle: C::Oracle,
    layout: &Layout,
    claims: &[Claim],
) -> Result<(Vec<B128>, B128)> {
    verify_claims_timed(channel, handle, layout, claims, &mut Vec::new())
}

/// [`verify_claims`], appending the seconds spent in each of its steps to `phases`.
pub fn verify_claims_timed<C: IOPVerifierChannel<B128, Elem = B128>>(
    channel: &mut C,
    handle: C::Oracle,
    layout: &Layout,
    claims: &[Claim],
    phases: &mut Vec<(String, f64)>,
) -> Result<(Vec<B128>, B128)> {
    let (point, t_at_point, beta) = verify_claims_ip(channel, layout, claims, phases)?;
    let mut clock = std::time::Instant::now();
    let mut lap = |phases: &mut Vec<(String, f64)>, name: &str| {
        phases.push((name.to_string(), clock.elapsed().as_secs_f64()));
        clock = std::time::Instant::now();
    };
    let point_c = committed_point(&point);
    let rs_verify::RingSwitchVerifyOutput {
        eq_r_double_prime,
        sumcheck_claim,
    } = rs_verify::verify(t_at_point, &point_c, channel)
        .map_err(|e| anyhow!("ring switch: {e}"))?;
    lap(phases, "batch: ring switch");
    let point_high = point_c[LOG_PACKING..].to_vec();
    channel
        .verify_oracle_relation(
            handle.clone(),
            Box::new(move |x: &[B128]| {
                rs_verify::eval_rs_eq(&point_high, x, eq_r_double_prime.as_ref())
            }),
            sumcheck_claim,
        )
        .map_err(|e| anyhow!("ring-switch relation: {e}"))?;

    let (log_block, block) = (LOG_PAD, layout.batch_offset() >> LOG_PAD);
    let weights = Mask::weights(&point, MASK_DEGREE);
    channel
        .verify_oracle_relation(
            handle,
            Box::new(move |z: &[B128]| {
                let x = logical_coords(z);
                let (lo, hi) = x.split_at(log_block);
                let inner: B128 = weights
                    .iter()
                    .enumerate()
                    .map(|(j, &w)| w * eq_index(lo, j))
                    .sum();
                inner * eq_index(hi, block)
            }),
            beta,
        )
        .map_err(|e| anyhow!("mask relation: {e}"))?;
    lap(phases, "batch: relations");
    Ok((point, t_at_point))
}

pub fn verify_claims_ip<C: IPVerifierChannel<B128, Elem = B128>>(
    channel: &mut C,
    layout: &Layout,
    claims: &[Claim],
    phases: &mut Vec<(String, f64)>,
) -> Result<(Vec<B128>, B128, B128)> {
    let mut clock = std::time::Instant::now();
    let mut lap = |phases: &mut Vec<(String, f64)>, name: &str| {
        phases.push((name.to_string(), clock.elapsed().as_secs_f64()));
        clock = std::time::Instant::now();
    };
    check_terms(layout, claims)?;
    let mu = channel.sample();
    let (terms, batched) = weighted_terms(claims, mu);
    let (point, rho, cur) = sumcheck::verify(channel, layout.n_bit_vars(), MASK_DEGREE, batched)?;
    lap(phases, "batch: sumcheck");
    let beta = channel
        .recv_one()
        .map_err(|e| anyhow!("mask evaluation: {e}"))?;

    let (bits, elems) = point.split_at(LOG_PACKING);
    let eq_bits = eq_scalars(bits);
    let xi: B128 = basis_table()
        .iter()
        .zip(&eq_bits)
        .map(|(&b, &e)| b * e)
        .sum();
    // the block indices of all terms with one block length share the eq tables of its high coordinates
    let mut eq_high: Vec<Option<EqIndex>> = (0..=elems.len()).map(|_| None).collect();
    let w_at_point: B128 = terms
        .iter()
        .map(|(t, weight)| {
            let (lo, hi) = elems.split_at(t.block.log_len);
            let at = eq_high[t.block.log_len].get_or_insert_with(|| EqIndex::new(hi));
            let blocks: B128 = t.blocks().map(|(b, k)| k * at.at(b.index)).sum();
            *weight * t.bit.evaluate(bits, &eq_bits, xi) * eq(&t.elem_point, lo) * blocks
        })
        .sum();
    ensure!(
        w_at_point != B128::ZERO,
        "batched transparent vanishes at the point"
    );
    let t_at_point = (cur - rho * beta) * w_at_point.invert_or_zero();
    lap(phases, "batch: terms");

    Ok((point, t_at_point, beta))
}

fn statement_bytes(layout: &Layout, specs: &[ClaimSpec]) -> Vec<u8> {
    let mut bytes = layout.statement_bytes();
    bytes.extend_from_slice(DOMAIN_BATCH);
    bytes.extend_from_slice(&(specs.len() as u64).to_le_bytes());
    for s in specs {
        bytes.extend_from_slice(&(s.log_len as u64).to_le_bytes());
        bytes.extend_from_slice(&(s.index as u64).to_le_bytes());
    }
    bytes
}

/// Checks the step-2 claim blocks before anything is sampled.
pub fn check_specs(layout: &Layout, specs: &[ClaimSpec]) -> Result<()> {
    ensure!(!specs.is_empty(), "no claims to batch");
    ensure!(specs.len() <= 1 << 16, "too many claims");
    for s in specs {
        ensure!(
            s.log_len <= layout.log_elems,
            "claim block 2^{} too large",
            s.log_len
        );
        ensure!(
            s.range().end <= layout.witness_capacity(),
            "claim block {:?} reaches the mask or pad",
            s.range()
        );
    }
    Ok(())
}

fn eval_term(spec: ClaimSpec, bit_point: Vec<B128>, elem_point: Vec<B128>) -> Term {
    Term::single(spec, BitPart::Eq(bit_point), elem_point)
}

/// Step 2 standalone: commits `T`, samples a point per block of `specs`, sends `T`'s bit
/// multilinear on that block there, and proves every value through [`prove_claims`].
pub fn prove_batch(
    layout: &Layout,
    oracle: &FieldBuffer<P>,
    specs: &[ClaimSpec],
    rng: impl CryptoRng,
) -> Result<Vec<u8>> {
    prove_batch_with(layout, oracle, specs, rng, Kind::Split)
}

fn prove_batch_with(
    layout: &Layout,
    oracle: &FieldBuffer<P>,
    specs: &[ClaimSpec],
    rng: impl CryptoRng,
    kind: Kind,
) -> Result<Vec<u8>> {
    check_specs(layout, specs)?;
    ensure!(
        oracle.log_len() == layout.log_elems,
        "oracle length does not match the layout"
    );
    let compiler = layout.compiler();
    let ntt = prover_ntt(compiler.max_log_domain_size());
    let prover_compiler = BaseFoldProverCompiler::<P, _>::from_verifier_compiler(&compiler, ntt);
    let mut transcript = ProverTranscript::new(Challenger::default());
    transcript
        .observe()
        .write_bytes(&statement_bytes(layout, specs));
    let mut channel = prover_compiler
        .create_channel_from_transcript::<StdHashSuite, Challenger, _, _>(
            &mut transcript,
            rng,
            GlobalAllocator,
        );
    let handle = channel.send_oracle(commit_order(oracle).as_view());
    let mut claims = Vec::with_capacity(specs.len());
    for &spec in specs {
        let bit_point = channel.sample_many(LOG_PACKING);
        let elem_point = channel.sample_many(spec.log_len);
        let term = eval_term(spec, bit_point, elem_point);
        let value = term.evaluate(oracle);
        channel.send_one(value);
        claims.push(Claim {
            terms: vec![term],
            value,
        });
    }
    prove_claims_with(
        &mut channel,
        handle,
        layout,
        oracle,
        None,
        &claims,
        kind,
        &mut Vec::new(),
    )?;
    channel.finish();
    Ok(transcript.finalize())
}

/// What a verified step-2 batch establishes: each claim's point and value, and the batched point
/// with `T_bits` there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchOutput {
    pub claims: Vec<(Vec<B128>, B128)>,
    pub point: Vec<B128>,
    pub t_at_point: B128,
}

/// Verifies a proof from [`prove_batch`].
pub fn verify_batch(layout: &Layout, specs: &[ClaimSpec], proof: Vec<u8>) -> Result<BatchOutput> {
    check_specs(layout, specs)?;
    let compiler = layout.compiler();
    let mut transcript = VerifierTranscript::new(Challenger::default(), proof);
    transcript
        .observe()
        .write_bytes(&statement_bytes(layout, specs));
    let out = {
        let mut channel =
            compiler.create_channel_from_transcript::<StdHashSuite, Challenger, _>(&mut transcript);
        let handle = channel
            .recv_oracle(1 << layout.log_elems, true)
            .map_err(|e| anyhow!("oracle: {e}"))?;
        let mut claims = Vec::with_capacity(specs.len());
        for &spec in specs {
            let bit_point = channel.sample_many(LOG_PACKING);
            let elem_point = channel.sample_many(spec.log_len);
            let value = channel.recv_one().map_err(|e| anyhow!("claim: {e}"))?;
            claims.push(Claim {
                terms: vec![eval_term(spec, bit_point, elem_point)],
                value,
            });
        }
        let (point, t_at_point) = verify_claims(&mut channel, handle, layout, &claims)?;
        channel.finish().map_err(|e| anyhow!("opening: {e}"))?;
        let claims = claims
            .into_iter()
            .map(|c| {
                let t = &c.terms[0];
                let BitPart::Eq(bp) = &t.bit else {
                    unreachable!("step-2 terms are evaluations")
                };
                ([bp.as_slice(), &t.elem_point].concat(), c.value)
            })
            .collect();
        BatchOutput {
            claims,
            point,
            t_at_point,
        }
    };
    transcript
        .finalize()
        .map_err(|e| anyhow!("transcript: {e}"))?;
    Ok(out)
}

#[cfg(test)]
mod tests;
