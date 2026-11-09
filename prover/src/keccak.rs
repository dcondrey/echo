//! Masked layered GKR for chained Keccak-p[1600, ROUNDS] permutations (the binding hash).
//!
//! Rows are permutation instances; each of the 1,600 lane bits is a bit-column of `2^lb` words
//! (64 rows per word). Only the permutation inputs `in` (row `r`'s state before the permutation),
//! the absorbed blocks and the final state are committed; every round state is virtual. Round `k`
//! maps `in_k` to `out_k = L + A B` bitwise, with `L`, `A`, `B` GF(2)-linear in `in_k` (theta,
//! rho, pi, and chi's complement) and iota a public constant.
//!
//! A claim `sum_c kappa_c out_k[c](z', p') = V` is reduced by one masked sumcheck over the
//! stacked index `y = (c, b)` (`b` low) with weight `kappa_c eq(p', b)`, the bit axis skipped
//! univariately as in the AND-check: the prover sends `R + M` on `D + E`, where
//! `R(X) = sum_y w(y) (L + A B)(X, y)` has degree at most 126 and `M` is 128 mask cells; the
//! verifier's check `sum_D lag_z'(i) (R + M)(i) = V + corr + sum_D lag_z'(i) M_i` becomes a cell
//! claim, then it samples `z` and runs the rounds on `(R + M)(z)` with the summand
//! `w(y) (L* + A* B*) + mu prod y`, `Op* = Op + y_0 (1 + y_0) r_Op`, `mu = M(z)`. The reveals
//! `L*, A*, B*` at `(z, q)` are combined by `nu` into the next layer's claim on `in_k` at
//! `(z, q_b)`, whose coefficients follow from the wiring; the mask correction `corr` is a cell
//! claim of the next layer. The chain `in(r + 1) = out(r) + block(r + 1)` is a linear relation on
//! the committed columns, so the top claim on the virtual `out_ROUNDS` is a shifted column claim;
//! its value is sent masked by one cell, like every other value that depends on the witness.

use anyhow::{Result, anyhow, ensure};
use binius_core::word::Word;
use binius_field::{Field, PackedField, Rijndael8b as B8};
use binius_ip::channel::IPVerifierChannel;
use binius_ip_prover::channel::IPProverChannel;
use binius_math::{BinarySubspace, FieldBuffer, univariate::EvaluationDomain};
use binius_prover::protocols::bitand::NTTLookup;
use binius_utils::rayon::prelude::*;

use crate::{
    B128, P,
    andcheck::{bit_weights, skip_domain},
    batch::{BitPart, Claim, ClaimSpec, Pool, Term, eq},
    eq_scalars,
    relation::lagrange_byte_tables,
    sumcheck::{self, Mask, RoundProver},
    wiring::{pack_words, x_term, y_terms},
};

/// Rounds of the permutation: Keccak-p[1600, 12] (TurboSHAKE's), the last 12 Keccak-f rounds.
pub const ROUNDS: usize = 12;
pub const STATE_BITS: usize = 1600;
/// The absorbed block width: TurboSHAKE128's rate.
pub const RATE_BITS: usize = 1344;
/// Base-2 log of the stacked constraint index: 2^11 >= 1,600 columns.
pub const LOG_C: usize = 11;
/// Degree of the round-0 summand in `y_0`: the weight (1) times `L*` (2) + `A* B*` (4).
pub const DEGREE: usize = 5;

const RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];
/// Rotation offsets `ROT[x][y]`.
const ROT: [[u32; 5]; 5] = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
];

/// The round constant of layer `k` (1..=ROUNDS).
const fn rc(k: usize) -> u64 {
    RC[24 - ROUNDS + k - 1]
}

pub const fn idx(x: usize, y: usize, z: usize) -> usize {
    64 * (x + 5 * y) + z
}

const fn pos(c: usize) -> (usize, usize, usize) {
    let lane = c / 64;
    (lane % 5, lane / 5, c % 64)
}

/// One Keccak-f round on the lane array `s[x + 5y]`.
pub fn round(s: &mut [u64; 25], rc: u64) {
    let mut c = [0u64; 5];
    for x in 0..5 {
        c[x] = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20];
    }
    for x in 0..5 {
        let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        for y in 0..5 {
            s[x + 5 * y] ^= d;
        }
    }
    let mut b = [0u64; 25];
    for x in 0..5 {
        for y in 0..5 {
            b[y + 5 * ((2 * x + 3 * y) % 5)] = s[x + 5 * y].rotate_left(ROT[x][y]);
        }
    }
    for y in 0..5 {
        for x in 0..5 {
            s[x + 5 * y] = b[x + 5 * y] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
        }
    }
    s[0] ^= rc;
}

/// Keccak-f rounds `from..24`.
pub fn permute_from(s: &mut [u64; 25], from: usize) {
    for &rc in &RC[from..] {
        round(s, rc);
    }
}

/// Keccak-p[1600, ROUNDS].
pub fn permute(s: &mut [u64; 25]) {
    permute_from(s, 24 - ROUNDS);
}

/// The 11 input positions whose XOR is the state after theta, rho and pi at position `c`.
fn support(c: usize) -> [usize; 11] {
    let (x, y, z) = pos(c);
    let (xs, ys) = ((x + 3 * y) % 5, x);
    let zs = (z + 64 - ROT[xs][ys] as usize) % 64;
    let mut s = [0; 11];
    s[0] = idx(xs, ys, zs);
    for yy in 0..5 {
        s[1 + yy] = idx((xs + 4) % 5, yy, zs);
        s[6 + yy] = idx((xs + 1) % 5, yy, (zs + 63) % 64);
    }
    s
}

/// The chi operands of output position `c`: `out = abar[c] + (1 + abar[a]) abar[b]`.
const fn chi(c: usize) -> (usize, usize) {
    let (x, y, z) = pos(c);
    (idx((x + 1) % 5, y, z), idx((x + 2) % 5, y, z))
}

/// Whether iota flips position `c` in layer `k`.
const fn iota(k: usize, c: usize) -> bool {
    c < 64 && rc(k) >> c & 1 == 1
}

/// In-place transpose of a 64 x 64 bit matrix (`m[i]` bit `j` <-> `m[j]` bit `i`).
pub fn transpose64(m: &mut [u64; 64]) {
    let mut j = 32;
    let mut mask: u64 = 0x0000_0000_FFFF_FFFF;
    while j != 0 {
        let mut k = 0;
        while k < 64 {
            for i in k..k + j {
                let t = (m[i] >> j ^ m[i + j]) & mask;
                m[i] ^= t << j;
                m[i + j] ^= t;
            }
            k += 2 * j;
        }
        j >>= 1;
        mask ^= mask << j;
    }
}

/// The 1,600 bit-columns of `64 << lb` states, each column `2^lb` words; bit `i` of word `b` of
/// column `c` is bit `c % 64` of lane `c / 64` of state `64 b + i`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cols {
    pub lb: usize,
    pub words: Vec<u64>,
}

impl Cols {
    pub fn col(&self, c: usize) -> &[u64] {
        &self.words[c << self.lb..(c + 1) << self.lb]
    }

    pub fn from_states(states: &[[u64; 25]], lb: usize) -> Self {
        assert_eq!(states.len(), 64 << lb);
        let mut words = vec![0u64; STATE_BITS << lb];
        for lane in 0..25 {
            for b in 0..1 << lb {
                let mut m: [u64; 64] = std::array::from_fn(|i| states[64 * b + i][lane]);
                transpose64(&mut m);
                for (z, &w) in m.iter().enumerate() {
                    words[(64 * lane + z) << lb | b] = w;
                }
            }
        }
        Self { lb, words }
    }

    pub fn to_states(&self) -> Vec<[u64; 25]> {
        let mut states = vec![[0u64; 25]; 64 << self.lb];
        for b in 0..1 << self.lb {
            for lane in 0..25 {
                let mut m: [u64; 64] = std::array::from_fn(|z| self.col(64 * lane + z)[b]);
                transpose64(&mut m);
                for (state, &w) in states[64 * b..64 * (b + 1)].iter_mut().zip(&m) {
                    state[lane] = w;
                }
            }
        }
        states
    }
}

/// The linear part of a round on the input columns: `abar[c]` is the XOR of the 11 input columns
/// of `support(c)` (theta, rho, pi). Layer `k`'s operands follow from it word by word, `L = abar[c]
/// + iota`, `A = !abar[chi(c).0]`, `B = abar[chi(c).1]`, `out = L + A B`, so nothing else is kept.
struct Abar {
    lb: usize,
    words: Vec<u64>,
}

/// The words of one output column's operands: `L = x ^ flip`, `A = !y`, `B = z`.
struct Operands<'a> {
    flip: u64,
    x: &'a [u64],
    y: &'a [u64],
    z: &'a [u64],
}

impl Operands<'_> {
    #[inline]
    fn l(&self, b: usize) -> u64 {
        self.x[b] ^ self.flip
    }
    #[inline]
    fn a(&self, b: usize) -> u64 {
        !self.y[b]
    }
    #[inline]
    fn b(&self, b: usize) -> u64 {
        self.z[b]
    }
    #[inline]
    fn out(&self, b: usize) -> u64 {
        self.l(b) ^ (self.a(b) & self.b(b))
    }
}

impl Abar {
    fn of(inp: &Cols) -> Self {
        let n = 1usize << inp.lb;
        let mut words = vec![0u64; STATE_BITS << inp.lb];
        words.par_chunks_mut(n).enumerate().for_each(|(c, out)| {
            let cols = support(c).map(|d| inp.col(d));
            for (b, o) in out.iter_mut().enumerate() {
                *o = cols.iter().fold(0, |acc, col| acc ^ col[b]);
            }
        });
        Self { lb: inp.lb, words }
    }

    fn col(&self, c: usize) -> &[u64] {
        &self.words[c << self.lb..(c + 1) << self.lb]
    }

    /// Layer `k`'s operands of output column `c`.
    fn operands(&self, k: usize, c: usize) -> Operands<'_> {
        let (ca, cb) = chi(c);
        Operands {
            flip: if iota(k, c) { u64::MAX } else { 0 },
            x: self.col(c),
            y: self.col(ca),
            z: self.col(cb),
        }
    }

    /// The columns after layer `k`.
    fn next_state(&self, k: usize) -> Cols {
        let n = 1usize << self.lb;
        let mut words = vec![0u64; STATE_BITS << self.lb];
        words.par_chunks_mut(n).enumerate().for_each(|(c, out)| {
            let ops = self.operands(k, c);
            for (b, o) in out.iter_mut().enumerate() {
                *o = ops.out(b);
            }
        });
        Cols { lb: self.lb, words }
    }
}

/// The input columns of every layer's round, recomputed on demand: only the permutation inputs
/// and every `spacing`-th state after them are kept, the rest is stepped forward from the nearest
/// kept state below. The layers are asked for in descending order, which lets states above the
/// current one go.
struct States {
    /// The kept states, ascending by round; the first is the input (round 0).
    kept: Vec<(usize, Cols)>,
    spacing: usize,
}

impl States {
    fn new(inp: Cols, spacing: usize) -> Self {
        Self {
            kept: vec![(0, inp)],
            spacing: spacing.max(1),
        }
    }

    /// The linear part of the round applied to the state after `t` rounds; `t` must not exceed
    /// any earlier request.
    fn abar(&mut self, t: usize) -> Abar {
        let mut base = self.kept.iter().rposition(|&(s, _)| s <= t).expect("input");
        let mut owned: Option<Cols> = None;
        for i in self.kept[base].0..t {
            let src = owned.as_ref().unwrap_or(&self.kept[base].1);
            let next = Abar::of(src).next_state(i + 1);
            owned = None;
            if (i + 1) % self.spacing == 0 && i + 1 < t {
                self.kept.push((i + 1, next));
                base = self.kept.len() - 1;
            } else {
                owned = Some(next);
            }
        }
        let abar = Abar::of(owned.as_ref().unwrap_or(&self.kept[base].1));
        drop(owned);
        while self.kept.len() > 1 && self.kept.last().is_some_and(|&(s, _)| s >= t) {
            self.kept.pop();
        }
        abar
    }
}

/// Mask cells of one layer: 128 values of `M`, `r_L, r_A, r_B`, then the staircase.
#[derive(Clone, Copy, Debug)]
pub struct LayerCells {
    pub base: usize,
}

impl LayerCells {
    pub const fn count(lb: usize) -> usize {
        128 + 3 + Mask::n_cells(LOG_C + lb, DEGREE)
    }
    const fn m(&self) -> usize {
        self.base
    }
    const fn r(&self, o: usize) -> usize {
        self.base + 128 + o
    }
    const fn g(&self) -> usize {
        self.base + 131
    }
}

/// Elements of the fin block: the last row's output, state bit `c` at bit `c % 128` of element
/// `c / 128`, the rest zero.
pub const FIN_ELEMS: usize = 16;

/// Element offsets of the committed column runs `in` and `block`, each column `2^(lb - 1)`
/// elements, and of the fin block.
#[derive(Clone, Copy, Debug)]
pub struct Columns {
    pub lb: usize,
    pub inp: usize,
    pub block: usize,
    pub fin: usize,
}

impl Columns {
    pub const fn new(lb: usize, base: usize) -> Self {
        let col = 1usize << (lb - 1);
        Self {
            lb,
            inp: base,
            block: base + STATE_BITS * col,
            fin: base + (STATE_BITS + RATE_BITS) * col,
        }
    }
    pub const fn end(&self) -> usize {
        self.fin + FIN_ELEMS
    }
}

/// A chain of `64 << lb` permutations: `inputs[r + 1] = permute(inputs[r]) ^ blocks[r + 1]`,
/// `blocks` nonzero only in the rate lanes.
pub struct Chain {
    pub lb: usize,
    pub inputs: Vec<[u64; 25]>,
    pub blocks: Vec<[u64; 25]>,
    pub fin: [u64; 25],
}

impl Chain {
    pub fn random(lb: usize, rng: &mut impl rand::RngExt) -> Self {
        let n = 64 << lb;
        let rate_lanes = RATE_BITS / 64;
        let blocks: Vec<[u64; 25]> = (0..n)
            .map(|_| std::array::from_fn(|l| if l < rate_lanes { rng.random() } else { 0 }))
            .collect();
        let mut inputs = Vec::with_capacity(n);
        let mut s: [u64; 25] = std::array::from_fn(|_| rng.random());
        for (r, block) in blocks.iter().enumerate() {
            if r > 0 {
                permute(&mut s);
            }
            for (x, y) in s.iter_mut().zip(block) {
                *x ^= y;
            }
            inputs.push(s);
        }
        permute(&mut s);
        Self {
            lb,
            inputs,
            blocks,
            fin: s,
        }
    }

    /// The committed witness elements: `in`, `block` (rate columns) and the fin block.
    pub fn witness(&self) -> Vec<B128> {
        let inp = Cols::from_states(&self.inputs, self.lb);
        let blocks = Cols::from_states(&self.blocks, self.lb);
        let mut elems = Vec::new();
        for c in 0..STATE_BITS {
            elems.extend(pack_words(inp.col(c)));
        }
        for c in 0..RATE_BITS {
            elems.extend(pack_words(blocks.col(c)));
        }
        let mut fin = vec![0u64; 2 * FIN_ELEMS];
        fin[..25].copy_from_slice(&self.fin);
        elems.extend(pack_words(&fin));
        elems
    }

    pub fn input_cols(&self) -> Cols {
        Cols::from_states(&self.inputs, self.lb)
    }

    /// The input columns of every layer: `layers[k]` is the state after `k` rounds.
    pub fn layers(&self) -> Vec<Cols> {
        layers_from(&self.input_cols())
    }
}

/// The input columns of every layer of the chain whose permutation inputs are `inp`: `layers[k]`
/// is the state after `k` rounds.
pub fn layers_from(inp: &Cols) -> Vec<Cols> {
    let mut states = inp.to_states();
    let mut out = vec![inp.clone()];
    for k in 1..=ROUNDS {
        states.par_iter_mut().for_each(|s| round(s, rc(k)));
        out.push(Cols::from_states(&states, inp.lb));
    }
    out
}

/// The claim a layer reduces: `sum_c kappa[c] col_c(z, p) = v` on the layer's output columns.
#[derive(Clone, Debug)]
pub struct LayerClaim {
    pub z: B128,
    pub p: Vec<B128>,
    pub kappa: Vec<B128>,
    pub v: B128,
    /// Mask cells of the layer above whose values complete `v`: `(cell, coefficient)`.
    pub corr: Vec<(usize, B128)>,
}

#[inline]
fn fold(w: u64, tables: &[[B128; 256]; 8]) -> B128 {
    if w == 0 {
        return B128::ZERO;
    }
    tables
        .iter()
        .enumerate()
        .map(|(j, t)| t[(w >> (8 * j)) as usize & 0xff])
        .sum()
}

fn add6(mut x: [B128; 6], y: [B128; 6]) -> [B128; 6] {
    for (u, v) in x.iter_mut().zip(y) {
        *u += v;
    }
    x
}

/// One pair of the round-0 (`k0`) or later summand: with `x`, `y` the operands `(L, A, B)` at the
/// two points of the pair and `w0`, `w1` the weights, adds `w0 p_d` to `acc[d]` and `(w0 + w1) p_d`
/// to `acc[d + 1]`, `p` the coefficients of the summand's univariate in the bound variable.
#[inline]
fn pair_terms(
    acc: &mut [B128; 6],
    k0: bool,
    r_op: [B128; 3],
    x: [B128; 3],
    y: [B128; 3],
    w0: B128,
    w1: B128,
) {
    let [rl, ra, rb] = r_op;
    let dw = w0 + w1;
    if k0 {
        let (l0, l1, a0, a1, b0, b1) = (x[0], y[0], x[1], y[1], x[2], y[2]);
        let la = l0 + l1 + rl;
        let al = a0 + a1 + ra;
        let be = b0 + b1 + rb;
        let p = [
            l0 + a0 * b0,
            la + a0 * be + b0 * al,
            rl + al * be + a0 * rb + b0 * ra,
            al * rb + be * ra,
            ra * rb,
        ];
        for d in 0..5 {
            acc[d] += w0 * p[d];
            acc[d + 1] += dw * p[d];
        }
    } else {
        let (l0, dl) = (x[0], x[0] + y[0]);
        let (a0, da) = (x[1], x[1] + y[1]);
        let (b0, db) = (x[2], x[2] + y[2]);
        let p = [l0 + a0 * b0, dl + a0 * db + b0 * da, da * db];
        for d in 0..3 {
            acc[d] += w0 * p[d];
            acc[d + 1] += dw * p[d];
        }
    }
}

/// The operands of the first rounds, never held as tables: every pass re-reads them from `abar`,
/// folds each column's words by the challenges `cs` bound so far (`Op*_k = sum_s eq(cs, s)
/// fold(w_s) + kappa`, `kappa = cs_0 (1 + cs_0) r_Op`) and sums its pairs, with the weight
/// `kappa_c e` where `e` is `eq(p, .)` folded by `cs`.
struct Source {
    abar: Abar,
    layer: usize,
    bits: [[B128; 256]; 8],
    kappa: Vec<B128>,
    e: Vec<B128>,
    cs: Vec<B128>,
    /// Rounds streamed before the operands are materialized.
    n_stream: usize,
    r_op: [B128; 3],
    pool: Pool<Vec<[B128; 3]>>,
}

impl Source {
    /// Column `c`'s operands folded by `cs` into `rows[..n >> cs.len()]`.
    fn column(&self, c: usize, rows: &mut Vec<[B128; 3]>) -> usize {
        let ops = self.abar.operands(self.layer, c);
        let n = 1usize << self.abar.lb;
        rows.clear();
        rows.extend((0..n).map(|b| {
            [
                fold(ops.l(b), &self.bits),
                fold(ops.a(b), &self.bits),
                fold(ops.b(b), &self.bits),
            ]
        }));
        let mut len = n;
        for &c in &self.cs {
            for i in 0..len / 2 {
                let (x, y) = (rows[2 * i], rows[2 * i + 1]);
                rows[i] = std::array::from_fn(|o| x[o] + c * (x[o] + y[o]));
            }
            len /= 2;
        }
        if let Some(&c0) = self.cs.first() {
            let kappa = self.r_op.map(|r| c0 * (B128::ONE + c0) * r);
            for row in &mut rows[..len] {
                for (v, k) in row.iter_mut().zip(kappa) {
                    *v += k;
                }
            }
        }
        len
    }

    fn sums(&self) -> [B128; 6] {
        let k0 = self.cs.is_empty();
        (0..STATE_BITS)
            .into_par_iter()
            .with_min_len(4)
            .map(|c| {
                self.pool.with(|rows| {
                    let len = self.column(c, rows);
                    let mut acc = [B128::ZERO; 6];
                    for i in 0..len / 2 {
                        let (x, y) = (rows[2 * i], rows[2 * i + 1]);
                        pair_terms(
                            &mut acc,
                            k0,
                            self.r_op,
                            x,
                            y,
                            self.e[2 * i],
                            self.e[2 * i + 1],
                        );
                    }
                    acc.map(|v| v * self.kappa[c])
                })
            })
            .reduce(|| [B128::ZERO; 6], add6)
    }

    fn bind(&mut self, c: B128) {
        self.e = self
            .e
            .par_chunks_exact(2)
            .with_min_len(1 << 12)
            .map(|p| p[0] + c * (p[0] + p[1]))
            .collect();
        self.cs.push(c);
    }

    /// The operand tables and the weights over the remaining `LOG_C + lb - cs.len()` variables.
    fn materialize(&self) -> [Vec<B128>; 4] {
        let lb = self.abar.lb;
        let j = self.cs.len();
        let width = 1usize << (lb - j);
        let size = 1usize << (LOG_C + lb - j);
        let kappa = match self.cs.first() {
            Some(&c0) => self.r_op.map(|r| c0 * (B128::ONE + c0) * r),
            None => [B128::ZERO; 3],
        };
        let mut l = vec![kappa[0]; size];
        let mut a = vec![kappa[1]; size];
        let mut b = vec![kappa[2]; size];
        l.par_chunks_mut(width)
            .zip(a.par_chunks_mut(width))
            .zip(b.par_chunks_mut(width))
            .enumerate()
            .take(STATE_BITS)
            .for_each(|(c, ((lo, ao), bo))| {
                self.pool.with(|rows| {
                    self.column(c, rows);
                    for (i, row) in rows[..width].iter().enumerate() {
                        (lo[i], ao[i], bo[i]) = (row[0], row[1], row[2]);
                    }
                })
            });
        let w = (0..size)
            .into_par_iter()
            .with_min_len(1 << 10)
            .map(|y| {
                let c = y >> (lb - j);
                if c < STATE_BITS {
                    self.kappa[c] * self.e[y & (width - 1)]
                } else {
                    B128::ZERO
                }
            })
            .collect();
        [l, a, b, w]
    }
}

/// The rounds over the stacked index (`b` low, `c` high) after the univariate skip: the first
/// `n_stream` from [`Source`], the rest on tables.
struct Rounds {
    src: Option<Source>,
    l: Vec<B128>,
    a: Vec<B128>,
    b: Vec<B128>,
    w: Vec<B128>,
    r_op: [B128; 3],
    mu: B128,
    prefix: B128,
    k: usize,
}

impl Rounds {
    fn new(mut src: Source, mu: B128) -> Self {
        let mut rounds = Self {
            r_op: src.r_op,
            src: None,
            l: Vec::new(),
            a: Vec::new(),
            b: Vec::new(),
            w: Vec::new(),
            mu,
            prefix: B128::ONE,
            k: 0,
        };
        if src.n_stream == 0 {
            [rounds.l, rounds.a, rounds.b, rounds.w] = src.materialize();
        } else {
            src.cs.reserve(src.n_stream);
            rounds.src = Some(src);
        }
        rounds
    }
}

impl RoundProver for Rounds {
    fn round(&mut self) -> Vec<B128> {
        let r_op = self.r_op;
        let k0 = self.k == 0;
        let mut out = match &self.src {
            Some(src) => src.sums(),
            None => {
                let (l, a, b, w) = (&self.l, &self.a, &self.b, &self.w);
                (0..l.len() / 2)
                    .into_par_iter()
                    .with_min_len(1 << 12)
                    .fold(
                        || [B128::ZERO; 6],
                        |mut acc, i| {
                            let x = [l[2 * i], a[2 * i], b[2 * i]];
                            let y = [l[2 * i + 1], a[2 * i + 1], b[2 * i + 1]];
                            pair_terms(&mut acc, k0, r_op, x, y, w[2 * i], w[2 * i + 1]);
                            acc
                        },
                    )
                    .reduce(|| [B128::ZERO; 6], add6)
            }
        };
        out[1] += self.mu * self.prefix;
        let degree = if k0 { 5 } else { 3 };
        out[..=degree].to_vec()
    }

    fn bind(&mut self, c: B128) {
        self.prefix *= c;
        self.k += 1;
        if let Some(src) = &mut self.src {
            src.bind(c);
            if src.cs.len() == src.n_stream {
                [self.l, self.a, self.b, self.w] = src.materialize();
                self.src = None;
            }
            return;
        }
        let kappa = if self.k == 1 {
            self.r_op.map(|r| c * (B128::ONE + c) * r)
        } else {
            [B128::ZERO; 3]
        };
        for (t, k) in [&mut self.l, &mut self.a, &mut self.b]
            .into_iter()
            .zip(kappa)
        {
            *t = t
                .par_chunks_exact(2)
                .with_min_len(1 << 12)
                .map(|p| p[0] + c * (p[0] + p[1]) + k)
                .collect();
        }
        self.w = self
            .w
            .par_chunks_exact(2)
            .with_min_len(1 << 12)
            .map(|p| p[0] + c * (p[0] + p[1]))
            .collect();
    }
}

fn cell_values(oracle: &FieldBuffer<P>, from: usize, n: usize) -> Vec<B128> {
    (from..from + n).map(|i| oracle.get(i)).collect()
}

/// The claim `sum_D lag_z'(i) (R + M)(i) = v + corr + sum_D lag_z'(i) M_i` on the cells.
fn d_claim(cells: LayerCells, claim: &LayerClaim, sent: &[B128]) -> Claim {
    let lag = bit_weights(claim.z);
    let mut terms: Vec<Term> = (0..64).map(|i| Term::cell(cells.m() + i, lag[i])).collect();
    terms.extend(claim.corr.iter().map(|&(cell, k)| Term::cell(cell, k)));
    let value = lag.iter().zip(sent).map(|(&w, &s)| w * s).sum::<B128>() + claim.v;
    Claim { terms, value }
}

/// The final check `w(q) (L* + A* B*) + mu prod q + rho g(q) = final` on the cells.
fn final_claim(
    cells: LayerCells,
    lag128: &[B128],
    q: &[B128],
    rho: B128,
    wq: B128,
    evals: [B128; 3],
    final_value: B128,
) -> Claim {
    let prod: B128 = q.iter().copied().product();
    let mut terms: Vec<Term> = Mask::weights(q, DEGREE)
        .into_iter()
        .enumerate()
        .map(|(k, w)| Term::cell(cells.g() + k, rho * w))
        .collect();
    terms.extend(
        lag128
            .iter()
            .enumerate()
            .map(|(i, &w)| Term::cell(cells.m() + i, prod * w)),
    );
    Claim {
        terms,
        value: final_value + wq * (evals[0] + evals[1] * evals[2]),
    }
}

/// The next layer's claim from the reveals: coefficients from the wiring, constants from iota
/// and chi's complement, and the mask correction on `r_L, r_A, r_B`.
fn next_claim(
    cells: LayerCells,
    k: usize,
    z: B128,
    q: &[B128],
    lb: usize,
    nu: B128,
    evals: [B128; 3],
) -> LayerClaim {
    let eq_c = eq_scalars(&q[lb..]);
    let mut kappa = vec![B128::ZERO; STATE_BITS];
    let (mut const_l, mut const_a) = (B128::ZERO, B128::ZERO);
    let nu2 = nu * nu;
    for (c, &e) in eq_c.iter().enumerate().take(STATE_BITS) {
        let (ca, cb) = chi(c);
        for d in support(c) {
            kappa[d] += e;
        }
        for d in support(ca) {
            kappa[d] += nu * e;
        }
        for d in support(cb) {
            kappa[d] += nu2 * e;
        }
        if iota(k, c) {
            const_l += e;
        }
        const_a += e;
    }
    let one_z: B128 = bit_weights(z).iter().copied().sum();
    let t = q[0] * (B128::ONE + q[0]);
    LayerClaim {
        z,
        p: q[..lb].to_vec(),
        kappa,
        v: evals[0] + nu * evals[1] + nu2 * evals[2] + (const_l + nu * const_a) * one_z,
        corr: vec![(cells.r(0), t), (cells.r(1), t * nu), (cells.r(2), t * nu2)],
    }
}

/// Prover wall seconds per step of one layer.
pub type Steps = Vec<(&'static str, f64)>;

/// Sizes below which the prover keeps what it could recompute.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The operand tables are materialized once they have at most `2^table_log` elements; the
    /// rounds before stream them from the layer's linear part.
    pub table_log: usize,
    /// Every `spacing`-th round's state is kept; the others are recomputed from the nearest.
    pub spacing: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            table_log: 17,
            spacing: 4,
        }
    }
}

/// Reduces `claim` on layer `k`'s output to a claim on its input, given the linear part `abar` of
/// the layer's input.
#[allow(clippy::too_many_arguments)]
fn prove_layer<C: IPProverChannel<B128>>(
    channel: &mut C,
    oracle: &FieldBuffer<P>,
    cells: LayerCells,
    k: usize,
    abar: Abar,
    limits: Limits,
    claim: &LayerClaim,
    claims: &mut Vec<Claim>,
    steps: &mut Steps,
) -> LayerClaim {
    let lb = abar.lb;
    let n_vars = LOG_C + lb;
    let mut clock = std::time::Instant::now();
    let mut lap = |name: &'static str| {
        steps.push((name, clock.elapsed().as_secs_f64()));
        clock = std::time::Instant::now();
    };
    let eqp = eq_scalars(&claim.p);

    // R on D: sum_(c, b) kappa_c eq(p, b) bit_i(out_c(b)).
    let rd = (0..STATE_BITS)
        .into_par_iter()
        .map(|c| {
            let ops = abar.operands(k, c);
            let mut acc = [B128::ZERO; 64];
            for (b, &e) in eqp.iter().enumerate() {
                let mut bits = ops.out(b);
                while bits != 0 {
                    let i = bits.trailing_zeros() as usize;
                    acc[i] += e;
                    bits &= bits - 1;
                }
            }
            acc.map(|v| v * claim.kappa[c])
        })
        .reduce(
            || [B128::ZERO; 64],
            |x, y| std::array::from_fn(|i| x[i] + y[i]),
        );
    lap("r on d");
    // R on E: sum_b eq(p, b) sum_c kappa_c (ntt(L) + ntt(A) ntt(B))(e), by per-b tables of
    // eq(p, b) times the 256 values of B8.
    let ntt = NTTLookup::new(&BinarySubspace::<B8>::with_dim(7));
    let tables: Vec<[B128; 256]> = eqp
        .par_iter()
        .map(|&w| std::array::from_fn(|v| w * B128::from(B8::from(v as u8))))
        .collect();
    // Parallel over fixed chunks of columns (no per-split accumulator reduction); within a
    // chunk b is the outer loop so that one 4 KiB table stays hot across the chunk's columns.
    const CHUNK: usize = 25;
    let acc: Vec<Vec<[B128; 64]>> = (0..STATE_BITS / CHUNK)
        .into_par_iter()
        .map(|ch| {
            let c0 = ch * CHUNK;
            let ops: Vec<Operands> = (c0..c0 + CHUNK).map(|c| abar.operands(k, c)).collect();
            let mut acc = vec![[B128::ZERO; 64]; CHUNK];
            for (b, t) in tables.iter().enumerate() {
                for (o, a) in ops.iter().zip(acc.iter_mut()) {
                    let v = ntt.ntt(Word(o.l(b))) + ntt.ntt(Word(o.a(b))) * ntt.ntt(Word(o.b(b)));
                    for (e, s) in v.iter().enumerate() {
                        a[e] += t[s.val() as usize];
                    }
                }
            }
            acc
        })
        .collect();
    let re: [B128; 64] = std::array::from_fn(|e| {
        (0..STATE_BITS)
            .map(|c| claim.kappa[c] * acc[c / CHUNK][c % CHUNK][e])
            .sum()
    });
    drop((tables, acc));
    lap("r on e");
    let m = cell_values(oracle, cells.m(), 128);
    let sent: Vec<B128> = rd
        .iter()
        .chain(&re)
        .zip(&m)
        .map(|(&r, &mm)| r + mm)
        .collect();
    channel.send_many(&sent);
    claims.push(d_claim(cells, claim, &sent));
    let z = channel.sample();
    let lag128 = skip_domain().lagrange_evals(&z);
    let mu: B128 = lag128.iter().zip(&m).map(|(&w, &v)| w * v).sum();
    let src = Source {
        abar,
        layer: k,
        bits: lagrange_byte_tables(&bit_weights(z)),
        kappa: claim.kappa.clone(),
        e: eqp,
        cs: Vec::new(),
        n_stream: n_vars.saturating_sub(limits.table_log).min(lb),
        r_op: std::array::from_fn(|o| oracle.get(cells.r(o))),
        pool: Pool::new(|| Vec::new()),
    };
    let mut rounds = Rounds::new(src, mu);
    lap("tables");
    let mask = Mask::from_cells(
        &cell_values(oracle, cells.g(), Mask::n_cells(n_vars, DEGREE)),
        n_vars,
        DEGREE,
    );
    let bound = sumcheck::prove(channel, &mut rounds, &mask, n_vars);
    let evals = [rounds.l[0], rounds.a[0], rounds.b[0]];
    channel.send_many(&evals);
    claims.push(final_claim(
        cells,
        &lag128,
        &bound.point,
        bound.rho,
        rounds.w[0],
        evals,
        bound.final_value,
    ));
    let nu = channel.sample();
    lap("rounds");
    next_claim(cells, k, z, &bound.point, lb, nu, evals)
}

fn verify_layer<C: IPVerifierChannel<B128, Elem = B128>>(
    channel: &mut C,
    cells: LayerCells,
    k: usize,
    lb: usize,
    claim: &LayerClaim,
    claims: &mut Vec<Claim>,
) -> Result<LayerClaim> {
    let err = |what: &'static str| move |e: binius_ip::channel::Error| anyhow!("layer {what}: {e}");
    let n_vars = LOG_C + lb;
    let sent = channel.recv_many(128).map_err(err("message"))?;
    claims.push(d_claim(cells, claim, &sent));
    let z = channel.sample();
    let value = skip_domain().extrapolate(&sent, &z);
    let (q, rho, final_value) = sumcheck::verify(channel, n_vars, DEGREE, value)?;
    let e = channel.recv_many(3).map_err(err("reveals"))?;
    let evals = [e[0], e[1], e[2]];
    let eq_c = eq_scalars(&q[lb..]);
    let kq: B128 = claim
        .kappa
        .iter()
        .zip(&eq_c)
        .map(|(&kc, &ec)| kc * ec)
        .sum();
    let wq = kq * eq(&claim.p, &q[..lb]);
    let lag128 = skip_domain().lagrange_evals(&z);
    claims.push(final_claim(cells, &lag128, &q, rho, wq, evals, final_value));
    let nu = channel.sample();
    Ok(next_claim(cells, k, z, &q, lb, nu, evals))
}

/// The top claim on the virtual `out_ROUNDS = in(r + 1) + block(r + 1)`, with the last row's
/// output (left out by the zero fill of the shifted columns) read from the fin block, as column
/// terms plus its mask cell, whose sum is the sent value.
fn top_claim(cols: &Columns, claim: &LayerClaim) -> Claim {
    let lag = bit_weights(claim.z);
    let mut terms = y_terms(cols.inp, cols.lb, &lag, &claim.p, &claim.kappa);
    terms.extend(y_terms(
        cols.block,
        cols.lb,
        &lag,
        &claim.p,
        &claim.kappa[..RATE_BITS],
    ));
    terms.push(fin_term(cols, &lag, &claim.p, &claim.kappa));
    terms.extend(claim.corr.iter().map(|&(cell, k)| Term::cell(cell, k)));
    Claim {
        terms,
        value: claim.v,
    }
}

/// `w sum_c kappa[c] fin[c]` over the fin block, `w` the weight of the last row at the row point
/// (`lag[63]` times `eq` of the all-ones block index). With `kappa[c] = lambda^c`, element `e`
/// weighs `lambda^(128 e)` and bit position `beta` weighs `lambda^beta`.
fn fin_term(cols: &Columns, lag: &[B128; 64], p: &[B128], kappa: &[B128]) -> Term {
    let w = lag[63] * p.iter().copied().product::<B128>();
    Term {
        block: ClaimSpec {
            log_len: 0,
            index: cols.fin,
        },
        bit: BitPart::Table(kappa[..128].to_vec()),
        elem_point: Vec::new(),
        coeffs: (0..STATE_BITS.div_ceil(128))
            .map(|e| w * kappa[128 * e])
            .collect(),
    }
}

/// Samples the top claim's point and coefficients: `kappa_c = lambda^c`.
fn top_point<F: FnMut() -> B128>(mut sample: F, lb: usize) -> (B128, Vec<B128>, Vec<B128>) {
    let z = sample();
    let p: Vec<B128> = (0..lb).map(|_| sample()).collect();
    let lambda = sample();
    let mut kappa = vec![B128::ONE; STATE_BITS];
    for c in 1..STATE_BITS {
        kappa[c] = kappa[c - 1] * lambda;
    }
    (z, p, kappa)
}

/// The cell masking the top claim's value, after the layers' cells.
const fn top_cell(cells_base: usize, lb: usize) -> usize {
    cells_base + ROUNDS * LayerCells::count(lb)
}

/// Proves the chain whose permutation inputs are `inp` against the committed columns `cols`; the
/// mask cells of layer `k` start at `cells_base + (ROUNDS - k) * count`, and the top claim's mask
/// cell follows the last layer's. Returns the claims on `T` for the batch and the per-layer step
/// times.
pub fn prove<C: IPProverChannel<B128>>(
    channel: &mut C,
    oracle: &FieldBuffer<P>,
    cols: &Columns,
    cells_base: usize,
    inp: Cols,
) -> (Vec<Claim>, Steps) {
    prove_with(channel, oracle, cols, cells_base, inp, Limits::default())
}

pub fn prove_with<C: IPProverChannel<B128>>(
    channel: &mut C,
    oracle: &FieldBuffer<P>,
    cols: &Columns,
    cells_base: usize,
    inp: Cols,
    limits: Limits,
) -> (Vec<Claim>, Steps) {
    let lb = cols.lb;
    assert_eq!(inp.lb, lb);
    let mut claims = Vec::new();
    let mut steps = Vec::new();
    let (z, p, kappa) = top_point(|| channel.sample(), lb);
    let bits = lagrange_byte_tables(&bit_weights(z));
    let eqp = eq_scalars(&p);
    let mut states = States::new(inp, limits.spacing);
    let clock = std::time::Instant::now();
    let top = states.abar(ROUNDS - 1);
    steps.push(("ops", clock.elapsed().as_secs_f64()));
    // the output of the last layer, word by word
    let v: B128 = (0..STATE_BITS)
        .into_par_iter()
        .map(|c| {
            let ops = top.operands(ROUNDS, c);
            kappa[c]
                * eqp
                    .iter()
                    .enumerate()
                    .map(|(b, &e)| e * fold(ops.out(b), &bits))
                    .sum::<B128>()
        })
        .sum::<B128>()
        + oracle.get(top_cell(cells_base, lb));
    channel.send_one(v);
    let mut claim = LayerClaim {
        z,
        p,
        kappa,
        v,
        corr: vec![(top_cell(cells_base, lb), B128::ONE)],
    };
    claims.push(top_claim(cols, &claim));
    let mut next = Some(top);
    for k in (1..=ROUNDS).rev() {
        let abar = match next.take() {
            Some(abar) => abar,
            None => {
                let clock = std::time::Instant::now();
                let abar = states.abar(k - 1);
                steps.push(("ops", clock.elapsed().as_secs_f64()));
                abar
            }
        };
        let cells = LayerCells {
            base: cells_base + (ROUNDS - k) * LayerCells::count(lb),
        };
        claim = prove_layer(
            channel,
            oracle,
            cells,
            k,
            abar,
            limits,
            &claim,
            &mut claims,
            &mut steps,
        );
    }
    // The bottom claim on the committed inputs.
    let mut terms = vec![x_term(
        cols.inp,
        lb,
        &bit_weights(claim.z),
        &claim.p,
        &claim.kappa,
    )];
    terms.extend(claim.corr.iter().map(|&(cell, k)| Term::cell(cell, k)));
    claims.push(Claim {
        terms,
        value: claim.v,
    });
    (claims, steps)
}

pub fn verify<C: IPVerifierChannel<B128, Elem = B128>>(
    channel: &mut C,
    cols: &Columns,
    cells_base: usize,
) -> Result<Vec<Claim>> {
    let lb = cols.lb;
    let mut claims = Vec::new();
    let (z, p, kappa) = top_point(|| channel.sample(), lb);
    let v = channel.recv_one().map_err(|e| anyhow!("top claim: {e}"))?;
    let mut claim = LayerClaim {
        z,
        p,
        kappa,
        v,
        corr: vec![(top_cell(cells_base, lb), B128::ONE)],
    };
    claims.push(top_claim(cols, &claim));
    for k in (1..=ROUNDS).rev() {
        let cells = LayerCells {
            base: cells_base + (ROUNDS - k) * LayerCells::count(lb),
        };
        claim = verify_layer(channel, cells, k, lb, &claim, &mut claims)?;
    }
    let mut terms = vec![x_term(
        cols.inp,
        lb,
        &bit_weights(claim.z),
        &claim.p,
        &claim.kappa,
    )];
    terms.extend(claim.corr.iter().map(|&(cell, k)| Term::cell(cell, k)));
    claims.push(Claim {
        terms,
        value: claim.v,
    });
    Ok(claims)
}

/// A layout holding the chain's columns from element 0 and the layers' mask cells.
pub fn layout(lb: usize, log_inv_rate: usize) -> Result<(crate::Layout, Columns, usize)> {
    let cols = Columns::new(lb, 0);
    let extra = ROUNDS * LayerCells::count(lb) + 1;
    let mut log_elems = crate::LOG_SLICE + 1;
    loop {
        ensure!(log_elems <= 26, "chain does not fit");
        if let Ok(layout) = crate::Layout::with_extra_cells(log_elems, log_inv_rate, extra)
            && layout.witness_capacity() >= cols.end()
        {
            return Ok((layout, cols, layout.extra_offset()));
        }
        log_elems += 1;
    }
}

#[cfg(test)]
mod tests {
    use binius_transcript::ProverTranscript;
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    use sha2::Digest;

    use super::*;
    use crate::{Challenger, build_oracle};

    #[test]
    fn keccak_f_of_zero_matches_the_reference_vector() {
        let mut s = [0u64; 25];
        permute_from(&mut s, 0);
        // Keccak-f[1600] of the zero state, first two lanes (the Keccak team's test vectors).
        assert_eq!(&s[..2], &[0xF1258F7940E1DDE7, 0x84D5CCF933C0478A]);
    }

    #[test]
    fn transpose_is_an_involution_that_swaps_indices() {
        let mut rng = StdRng::seed_from_u64(1);
        let m: [u64; 64] = std::array::from_fn(|_| rng.random());
        let mut t = m;
        transpose64(&mut t);
        for (i, &mi) in m.iter().enumerate() {
            for (j, &tj) in t.iter().enumerate() {
                assert_eq!(tj >> i & 1, mi >> j & 1);
            }
        }
        transpose64(&mut t);
        assert_eq!(t, m);
    }

    #[test]
    fn the_bit_level_layer_map_matches_the_reference_round() {
        let mut rng = StdRng::seed_from_u64(2);
        let states: Vec<[u64; 25]> = (0..128)
            .map(|_| std::array::from_fn(|_| rng.random()))
            .collect();
        let cols = Cols::from_states(&states, 1);
        assert_eq!(cols.to_states(), states);
        let abar = Abar::of(&cols);
        for k in [1, 7, ROUNDS] {
            let got = abar.next_state(k).to_states();
            let want: Vec<[u64; 25]> = states
                .iter()
                .map(|s| {
                    let mut s = *s;
                    round(&mut s, rc(k));
                    s
                })
                .collect();
            assert_eq!(got, want, "layer {k}");
        }
    }

    #[test]
    fn recomputed_states_are_the_layers_in_any_spacing() {
        let mut rng = StdRng::seed_from_u64(6);
        let chain = Chain::random(2, &mut rng);
        let layers = chain.layers();
        for spacing in [1, 2, 3, 4, 5, ROUNDS, ROUNDS + 1] {
            let mut states = States::new(chain.input_cols(), spacing);
            for t in (0..ROUNDS).rev() {
                assert_eq!(
                    states.abar(t).words,
                    Abar::of(&layers[t]).words,
                    "{spacing} {t}"
                );
            }
        }
    }

    fn setup(lb: usize, seed: u64) -> (Chain, crate::Layout, Columns, usize, FieldBuffer<P>) {
        let mut rng = StdRng::seed_from_u64(seed);
        let chain = Chain::random(lb, &mut rng);
        let (layout, cols, cells_base) = layout(lb, 1).expect("layout");
        let oracle = build_oracle(&layout, &chain.witness(), &mut rng).expect("oracle");
        (chain, layout, cols, cells_base, oracle)
    }

    #[test]
    fn the_layered_gkr_verifies_and_every_claim_holds() {
        let (chain, _layout, cols, cells_base, oracle) = setup(1, 3);
        let mut pt = ProverTranscript::new(Challenger::default());
        let (pc, _) = prove(&mut pt, &oracle, &cols, cells_base, chain.input_cols());
        let mut vt = pt.into_verifier();
        let vc = verify(&mut vt, &cols, cells_base).expect("honest chain verifies");
        assert_eq!(pc, vc);
        assert_eq!(vc.len(), 2 + 2 * ROUNDS);
        for (i, c) in vc.iter().enumerate() {
            assert!(c.holds_on(&oracle), "claim {i}");
        }
    }

    /// The transcript of the prover that kept every layer and every table (SHA-256 of the
    /// serialized proofs of the commit before the streamed prover) is what every limit proves.
    #[test]
    fn streamed_layers_prove_the_stored_transcript() {
        let want = [
            (
                2,
                5,
                "f876a4bd336e182c226dab2f6662e14024fc092194f6426ec744dff5f45916ec",
            ),
            (
                3,
                11,
                "08f545ae58ce9892a7dcb622f13fcb61ca32cbdf82c90e8ff3b28257cd67dcce",
            ),
            (
                4,
                12,
                "e3fc8213b8a63972641ebeaac62ff3b328f3ece5a68223b427b1ebc7af797cad",
            ),
        ];
        for (lb, seed, digest) in want {
            let (chain, _, cols, cells_base, oracle) = setup(lb, seed);
            let n_vars = LOG_C + lb;
            // table_log: nothing streamed, one round, two rounds, every b round (and beyond)
            for table_log in [n_vars, n_vars - 1, n_vars - 2, n_vars - lb, 0] {
                for spacing in [1, 3, 4, ROUNDS, ROUNDS + 5] {
                    let limits = Limits { table_log, spacing };
                    let mut pt = ProverTranscript::new(Challenger::default());
                    prove_with(
                        &mut pt,
                        &oracle,
                        &cols,
                        cells_base,
                        chain.input_cols(),
                        limits,
                    );
                    let got = sha2::Sha256::digest(pt.finalize());
                    let got: String = got.iter().map(|b| format!("{b:02x}")).collect();
                    assert_eq!(got, digest, "lb {lb} limits {limits:?}");
                }
            }
        }
    }

    #[test]
    fn a_wrong_block_breaks_a_claim() {
        let (mut chain, _layout, cols, cells_base, oracle) = setup(1, 4);
        // the prover's chain differs from the committed one in one block bit
        chain.inputs[5][3] ^= 1 << 17;
        let mut pt = ProverTranscript::new(Challenger::default());
        let (_, _) = prove(&mut pt, &oracle, &cols, cells_base, chain.input_cols());
        let mut vt = pt.into_verifier();
        match verify(&mut vt, &cols, cells_base) {
            Err(_) => {}
            Ok(claims) => assert!(claims.iter().any(|c| !c.holds_on(&oracle))),
        }
    }

    /// A prover channel whose coins are fixed by a seed, so that the sent values are a function
    /// of the oracle alone.
    struct FixedCoins {
        rng: StdRng,
        sent: Vec<B128>,
    }

    impl IPProverChannel<B128> for FixedCoins {
        fn send_one(&mut self, elem: B128) {
            self.sent.push(elem);
        }
        fn observe_one(&mut self, _: B128) {}
        fn sample(&mut self) -> B128 {
            <B128 as binius_field::Random>::random(&mut self.rng)
        }
    }

    /// Hiding screen at lb = 1. With the coins fixed, the sent values of a layer split into
    /// `U` (the 128 values of `R + M`, affine in the `m` cells), `G` (the mask sum and the round
    /// coefficients, affine in the staircase cells `g`) and `R` (the three reveals, affine in the
    /// `r` cells); the top value is affine in its own cell. Each block must have full rank over
    /// its own cells, `U`, `R` and the top value must read no other cell, and the layers must
    /// read only their own cells. Then `U`, `R` and the top value are uniform, and `G` is uniform
    /// given them (the round messages are quadratic in `r`, which is why the ranks of `G` over
    /// `m` or `r` are not part of the screen). The finite differences are exact for every
    /// asserted dependence because it is affine.
    #[test]
    fn the_masks_make_every_sent_value_uniform() {
        let lb = 1;
        let n_vars = LOG_C + lb;
        let count = LayerCells::count(lb);
        let n_g = Mask::n_cells(n_vars, DEGREE);
        let g_rows = 1 + n_vars * DEGREE;
        let per_layer = 128 + g_rows + 3;
        for seed in 0..2u64 {
            let (chain, _, cols, cells_base, mut oracle) = setup(lb, seed);
            let top = top_cell(cells_base, lb);
            for i in cells_base..=top {
                oracle.set(i, B128::ZERO);
            }
            let run = |oracle: &FieldBuffer<P>| {
                let mut ch = FixedCoins {
                    rng: StdRng::seed_from_u64(100 + seed),
                    sent: Vec::new(),
                };
                prove(&mut ch, oracle, &cols, cells_base, chain.input_cols());
                ch.sent
            };
            let base = run(&oracle);
            assert_eq!(base.len(), 1 + ROUNDS * per_layer);
            let mut diff = |j: usize| -> Vec<B128> {
                oracle.set(j, B128::ONE);
                let t = run(&oracle);
                oracle.set(j, B128::ZERO);
                t.iter().zip(&base).map(|(a, b)| *a + *b).collect()
            };
            let zero_outside = |d: &[B128], rows: std::ops::Range<usize>| {
                d.iter()
                    .enumerate()
                    .all(|(i, &x)| rows.contains(&i) || x == B128::ZERO)
            };
            let sub = |ds: &[Vec<B128>], rows: std::ops::Range<usize>| -> Vec<Vec<B128>> {
                ds.iter().map(|d| d[rows.clone()].to_vec()).collect()
            };

            let d = diff(top);
            assert_eq!(d[0], B128::ONE, "seed {seed}: top value");
            assert!(
                zero_outside(&d, 0..1),
                "seed {seed}: the top cell reaches other values"
            );

            // The first and the last layer proved, with every cell; the rest for locality only.
            for i in [0, ROUNDS - 1] {
                let start = 1 + i * per_layer;
                let (u_rows, g_rows_r, r_rows) = (
                    start..start + 128,
                    start + 128..start + 128 + g_rows,
                    start + 128 + g_rows..start + per_layer,
                );
                let cells = LayerCells {
                    base: cells_base + i * count,
                };
                let dm: Vec<Vec<B128>> = (0..128).map(|o| diff(cells.m() + o)).collect();
                let dr: Vec<Vec<B128>> = (0..3).map(|o| diff(cells.r(o))).collect();
                let dg: Vec<Vec<B128>> = (0..n_g).map(|o| diff(cells.g() + o)).collect();
                assert_eq!(
                    crate::tests::rank(sub(&dm, u_rows.clone())),
                    128,
                    "layer {i} U"
                );
                assert_eq!(
                    crate::tests::rank(sub(&dr, r_rows.clone())),
                    3,
                    "layer {i} R"
                );
                assert_eq!(
                    crate::tests::rank(sub(&dg, g_rows_r.clone())),
                    g_rows,
                    "layer {i} G"
                );
                for d in &dm {
                    assert!(
                        zero_outside(d, u_rows.start..g_rows_r.end),
                        "layer {i}: m reaches R"
                    );
                }
                for d in &dr {
                    assert!(
                        zero_outside(d, g_rows_r.start..r_rows.end),
                        "layer {i}: r reaches U"
                    );
                }
                for d in &dg {
                    assert!(zero_outside(d, g_rows_r.clone()), "layer {i}: g leaves G");
                }
            }
            let mut rng = StdRng::seed_from_u64(7 + seed);
            for i in 1..ROUNDS - 1 {
                let base_i = cells_base + i * count;
                for j in base_i..base_i + count {
                    oracle.set(j, <B128 as binius_field::Random>::random(&mut rng));
                }
                let t = run(&oracle);
                for j in base_i..base_i + count {
                    oracle.set(j, B128::ZERO);
                }
                let start = 1 + i * per_layer;
                let d: Vec<B128> = t.iter().zip(&base).map(|(a, b)| *a + *b).collect();
                assert!(
                    zero_outside(&d, start..start + per_layer),
                    "layer {i} leaks across"
                );
            }
        }
    }
}
