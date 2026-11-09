//! The masked AND-check of one domain: `A & B = C` on every bit of `2^log_n` constraint words.
//!
//! The univariate skip is upstream's (`bitand::prove`): over the 128-point domain `D + E`, the
//! round polynomial `R(X) = sum_y eq(r, y) (A B - C)(X, y)` vanishes on `D`. The prover sends
//! `R + M` on `E`, where `M` is zero on `D` and its 64 values on `E` are mask cells, so the message
//! is uniform. After `z` the public claim is `R'(z) = R(z) + mu`, with `mu = M(z)` linear in the
//! cells. The multilinear rounds prove `sum_y f(y) = R'(z)` for
//! `f = eq(r, y) (A* B* + C*) + mu prod_i y_i`, `Op* = Op + y_0 (1 + y_0) r_Op` (equal to `Op` on
//! the cube), masked by the staircase of degree [`DEGREE`]; `y_0` binds first. The prover reveals
//! `A*(p), B*(p), C*(p)`, uniform by `r_Op`, and the final check, which needs `mu` and `g(p)`,
//! becomes a [`Claim`] on the cells.

use binius_core::word::Word;
use binius_field::{
    BinaryField1b as B1, ExtensionField, Field, PackedField, PackedRijndael64x8b, Rijndael8b as B8,
    WideMul, util::expand_subset_sums_array,
};
use binius_ip::channel::IPVerifierChannel;
use binius_ip_prover::channel::IPProverChannel;
use binius_math::{
    BinarySubspace, FieldBuffer, multilinear::eq::eq_ind_partial_eval, univariate::EvaluationDomain,
};
use binius_prover::protocols::bitand::{
    NTTLookup, sumcheck_round_messages::univariate_round_message_extension_domain,
};
use binius_utils::rayon::prelude::*;
use binius_verifier::{
    config::PROVER_SMALL_FIELD_ZEROCHECK_CHALLENGES, protocols::bitand::ROWS_PER_HYPERCUBE_VERTEX,
};

use anyhow::{Result, anyhow, ensure};

use crate::{
    B128, P,
    batch::{Claim, EqIndex, Pool, Term, eq},
    relation::{Domain, lagrange_byte_tables, operand_word},
    sumcheck::{self, Mask, RoundProver},
};

/// The summand's degree in `y_0`: `eq` (1) times two operands of degree 2.
pub const DEGREE: usize = 5;

/// The mask cells of one AND-check: 64 values of `M` on `E`, `r_A, r_B, r_C`, then the staircase.
#[derive(Clone, Copy, Debug)]
pub struct AndCells {
    pub base: usize,
}

impl AndCells {
    pub const fn count(log_n: usize) -> usize {
        64 + 3 + Mask::n_cells(log_n, DEGREE)
    }

    const fn m(&self) -> usize {
        self.base
    }

    pub const fn r(&self, o: usize) -> usize {
        self.base + 64 + o
    }

    const fn g(&self) -> usize {
        self.base + 67
    }
}

/// What both parties share after the AND-check.
pub struct AndEnd {
    pub z: B128,
    /// The constraint point, low coordinate (bound first) first.
    pub point: Vec<B128>,
    /// `A*(z, p), B*(z, p), C*(z, p)`.
    pub evals: [B128; 3],
    /// The final check on the mask cells.
    pub claim: Claim,
    /// The first univariate value sent (tamper and fresh-mask controls).
    pub sent0: B128,
    /// Prover wall seconds per step (empty on the verifier).
    pub steps: Vec<(&'static str, f64)>,
}

pub(crate) fn skip_domain() -> BinarySubspace<B128> {
    BinarySubspace::<B8>::with_dim(Word::LOG_BITS + 1).isomorphic::<B128>()
}

/// The 64 bit-axis Lagrange weights at `z` (the domain `D`).
pub(crate) fn bit_weights(z: B128) -> [B128; 64] {
    skip_domain()
        .reduce_dim(Word::LOG_BITS)
        .lagrange_evals(&z)
        .try_into()
        .expect("64 Lagrange weights")
}

/// The 128-point Lagrange weights at `z` of the 64 points of `E`: `M(z)` over the `M` cells.
fn e_weights(z: B128) -> Vec<B128> {
    skip_domain().lagrange_evals(&z).split_off(64)
}

/// The zerocheck point: upstream's fixed small-field coordinates, then the sampled ones.
fn zerocheck_point(big: Vec<B128>, log_n: usize) -> Vec<B128> {
    PROVER_SMALL_FIELD_ZEROCHECK_CHALLENGES
        .iter()
        .take(log_n)
        .map(|&b| B128::from(b))
        .chain(big)
        .collect()
}

const fn n_big(log_n: usize) -> usize {
    log_n.saturating_sub(PROVER_SMALL_FIELD_ZEROCHECK_CHALLENGES.len())
}

/// `f`'s final check: `eq(r, p) (A* B* + C*) + mu prod p + rho g(p) = final`.
fn final_claim(
    cells: AndCells,
    r: &[B128],
    we: &[B128],
    point: &[B128],
    rho: B128,
    evals: [B128; 3],
    final_value: B128,
) -> Claim {
    let main = eq(r, point) * (evals[0] * evals[1] + evals[2]);
    let prod: B128 = point.iter().copied().product();
    let mut terms: Vec<Term> = Mask::weights(point, DEGREE)
        .into_iter()
        .enumerate()
        .map(|(k, w)| Term::cell(cells.g() + k, rho * w))
        .collect();
    terms.extend(
        we.iter()
            .enumerate()
            .map(|(k, &w)| Term::cell(cells.m() + k, prod * w)),
    );
    Claim {
        terms,
        value: final_value + main,
    }
}

/// `sum_i lag_i bit_i(w)`, by the 8 byte tables.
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

fn add_arrays<const N: usize>(mut x: [B128; N], y: [B128; N]) -> [B128; N] {
    for (u, v) in x.iter_mut().zip(y) {
        *u += v;
    }
    x
}

/// The A and B operand words of one AND-check, read slice by slice (`C = A & B` is derived).
pub trait Operands: Sync {
    /// Words before the zero rows that pad the constraint axis.
    fn len(&self) -> usize;

    /// Whether there are no words before the padding.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Writes the words `start..start + a.len()` into `a` and `b` (zero past [`Self::len`]). With
    /// `check`, fails if `A & B != C` on one of them.
    fn read(&self, start: usize, a: &mut [Word], b: &mut [Word], check: bool) -> Result<()>;
}

impl Operands for [Vec<Word>; 2] {
    fn len(&self) -> usize {
        self[0].len()
    }

    fn read(&self, start: usize, a: &mut [Word], b: &mut [Word], _check: bool) -> Result<()> {
        for (out, col) in [a, b].into_iter().zip(self) {
            let have = col.len().saturating_sub(start).min(out.len());
            out[..have].copy_from_slice(&col[start.min(col.len())..][..have]);
            out[have..].fill(Word(0));
        }
        Ok(())
    }
}

/// A domain's relations: constraint `(j << lb) + b` is relation `j` on block `b`.
pub(crate) struct DomainOperands<'a>(pub &'a Domain);

impl Operands for DomainOperands<'_> {
    fn len(&self) -> usize {
        self.0.rels.len() << self.0.lb
    }

    fn read(&self, start: usize, a: &mut [Word], b: &mut [Word], check: bool) -> Result<()> {
        let d = self.0;
        for (t, (aw, bw)) in a.iter_mut().zip(b.iter_mut()).enumerate() {
            let idx = start + t;
            let (j, blk) = (idx >> d.lb, idx & (d.n_blocks() - 1));
            let Some(r) = d.rels.get(j) else {
                (*aw, *bw) = (Word(0), Word(0));
                continue;
            };
            let (av, bv) = (operand_word(d, &r[0], blk), operand_word(d, &r[1], blk));
            if check {
                ensure!(
                    av & bv == operand_word(d, &r[2], blk),
                    "{}: relation {j} fails on block {blk}",
                    d.name
                );
            }
            (*aw, *bw) = (Word(av), Word(bv));
        }
        Ok(())
    }
}

/// Words per slice a worker reads and holds.
const LOG_READ: usize = 12;
/// The rounds are streamed from the operands until the folded table has at most this many rows.
const LOG_TABLE: usize = 19;
/// Upstream's chunk of words: 3 fixed small and 4 fixed large zerocheck coordinates.
const LOG_UPSTREAM_CHUNK: usize = PROVER_SMALL_FIELD_ZEROCHECK_CHALLENGES.len() + 4;

#[derive(Clone, Copy)]
struct Tuning {
    log_read: usize,
    log_table: usize,
}

const TUNING: Tuning = Tuning {
    log_read: LOG_READ,
    log_table: LOG_TABLE,
};

/// Multiplication by a constant of `B128` on `B8` inputs, as one table over the input's bytes
/// (upstream's private `B8ToExtMulMap`).
struct B8ToExtMulMap {
    lookup: [B128; 256],
}

impl B8ToExtMulMap {
    fn new(val: B128) -> Self {
        let basis_images: [B128; 8] =
            std::array::from_fn(|i| B128::from(<B8 as ExtensionField<B1>>::basis(i)) * val);
        Self {
            lookup: expand_subset_sums_array(basis_images),
        }
    }
}

/// Upstream's univariate round message from streamed words: the loop of
/// `univariate_round_message_extension_domain`, one upstream chunk (128 words) per task, reading
/// the words of the chunk only. Chunks past the end read as zero rows, which add nothing. An axis
/// shorter than one chunk is repeated across it by upstream, so that case passes its (tiny)
/// columns to upstream itself.
fn univariate_message<O: Operands>(
    ops: &O,
    log_n: usize,
    big: &[B128],
) -> Result<[B128; ROWS_PER_HYPERCUBE_VERTEX]> {
    let domain = BinarySubspace::<B8>::with_dim(Word::LOG_BITS + 1);
    let len = ops.len();
    if log_n < LOG_UPSTREAM_CHUNK {
        let (mut a, mut b) = (vec![Word(0); len], vec![Word(0); len]);
        ops.read(0, &mut a, &mut b, true)?;
        return Ok(univariate_round_message_extension_domain::<B128>(
            log_n, &a, &b, big, &domain,
        ));
    }
    const CHUNK: usize = 1 << LOG_UPSTREAM_CHUNK;
    const N_SMALL: usize = PROVER_SMALL_FIELD_ZEROCHECK_CHALLENGES.len();
    const N_LARGE: usize = CHUNK / (1 << N_SMALL);
    let ntt = NTTLookup::new(&domain);
    let eq_small: Vec<PackedRijndael64x8b> =
        eq_ind_partial_eval::<B8>(&PROVER_SMALL_FIELD_ZEROCHECK_CHALLENGES)
            .iter_scalars()
            .map(PackedRijndael64x8b::broadcast)
            .collect();
    let (fixed, extra) = big.split_at(LOG_UPSTREAM_CHUNK - N_SMALL);
    let outer: Vec<B8ToExtMulMap> = eq_ind_partial_eval::<B128>(fixed)
        .iter_scalars()
        .map(B8ToExtMulMap::new)
        .collect();
    debug_assert_eq!((eq_small.len(), outer.len()), (1 << N_SMALL, N_LARGE));
    let eq_extra = EqIndex::new(extra);
    (0..len.div_ceil(CHUNK))
        .into_par_iter()
        .with_min_len(32)
        .map(|ci| -> Result<[B128; ROWS_PER_HYPERCUBE_VERTEX]> {
            let (mut a, mut b) = ([Word(0); CHUNK], [Word(0); CHUNK]);
            ops.read(ci * CHUNK, &mut a, &mut b, true)?;
            let mut acc = [B128::ZERO; ROWS_PER_HYPERCUBE_VERTEX];
            let n_inner = eq_small.len();
            for (map, (a, b)) in outer
                .iter()
                .zip(a.chunks_exact(n_inner).zip(b.chunks_exact(n_inner)))
            {
                let mut summed = <PackedRijndael64x8b as WideMul>::Output::default();
                for ((&ai, &bi), w) in a.iter().zip(b).zip(&eq_small) {
                    let ci = ai & bi;
                    let (la, lb, lc) = (ntt.ntt(ai), ntt.ntt(bi), ntt.ntt(ci));
                    summed += PackedRijndael64x8b::wide_mul(la * lb - lc, *w);
                }
                for (x, s) in acc
                    .iter_mut()
                    .zip(PackedRijndael64x8b::reduce(summed).into_iter())
                {
                    *x += map.lookup[s.val() as usize];
                }
            }
            let w = eq_extra.at(ci);
            Ok(acc.map(|x| x * w))
        })
        .try_reduce(
            || [B128::ZERO; ROWS_PER_HYPERCUBE_VERTEX],
            |mut x, y| {
                for (u, v) in x.iter_mut().zip(y) {
                    *u += v;
                }
                Ok(x)
            },
        )
}

/// Streaming scratch of one worker: a slice of the operand words and the folded rows of it.
struct Scratch {
    a: Vec<Word>,
    b: Vec<Word>,
    rows: Vec<[B128; 3]>,
}

impl Scratch {
    fn new(n: usize) -> Self {
        Self {
            a: vec![Word(0); n],
            b: vec![Word(0); n],
            rows: vec![[B128::ZERO; 3]; n],
        }
    }
}

/// The rounds over `y`, low coordinate first. With `eq(r, y)` split as
/// `eq(r_(<k), c_(<k)) eq(r_k, X) E_k(y_(>k))`, round `k` sums `q(X) = sum E_k (A* B* + C*)` in
/// coefficient form and multiplies by `eq(r_k, X) = 1 + r_k + X`. Round 0 folds the operand words
/// on the fly (`fold` is linear over XOR, so `Op(X) = fold(w_0) + X fold(w_0 ^ w_1)`).
///
/// The first `n_stream` rounds never hold the operands: each re-reads them in slices, folds the
/// slice's words by the challenges bound so far (`Op*_k = sum_s eq(c, s) fold(w_s) + kappa`, with
/// `kappa = c_0 (1 + c_0) r_Op`) and sums its pairs. Binding the last of them materializes the
/// rows, which fit by then, with `Op* = Op + c_0 (1 + c_0) r_Op` folded in.
struct Rounds<'a, O> {
    ops: &'a O,
    pool: Pool<Scratch>,
    tables: [[B128; 256]; 8],
    /// `(A*, B*, C*)` per row once the streamed rounds are bound.
    rows: Vec<[B128; 3]>,
    /// The challenges of the streamed rounds bound so far.
    cs: Vec<B128>,
    n_stream: usize,
    log_read: usize,
    log_n: usize,
    r: Vec<B128>,
    r_op: [B128; 3],
    mu: B128,
    /// `prod` of the bound coordinates, and `prod eq(r_j, c_j)` over them.
    prefix: B128,
    eqp: B128,
    k: usize,
    /// Wall seconds of round 0 and its binding (the passes over the words).
    t0: f64,
}

impl<O: Operands> Rounds<'_, O> {
    /// Words per slice.
    fn slice(&self) -> usize {
        1usize << self.log_read.min(self.log_n)
    }

    /// Sums `f` over the slices in parallel, each worker borrowing a pooled scratch.
    fn sum_slices<const N: usize>(
        &self,
        f: impl Fn(&mut Scratch, usize) -> [B128; N] + Sync + Send,
    ) -> [B128; N] {
        (0..(1usize << self.log_n) / self.slice())
            .into_par_iter()
            .with_min_len(16)
            .map(|i| self.pool.with(|sc| f(sc, i)))
            .reduce(|| [B128::ZERO; N], add_arrays)
    }

    fn read(&self, sc: &mut Scratch, slice: usize) {
        let n = sc.a.len();
        self.ops
            .read(slice * n, &mut sc.a, &mut sc.b, false)
            .expect("the univariate round checked the operands");
    }

    /// Folds the slice's words by `cs` into `sc.rows[..n >> cs.len()]`.
    fn fold_rows(&self, sc: &mut Scratch, cs: &[B128]) {
        let t = &self.tables;
        let Scratch { a, b, rows } = sc;
        for ((row, &a), &b) in rows.iter_mut().zip(a.iter()).zip(b.iter()) {
            *row = [fold(a.0, t), fold(b.0, t), fold(a.0 & b.0, t)];
        }
        let mut len = rows.len();
        for &c in cs {
            for i in 0..len / 2 {
                let (x, y) = (rows[2 * i], rows[2 * i + 1]);
                rows[i] = std::array::from_fn(|o| x[o] + c * (x[o] + y[o]));
            }
            len /= 2;
        }
        if let Some(&c0) = cs.first() {
            let kappa = self.r_op.map(|r| c0 * (B128::ONE + c0) * r);
            for row in &mut rows[..len] {
                for (v, k) in row.iter_mut().zip(kappa) {
                    *v += k;
                }
            }
        }
    }

    fn materialize(&mut self) {
        let k = self.cs.len();
        let n = self.slice();
        let mut rows = vec![[B128::ZERO; 3]; 1 << (self.log_n - k)];
        rows.par_chunks_mut(n >> k)
            .enumerate()
            .with_min_len(8)
            .for_each(|(i, out)| {
                self.pool.with(|sc| {
                    self.read(sc, i);
                    self.fold_rows(sc, &self.cs);
                    out.copy_from_slice(&sc.rows[..n >> k]);
                })
            });
        self.rows = rows;
    }
}

impl<O: Operands> RoundProver for Rounds<'_, O> {
    fn round(&mut self) -> Vec<B128> {
        let clock = std::time::Instant::now();
        // E_k = eq(r_(>k), .) as two half tables, one product per pair, never materialised
        let e = EqIndex::new(&self.r[self.k + 1..]);
        let k = self.k;
        let q: Vec<B128> = if k == 0 {
            let [ra, rb, rc] = self.r_op;
            let t = &self.tables;
            let n_pairs = self.slice() / 2;
            // P00, P01, P11, sum E a0, sum E b0, sum E alpha1, sum E beta1
            let s = self.sum_slices(|sc, slice| {
                self.read(sc, slice);
                let mut acc = [B128::ZERO; 7];
                for p in 0..n_pairs {
                    let (a0w, a1w) = (sc.a[2 * p].0, sc.a[2 * p + 1].0);
                    let (b0w, b1w) = (sc.b[2 * p].0, sc.b[2 * p + 1].0);
                    let (c0w, c1w) = (a0w & b0w, a1w & b1w);
                    let (a0, b0, c0) = (fold(a0w, t), fold(b0w, t), fold(c0w, t));
                    let al = fold(a0w ^ a1w, t) + ra;
                    let be = fold(b0w ^ b1w, t) + rb;
                    let ga = fold(c0w ^ c1w, t) + rc;
                    let w = e.at(slice * n_pairs + p);
                    acc = add_arrays(
                        acc,
                        [
                            w * (a0 * b0 + c0),
                            w * (a0 * be + b0 * al + ga),
                            w * (al * be),
                            w * a0,
                            w * b0,
                            w * al,
                            w * be,
                        ],
                    );
                }
                acc
            });
            // A* = a0 + X alpha1 + X^2 r_A, and alike; sum E = 1
            vec![
                s[0],
                s[1],
                rb * s[3] + ra * s[4] + s[2] + rc,
                rb * s[5] + ra * s[6],
                ra * rb,
            ]
        } else {
            let pair_sums = |o: &[[B128; 3]], first: usize, acc: [B128; 3]| {
                let mut acc = acc;
                for (p, pair) in o.as_chunks::<2>().0.iter().enumerate() {
                    let [a0, b0, c0] = pair[0];
                    let [a1, b1, c1] = pair[1];
                    let (da, db) = (a0 + a1, b0 + b1);
                    let w = e.at(first + p);
                    acc = add_arrays(
                        acc,
                        [
                            w * (a0 * b0 + c0),
                            w * (a0 * db + b0 * da + c0 + c1),
                            w * (da * db),
                        ],
                    );
                }
                acc
            };
            let s = if k < self.n_stream {
                let n_pairs = (self.slice() >> k) / 2;
                let cs = &self.cs;
                self.sum_slices(|sc, slice| {
                    self.read(sc, slice);
                    self.fold_rows(sc, cs);
                    pair_sums(&sc.rows[..2 * n_pairs], slice * n_pairs, [B128::ZERO; 3])
                })
            } else {
                self.rows
                    .par_chunks(1 << 13)
                    .enumerate()
                    .map(|(i, o)| pair_sums(o, i << 12, [B128::ZERO; 3]))
                    .reduce(|| [B128::ZERO; 3], add_arrays)
            };
            s.to_vec()
        };
        // eqp (1 + r_k + X) q(X) + mu prefix X
        let lin = B128::ONE + self.r[self.k];
        let mut out = vec![B128::ZERO; q.len() + 1];
        for (d, &c) in q.iter().enumerate() {
            out[d] += self.eqp * lin * c;
            out[d + 1] += self.eqp * c;
        }
        out[1] += self.mu * self.prefix;
        if self.k == 0 {
            self.t0 += clock.elapsed().as_secs_f64();
        }
        out
    }

    fn bind(&mut self, c: B128) {
        let clock = std::time::Instant::now();
        if self.k < self.n_stream {
            self.cs.push(c);
            if self.cs.len() == self.n_stream {
                self.materialize();
            }
        } else {
            self.rows = self
                .rows
                .par_chunks_exact(2)
                .with_min_len(1 << 12)
                .map(|p| std::array::from_fn(|o| p[0][o] + c * (p[0][o] + p[1][o])))
                .collect();
        }
        self.eqp *= B128::ONE + self.r[self.k] + c;
        self.prefix *= c;
        if self.k == 0 {
            self.t0 += clock.elapsed().as_secs_f64();
        }
        self.k += 1;
    }
}

fn cell_values(oracle: &FieldBuffer<P>, from: usize, n: usize) -> Vec<B128> {
    (from..from + n).map(|i| oracle.get(i)).collect()
}

/// Proves `A & B = C` for the operand columns `ab` (`C` derived word by word).
pub fn prove<C: IPProverChannel<B128>>(
    channel: &mut C,
    oracle: &FieldBuffer<P>,
    cells: AndCells,
    ab: &[Vec<Word>; 2],
) -> AndEnd {
    assert_eq!(ab[0].len(), ab[1].len());
    prove_with(channel, oracle, cells, ab, TUNING).expect("in-memory operands are not checked")
}

fn prove_with<C: IPProverChannel<B128>, O: Operands>(
    channel: &mut C,
    oracle: &FieldBuffer<P>,
    cells: AndCells,
    ops: &O,
    tuning: Tuning,
) -> Result<AndEnd> {
    let log_n = ops.len().next_power_of_two().trailing_zeros() as usize;
    let n_stream = log_n.saturating_sub(tuning.log_table).max(1);
    assert!(
        n_stream <= tuning.log_read.min(log_n),
        "a slice of 2^{} words cannot stream {n_stream} rounds",
        tuning.log_read
    );
    let mut steps = Vec::new();
    let mut clock = std::time::Instant::now();
    let mut lap = |name: &'static str| {
        steps.push((name, clock.elapsed().as_secs_f64()));
        clock = std::time::Instant::now();
    };
    let big = channel.sample_many(n_big(log_n));
    let msg = univariate_message(ops, log_n, &big)?;
    let m = cell_values(oracle, cells.m(), 64);
    let sent: Vec<B128> = msg.iter().zip(&m).map(|(&x, &y)| x + y).collect();
    channel.send_many(&sent);
    let z = channel.sample();
    lap("univariate");
    let we = e_weights(z);
    let mu: B128 = we.iter().zip(&m).map(|(&w, &v)| w * v).sum();
    let r = zerocheck_point(big, log_n);
    let mut rounds = Rounds {
        ops,
        pool: Pool::new({
            let n = 1usize << tuning.log_read.min(log_n);
            move || Scratch::new(n)
        }),
        tables: lagrange_byte_tables(&bit_weights(z)),
        rows: Vec::new(),
        cs: Vec::new(),
        n_stream,
        log_read: tuning.log_read,
        log_n,
        r: r.clone(),
        r_op: std::array::from_fn(|o| oracle.get(cells.r(o))),
        mu,
        prefix: B128::ONE,
        eqp: B128::ONE,
        k: 0,
        t0: 0.0,
    };
    let mask = Mask::from_cells(
        &cell_values(oracle, cells.g(), Mask::n_cells(log_n, DEGREE)),
        log_n,
        DEGREE,
    );
    lap("setup");
    let bound = sumcheck::prove(channel, &mut rounds, &mask, log_n);
    let t_rounds = clock.elapsed().as_secs_f64();
    steps.push(("round 0", rounds.t0));
    steps.push(("rounds 1..", t_rounds - rounds.t0));
    let evals = rounds.rows[0];
    channel.send_many(&evals);
    let claim = final_claim(
        cells,
        &r,
        &we,
        &bound.point,
        bound.rho,
        evals,
        bound.final_value,
    );
    Ok(AndEnd {
        z,
        point: bound.point,
        evals,
        claim,
        sent0: sent[0],
        steps,
    })
}

/// [`prove`] on a domain's relations, reading the operand words in slices. Fails if a relation
/// does not hold.
pub fn prove_domain<C: IPProverChannel<B128>>(
    channel: &mut C,
    oracle: &FieldBuffer<P>,
    d: &Domain,
    cells: AndCells,
) -> Result<AndEnd> {
    prove_with(channel, oracle, cells, &DomainOperands(d), TUNING)
}

/// Verifies [`prove`] over `2^log_n` constraint words.
pub fn verify<C: IPVerifierChannel<B128, Elem = B128>>(
    channel: &mut C,
    cells: AndCells,
    log_n: usize,
) -> Result<AndEnd> {
    let err =
        |what: &'static str| move |e: binius_ip::channel::Error| anyhow!("AND-check {what}: {e}");
    let big = channel.sample_many(n_big(log_n));
    let mut values = vec![B128::ZERO; 64];
    values.extend(channel.recv_many(64).map_err(err("univariate"))?);
    let sent0 = values[64];
    let z = channel.sample();
    let claim = skip_domain().extrapolate(&values, &z);
    let (point, rho, final_value) = sumcheck::verify(channel, log_n, DEGREE, claim)?;
    let e = channel.recv_many(3).map_err(err("operands"))?;
    let evals = [e[0], e[1], e[2]];
    let r = zerocheck_point(big, log_n);
    let claim = final_claim(cells, &r, &e_weights(z), &point, rho, evals, final_value);
    Ok(AndEnd {
        z,
        point,
        evals,
        claim,
        sent0,
        steps: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use binius_field::Random;
    use binius_transcript::ProverTranscript;
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    use super::*;
    use crate::{Challenger, relation::eq_table};

    #[test]
    fn extrapolate_is_the_inner_product_with_the_lagrange_weights() {
        let mut rng = StdRng::seed_from_u64(3);
        let z = B128::random(&mut rng);
        let values: Vec<B128> = (0..128).map(|_| B128::random(&mut rng)).collect();
        let w = skip_domain().lagrange_evals(&z);
        let dot: B128 = w.iter().zip(&values).map(|(&a, &b)| a * b).sum();
        assert_eq!(skip_domain().extrapolate(&values, &z), dot);
    }

    /// `sum_y eq(p, y) sum_i lag_i bit_i(w_y)`, bit by bit.
    fn direct(words: &[u64], lag: &[B128; 64], p: &[B128]) -> B128 {
        let eqp = eq_table(p);
        words
            .iter()
            .enumerate()
            .map(|(y, &w)| {
                eqp[y]
                    * (0..64)
                        .filter(|i| w >> i & 1 == 1)
                        .map(|i| lag[i])
                        .sum::<B128>()
            })
            .sum()
    }

    #[test]
    fn the_masked_and_check_verifies_and_its_evals_are_the_folded_operands() {
        for (log_n, seed) in [(1, 1u64), (3, 2), (4, 3), (7, 4)] {
            let mut rng = StdRng::seed_from_u64(seed);
            // fewer words than 2^log_n: the rest read as zero
            let len = (1usize << log_n) - usize::from(log_n > 2);
            let ab: [Vec<Word>; 2] =
                std::array::from_fn(|_| (0..len).map(|_| Word(rng.random())).collect());
            let cells = AndCells { base: 5 };
            let n_elems = (cells.base + AndCells::count(log_n)).next_power_of_two();
            let elems: Vec<B128> = (0..n_elems).map(|_| B128::random(&mut rng)).collect();
            let oracle = FieldBuffer::<P>::from_values(&elems);

            let mut pt = ProverTranscript::new(Challenger::default());
            let pe = prove(&mut pt, &oracle, cells, &ab);
            let mut vt = pt.into_verifier();
            let ve = verify(&mut vt, cells, log_n).expect("honest AND-check verifies");
            assert_eq!((pe.z, &pe.point, pe.evals), (ve.z, &ve.point, ve.evals));
            assert!(ve.claim.holds_on(&oracle), "final claim at log_n {log_n}");

            let lag = bit_weights(ve.z);
            let words = [
                ab[0].iter().map(|w| w.0).collect::<Vec<_>>(),
                ab[1].iter().map(|w| w.0).collect(),
                ab[0].iter().zip(&ab[1]).map(|(x, y)| x.0 & y.0).collect(),
            ];
            let p0 = ve.point[0];
            for (o, w) in words.iter().enumerate() {
                let unmasked = ve.evals[o] + p0 * (B128::ONE + p0) * oracle.get(cells.r(o));
                assert_eq!(unmasked, direct(w, &lag, &ve.point), "operand {o}");
            }
        }
    }

    /// A violated bit on `D` reaches `R` through GF(2) subset sums of `eq(small, b)`,
    /// `b` in `{0,1}^3`; soundness with the fixed small-field coordinates needs every nonempty
    /// subset sum nonzero.
    #[test]
    fn the_fixed_zerocheck_weights_are_independent_over_gf2() {
        // log_n < 3 has no sampled coordinate, so its fixed weights carry soundness alone
        for log_n in 1..=3 {
            let e = eq_table(&zerocheck_point(Vec::new(), log_n));
            assert_eq!(e.len(), 1 << log_n);
            for subset in 1..1usize << e.len() {
                let sum: B128 = (0..e.len())
                    .filter(|b| subset >> b & 1 == 1)
                    .map(|b| e[b])
                    .sum();
                assert_ne!(sum, B128::ZERO, "log_n {log_n} subset {subset:#010b}");
            }
        }
    }

    /// The streamed message is upstream's on the whole columns, for axes below, at and above one
    /// upstream chunk and columns that stop short of the axis.
    #[test]
    fn the_streamed_univariate_message_equals_upstreams() {
        let domain = BinarySubspace::<B8>::with_dim(Word::LOG_BITS + 1);
        let mut rng = StdRng::seed_from_u64(21);
        for (log_n, len) in [
            (1, 2),
            (2, 3),
            (6, 40),
            (7, 65),
            (7, 128),
            (8, 129),
            (8, 256),
            (10, 700),
            (12, 4096),
            (13, 4097),
            (14, 16384),
        ] {
            let ab: [Vec<Word>; 2] =
                std::array::from_fn(|_| (0..len).map(|_| Word(rng.random())).collect());
            let big: Vec<B128> = (0..n_big(log_n)).map(|_| B128::random(&mut rng)).collect();
            let want = univariate_round_message_extension_domain::<B128>(
                log_n, &ab[0], &ab[1], &big, &domain,
            );
            assert_eq!(
                univariate_message(&ab, log_n, &big).unwrap(),
                want,
                "log_n {log_n} len {len}"
            );
        }
    }

    /// Streaming the first rounds in tiny slices leaves the transcript unchanged.
    #[test]
    fn streamed_rounds_leave_the_transcript_unchanged() {
        let mut rng = StdRng::seed_from_u64(31);
        for (log_n, len) in [(1, 2), (5, 20), (8, 255), (10, 1000), (11, 2048)] {
            let ab: [Vec<Word>; 2] =
                std::array::from_fn(|_| (0..len).map(|_| Word(rng.random())).collect());
            let cells = AndCells { base: 3 };
            let n_elems = (cells.base + AndCells::count(log_n)).next_power_of_two();
            let elems: Vec<B128> = (0..n_elems).map(|_| B128::random(&mut rng)).collect();
            let oracle = FieldBuffer::<P>::from_values(&elems);
            let run = |tuning: Tuning| {
                let mut pt = ProverTranscript::new(Challenger::default());
                prove_with(&mut pt, &oracle, cells, &ab, tuning).unwrap();
                pt.finalize()
            };
            let want = run(TUNING);
            for (log_read, log_table) in [(1, 0), (2, 3), (4, 6), (5, 8), (11, 4)] {
                if log_n.saturating_sub(log_table).max(1) > log_read.min(log_n) {
                    continue;
                }
                let tuning = Tuning {
                    log_read,
                    log_table,
                };
                assert_eq!(
                    run(tuning),
                    want,
                    "log_n {log_n} read 2^{log_read} table 2^{log_table}"
                );
            }
        }
    }

    #[test]
    fn a_false_and_rejects_or_breaks_the_final_claim() {
        // one changed univariate value must reject or break the final claim
        let mut rng = StdRng::seed_from_u64(11);
        let log_n = 4;
        let ab: [Vec<Word>; 2] =
            std::array::from_fn(|_| (0..1 << log_n).map(|_| Word(rng.random())).collect());
        let cells = AndCells { base: 0 };
        let n_elems = AndCells::count(log_n).next_power_of_two();
        let elems: Vec<B128> = (0..n_elems).map(|_| B128::random(&mut rng)).collect();
        let oracle = FieldBuffer::<P>::from_values(&elems);
        let mut pt = ProverTranscript::new(Challenger::default());
        prove(&mut pt, &oracle, cells, &ab);
        let mut bytes = pt.finalize();
        // the first 16 bytes are the first univariate value
        bytes[3] ^= 1;
        let mut vt = binius_transcript::VerifierTranscript::new(Challenger::default(), bytes);
        match verify(&mut vt, cells, log_n) {
            Err(_) => {}
            Ok(end) => assert!(!end.claim.holds_on(&oracle)),
        }
    }
}
