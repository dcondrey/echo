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
use binius_field::{Field, Rijndael8b as B8};
use binius_ip::channel::IPVerifierChannel;
use binius_ip_prover::channel::IPProverChannel;
use binius_math::{univariate::EvaluationDomain, BinarySubspace, FieldBuffer};
use binius_prover::protocols::bitand::sumcheck_round_messages::univariate_round_message_extension_domain;
use binius_utils::rayon::prelude::*;
use binius_verifier::config::PROVER_SMALL_FIELD_ZEROCHECK_CHALLENGES;

use anyhow::{anyhow, ensure, Result};

use crate::{
    batch::{eq, Claim, EqIndex, Term},
    relation::{lagrange_byte_tables, operand_word, Domain},
    sumcheck::{self, Mask, RoundProver},
    B128, P,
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

/// The rounds over `y`, low coordinate first. With `eq(r, y)` split as
/// `eq(r_(<k), c_(<k)) eq(r_k, X) E_k(y_(>k))`, round `k` sums `q(X) = sum E_k (A* B* + C*)` in
/// coefficient form and multiplies by `eq(r_k, X) = 1 + r_k + X`. Round 0 folds the operand words
/// on the fly (`fold` is linear over XOR, so `Op(X) = fold(w_0) + X fold(w_0 ^ w_1)`); binding it
/// materializes the half-size tables with `Op* = Op + c_0 (1 + c_0) r_Op` folded in.
struct Rounds<'a> {
    words: [&'a [Word]; 2],
    tables: [[B128; 256]; 8],
    /// `(A*, B*, C*)` per row after round 0.
    ops: Vec<[B128; 3]>,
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

impl Rounds<'_> {
    /// Round 0's words of pair `i`: `(A, B, C)` at rows `2i`, `2i + 1`, zero past the end.
    #[inline]
    fn pair(&self, i: usize) -> [[u64; 2]; 3] {
        let [a, b] = self.words;
        let at = |t: &[Word], j: usize| t.get(j).map_or(0, |w| w.0);
        let (a0, a1, b0, b1) = (at(a, 2 * i), at(a, 2 * i + 1), at(b, 2 * i), at(b, 2 * i + 1));
        [[a0, a1], [b0, b1], [a0 & b0, a1 & b1]]
    }
}

impl RoundProver for Rounds<'_> {
    fn round(&mut self) -> Vec<B128> {
        let clock = std::time::Instant::now();
        // E_k = eq(r_(>k), .) as two half tables, one product per pair, never materialised
        let e = EqIndex::new(&self.r[self.k + 1..]);
        let n_pairs = 1usize << (self.log_n - 1 - self.k);
        let q: Vec<B128> = if self.k == 0 {
            let [ra, rb, rc] = self.r_op;
            let t = &self.tables;
            // P00, P01, P11, sum E a0, sum E b0, sum E alpha1, sum E beta1
            let s = (0..n_pairs)
                .into_par_iter()
                .with_min_len(1 << 12)
                .fold(
                    || [B128::ZERO; 7],
                    |acc, i| {
                        let [[a0w, a1w], [b0w, b1w], [c0w, c1w]] = self.pair(i);
                        let (a0, b0, c0) = (fold(a0w, t), fold(b0w, t), fold(c0w, t));
                        let al = fold(a0w ^ a1w, t) + ra;
                        let be = fold(b0w ^ b1w, t) + rb;
                        let ga = fold(c0w ^ c1w, t) + rc;
                        let w = e.at(i);
                        add_arrays(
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
                        )
                    },
                )
                .reduce(|| [B128::ZERO; 7], add_arrays);
            // A* = a0 + X alpha1 + X^2 r_A, and alike; sum E = 1
            vec![
                s[0],
                s[1],
                rb * s[3] + ra * s[4] + s[2] + rc,
                rb * s[5] + ra * s[6],
                ra * rb,
            ]
        } else {
            let o = &self.ops;
            let s = (0..n_pairs)
                .into_par_iter()
                .with_min_len(1 << 12)
                .fold(
                    || [B128::ZERO; 3],
                    |acc, i| {
                        let [a0, b0, c0] = o[2 * i];
                        let [a1, b1, c1] = o[2 * i + 1];
                        let (da, db) = (a0 + a1, b0 + b1);
                        let w = e.at(i);
                        add_arrays(
                            acc,
                            [
                                w * (a0 * b0 + c0),
                                w * (a0 * db + b0 * da + c0 + c1),
                                w * (da * db),
                            ],
                        )
                    },
                )
                .reduce(|| [B128::ZERO; 3], add_arrays);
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
        if self.k == 0 {
            let t = &self.tables;
            let kappa = self.r_op.map(|r| c * (B128::ONE + c) * r);
            self.ops = (0..1usize << (self.log_n - 1))
                .into_par_iter()
                .with_min_len(1 << 12)
                .map(|i| {
                    let p = self.pair(i);
                    std::array::from_fn(|o| {
                        fold(p[o][0], t) + c * fold(p[o][0] ^ p[o][1], t) + kappa[o]
                    })
                })
                .collect();
        } else {
            self.ops = self
                .ops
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
    let [a, b] = ab;
    assert_eq!(a.len(), b.len());
    let log_n = a.len().next_power_of_two().trailing_zeros() as usize;
    let mut steps = Vec::new();
    let mut clock = std::time::Instant::now();
    let mut lap = |name: &'static str| {
        steps.push((name, clock.elapsed().as_secs_f64()));
        clock = std::time::Instant::now();
    };
    let big = channel.sample_many(n_big(log_n));
    let msg = univariate_round_message_extension_domain::<B128>(
        log_n,
        a,
        b,
        &big,
        &BinarySubspace::<B8>::with_dim(Word::LOG_BITS + 1),
    );
    let m = cell_values(oracle, cells.m(), 64);
    let sent: Vec<B128> = msg.iter().zip(&m).map(|(&x, &y)| x + y).collect();
    channel.send_many(&sent);
    let z = channel.sample();
    lap("univariate");
    let we = e_weights(z);
    let mu: B128 = we.iter().zip(&m).map(|(&w, &v)| w * v).sum();
    let r = zerocheck_point(big, log_n);
    let mut rounds = Rounds {
        words: [a, b],
        tables: lagrange_byte_tables(&bit_weights(z)),
        ops: Vec::new(),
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
    let evals = rounds.ops[0];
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
    AndEnd {
        z,
        point: bound.point,
        evals,
        claim,
        sent0: sent[0],
        steps,
    }
}

/// The A and B operand columns of a domain, constraint `(j << lb) + b`.
pub(crate) fn operand_columns(d: &Domain) -> Result<[Vec<Word>; 2]> {
    let nb = d.n_blocks();
    let n = d.rels.len() << d.lb;
    let (mut a, mut b) = (vec![Word(0); n], vec![Word(0); n]);
    a.par_chunks_exact_mut(nb)
        .zip(b.par_chunks_exact_mut(nb))
        .zip(d.rels.par_iter())
        .enumerate()
        .try_for_each(|(j, ((aj, bj), r))| {
            for blk in 0..nb {
                let (av, bv, cv) = (
                    operand_word(d, &r[0], blk),
                    operand_word(d, &r[1], blk),
                    operand_word(d, &r[2], blk),
                );
                ensure!(
                    av & bv == cv,
                    "{}: relation {j} fails on block {blk}",
                    d.name
                );
                aj[blk] = Word(av);
                bj[blk] = Word(bv);
            }
            Ok(())
        })?;
    Ok([a, b])
}

/// [`prove`] on a domain's relations, building its operand columns first (steps include
/// `operands`). Fails if a relation does not hold.
pub fn prove_domain<C: IPProverChannel<B128>>(
    channel: &mut C,
    oracle: &FieldBuffer<P>,
    d: &Domain,
    cells: AndCells,
) -> Result<AndEnd> {
    let clock = std::time::Instant::now();
    let cols = operand_columns(d)?;
    let operands = clock.elapsed().as_secs_f64();
    let mut end = prove(channel, oracle, cells, &cols);
    end.steps.insert(0, ("operands", operands));
    Ok(end)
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
    use rand::{rngs::StdRng, RngExt, SeedableRng};

    use super::*;
    use crate::{relation::eq_table, Challenger};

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
            for o in 0..3 {
                let unmasked = ve.evals[o] + p0 * (B128::ONE + p0) * oracle.get(cells.r(o));
                assert_eq!(unmasked, direct(&words[o], &lag, &ve.point), "operand {o}");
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
                let sum: B128 = (0..e.len()).filter(|b| subset >> b & 1 == 1).map(|b| e[b]).sum();
                assert_ne!(sum, B128::ZERO, "log_n {log_n} subset {subset:#010b}");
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
