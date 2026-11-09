//! Sumcheck over GF(2^128) masked by the characteristic-2 staircase Libra mask (Wave61c):
//! `g(x) = c * prod_j x_j + sum_i g_i(x_i) * prod_(j>i) x_j`, `g_i` of degree `D` with its
//! constant term, where `j > i` are the variables bound after `x_i` (variables bind low first).
//!
//! The prover sends `G = sum_x g(x)` before `rho` is sampled, so `G` cannot absorb a false
//! claim, then per round the coefficients `c0, c2..cD` of `s_i + rho * m_i`, where `c1` follows
//! from the running claim. The mask's coefficients are cells of `T`; `g(point)` is left to the
//! caller as a linear claim on them ([`Mask::weights`]).

use binius_ip::channel::IPVerifierChannel;
use binius_ip_prover::channel::IPProverChannel;

use crate::B128;
use anyhow::{Result, anyhow};
use binius_field::{Field, arithmetic_traits::InvertOrZero};

/// The staircase mask's coefficients, in cell order `c, g[0][0..=D], g[1][0..=D], ...`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mask {
    pub c: B128,
    pub g: Vec<Vec<B128>>,
}

impl Mask {
    pub const fn n_cells(n_vars: usize, degree: usize) -> usize {
        1 + n_vars * (degree + 1)
    }

    pub fn from_cells(cells: &[B128], n_vars: usize, degree: usize) -> Self {
        assert_eq!(cells.len(), Self::n_cells(n_vars, degree));
        Self {
            c: cells[0],
            g: cells[1..]
                .chunks(degree + 1)
                .map(<[B128]>::to_vec)
                .collect(),
        }
    }

    pub fn degree(&self) -> usize {
        self.g[0].len() - 1
    }

    pub fn g_at(&self, i: usize, x: B128) -> B128 {
        self.g[i]
            .iter()
            .rev()
            .fold(B128::ZERO, |acc, &coeff| acc * x + coeff)
    }

    /// `sum_x g(x)` over the cube: `c + g_0(0) + g_0(1)`; every other term cancels.
    pub fn sum(&self) -> B128 {
        self.c + self.g[0][1..].iter().copied().sum::<B128>()
    }

    /// Round `i`'s polynomial `sum over x_(>i) of g(r_(<i), X, x_(>i))` as coefficients, given
    /// `acc = c * prod_(j<i) r_j + sum_(k<i) g_k(r_k) * prod_(k<j<i) r_j`:
    /// `X * acc + g_i(X) + g_(i+1)(0) + g_(i+1)(1)`.
    pub fn round(&self, i: usize, acc: B128) -> Vec<B128> {
        let tail = self
            .g
            .get(i + 1)
            .map_or(B128::ZERO, |g| g[1..].iter().copied().sum());
        let mut coeffs = self.g[i].clone();
        coeffs[0] += tail;
        coeffs[1] += acc;
        coeffs
    }

    pub fn evaluate(&self, point: &[B128]) -> B128 {
        point
            .iter()
            .enumerate()
            .fold(self.c, |acc, (i, &r)| acc * r + self.g_at(i, r))
    }

    /// The weights of `g(point)` over the cells: `c -> prod_j r_j`,
    /// `g_(k,d) -> r_k^d * prod_(j>k) r_j`.
    pub fn weights(point: &[B128], degree: usize) -> Vec<B128> {
        let v = point.len();
        let mut suffix = vec![B128::ONE; v + 1];
        for k in (0..v).rev() {
            suffix[k] = suffix[k + 1] * point[k];
        }
        let mut w = vec![suffix[0]];
        for k in 0..v {
            let mut pow = suffix[k + 1];
            for _ in 0..=degree {
                w.push(pow);
                pow *= point[k];
            }
        }
        w
    }
}

/// One sumcheck instance's prover: the round polynomial's coefficients over the next variable,
/// then binding it.
pub trait RoundProver {
    fn round(&mut self) -> Vec<B128>;
    fn bind(&mut self, r: B128);
}

/// The output both parties share: the bound point and `rho`. The prover also gets `g(point)`.
pub struct Bound {
    pub point: Vec<B128>,
    pub rho: B128,
    pub mask_at_point: B128,
    /// The last round polynomial at the last challenge, the verifier's final value.
    pub final_value: B128,
}

pub fn prove<C: IPProverChannel<B128>>(
    channel: &mut C,
    prover: &mut impl RoundProver,
    mask: &Mask,
    n_vars: usize,
) -> Bound {
    assert_eq!(mask.g.len(), n_vars);
    let degree = mask.degree();
    crate::vector_event!("sumcheck_start", {"variables": n_vars, "degree": degree});
    channel.send_one(mask.sum());
    let rho = channel.sample();
    let mut acc = mask.c;
    let mut final_value = B128::ZERO;
    let mut point = Vec::with_capacity(n_vars);
    for i in 0..n_vars {
        let mut coeffs = prover.round();
        assert!(
            coeffs.len() <= degree + 1,
            "summand degree exceeds the mask degree"
        );
        coeffs.resize(degree + 1, B128::ZERO);
        #[cfg(feature = "transcript-vectors")]
        if i == 0 {
            crate::vector_event!(
                "sumcheck_claim",
                crate::transcript_vectors::fields(&[coeffs[1..].iter().copied().sum()])
            );
        }
        for (c, m) in coeffs.iter_mut().zip(mask.round(i, acc)) {
            *c += rho * m;
        }
        channel.send_one(coeffs[0]);
        channel.send_many(&coeffs[2..]);
        let r = channel.sample();
        final_value = coeffs.iter().rev().fold(B128::ZERO, |v, &c| v * r + c);
        prover.bind(r);
        acc = acc * r + mask.g_at(i, r);
        point.push(r);
    }
    crate::vector_event!(
        "sumcheck_end",
        crate::transcript_vectors::fields(&[final_value])
    );
    Bound {
        point,
        rho,
        mask_at_point: acc,
        final_value,
    }
}

/// Runs the verifier's rounds from `claim`. Returns the bound point, `rho`, and the final value,
/// which must equal `summand(point) + rho * g(point)`.
pub fn verify<C: IPVerifierChannel<B128, Elem = B128>>(
    channel: &mut C,
    n_vars: usize,
    degree: usize,
    claim: B128,
) -> Result<(Vec<B128>, B128, B128)> {
    let err = |e: binius_ip::channel::Error| anyhow!("sumcheck: {e}");
    let mask_sum = channel.recv_one().map_err(err)?;
    let rho = channel.sample();
    let mut cur = claim + rho * mask_sum;
    let mut point = Vec::with_capacity(n_vars);
    for _ in 0..n_vars {
        let c0 = channel.recv_one().map_err(err)?;
        let high = channel.recv_many(degree - 1).map_err(err)?;
        let c1 = cur + high.iter().copied().sum::<B128>();
        let r = channel.sample();
        cur = std::iter::once(c0)
            .chain(std::iter::once(c1))
            .chain(high)
            .rev()
            .fold(B128::ZERO, |acc, c| acc * r + c);
        point.push(r);
    }
    Ok((point, rho, cur))
}

/// The interpolation points `0, 1, ..., degree` as field elements (their binary encodings).
pub fn eval_points(degree: usize) -> Vec<B128> {
    (0..=degree as u128).map(B128::new).collect()
}

/// Coefficients of the polynomial of degree at most `xs.len() - 1` through `(xs[k], ys[k])`.
pub fn interpolate(xs: &[B128], ys: &[B128]) -> Vec<B128> {
    let n = xs.len();
    let mut out = vec![B128::ZERO; n];
    for k in 0..n {
        // Lagrange basis polynomial for k, built as coefficients.
        let mut basis = vec![B128::ONE];
        let mut denom = B128::ONE;
        for (j, &x) in xs.iter().enumerate() {
            if j == k {
                continue;
            }
            let mut next = vec![B128::ZERO; basis.len() + 1];
            for (d, &b) in basis.iter().enumerate() {
                next[d + 1] += b;
                next[d] += b * x;
            }
            basis = next;
            denom *= xs[k] - x;
        }
        let scale = ys[k] * denom.invert_or_zero();
        for (o, b) in out.iter_mut().zip(basis) {
            *o += scale * b;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use rand::{SeedableRng, rngs::StdRng};

    use super::*;
    use binius_field::Random;

    fn eval(c: &[B128], x: B128) -> B128 {
        c.iter().rev().fold(B128::ZERO, |acc, &k| acc * x + k)
    }

    #[test]
    fn interpolation_recovers_the_polynomial() {
        let mut rng = StdRng::seed_from_u64(1);
        let c: Vec<B128> = (0..6).map(|_| B128::random(&mut rng)).collect();
        let xs = eval_points(5);
        let ys: Vec<B128> = xs.iter().map(|&x| eval(&c, x)).collect();
        assert_eq!(interpolate(&xs, &ys), c);
    }

    /// `sum over x_(>i) of f(r_(<i), X, x_(>i))` by brute force.
    fn cube_round(f: impl Fn(&[B128]) -> B128, bound: &[B128], x: B128, v: usize) -> B128 {
        let rest = v - bound.len() - 1;
        (0..1usize << rest)
            .map(|b| {
                let mut pt = bound.to_vec();
                pt.push(x);
                pt.extend((0..rest).map(|j| {
                    if b >> j & 1 == 1 {
                        B128::ONE
                    } else {
                        B128::ZERO
                    }
                }));
                f(&pt)
            })
            .sum()
    }

    fn random_mask(rng: &mut StdRng, v: usize, d: usize) -> Mask {
        let cells: Vec<B128> = (0..Mask::n_cells(v, d))
            .map(|_| B128::random(&mut *rng))
            .collect();
        Mask::from_cells(&cells, v, d)
    }

    #[test]
    fn the_staircase_rounds_match_brute_force_and_every_round_depends_on_the_mask() {
        for (v, d) in [(5, 2), (4, 5), (1, 3)] {
            let mut rng = StdRng::seed_from_u64(9 + v as u64);
            let mask = random_mask(&mut rng, v, d);
            let other = random_mask(&mut rng, v, d);
            let xs = eval_points(d + 1);
            let at = |p: &[B128]| mask.evaluate(p);
            let total = cube_round(at, &[], B128::ZERO, v) + cube_round(at, &[], B128::ONE, v);
            assert_eq!(total, mask.sum());

            let point: Vec<B128> = (0..v).map(|_| B128::random(&mut rng)).collect();
            let (mut acc, mut acc_other) = (mask.c, other.c);
            for i in 0..v {
                let round = mask.round(i, acc);
                for &x in &xs {
                    assert_eq!(
                        eval(&round, x),
                        cube_round(at, &point[..i], x, v),
                        "v={v} d={d} round {i}"
                    );
                }
                assert_ne!(
                    round,
                    other.round(i, acc_other),
                    "round {i} must depend on the mask"
                );
                acc = acc * point[i] + mask.g_at(i, point[i]);
                acc_other = acc_other * point[i] + other.g_at(i, point[i]);
            }
            assert_eq!(acc, mask.evaluate(&point));
            let flat: Vec<B128> = std::iter::once(mask.c)
                .chain(mask.g.iter().flatten().copied())
                .collect();
            let dot: B128 = Mask::weights(&point, d)
                .iter()
                .zip(&flat)
                .map(|(w, c)| *w * *c)
                .sum();
            assert_eq!(dot, acc);
        }
    }

    #[test]
    fn control_a_plain_separable_mask_leaves_rounds_before_the_last_unmasked_in_x() {
        // g(x) = c + sum_i g_i(x_i). Round v - 2 alone gets the constant g_(v-1)(0) + g_(v-1)(1)
        // from its one free variable; no round before the last gets an X-dependent term.
        let v = 5;
        let mut rng = StdRng::seed_from_u64(10);
        let c = B128::random(&mut rng);
        let g: Vec<[B128; 3]> = (0..v)
            .map(|_| std::array::from_fn(|_| B128::random(&mut rng)))
            .collect();
        let plain = |p: &[B128]| {
            c + p
                .iter()
                .zip(&g)
                .map(|(&x, gi)| gi[0] + x * (gi[1] + x * gi[2]))
                .sum::<B128>()
        };
        let point: Vec<B128> = (0..v).map(|_| B128::random(&mut rng)).collect();
        for i in 0..v - 1 {
            let at0 = cube_round(plain, &point[..i], B128::ZERO, v);
            for x in [B128::ONE, B128::new(7)] {
                assert_eq!(cube_round(plain, &point[..i], x, v), at0, "round {i}");
            }
            let expect = if i == v - 2 {
                g[v - 1][1] + g[v - 1][2]
            } else {
                B128::ZERO
            };
            assert_eq!(at0, expect, "round {i}");
        }
        let last = &point[..v - 1];
        assert_ne!(
            cube_round(plain, last, B128::new(7), v),
            cube_round(plain, last, B128::ZERO, v)
        );
    }
}
