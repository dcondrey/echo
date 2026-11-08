//! The uniform wiring of the packed-bit relation as linear claims on `T`.
//!
//! A column of `2^lb` words (bit `i` of word `b` is row `64b + i`) is stored from element
//! `offset`, two words per element (word `2e` in bits 0..63 of element `e`, word `2e + 1` in bits
//! 64..127). Columns of one domain sit back to back, so one term covers a run of them with one
//! coefficient per column (`coeffs`). After the AND-check binds the bit axis at `z` (Lagrange weights `lag`) and the block
//! axis at `p` (`lb` coordinates, low first):
//! - `X = sum_(b,i) eq(p, b) lag[i] bit(64b + i)` is one rank-one [`Term`];
//! - `Y = sum_(b,i) eq(p, b) lag[i] bit(64b + i + 1)`, the row+1 shift with zero fill, is the
//!   in-word part (rank one) plus the word-crossing part `eq(p, b - 1) lag[63] bit(64b)`, which
//!   splits by the trailing zeros `t` of `b` into `lb` rank-one terms:
//!   `eq(p, b - 1) = (1 + p_t) prod_(s<t) p_s eq(p_(t+1..), b >> (t + 1))` for `b = 2^t (mod 2^(t+1))`.

use crate::{
    batch::{BitPart, ClaimSpec, Term},
    B128,
};
use binius_field::Field;

fn eq1(p: B128, bit: usize) -> B128 {
    if bit == 1 {
        p
    } else {
        B128::ONE + p
    }
}

fn block(offset: usize, lb: usize) -> ClaimSpec {
    assert!(
        lb >= 1 && offset % (1 << (lb - 1)) == 0,
        "column must be >= 2 words and aligned"
    );
    ClaimSpec {
        log_len: lb - 1,
        index: offset >> (lb - 1),
    }
}

/// `sum_c coeffs[c] X_c` over the columns from element `offset`, each of `2^lb` words.
pub fn x_term(offset: usize, lb: usize, lag: &[B128; 64], p: &[B128], coeffs: &[B128]) -> Term {
    let table = (0..128)
        .map(|beta| eq1(p[0], beta >> 6) * lag[beta & 63])
        .collect();
    Term {
        block: block(offset, lb),
        bit: BitPart::Table(table),
        elem_point: p[1..lb].to_vec(),
        coeffs: coeffs.to_vec(),
    }
}

/// `sum_c coeffs[c] Y_c` as `1 + lb` terms.
pub fn y_terms(
    offset: usize,
    lb: usize,
    lag: &[B128; 64],
    p: &[B128],
    coeffs: &[B128],
) -> Vec<Term> {
    let in_word = (0..128)
        .map(|beta| {
            let i = beta & 63;
            if i == 0 {
                B128::ZERO
            } else {
                eq1(p[0], beta >> 6) * lag[i - 1]
            }
        })
        .collect();
    let mut terms = vec![Term {
        block: block(offset, lb),
        bit: BitPart::Table(in_word),
        elem_point: p[1..lb].to_vec(),
        coeffs: coeffs.to_vec(),
    }];
    let mut prefix = B128::ONE;
    for t in 0..lb {
        let c = lag[63] * (B128::ONE + p[t]) * prefix;
        prefix *= p[t];
        let mut table = vec![B128::ZERO; 128];
        let elem_point = if t == 0 {
            table[64] = c;
            p[1..lb].to_vec()
        } else {
            table[0] = c;
            let mut q = vec![B128::ZERO; t - 1];
            q.push(B128::ONE);
            q.extend_from_slice(&p[t + 1..lb]);
            q
        };
        terms.push(Term {
            block: block(offset, lb),
            bit: BitPart::Table(table),
            elem_point,
            coeffs: coeffs.to_vec(),
        });
    }
    terms
}

/// Packs a column of words into elements, word `2e` low.
pub fn pack_words(words: &[u64]) -> Vec<B128> {
    words
        .chunks(2)
        .map(|w| B128::new(u128::from(w[0]) | u128::from(*w.get(1).unwrap_or(&0)) << 64))
        .collect()
}

#[cfg(test)]
mod tests {
    use binius_math::FieldBuffer;
    use rand::{rngs::StdRng, RngExt, SeedableRng};

    use super::*;
    use crate::batch::eq_index;

    fn direct(words: &[u64], lag: &[B128; 64], p: &[B128], shift: usize) -> B128 {
        let rows = words.len() * 64;
        let bit = |r: usize| r < rows && words[r / 64] >> (r % 64) & 1 == 1;
        let mut acc = B128::ZERO;
        for r in 0..rows {
            if bit(r + shift) {
                acc += eq_index(p, r / 64) * lag[r % 64];
            }
        }
        acc
    }

    #[test]
    fn terms_match_direct_sums_with_zero_fill() {
        let mut rng = StdRng::seed_from_u64(7);
        for lb in 1..=5 {
            let n = 1usize << lb;
            let cols: Vec<Vec<u64>> = (0..3)
                .map(|_| (0..n).map(|_| rng.random()).collect())
                .collect();
            let lag: [B128; 64] = std::array::from_fn(|_| B128::new(rng.random()));
            let p: Vec<B128> = (0..lb).map(|_| B128::new(rng.random())).collect();
            // the columns sit between junk blocks of the same size: zero fill must not read them
            let junk: Vec<u64> = (0..n).map(|_| rng.random()).collect();
            let mut elems = pack_words(&junk);
            let offset = elems.len();
            for c in &cols {
                elems.extend(pack_words(c));
            }
            for _ in 0..4 {
                elems.extend(pack_words(&junk));
            }
            let t = FieldBuffer::from_values(&elems);
            // the middle column's coefficient is zero: its terms must vanish
            let coeffs = [B128::new(rng.random()), B128::ZERO, B128::new(rng.random())];
            let want = |shift| -> B128 {
                cols.iter()
                    .zip(&coeffs)
                    .map(|(c, &k)| k * direct(c, &lag, &p, shift))
                    .sum()
            };
            let x = x_term(offset, lb, &lag, &p, &coeffs).evaluate(&t);
            assert_eq!(x, want(0), "X at lb = {lb}");
            let y: B128 = y_terms(offset, lb, &lag, &p, &coeffs)
                .iter()
                .map(|term| term.evaluate(&t))
                .sum();
            assert_eq!(y, want(1), "Y at lb = {lb}");
        }
    }
}
