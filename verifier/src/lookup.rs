//! A lookup's leaf placement, public factor and leaf claim (draft, "Masked Lookup Tree").

use std::rc::Rc;

use anyhow::{ensure, Result};
use binius_field::{arithmetic_traits::Square, Field};

use crate::claims::{Claim, Columns};
use crate::export::{Block, Lookup, PublicRun, Relation};
use crate::public::RowPoint;
use crate::tree::{z_factor, TreeCells, TreeEnd};
use crate::{eq1, eq_index, eq_scalars, B128};

/// Where each block's leaves start on its side, and the leaf-space dimension `n`.
pub struct Placement {
    pub n: usize,
    pub offsets: [Vec<usize>; 2],
}

/// `log2` of a block's leaves: its domain's rows, or its prefix.
pub fn log_rows(blk: &Block, lk: &Lookup, rel: &Relation) -> usize {
    blk.rows_log
        .unwrap_or_else(|| 6 + rel.domains[lk.sets[blk.set].0].lb)
}

/// Blocks largest first (ties in block order) at aligned offsets; `n` is the least dimension
/// with room for one more leaf on either side.
pub fn placement(lk: &Lookup, rel: &Relation) -> Placement {
    let mut n = 1;
    let offsets = std::array::from_fn(|s| {
        let side = &lk.sides[s];
        let mut order: Vec<usize> = (0..side.len()).collect();
        order.sort_by_key(|&i| std::cmp::Reverse(log_rows(&side[i], lk, rel)));
        let mut offs = vec![0usize; side.len()];
        let mut next = 0usize;
        for i in order {
            offs[i] = next;
            next += 1 << log_rows(&side[i], lk, rel);
        }
        n = n.max((next + 1).next_power_of_two().trailing_zeros() as usize);
        offs
    });
    Placement { n, offsets }
}

/// The product of `F` over the public rows kept out of the tree.
pub fn public_factor(runs: &[PublicRun], width: usize, gamma: B128, alpha: B128) -> B128 {
    let mut pows = Vec::with_capacity(width);
    let mut x = B128::ONE;
    for _ in 0..width {
        pows.push(x);
        x *= alpha;
    }
    let bits_of = |value: u64, at: usize, w: usize| -> B128 {
        (0..w)
            .filter(|j| value >> j & 1 == 1)
            .map(|j| pows[at + j])
            .sum()
    };
    let mut prod = B128::ONE;
    for r in runs {
        let base = r
            .value
            .iter()
            .zip(&pows)
            .filter(|(b, _)| **b)
            .fold(gamma, |acc, (_, &p)| acc + p);
        for a in r.start..r.start + r.count {
            prod *= base + bits_of(a, r.addr.0, r.addr.1) + bits_of(a + r.ts.2, r.ts.0, r.ts.1);
        }
    }
    prod
}

fn square_times(mut x: B128, t: u32) -> B128 {
    for _ in 0..t {
        x = x.square();
    }
    x
}

/// The leaf claim `(1 + c_w) V_N(p) + Z_N(p) R_N(p_c, c_w) = h(c_w)`, with `V_N` the multilinear of
/// the bottom layer over `(s, z, c)`: affine in the columns' bits, `delta` and `R_N`.
pub fn leaf_claim(
    cols: &Columns,
    lk: &Lookup,
    pl: &Placement,
    cells: &TreeCells,
    gamma: B128,
    alpha: B128,
    end: &TreeEnd,
) -> Result<Claim> {
    let rel = cols.rel;
    let n = pl.n;
    let p = &end.point;
    ensure!(p.len() == n + 2, "{}: bottom point length", lk.name);
    let (p0, pz, pc) = (p[0], &p[1..=n], p[n + 1]);
    let lead = B128::ONE + end.cw;
    let depth = n + 1;
    // constants of V_N go to the right-hand side; in characteristic 2 that is an addition
    let mut claim = Claim::new(end.h_cw);
    let zn = z_factor(&p[..depth]);
    for (k, w) in [B128::ONE, pc, end.cw, pc * end.cw].into_iter().enumerate() {
        claim.cell(cells.r[depth] + k, zn * w);
    }
    // the last leaf of both sides: u = 1 + delta, v = 1; the two side selectors sum to one
    let eq_last = eq_index(pz, (1u64 << n) - 1);
    claim.cell(cells.delta, lead * eq_last * (B128::ONE + pc));
    claim.value += lead * eq_last;
    let max_twist = lk
        .sides
        .iter()
        .flatten()
        .map(|b| b.twist)
        .max()
        .unwrap_or(0);
    let width = lk.sets[0].1.len();
    let twisted: Vec<(B128, Vec<B128>)> = (0..=max_twist)
        .map(|t| {
            let at = square_times(alpha, t);
            let mut pows = Vec::with_capacity(width);
            let mut x = B128::ONE;
            for _ in 0..width {
                pows.push(x);
                x *= at;
            }
            (square_times(gamma, t), pows)
        })
        .collect();
    let bits: [B128; 64] = eq_scalars(&pz[..6]).try_into().expect("64 row weights");
    for (s, side) in lk.sides.iter().enumerate() {
        let sel = eq1(p0, s == 1);
        for (i, blk) in side.iter().enumerate() {
            let a = log_rows(blk, lk, rel);
            ensure!(a >= 7 && a <= n, "{}: block of 2^{a} leaves", lk.name);
            let (d, forms) = &lk.sets[blk.set];
            let off = pl.offsets[s][i];
            let base = lead * sel * eq_index(&pz[a..], (off >> a) as u64);
            let point = Rc::new(RowPoint {
                bits,
                blocks: pz[6..a].to_vec(),
            });
            // u at c = 0: the gate, or 1; the sum of eq over the block's rows is one
            let cu = base * (B128::ONE + pc);
            match &blk.gate {
                None => claim.value += cu,
                Some((reads, k)) => {
                    if *k {
                        claim.value += cu;
                    }
                    for &(c, sh) in reads {
                        cols.read(&mut claim, *d, c, sh, cu, &point);
                    }
                }
            }
            // v at c = 1: 1 + F(row) under the block's twist
            let (gamma_t, pows) = &twisted[blk.twist as usize];
            let cv = base * pc;
            claim.value += cv * (B128::ONE + *gamma_t);
            for (coord, (reads, k)) in forms.iter().enumerate() {
                let w = cv * pows[coord];
                if *k {
                    claim.value += w;
                }
                for &(c, sh) in reads {
                    cols.read(&mut claim, *d, c, sh, w, &point);
                }
            }
        }
    }
    Ok(claim)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_public_factor_is_the_product_over_the_rows() {
        let gamma = B128::new(3);
        let alpha = B128::new(5);
        let run = PublicRun {
            start: 2,
            count: 3,
            value: vec![true, false, true, false, false, false],
            addr: (1, 2),
            ts: (3, 3, 1),
        };
        let f = |coords: [bool; 6]| -> B128 {
            let mut acc = gamma;
            let mut pow = B128::ONE;
            for c in coords {
                if c {
                    acc += pow;
                }
                pow *= alpha;
            }
            acc
        };
        // rows 2, 3, 4: addr bits of a at 1..3, ts bits of a + 1 at 3..6
        let row = |a: u64| {
            let mut c = [true, false, true, false, false, false];
            for j in 0..2 {
                c[1 + j] ^= a >> j & 1 == 1;
            }
            for j in 0..3 {
                c[3 + j] ^= (a + 1) >> j & 1 == 1;
            }
            f(c)
        };
        assert_eq!(
            public_factor(&[run], 6, gamma, alpha),
            row(2) * row(3) * row(4)
        );
    }
}
