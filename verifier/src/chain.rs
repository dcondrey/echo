//! The chain protocol of the checkpoint binding gadget (draft, "Chain Protocol"): the twelve
//! rounds of Keccak-p[1600, 12] on every row of a chain domain, proven as a layered GKR whose
//! every round state is virtual. Written from the draft's text; the Keccak wiring is derived from
//! FIPS 202 here (round constants by the LFSR, rotation offsets by the rho walk).

use std::rc::Rc;

use anyhow::{Result, anyhow, ensure};
use binius_field::{Field, Rijndael8b};
use binius_ip::channel::IPVerifierChannel;
use binius_math::{BinarySubspace, univariate::EvaluationDomain};

use crate::claims::{Claim, Columns, ElemTable};
use crate::export::Chain;
use crate::public::RowPoint;
use crate::sumcheck;
use crate::{B128, DEGREE_5, eq, eq_scalars, mask_cells, mask_weights};

pub const ROUNDS: usize = 12;
pub const STATE_BITS: usize = 1600;
pub const RATE_BITS: usize = 1344;
/// `2^LOG_C` covers the 1,600 lane bits: the stacked index is `(c, b)`, `b` low.
pub const LOG_C: usize = 11;
/// The fin block: state bit `c` at bit `c mod 128` of element `floor(c / 128)`.
pub const FIN_ELEMS: usize = 13;

/// Mask cells of one round: 128 message masks `M`, the reveal masks `r_L, r_A, r_B`, then the
/// staircase of a sumcheck over `11 + lb` variables at degree 5.
pub const fn round_cells(lb: usize) -> usize {
    128 + 3 + mask_cells(LOG_C + lb, DEGREE_5)
}

/// Cells of a chain: twelve rounds, from the top, then the top claim's mask cell.
pub const fn chain_cells(lb: usize) -> usize {
    ROUNDS * round_cells(lb) + 1
}

/// FIPS 202, Algorithm 5: the round constant bit `rc(t)`.
fn rc_bit(t: usize) -> bool {
    if t.is_multiple_of(255) {
        return true;
    }
    let mut r: u16 = 0x80; // R = 10000000, bit 0 of the standard's string at the top bit here
    for _ in 1..=(t % 255) {
        let r8 = r & 1 == 1;
        r >>= 1;
        if r8 {
            r ^= 0x8E; // taps 0, 4, 5, 6 of the standard's R, bits 7, 3, 2, 1 in this orientation
        }
    }
    r & 0x80 != 0
}

/// The round constant of Keccak-f[1600] round `i` (0-based of 24): bit `2^j - 1` is `rc(j + 7 i)`.
fn round_constant(i: usize) -> u64 {
    (0..=6).fold(0u64, |acc, j| {
        if rc_bit(j + 7 * i) {
            acc | 1 << ((1usize << j) - 1)
        } else {
            acc
        }
    })
}

/// Keccak-p[1600, 12] runs the last twelve rounds of Keccak-f[1600]; layer `k` in `1 ..= 12`
/// is round `11 + k`.
fn iota(k: usize) -> u64 {
    round_constant(11 + k)
}

/// The rotation offsets of rho: FIPS 202, Algorithm 2's walk `(x, y) <- (y, 2x + 3y)` from
/// `(1, 0)`, lane `(x, y)` rotated by `(t + 1)(t + 2) / 2`.
fn rotations() -> [[usize; 5]; 5] {
    let mut rot = [[0usize; 5]; 5];
    let (mut x, mut y) = (1usize, 0usize);
    for t in 0..24 {
        rot[x][y] = (t + 1) * (t + 2) / 2 % 64;
        (x, y) = (y, (2 * x + 3 * y) % 5);
    }
    rot
}

/// Lane bit `c = 64 (x + 5 y) + z`.
const fn idx(x: usize, y: usize, z: usize) -> usize {
    64 * (x + 5 * y) + z
}

const fn pos(c: usize) -> (usize, usize, usize) {
    ((c / 64) % 5, (c / 64) / 5, c % 64)
}

/// The Keccak wiring: for output bit `c` of theta, rho and pi, the eleven input bits whose XOR it
/// is; and chi's two operand positions.
pub struct Wiring {
    support: Vec<[usize; 11]>,
}

impl Wiring {
    pub fn new() -> Self {
        let rot = rotations();
        let support = (0..STATE_BITS)
            .map(|c| {
                // pi: output (x, y) takes lane (x', y') with x = y', y = 2x' + 3y'
                let (x, y, z) = pos(c);
                let (xs, ys) = ((x + 3 * y) % 5, x);
                // rho: by the lane's offset; theta: the column parities of x' - 1 and x' + 1
                // (the latter at z - 1), before rho
                let zs = (z + 64 - rot[xs][ys]) % 64;
                let mut s = [0usize; 11];
                s[0] = idx(xs, ys, zs);
                for yy in 0..5 {
                    s[1 + yy] = idx((xs + 4) % 5, yy, zs);
                    s[6 + yy] = idx((xs + 1) % 5, yy, (zs + 63) % 64);
                }
                s
            })
            .collect();
        Self { support }
    }

    /// `out[c] = abar[c] + iota + (1 + abar[a]) abar[b]`: chi's operand positions `(a, b)`.
    const fn chi(c: usize) -> (usize, usize) {
        let (x, y, z) = pos(c);
        (idx((x + 1) % 5, y, z), idx((x + 2) % 5, y, z))
    }
}

impl Default for Wiring {
    fn default() -> Self {
        Self::new()
    }
}

/// The 128-point domain `D || E` of the univariate skip, as in the AND-check.
fn skip_domain() -> BinarySubspace<B128> {
    BinarySubspace::<Rijndael8b>::with_dim(7).isomorphic::<B128>()
}

/// A claim `sum_c kappa_c out[c](z, p) = v` on a layer's output, `v` completed by the mask cells
/// `corr` of the layer above.
struct LayerClaim {
    z: B128,
    p: Vec<B128>,
    kappa: Vec<B128>,
    v: B128,
    corr: Vec<(usize, B128)>,
}

/// Where a round's cells sit: `M` at `base`, `r_L, r_A, r_B` at `base + 128`, the staircase after.
#[derive(Clone, Copy)]
struct RoundCells {
    base: usize,
}

impl RoundCells {
    const fn m(self, i: usize) -> usize {
        self.base + i
    }
    const fn r(self, o: usize) -> usize {
        self.base + 128 + o
    }
    const fn g(self, k: usize) -> usize {
        self.base + 131 + k
    }
}

/// Reduces `claim` on round `k`'s output to a claim on its input, pushing the two cell claims of
/// the round.
fn verify_round<C: IPVerifierChannel<B128, Elem = B128>>(
    channel: &mut C,
    wiring: &Wiring,
    cells: RoundCells,
    k: usize,
    lb: usize,
    claim: &LayerClaim,
    claims: &mut Vec<Claim>,
) -> Result<LayerClaim> {
    let err = |what: &'static str| move |e: binius_ip::channel::Error| anyhow!("round {what}: {e}");
    let n_vars = LOG_C + lb;
    let domain = skip_domain();
    let sent = channel.recv_many(128).map_err(err("message"))?;
    // the D-side consistency: sum_D L_i(z') (R + M)(i) = v + corr + sum_D L_i(z') M_i
    let lag_prev = domain.reduce_dim(6).lagrange_evals(&claim.z);
    let mut d_claim = Claim::new(
        claim.v
            + lag_prev
                .iter()
                .zip(&sent)
                .map(|(&w, &s)| w * s)
                .sum::<B128>(),
    );
    for (i, &w) in lag_prev.iter().enumerate() {
        d_claim.cell(cells.m(i), w);
    }
    for &(cell, w) in &claim.corr {
        d_claim.cell(cell, w);
    }
    claims.push(d_claim);
    let z = channel.sample();
    let value = domain.extrapolate(&sent, &z);
    let (q, rho, final_value) = sumcheck::verify(channel, n_vars, DEGREE_5, value)?;
    let e = channel.recv_many(3).map_err(err("reveals"))?;
    let (l_star, a_star, b_star) = (e[0], e[1], e[2]);
    // the weight at the bound point: sum_c kappa_c eq(q_c, c) times eq(p, q_b)
    let eq_c = eq_scalars(&q[lb..]);
    let kq: B128 = claim.kappa.iter().zip(&eq_c).map(|(&k, &e)| k * e).sum();
    let wq = kq * eq(&claim.p, &q[..lb]);
    let lag128 = domain.lagrange_evals(&z);
    let prod: B128 = q.iter().copied().product();
    // the final check: w(q) (L* + A* B*) + (prod q) sum_i L128_i(z) M_i + rho g(q) = final
    let mut f_claim = Claim::new(final_value + wq * (l_star + a_star * b_star));
    for (i, &w) in lag128.iter().enumerate() {
        f_claim.cell(cells.m(i), prod * w);
    }
    for (i, w) in mask_weights(&q, DEGREE_5).into_iter().enumerate() {
        f_claim.cell(cells.g(i), rho * w);
    }
    claims.push(f_claim);
    let nu = channel.sample();
    // the next claim on the round's input: L* + nu A* + nu^2 B* = sum over c of eq(q_c, c) times
    // (abar[c] + iota_c) + nu (1 + abar[a]) + nu^2 abar[b], each abar a sum of eleven inputs
    let nu2 = nu * nu;
    let mut kappa = vec![B128::ZERO; STATE_BITS];
    let (mut const_l, mut const_a) = (B128::ZERO, B128::ZERO);
    let rc = iota(k);
    for (c, &e) in eq_c.iter().enumerate().take(STATE_BITS) {
        let (a, b) = Wiring::chi(c);
        for d in wiring.support[c] {
            kappa[d] += e;
        }
        for d in wiring.support[a] {
            kappa[d] += nu * e;
        }
        for d in wiring.support[b] {
            kappa[d] += nu2 * e;
        }
        if c < 64 && rc >> c & 1 == 1 {
            const_l += e;
        }
        const_a += e;
    }
    // the constants are read through the univariate skip: the sum of the 64 Lagrange weights
    let one_z: B128 = domain
        .reduce_dim(6)
        .lagrange_evals(&z)
        .iter()
        .copied()
        .sum();
    let t = q[0] * (B128::ONE + q[0]);
    Ok(LayerClaim {
        z,
        p: q[..lb].to_vec(),
        kappa,
        v: l_star + nu * a_star + nu2 * b_star + (const_l + nu * const_a) * one_z,
        corr: vec![(cells.r(0), t), (cells.r(1), t * nu), (cells.r(2), t * nu2)],
    })
}

/// Verifies the chain of domain `di` whose cells start at `base`: the top claim on the shifted
/// `in` and `block` columns and the fin block, twelve rounds, and the bottom claim on `in`.
pub fn verify<C: IPVerifierChannel<B128, Elem = B128>>(
    channel: &mut C,
    wiring: &Wiring,
    cols: &Columns,
    di: usize,
    chain: &Chain,
    base: usize,
) -> Result<Vec<Claim>> {
    let d = &cols.rel.domains[di];
    let lb = d.lb;
    let mut claims = Vec::with_capacity(2 + 2 * ROUNDS);
    let z = channel.sample();
    let p: Vec<B128> = (0..lb).map(|_| channel.sample()).collect();
    let lambda = channel.sample();
    let mut kappa = vec![B128::ONE; STATE_BITS];
    for c in 1..STATE_BITS {
        kappa[c] = kappa[c - 1] * lambda;
    }
    let v = channel.recv_one().map_err(|e| anyhow!("top claim: {e}"))?;
    let top_cell = base + ROUNDS * round_cells(lb);
    let lag: [B128; 64] = skip_domain()
        .reduce_dim(6)
        .lagrange_evals(&z)
        .try_into()
        .map_err(|_| anyhow!("64 Lagrange weights"))?;
    // the top claim: out_12 = in^(1) + block^(1) on every row but the last, whose output is the
    // fin block; the last row's weight is L_63(z) eq(p, all ones)
    let mut top = Claim::new(v);
    let point = Rc::new(RowPoint {
        bits: lag,
        blocks: p.clone(),
    });
    for (c, &k) in kappa[..STATE_BITS].iter().enumerate() {
        cols.read(&mut top, di, chain.inp + c, 1, k, &point);
    }
    for (c, &k) in kappa[..RATE_BITS].iter().enumerate() {
        cols.read(&mut top, di, chain.block + c, 1, k, &point);
    }
    let w_last = lag[63] * p.iter().copied().product::<B128>();
    let fin_off = cols.place.offsets[chain.fin][0].ok_or_else(|| anyhow!("fin column offset"))?;
    // bit c of the fin block weighs w_last lambda^c: lambda^(128 e) per element and lambda^beta
    // per bit position (128 * 12 < 1600, so every element's first bit has a kappa)
    top.tables.push(ElemTable {
        elem: fin_off,
        coeffs: (0..FIN_ELEMS).map(|e| w_last * kappa[128 * e]).collect(),
        bits: kappa[..128].to_vec(),
    });
    top.cell(top_cell, B128::ONE);
    claims.push(top);
    let mut claim = LayerClaim {
        z,
        p,
        kappa,
        v,
        corr: vec![(top_cell, B128::ONE)],
    };
    for k in (1..=ROUNDS).rev() {
        let cells = RoundCells {
            base: base + (ROUNDS - k) * round_cells(lb),
        };
        claim = verify_round(channel, wiring, cells, k, lb, &claim, &mut claims)?;
    }
    // the bottom claim on the committed inputs
    let mut bottom = Claim::new(claim.v);
    let point = Rc::new(RowPoint {
        bits: skip_domain()
            .reduce_dim(6)
            .lagrange_evals(&claim.z)
            .try_into()
            .map_err(|_| anyhow!("64 Lagrange weights"))?,
        blocks: claim.p.clone(),
    });
    for c in 0..STATE_BITS {
        cols.read(&mut bottom, di, chain.inp + c, 0, claim.kappa[c], &point);
    }
    for &(cell, w) in &claim.corr {
        bottom.cell(cell, w);
    }
    claims.push(bottom);
    ensure!(claims.len() == 2 + 2 * ROUNDS, "chain claim count");
    Ok(claims)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_round_constants_and_rotations_are_the_standard_ones() {
        assert_eq!(round_constant(0), 0x0000_0000_0000_0001);
        assert_eq!(round_constant(1), 0x0000_0000_0000_8082);
        assert_eq!(round_constant(12), 0x0000_0000_8000_808B);
        assert_eq!(round_constant(23), 0x8000_0000_8000_8008);
        let rot = rotations();
        assert_eq!(rot[0][0], 0);
        assert_eq!(rot[1][0], 1);
        assert_eq!(rot[0][2], 3);
        assert_eq!(rot[4][4], 14);
        assert_eq!(rot[2][2], 43);
    }

    /// One round through the bit-level wiring equals the reference round on random states.
    #[test]
    fn the_wiring_reproduces_a_keccak_round() {
        let wiring = Wiring::new();
        let mut s = [0u64; 25];
        for (i, lane) in s.iter_mut().enumerate() {
            *lane = 0x9E37_79B9_7F4A_7C15u64
                .wrapping_mul(i as u64 + 1)
                .rotate_left(i as u32 * 7)
                ^ 0x1234_5678_9ABC_DEF0;
        }
        let bit = |st: &[u64; 25], c: usize| st[c / 64] >> (c % 64) & 1 == 1;
        for k in [1, 5, 12] {
            let mut want = s;
            reference_round(&mut want, iota(k));
            for c in 0..STATE_BITS {
                let abar = |c: usize| {
                    wiring.support[c]
                        .iter()
                        .fold(false, |acc, &d| acc ^ bit(&s, d))
                };
                let (a, b) = Wiring::chi(c);
                let l = abar(c) ^ (c < 64 && iota(k) >> c & 1 == 1);
                let out = l ^ (!abar(a) & abar(b));
                assert_eq!(out, bit(&want, c), "round {k} bit {c}");
            }
        }
    }

    /// FIPS 202 round on the lane array, written from the standard for this test only.
    fn reference_round(s: &mut [u64; 25], rc: u64) {
        let rot = rotations();
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = (0..5).fold(0, |acc, y| acc ^ s[x + 5 * y]);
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
                b[y + 5 * ((2 * x + 3 * y) % 5)] = s[x + 5 * y].rotate_left(rot[x][y] as u32);
            }
        }
        for y in 0..5 {
            for x in 0..5 {
                s[x + 5 * y] = b[x + 5 * y] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
            }
        }
        s[0] ^= rc;
    }

    #[test]
    fn twelve_rounds_of_zero_match_keccak_p_1600_12() {
        // Keccak-p[1600, 12] of the zero state is the last twelve rounds of Keccak-f on a state
        // that is zero before them; check the full Keccak-f zero vector instead, through the
        // same round function.
        let mut s = [0u64; 25];
        for i in 0..24 {
            reference_round(&mut s, round_constant(i));
        }
        assert_eq!(s[0], 0xF125_8F79_40E1_DDE7);
        assert_eq!(s[1], 0x84D5_CCF9_33C0_478A);
    }
}
