//! Build-order step 3: the multiset equality of two sides' rows by a masked grand-product GKR.
//!
//! Each side has `K` bit-packed columns over `2^n` rows. Row `z >= 1` of side `s` has the leaf
//! fingerprint `gamma + sum_i alpha^i val_(s,i)(z)`, with each value embedded in GF(2^128) by
//! its bits. Leaf 0 of both trees is the shared mask cell `delta`, so the roots are
//! `delta * prod(side)`, and row 0 of every column is ignored. The verifier rejects unequal roots
//! and a zero root; a nonzero root forces `delta != 0`.
//!
//! The two trees are batched under a selector `s`, the lowest coordinate of every layer.
//! Layer `j` (coordinates `s, z_1..z_j`, child bit `z_j` on top) is replaced by the Wave60n
//! masked layer `W_j = V_j + Z_j * S_j(z_j)`, with `Z_j = prod over (s, z_1..z_(j-1)) of
//! t(1 + t)`, `S_j(u) = R_j(u, 0) + R_j(u, 1)` and the committed bilinear mask
//! `R_j(u, w) = a + b u + c w + d u w`. A claim `W_j(r)` is reduced by a sumcheck over `(x, w)` of
//! `(1 + w) eq(r, x) W_(j+1)(x, 0) W_(j+1)(x, 1) + eq(0, x) Z_j(r) R_j(r_j, w)`, masked by a
//! staircase of degree [`LAYER_DEGREE`]. `Z_(j+1)(x)` vanishes while any `x` coordinate is still
//! Boolean, so only the last `x` round sees it. Each final check that needs a mask value becomes a
//! [`Claim`] on mask cells; the leaf check becomes a claim on the columns, `delta` and `R_n`.

use binius_ip::channel::IPVerifierChannel;
use binius_ip_prover::channel::IPProverChannel;
use binius_utils::rayon::prelude::*;

use super::*;
use crate::{
    batch::{EqIndex, basis_table, eq, BitPart, Claim, ClaimSpec, Term},
    sumcheck::{self, Mask, RoundProver},
};

/// Degree of the layer sumcheck's summand in its last `x` round:
/// `eq (1) * W(·, 0) (2) * W(·, 1) (2)`.
pub const LAYER_DEGREE: usize = 5;

/// A bit-packed column of `2^n` values of `2^log_bits` bits. Bit `b` of row `z` is bit
/// `b | (z mod 2^(7 - log_bits)) << log_bits` of element `z >> (7 - log_bits)` of its block of
/// `2^(n + log_bits - 7)` elements at `index`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Column {
    pub index: usize,
    pub log_bits: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shape {
    pub n: usize,
    pub sides: [Vec<Column>; 2],
}

impl Shape {
    pub fn check(&self, layout: &Layout) -> Result<()> {
        ensure!(
            self.n >= 1 && self.n <= layout.log_elems + LOG_PACKING,
            "row count 2^{}",
            self.n
        );
        ensure!(
            !self.sides[0].is_empty() && self.sides[0].len() == self.sides[1].len(),
            "column counts"
        );
        for c in self.sides.iter().flatten() {
            ensure!(
                c.log_bits <= LOG_PACKING && self.n + c.log_bits >= LOG_PACKING,
                "column bit width"
            );
            ensure!(
                self.block(c).range().end <= layout.witness_capacity(),
                "column block {:?} reaches the mask or pad",
                self.block(c).range()
            );
        }
        ensure!(
            layout.extra_cells >= Cells::count(self.n),
            "layout lacks the GKR mask cells"
        );
        Ok(())
    }

    pub const fn block(&self, c: &Column) -> ClaimSpec {
        ClaimSpec {
            log_len: self.n + c.log_bits - LOG_PACKING,
            index: c.index,
        }
    }

    pub(crate) fn bytes(&self) -> Vec<u8> {
        let mut b = (self.n as u64).to_le_bytes().to_vec();
        b.extend_from_slice(&(self.sides[0].len() as u64).to_le_bytes());
        for c in self.sides.iter().flatten() {
            b.extend_from_slice(&(c.index as u64).to_le_bytes());
            b.extend_from_slice(&(c.log_bits as u64).to_le_bytes());
        }
        b
    }
}

/// Writes `values` (row 0 first) into column `c` of `elems`.
pub fn place_column(elems: &mut [B128], shape: &Shape, c: &Column, values: &[u128]) {
    assert_eq!(values.len(), 1 << shape.n);
    let start = shape.block(c).range().start;
    let row_bits = LOG_PACKING - c.log_bits;
    let width = 1usize << c.log_bits;
    for (z, &v) in values.iter().enumerate() {
        assert!(
            width == 128 || v >> width == 0,
            "value exceeds the column width"
        );
        let e = &mut elems[start + (z >> row_bits)];
        let shift = (z & ((1 << row_bits) - 1)) << c.log_bits;
        *e = B128::new(u128::from(*e) | v << shift);
    }
}

pub(crate) fn read_column(oracle: &FieldBuffer<P>, shape: &Shape, c: &Column) -> Vec<B128> {
    let start = shape.block(c).range().start;
    let row_bits = LOG_PACKING - c.log_bits;
    let mask = if c.log_bits == LOG_PACKING {
        u128::MAX
    } else {
        (1u128 << (1 << c.log_bits)) - 1
    };
    (0..1usize << shape.n)
        .map(|z| {
            let e = u128::from(oracle.get(start + (z >> row_bits)));
            B128::new(e >> ((z & ((1 << row_bits) - 1)) << c.log_bits) & mask)
        })
        .collect()
}

/// The GKR's mask cells in the layout's extra region: `delta`, then each layer sumcheck's
/// staircase mask `g_j` (j = 0..n), then `R_j = (a, b, c, d)` (j = 1..=n).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cells {
    pub delta: usize,
    pub g: Vec<usize>,
    pub r: Vec<usize>,
}

const fn layer_vars(j: usize) -> usize {
    j + 1 + if j >= 1 { 1 } else { 0 }
}

impl Cells {
    pub fn new(base: usize, n: usize) -> Self {
        let delta = base;
        let mut next = base + 1;
        let g = (0..n)
            .map(|j| {
                let at = next;
                next += Mask::n_cells(layer_vars(j), LAYER_DEGREE);
                at
            })
            .collect();
        // r[j] for j = 1..=n; r[0] is unused.
        let r = (0..=n)
            .map(|j| {
                if j == 0 {
                    usize::MAX
                } else {
                    next + 4 * (j - 1)
                }
            })
            .collect();
        Self { delta, g, r }
    }

    pub fn count(n: usize) -> usize {
        1 + (0..n)
            .map(|j| Mask::n_cells(layer_vars(j), LAYER_DEGREE))
            .sum::<usize>()
            + 4 * n
    }
}

fn r_mask(oracle: &FieldBuffer<P>, cells: &Cells, j: usize) -> [B128; 4] {
    std::array::from_fn(|k| oracle.get(cells.r[j] + k))
}

/// `Z` over coordinates: `prod t(1 + t)`.
pub(crate) fn z_factor(coords: &[B128]) -> B128 {
    coords.iter().map(|&t| t * (B128::ONE + t)).product()
}

/// `sum_i alpha^i val_i` over the side's columns, at every row; leaf 0 is `delta`.
fn leaves(
    oracle: &FieldBuffer<P>,
    shape: &Shape,
    cells: &Cells,
    gamma: B128,
    alpha: B128,
) -> [Vec<B128>; 2] {
    let delta = oracle.get(cells.delta);
    std::array::from_fn(|s| {
        let mut out = vec![gamma; 1 << shape.n];
        let mut a = B128::ONE;
        for c in &shape.sides[s] {
            for (o, v) in out.iter_mut().zip(read_column(oracle, shape, c)) {
                *o += a * v;
            }
            a *= alpha;
        }
        out[0] = delta;
        out
    })
}

/// `V_j` over `(s, z_1..z_j)`, index `s + 2 * z`, for `j = 0..=n`.
fn layers(leaves: &[Vec<B128>; 2]) -> Vec<Vec<B128>> {
    let bottom = (0..leaves[0].len() << 1)
        .map(|i| leaves[i & 1][i >> 1])
        .collect();
    tree_layers(bottom, false)
}

/// The layers above `bottom` (over `(s, z_1..z_N)`, child bit `z_N` on top): each node is the
/// product of its children, except that with `plus_one_last` the lowest combine is `1 + a * b`.
pub(crate) fn tree_layers(bottom: Vec<B128>, plus_one_last: bool) -> Vec<Vec<B128>> {
    let n = bottom.len().trailing_zeros() as usize - 1;
    let mut v = vec![Vec::new(); n + 1];
    v[n] = bottom;
    for j in (0..n).rev() {
        let half = v[j + 1].len() / 2;
        let (lo, hi) = v[j + 1].split_at(half);
        let one = if plus_one_last && j == n - 1 {
            B128::ONE
        } else {
            B128::ZERO
        };
        v[j] = lo.par_iter().zip(hi).map(|(&a, &b)| one + a * b).collect();
    }
    v
}

/// The prover of layer `j`'s sumcheck.
struct LayerProver {
    m: usize,
    has_w: bool,
    /// The layer's point (the `m` cube coordinates) and `prod eq(r_k, c_k)` over the bound ones;
    /// `E_k` is never materialised.
    point: Vec<B128>,
    ec: B128,
    a: Vec<B128>,
    b: Vec<B128>,
    /// `S_(j+1)(0)`, `S_(j+1)(1)`.
    s0: B128,
    s1: B128,
    /// `Z_j(r)`, and `R_j(r_j, w) = r_lo + w r_hi`.
    z_r: B128,
    r_lo: B128,
    r_hi: B128,
    /// `prod (1 + c)` and `prod c(1 + c)` over the bound `x` coordinates.
    eq0: B128,
    zp: B128,
    k: usize,
}

impl RoundProver for LayerProver {
    fn round(&mut self) -> Vec<B128> {
        if self.k == self.m {
            // The w round, linear: (1 + w) E e0 e1 + eq0 Z_j(r) R_j(r_j, w).
            let main = self.ec * (self.a[0] + self.zp * self.s0) * (self.b[0] + self.zp * self.s1);
            let mask = self.eq0 * self.z_r;
            return vec![main + mask * self.r_lo, main + mask * self.r_hi];
        }
        let last = self.k == self.m - 1;
        // Per pair i the summand is E(X) A(X) B(X) with E linear and, on the last cube round,
        // A(X) = a_0 + (da + z s_0) X + z s_0 X^2 for z = Z(r) (X (1 + X) = X + X^2); one pass
        // accumulates the six coefficients instead of six passes evaluating at the points.
        let (zs0, zs1) = if last {
            (self.zp * self.s0, self.zp * self.s1)
        } else {
            (B128::ZERO, B128::ZERO)
        };
        let (a, b) = (&self.a, &self.b);
        let eqi = EqIndex::new(&self.point[self.k + 1..]);
        let (c1, c0) = (self.ec, self.ec * (B128::ONE + self.point[self.k]));
        let zero = [B128::ZERO; 6];
        let mut coeffs = (0..a.len() / 2)
            .into_par_iter()
            .with_min_len(1 << 12)
            .fold(
                || zero,
                |mut acc, i| {
                    let w = eqi.at(i);
                    let (e0, e1) = (c0 * w, c1 * w);
                    let (a0, a1) = (a[2 * i], a[2 * i] + a[2 * i + 1] + zs0);
                    let (b0, b1) = (b[2 * i], b[2 * i] + b[2 * i + 1] + zs1);
                    let p0 = e0 * a0;
                    let p1 = e0 * a1 + e1 * a0;
                    let p2 = e0 * zs0 + e1 * a1;
                    let p3 = e1 * zs0;
                    acc[0] += p0 * b0;
                    acc[1] += p0 * b1 + p1 * b0;
                    acc[2] += p0 * zs1 + p1 * b1 + p2 * b0;
                    acc[3] += p1 * zs1 + p2 * b1 + p3 * b0;
                    acc[4] += p2 * zs1 + p3 * b1;
                    acc[5] += p3 * zs1;
                    acc
                },
            )
            .reduce(|| zero, |x, y| std::array::from_fn(|k| x[k] + y[k]));
        if self.has_w {
            // the mask part that depends on X: eq_0 Z_j(r) r_hi (1 + X)
            let k = self.z_r * self.r_hi * self.eq0;
            coeffs[0] += k;
            coeffs[1] += k;
        }
        coeffs.to_vec()
    }

    fn bind(&mut self, r: B128) {
        if self.k < self.m {
            let p = self.point[self.k];
            self.ec *= p * r + (B128::ONE + p) * (B128::ONE + r);
            for t in [&mut self.a, &mut self.b] {
                *t = t
                    .par_chunks_exact(2)
                    .with_min_len(1 << 12)
                    .map(|p| p[0] + r * (p[0] + p[1]))
                    .collect();
            }
            self.eq0 *= B128::ONE + r;
            self.zp *= r * (B128::ONE + r);
        }
        self.k += 1;
    }
}

/// Layer `j`'s final check as a claim on the mask cells:
/// `eq(0, c) Z_j(r) R_j(r_j, c_w) + rho g_j(bound) = final - (1 + c_w) eq(r, c) e0 e1`.
fn layer_claim(
    cells: &Cells,
    j: usize,
    r: &[B128],
    bound: &[B128],
    rho: B128,
    e0: B128,
    e1: B128,
    final_value: B128,
) -> Claim {
    let m = j + 1;
    let c = &bound[..m];
    let mut main = eq(r, c) * e0 * e1;
    let mut terms: Vec<Term> = Mask::weights(bound, LAYER_DEGREE)
        .into_iter()
        .enumerate()
        .map(|(k, w)| Term::cell(cells.g[j] + k, rho * w))
        .collect();
    if j >= 1 {
        let cw = bound[m];
        main *= B128::ONE + cw;
        let f = c.iter().map(|&t| B128::ONE + t).product::<B128>() * z_factor(&r[..j]);
        let u = r[j];
        for (k, w) in [B128::ONE, u, cw, u * cw].into_iter().enumerate() {
            terms.push(Term::cell(cells.r[j] + k, f * w));
        }
    }
    Claim {
        terms,
        value: final_value - main,
    }
}

/// The leaf check `(1 + c_w) V_n(p) + Z_n(p) R_n(p_n, c_w) = h(c_w)` as a claim on the columns,
/// `delta` and `R_n`.
fn leaf_claim(
    shape: &Shape,
    cells: &Cells,
    gamma: B128,
    alpha: B128,
    p: &[B128],
    cw: B128,
    h_cw: B128,
) -> Claim {
    let n = shape.n;
    let (ps, pz) = (p[0], &p[1..]);
    let eq_z0: B128 = pz.iter().map(|&t| B128::ONE + t).product();
    let lead = B128::ONE + cw;
    let basis = basis_table();
    let mut terms = vec![Term::cell(cells.delta, lead * eq_z0)];
    for (s, side) in shape.sides.iter().enumerate() {
        let sel = if s == 1 { ps } else { B128::ONE + ps };
        let mut a = B128::ONE;
        for c in side {
            let scale = lead * sel * a;
            let row_bits = LOG_PACKING - c.log_bits;
            let width = 1usize << c.log_bits;
            let eq_rows = eq_scalars(&pz[..row_bits]);
            let table: Vec<B128> = (0..128)
                .map(|x| scale * basis[x % width] * eq_rows[x / width])
                .collect();
            let block = shape.block(c);
            terms.push(Term::single(
                block,
                BitPart::Table(table),
                pz[row_bits..].to_vec(),
            ));
            // Row 0 holds no leaf: remove its value (subtraction is addition here).
            let row0: Vec<B128> = (0..128)
                .map(|x| {
                    if x < width {
                        scale * basis[x] * eq_z0
                    } else {
                        B128::ZERO
                    }
                })
                .collect();
            terms.push(Term::single(
                ClaimSpec::cell(block.range().start),
                BitPart::Table(row0),
                Vec::new(),
            ));
            a *= alpha;
        }
    }
    let zn = z_factor(&p[..n]);
    let u = p[n];
    for (k, w) in [B128::ONE, u, cw, u * cw].into_iter().enumerate() {
        terms.push(Term::cell(cells.r[n] + k, zn * w));
    }
    Claim {
        terms,
        value: h_cw + lead * gamma * (B128::ONE + eq_z0),
    }
}

/// Proves the multiset equality on the committed `T`. Returns the claims for the batch.
pub fn prove_gkr<C: IPProverChannel<B128>>(
    channel: &mut C,
    oracle: &FieldBuffer<P>,
    shape: &Shape,
    cells: &Cells,
    gamma: B128,
    alpha: B128,
) -> Vec<Claim> {
    prove_gkr_on(
        channel,
        oracle,
        shape,
        cells,
        gamma,
        alpha,
        leaves(oracle, shape, cells, gamma, alpha),
    )
}

fn prove_gkr_on<C: IPProverChannel<B128>>(
    channel: &mut C,
    oracle: &FieldBuffer<P>,
    shape: &Shape,
    cells: &Cells,
    gamma: B128,
    alpha: B128,
    leaves: [Vec<B128>; 2],
) -> Vec<Claim> {
    let end = prove_tree(channel, oracle, cells, &layers(&leaves));
    debug_assert_eq!(end.point.len(), shape.n + 1);
    let mut claims = end.claims;
    claims.push(leaf_claim(
        shape, cells, gamma, alpha, &end.point, end.cw, end.h_cw,
    ));
    claims
}

/// The end of a tree's layer protocol: the layer claims, and the bottom layer's check
/// `h(c_w) = (1 + c_w) V_N(point) + Z_N(point) R_N(point_N, c_w)`, which the caller turns into a
/// claim on the leaves.
pub struct TreeEnd {
    pub claims: Vec<Claim>,
    pub point: Vec<B128>,
    pub cw: B128,
    pub h_cw: B128,
}

/// Proves the masked layers of `v` (from [`tree_layers`]) down to `v[N]`; sends the two roots.
pub(crate) fn prove_tree<C: IPProverChannel<B128>>(
    channel: &mut C,
    oracle: &FieldBuffer<P>,
    cells: &Cells,
    v: &[Vec<B128>],
) -> TreeEnd {
    let n = v.len() - 1;
    channel.send_many(&v[0]);
    let r0 = channel.sample();
    let mut claim = v[0][0] + r0 * (v[0][0] + v[0][1]);
    let mut point = vec![r0];
    let mut claims = Vec::with_capacity(n + 1);
    for j in 0..n {
        let m = j + 1;
        let half = 1 << m;
        let (s0, s1) = {
            let [_, _, c, d] = r_mask(oracle, cells, j + 1);
            (c, c + d)
        };
        let (z_r, r_lo, r_hi) = if j >= 1 {
            let [a, b, c, d] = r_mask(oracle, cells, j);
            (z_factor(&point[..j]), a + b * point[j], c + d * point[j])
        } else {
            (B128::ZERO, B128::ZERO, B128::ZERO)
        };
        let mut prover = LayerProver {
            m,
            has_w: j >= 1,
            point: point.clone(),
            ec: B128::ONE,
            a: v[j + 1][..half].to_vec(),
            b: v[j + 1][half..].to_vec(),
            s0,
            s1,
            z_r,
            r_lo,
            r_hi,
            eq0: B128::ONE,
            zp: B128::ONE,
            k: 0,
        };
        let nv = layer_vars(j);
        let cells_g: Vec<B128> = (0..Mask::n_cells(nv, LAYER_DEGREE))
            .map(|k| oracle.get(cells.g[j] + k))
            .collect();
        let mask = Mask::from_cells(&cells_g, nv, LAYER_DEGREE);
        let bound = sumcheck::prove(channel, &mut prover, &mask, nv);
        let e0 = prover.a[0] + prover.zp * s0;
        let e1 = prover.b[0] + prover.zp * s1;
        channel.send_many(&[e0, e1]);
        claims.push(layer_claim(
            cells,
            j,
            &point,
            &bound.point,
            bound.rho,
            e0,
            e1,
            bound.final_value,
        ));
        let r = channel.sample();
        claim = e0 + r * (e0 + e1);
        point = bound.point[..m].to_vec();
        point.push(r);
    }
    let [a, b, c, d] = r_mask(oracle, cells, n);
    let u = point[n];
    let zn = z_factor(&point[..n]);
    let h1 = zn * (a + b * u + c + d * u);
    channel.send_one(h1);
    let cw = channel.sample();
    let h0 = claim + h1;
    TreeEnd {
        claims,
        point,
        cw,
        h_cw: h0 + cw * (h0 + h1),
    }
}

/// Verifies [`prove_gkr`] and returns the claims the batch must prove.
pub fn verify_gkr<C: IPVerifierChannel<B128, Elem = B128>>(
    channel: &mut C,
    shape: &Shape,
    cells: &Cells,
    gamma: B128,
    alpha: B128,
) -> Result<Vec<Claim>> {
    let end = verify_tree(channel, cells, shape.n, false, B128::ONE)?;
    let mut claims = end.claims;
    claims.push(leaf_claim(
        shape, cells, gamma, alpha, &end.point, end.cw, end.h_cw,
    ));
    Ok(claims)
}

/// Verifies [`prove_tree`] for a tree of depth `n`: nonzero roots with
/// `root_0 = root_1 * side1_factor` (a public factor of side 1 kept out of the tree), and every layer.
pub(crate) fn verify_tree<C: IPVerifierChannel<B128, Elem = B128>>(
    channel: &mut C,
    cells: &Cells,
    n: usize,
    plus_one_last: bool,
    side1_factor: B128,
) -> Result<TreeEnd> {
    let err = |what: &'static str| move |e: binius_ip::channel::Error| anyhow!("gkr {what}: {e}");
    let roots = channel.recv_many(2).map_err(err("roots"))?;
    ensure!(
        roots[0] == roots[1] * side1_factor,
        "multisets differ: unequal roots"
    );
    ensure!(roots[0] != B128::ZERO, "zero root");
    let r0 = channel.sample();
    let mut claim = roots[0] + r0 * (roots[0] + roots[1]);
    let mut point = vec![r0];
    let mut claims = Vec::with_capacity(n + 1);
    for j in 0..n {
        let m = j + 1;
        // a `1 + a * b` combine adds 1 to the sum over the cube
        if plus_one_last && j == n - 1 {
            claim += B128::ONE;
        }
        let (bound, rho, final_value) =
            sumcheck::verify(channel, layer_vars(j), LAYER_DEGREE, claim)?;
        let e = channel.recv_many(2).map_err(err("layer values"))?;
        claims.push(layer_claim(
            cells,
            j,
            &point,
            &bound,
            rho,
            e[0],
            e[1],
            final_value,
        ));
        let r = channel.sample();
        claim = e[0] + r * (e[0] + e[1]);
        point = bound[..m].to_vec();
        point.push(r);
    }
    let h1 = channel.recv_one().map_err(err("leaf"))?;
    let cw = channel.sample();
    let h0 = claim + h1;
    Ok(TreeEnd {
        claims,
        point,
        cw,
        h_cw: h0 + cw * (h0 + h1),
    })
}

const DOMAIN_GKR: &[u8] = b"ECHO-wave61-native-multiset";

/// Step 3 standalone: commit `T`, sample `gamma, alpha`, run the GKR, then batch its claims.
pub fn prove_multiset(
    layout: &Layout,
    oracle: &FieldBuffer<P>,
    shape: &Shape,
    rng: impl CryptoRng,
) -> Result<Vec<u8>> {
    prove_multiset_on(layout, oracle, shape, rng, None)
}

fn prove_multiset_on(
    layout: &Layout,
    oracle: &FieldBuffer<P>,
    shape: &Shape,
    rng: impl CryptoRng,
    forged_leaves: Option<fn(&[Vec<B128>; 2]) -> [Vec<B128>; 2]>,
) -> Result<Vec<u8>> {
    shape.check(layout)?;
    ensure!(
        oracle.log_len() == layout.log_elems,
        "oracle length does not match the layout"
    );
    let cells = Cells::new(layout.extra_offset(), shape.n);
    let compiler = layout.compiler();
    let ntt =
        NeighborsLastSingleThread::new(GaoMateerOnTheFly::generate(compiler.max_log_domain_size()));
    let prover_compiler = BaseFoldProverCompiler::<P, _>::from_verifier_compiler(&compiler, ntt);
    let mut transcript = ProverTranscript::new(Challenger::default());
    transcript
        .observe()
        .write_bytes(&[layout.statement_bytes(), DOMAIN_GKR.to_vec(), shape.bytes()].concat());
    let mut channel = prover_compiler
        .create_channel_from_transcript::<StdHashSuite, Challenger, _, _>(
            &mut transcript,
            rng,
            GlobalAllocator,
        );
    let handle = channel.send_oracle(commit_order(oracle).as_view());
    let gamma = channel.sample();
    let alpha = channel.sample();
    let honest = leaves(oracle, shape, &cells, gamma, alpha);
    let used = forged_leaves.map_or(honest.clone(), |f| f(&honest));
    let claims = prove_gkr_on(&mut channel, oracle, shape, &cells, gamma, alpha, used);
    batch::prove_claims(&mut channel, handle, layout, oracle, &claims)?;
    channel.finish();
    Ok(transcript.finalize())
}

pub fn verify_multiset(layout: &Layout, shape: &Shape, proof: Vec<u8>) -> Result<()> {
    shape.check(layout)?;
    let cells = Cells::new(layout.extra_offset(), shape.n);
    let compiler = layout.compiler();
    let mut transcript = VerifierTranscript::new(Challenger::default(), proof);
    transcript
        .observe()
        .write_bytes(&[layout.statement_bytes(), DOMAIN_GKR.to_vec(), shape.bytes()].concat());
    {
        let mut channel =
            compiler.create_channel_from_transcript::<StdHashSuite, Challenger, _>(&mut transcript);
        let handle = channel
            .recv_oracle(1 << layout.log_elems, true)
            .map_err(|e| anyhow!("oracle: {e}"))?;
        let gamma = channel.sample();
        let alpha = channel.sample();
        let claims = verify_gkr(&mut channel, shape, &cells, gamma, alpha)?;
        batch::verify_claims(&mut channel, handle, layout, &claims)?;
        channel.finish().map_err(|e| anyhow!("opening: {e}"))?;
    }
    transcript
        .finalize()
        .map_err(|e| anyhow!("transcript: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests;
