//! Build-order step 4: a zerocheck of row constraints over masked columns.
//!
//! Each `C_j(col_1, .., col_K, next_1, .., public_1, ..) = 0` must hold on every row, where
//! `next_i(z) = col(z + 1)` (0 past the last row, so transitions are gated by [`NOT_LAST`]) and the
//! public columns are evaluated by the verifier. One `lambda` batches the constraints, so each
//! column is revealed once per row domain. The sumcheck runs on
//! `col_i* = col_i + Z(x_0) R_i(x_0)`, `Z = x_0 (1 + x_0)`, `R_i = a_i + b_i x_0` (two mask
//! cells), which equals `col_i` on the cube: `sum_x eq(r_z, x) C(col*(x)) = 0`, masked by a
//! staircase of degree `1 + 3 deg C`. Only round 0, which binds `x_0`, sees `Z`; afterwards each
//! `col_i*` folds as `col_i` plus the constant `Z(c_0) R_i(c_0)`. The prover reveals
//! `col_i*(p')` for every column and shifted column, each with its own `R_i`. Each becomes a
//! claim on `T` (the column, or its `n` shifted terms, at `p'` plus `Z(p'_0) R_i(p'_0)`), and the
//! final check a claim on the mask cells.

use binius_ip::channel::IPVerifierChannel;
use binius_ip_prover::channel::IPProverChannel;

use super::*;
use crate::{
    batch::{BitPart, Claim, Term, basis_table, eq},
    gkr::{Column, Shape, read_column},
    sumcheck::{self, Mask, RoundProver},
};

/// A row constraint of total degree `degree` in the values `[columns, shifted, transparent]`.
#[derive(Clone, Copy)]
pub struct Constraint {
    pub degree: usize,
    pub eval: fn(&[B128]) -> B128,
}

/// A public column: `row(z, n)` on the cube and its multilinear extension `at(point)`.
#[derive(Clone, Copy)]
pub struct Transparent {
    pub tag: u64,
    pub row: fn(usize, usize) -> B128,
    pub at: fn(&[B128]) -> B128,
}

/// `1 - [z = 2^n - 1]`.
pub const NOT_LAST: Transparent = Transparent {
    tag: 1,
    row: |z, n| {
        if z + 1 == 1 << n {
            B128::ZERO
        } else {
            B128::ONE
        }
    },
    at: |p| B128::ONE + p.iter().copied().product::<B128>(),
};

pub struct ZeroShape {
    pub n: usize,
    pub columns: Vec<Column>,
    /// Indices into `columns` whose next-row values the constraints read.
    pub shifted: Vec<usize>,
    pub transparent: Vec<Transparent>,
    pub constraints: Vec<Constraint>,
}

impl ZeroShape {
    pub fn degree(&self) -> usize {
        self.constraints.iter().map(|c| c.degree).max().unwrap_or(0)
    }

    pub fn mask_degree(&self) -> usize {
        1 + 3 * self.degree()
    }

    fn n_masked(&self) -> usize {
        self.columns.len() + self.shifted.len()
    }

    fn combined(&self, lambda: B128, vals: &[B128]) -> B128 {
        let mut weight = B128::ONE;
        let mut acc = B128::ZERO;
        for c in &self.constraints {
            acc += weight * (c.eval)(vals);
            weight *= lambda;
        }
        acc
    }

    fn as_shape(&self) -> Shape {
        Shape {
            n: self.n,
            sides: [self.columns.clone(), self.columns.clone()],
        }
    }

    pub fn check(&self, layout: &Layout) -> Result<()> {
        ensure!(
            !self.constraints.is_empty() && self.constraints.iter().all(|c| c.degree >= 1),
            "constraint degree"
        );
        ensure!(
            self.shifted.iter().all(|&i| i < self.columns.len()),
            "shifted column index"
        );
        let s = self.as_shape();
        for c in &self.columns {
            ensure!(
                c.log_bits <= LOG_PACKING && self.n + c.log_bits >= LOG_PACKING,
                "column bit width"
            );
            ensure!(
                s.block(c).range().end <= layout.witness_capacity(),
                "column block reaches the mask or pad"
            );
        }
        ensure!(
            layout.extra_cells >= ZCells::count(self),
            "layout lacks the zerocheck mask cells"
        );
        Ok(())
    }

    pub(crate) fn bytes(&self) -> Vec<u8> {
        let mut b = Vec::new();
        let mut put = |v: usize| b.extend_from_slice(&(v as u64).to_le_bytes());
        put(self.n);
        put(self.columns.len());
        for c in &self.columns {
            put(c.index);
            put(c.log_bits);
        }
        put(self.shifted.len());
        self.shifted.iter().for_each(|&i| put(i));
        put(self.transparent.len());
        self.transparent.iter().for_each(|t| put(t.tag as usize));
        put(self.constraints.len());
        self.constraints.iter().for_each(|c| put(c.degree));
        b
    }
}

/// Mask cells: `R_i = (a_i, b_i)` per column and per shifted column, then the staircase `g`.
pub struct ZCells {
    pub r: usize,
    pub g: usize,
}

impl ZCells {
    pub fn new(base: usize, shape: &ZeroShape) -> Self {
        Self {
            r: base,
            g: base + 2 * shape.n_masked(),
        }
    }

    pub fn count(shape: &ZeroShape) -> usize {
        2 * shape.n_masked() + Mask::n_cells(shape.n, shape.mask_degree())
    }
}

/// `scale * col(point)` over all rows, as one rank-one term.
pub fn column_term(n: usize, c: &Column, point: &[B128], scale: B128) -> Term {
    let block = Shape {
        n,
        sides: [vec![*c], vec![]],
    }
    .block(c);
    let row_bits = LOG_PACKING - c.log_bits;
    let width = 1usize << c.log_bits;
    let basis = basis_table();
    let eq_rows = eq_scalars(&point[..row_bits]);
    let table = (0..128)
        .map(|x| scale * basis[x % width] * eq_rows[x / width])
        .collect();
    Term::single(block, BitPart::Table(table), point[row_bits..].to_vec())
}

/// `scale * next(point)`, `next(z) = col(z + 1)` and 0 at the last row, as `n` rank-one terms: with
/// `k` the lowest set bit of `y = z + 1`,
/// `eq(point, y - 1) = prod_{i<k} p_i (1 + p_k) eq((0^k, 1, p_{>k}), y)`.
pub fn shifted_terms(n: usize, c: &Column, point: &[B128], scale: B128) -> Vec<Term> {
    let mut prefix = scale;
    (0..n)
        .map(|k| {
            let mut q = vec![B128::ZERO; k];
            q.push(B128::ONE);
            q.extend_from_slice(&point[k + 1..]);
            let t = column_term(n, c, &q, prefix * (B128::ONE + point[k]));
            prefix *= point[k];
            t
        })
        .collect()
}

struct ZcProver<'a> {
    k: usize,
    e: Vec<B128>,
    /// Columns, shifted columns, then transparent columns.
    tables: Vec<Vec<B128>>,
    /// `R_i` for the masked tables; transparent tables are public and unmasked.
    masks: Vec<(B128, B128)>,
    xs: Vec<B128>,
    shape: &'a ZeroShape,
    lambda: B128,
}

impl RoundProver for ZcProver<'_> {
    fn round(&mut self) -> Vec<B128> {
        let first = self.k == 0;
        let mut vals = vec![B128::ZERO; self.tables.len()];
        let ys: Vec<B128> = self
            .xs
            .iter()
            .map(|&x| {
                let z = if first {
                    x * (B128::ONE + x)
                } else {
                    B128::ZERO
                };
                (0..self.e.len() / 2)
                    .map(|i| {
                        let lerp = |t: &[B128]| t[2 * i] + x * (t[2 * i] + t[2 * i + 1]);
                        for (j, (v, t)) in vals.iter_mut().zip(&self.tables).enumerate() {
                            *v = lerp(t);
                            if let Some(&(a, b)) = self.masks.get(j) {
                                *v += z * (a + b * x);
                            }
                        }
                        lerp(&self.e) * self.shape.combined(self.lambda, &vals)
                    })
                    .sum()
            })
            .collect();
        sumcheck::interpolate(&self.xs, &ys)
    }

    fn bind(&mut self, r: B128) {
        let fold = |t: &mut Vec<B128>| {
            *t = t
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| p[0] + r * (p[0] + p[1]))
                .collect()
        };
        fold(&mut self.e);
        for (j, t) in self.tables.iter_mut().enumerate() {
            fold(t);
            if let (0, Some(&(a, b))) = (self.k, self.masks.get(j)) {
                let offset = r * (B128::ONE + r) * (a + b * r);
                t.iter_mut().for_each(|v| *v += offset);
            }
        }
        self.k += 1;
    }
}

struct Challenges {
    lambda: B128,
    rz: Vec<B128>,
}

fn claims(
    shape: &ZeroShape,
    cells: &ZCells,
    ch: &Challenges,
    point: &[B128],
    rho: B128,
    stars: &[B128],
    final_value: B128,
) -> Vec<Claim> {
    let terms = Mask::weights(point, shape.mask_degree())
        .into_iter()
        .enumerate()
        .map(|(k, w)| Term::cell(cells.g + k, rho * w))
        .collect();
    let mut vals = stars.to_vec();
    vals.extend(shape.transparent.iter().map(|t| (t.at)(point)));
    let mut out = vec![Claim {
        terms,
        value: final_value - eq(&ch.rz, point) * shape.combined(ch.lambda, &vals),
    }];
    let z = point[0] * (B128::ONE + point[0]);
    let n = shape.n;
    let col_terms = shape
        .columns
        .iter()
        .map(|c| vec![column_term(n, c, point, B128::ONE)])
        .chain(
            shape
                .shifted
                .iter()
                .map(|&i| shifted_terms(n, &shape.columns[i], point, B128::ONE)),
        );
    for (i, (mut terms, &star)) in col_terms.zip(stars).enumerate() {
        terms.push(Term::cell(cells.r + 2 * i, z));
        terms.push(Term::cell(cells.r + 2 * i + 1, z * point[0]));
        out.push(Claim { terms, value: star });
    }
    out
}

pub fn prove_zerocheck<C: IPProverChannel<B128>>(
    channel: &mut C,
    oracle: &FieldBuffer<P>,
    shape: &ZeroShape,
    cells: &ZCells,
) -> Vec<Claim> {
    let ch = Challenges {
        lambda: channel.sample(),
        rz: channel.sample_many(shape.n),
    };
    let s = shape.as_shape();
    let cols: Vec<Vec<B128>> = shape
        .columns
        .iter()
        .map(|c| read_column(oracle, &s, c))
        .collect();
    let shifted = shape.shifted.iter().map(|&i| {
        let mut t = cols[i][1..].to_vec();
        t.push(B128::ZERO);
        t
    });
    let public = shape
        .transparent
        .iter()
        .map(|t| (0..1 << shape.n).map(|z| (t.row)(z, shape.n)).collect());
    let mut prover = ZcProver {
        k: 0,
        e: eq_scalars(&ch.rz),
        tables: cols.iter().cloned().chain(shifted).chain(public).collect(),
        masks: (0..shape.n_masked())
            .map(|i| (oracle.get(cells.r + 2 * i), oracle.get(cells.r + 2 * i + 1)))
            .collect(),
        xs: sumcheck::eval_points(shape.mask_degree()),
        shape,
        lambda: ch.lambda,
    };
    let d = shape.mask_degree();
    let g: Vec<B128> = (0..Mask::n_cells(shape.n, d))
        .map(|k| oracle.get(cells.g + k))
        .collect();
    let bound = sumcheck::prove(
        channel,
        &mut prover,
        &Mask::from_cells(&g, shape.n, d),
        shape.n,
    );
    let stars: Vec<B128> = prover.tables[..shape.n_masked()]
        .iter()
        .map(|c| c[0])
        .collect();
    channel.send_many(&stars);
    claims(
        shape,
        cells,
        &ch,
        &bound.point,
        bound.rho,
        &stars,
        bound.final_value,
    )
}

pub fn verify_zerocheck<C: IPVerifierChannel<B128, Elem = B128>>(
    channel: &mut C,
    shape: &ZeroShape,
    cells: &ZCells,
) -> Result<Vec<Claim>> {
    let ch = Challenges {
        lambda: channel.sample(),
        rz: channel.sample_many(shape.n),
    };
    let (point, rho, final_value) =
        sumcheck::verify(channel, shape.n, shape.mask_degree(), B128::ZERO)?;
    let stars = channel
        .recv_many(shape.n_masked())
        .map_err(|e| anyhow!("zerocheck values: {e}"))?;
    Ok(claims(shape, cells, &ch, &point, rho, &stars, final_value))
}

const DOMAIN_ZC: &[u8] = b"ECHO-wave61-native-zerocheck";

pub fn prove_zero(
    layout: &Layout,
    oracle: &FieldBuffer<P>,
    shape: &ZeroShape,
    rng: impl CryptoRng,
) -> Result<Vec<u8>> {
    shape.check(layout)?;
    let cells = ZCells::new(layout.extra_offset(), shape);
    let compiler = layout.compiler();
    let ntt =
        NeighborsLastSingleThread::new(GaoMateerOnTheFly::generate(compiler.max_log_domain_size()));
    let prover_compiler = BaseFoldProverCompiler::<P, _>::from_verifier_compiler(&compiler, ntt);
    let mut transcript = ProverTranscript::new(Challenger::default());
    transcript
        .observe()
        .write_bytes(&[layout.statement_bytes(), DOMAIN_ZC.to_vec(), shape.bytes()].concat());
    let mut channel = prover_compiler
        .create_channel_from_transcript::<StdHashSuite, Challenger, _, _>(
            &mut transcript,
            rng,
            GlobalAllocator,
        );
    let handle = channel.send_oracle(commit_order(oracle).as_view());
    let claims = prove_zerocheck(&mut channel, oracle, shape, &cells);
    batch::prove_claims(&mut channel, handle, layout, oracle, &claims)?;
    channel.finish();
    Ok(transcript.finalize())
}

pub fn verify_zero(layout: &Layout, shape: &ZeroShape, proof: Vec<u8>) -> Result<()> {
    shape.check(layout)?;
    let cells = ZCells::new(layout.extra_offset(), shape);
    let compiler = layout.compiler();
    let mut transcript = VerifierTranscript::new(Challenger::default(), proof);
    transcript
        .observe()
        .write_bytes(&[layout.statement_bytes(), DOMAIN_ZC.to_vec(), shape.bytes()].concat());
    {
        let mut channel =
            compiler.create_channel_from_transcript::<StdHashSuite, Challenger, _>(&mut transcript);
        let handle = channel
            .recv_oracle(1 << layout.log_elems, true)
            .map_err(|e| anyhow!("oracle: {e}"))?;
        let claims = verify_zerocheck(&mut channel, shape, &cells)?;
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
