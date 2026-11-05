//! Build-order step 4: a zerocheck of one row constraint over masked columns.
//!
//! `C(col_1, .., col_K) = 0` must hold on every row. The sumcheck runs on
//! `col_i* = col_i + Z(x_0) R_i(x_0)`, `Z = x_0 (1 + x_0)`, `R_i = a_i + b_i x_0` (two mask
//! cells), which equals `col_i` on the cube: `sum_x eq(r_z, x) C(col*(x)) = 0`, masked by a
//! staircase of degree `1 + 3 deg C`. Only round 0, which binds `x_0`, sees `Z`; afterwards each
//! `col_i*` folds as `col_i` plus the constant `Z(c_0) R_i(c_0)`. The prover reveals
//! `col_i*(p')`. Each becomes a claim on `T` (the column at `p'` plus `Z(p'_0) R_i(p'_0)`), and the
//! final check a claim on the mask cells.

use binius_ip::channel::IPVerifierChannel;
use binius_ip_prover::channel::IPProverChannel;

use super::*;
use crate::{
	batch::{BitPart, Claim, Term, basis_table, eq},
	gkr::{Column, Shape, read_column},
	sumcheck::{self, Mask, RoundProver},
};

/// A row constraint of total degree `degree` in the column values.
#[derive(Clone, Copy)]
pub struct Constraint {
	pub degree: usize,
	pub eval: fn(&[B128]) -> B128,
}

pub struct ZeroShape {
	pub n: usize,
	pub columns: Vec<Column>,
	pub constraint: Constraint,
}

impl ZeroShape {
	pub const fn mask_degree(&self) -> usize {
		1 + 3 * self.constraint.degree
	}

	fn as_shape(&self) -> Shape {
		Shape { n: self.n, sides: [self.columns.clone(), self.columns.clone()] }
	}

	pub fn check(&self, layout: &Layout) -> Result<()> {
		ensure!(self.constraint.degree >= 1, "constraint degree");
		let s = self.as_shape();
		for c in &self.columns {
			ensure!(c.log_bits <= LOG_PACKING && self.n + c.log_bits >= LOG_PACKING, "column bit width");
			ensure!(s.block(c).range().end <= layout.witness_capacity(), "column block reaches the mask or pad");
		}
		ensure!(layout.extra_cells >= ZCells::count(self), "layout lacks the zerocheck mask cells");
		Ok(())
	}

	fn bytes(&self) -> Vec<u8> {
		let mut b = (self.n as u64).to_le_bytes().to_vec();
		b.extend_from_slice(&(self.constraint.degree as u64).to_le_bytes());
		for c in &self.columns {
			b.extend_from_slice(&(c.index as u64).to_le_bytes());
			b.extend_from_slice(&(c.log_bits as u64).to_le_bytes());
		}
		b
	}
}

/// Mask cells: `R_i = (a_i, b_i)` per column, then the staircase `g`.
pub struct ZCells {
	pub r: usize,
	pub g: usize,
}

impl ZCells {
	pub fn new(base: usize, shape: &ZeroShape) -> Self {
		Self { r: base, g: base + 2 * shape.columns.len() }
	}

	pub fn count(shape: &ZeroShape) -> usize {
		2 * shape.columns.len() + Mask::n_cells(shape.n, shape.mask_degree())
	}
}

/// `scale * col(point)` over all rows, as one rank-one term.
pub fn column_term(n: usize, c: &Column, point: &[B128], scale: B128) -> Term {
	let block = Shape { n, sides: [vec![*c], vec![]] }.block(c);
	let row_bits = LOG_PACKING - c.log_bits;
	let width = 1usize << c.log_bits;
	let basis = basis_table();
	let eq_rows = eq_scalars(&point[..row_bits]);
	let table = (0..128).map(|x| scale * basis[x % width] * eq_rows[x / width]).collect();
	Term { block, bit: BitPart::Table(table), elem_point: point[row_bits..].to_vec() }
}

struct ZcProver {
	k: usize,
	e: Vec<B128>,
	cols: Vec<Vec<B128>>,
	r: Vec<(B128, B128)>,
	xs: Vec<B128>,
	constraint: Constraint,
}

impl RoundProver for ZcProver {
	fn round(&mut self) -> Vec<B128> {
		let first = self.k == 0;
		let mut vals = vec![B128::ZERO; self.cols.len()];
		let ys: Vec<B128> = self
			.xs
			.iter()
			.map(|&x| {
				let z = if first { x * (B128::ONE + x) } else { B128::ZERO };
				(0..self.e.len() / 2)
					.map(|i| {
						let lerp = |t: &[B128]| t[2 * i] + x * (t[2 * i] + t[2 * i + 1]);
						for ((v, col), &(a, b)) in vals.iter_mut().zip(&self.cols).zip(&self.r) {
							*v = lerp(col) + z * (a + b * x);
						}
						lerp(&self.e) * (self.constraint.eval)(&vals)
					})
					.sum()
			})
			.collect();
		sumcheck::interpolate(&self.xs, &ys)
	}

	fn bind(&mut self, r: B128) {
		let fold = |t: &mut Vec<B128>| *t = t.chunks_exact(2).map(|p| p[0] + r * (p[0] + p[1])).collect();
		fold(&mut self.e);
		for (col, &(a, b)) in self.cols.iter_mut().zip(&self.r) {
			fold(col);
			if self.k == 0 {
				let offset = r * (B128::ONE + r) * (a + b * r);
				col.iter_mut().for_each(|v| *v += offset);
			}
		}
		self.k += 1;
	}
}

fn claims(shape: &ZeroShape, cells: &ZCells, rz: &[B128], point: &[B128], rho: B128, stars: &[B128], final_value: B128) -> Vec<Claim> {
	let terms = Mask::weights(point, shape.mask_degree())
		.into_iter()
		.enumerate()
		.map(|(k, w)| Term::cell(cells.g + k, rho * w))
		.collect();
	let mut out = vec![Claim { terms, value: final_value - eq(rz, point) * (shape.constraint.eval)(stars) }];
	let z = point[0] * (B128::ONE + point[0]);
	for (i, (c, &star)) in shape.columns.iter().zip(stars).enumerate() {
		out.push(Claim {
			terms: vec![
				column_term(shape.n, c, point, B128::ONE),
				Term::cell(cells.r + 2 * i, z),
				Term::cell(cells.r + 2 * i + 1, z * point[0]),
			],
			value: star,
		});
	}
	out
}

pub fn prove_zerocheck<C: IPProverChannel<B128>>(channel: &mut C, oracle: &FieldBuffer<P>, shape: &ZeroShape, cells: &ZCells) -> Vec<Claim> {
	let rz = channel.sample_many(shape.n);
	let s = shape.as_shape();
	let mut prover = ZcProver {
		k: 0,
		e: eq_scalars(&rz),
		cols: shape.columns.iter().map(|c| read_column(oracle, &s, c)).collect(),
		r: (0..shape.columns.len())
			.map(|i| (oracle.get(cells.r + 2 * i), oracle.get(cells.r + 2 * i + 1)))
			.collect(),
		xs: sumcheck::eval_points(shape.mask_degree()),
		constraint: shape.constraint,
	};
	let d = shape.mask_degree();
	let g: Vec<B128> = (0..Mask::n_cells(shape.n, d)).map(|k| oracle.get(cells.g + k)).collect();
	let bound = sumcheck::prove(channel, &mut prover, &Mask::from_cells(&g, shape.n, d), shape.n);
	let stars: Vec<B128> = prover.cols.iter().map(|c| c[0]).collect();
	channel.send_many(&stars);
	claims(shape, cells, &rz, &bound.point, bound.rho, &stars, bound.final_value)
}

pub fn verify_zerocheck<C: IPVerifierChannel<B128, Elem = B128>>(channel: &mut C, shape: &ZeroShape, cells: &ZCells) -> Result<Vec<Claim>> {
	let rz = channel.sample_many(shape.n);
	let (point, rho, final_value) = sumcheck::verify(channel, shape.n, shape.mask_degree(), B128::ZERO)?;
	let stars = channel.recv_many(shape.columns.len()).map_err(|e| anyhow!("zerocheck values: {e}"))?;
	Ok(claims(shape, cells, &rz, &point, rho, &stars, final_value))
}

const DOMAIN_ZC: &[u8] = b"ECHO-wave61-native-zerocheck";

pub fn prove_zero(layout: &Layout, oracle: &FieldBuffer<P>, shape: &ZeroShape, rng: impl CryptoRng) -> Result<Vec<u8>> {
	shape.check(layout)?;
	let cells = ZCells::new(layout.extra_offset(), shape);
	let compiler = layout.compiler();
	let ntt = NeighborsLastSingleThread::new(GaoMateerOnTheFly::generate(compiler.max_log_domain_size()));
	let prover_compiler = BaseFoldProverCompiler::<P, _>::from_verifier_compiler(&compiler, ntt);
	let mut transcript = ProverTranscript::new(Challenger::default());
	transcript.observe().write_bytes(&[layout.statement_bytes(), DOMAIN_ZC.to_vec(), shape.bytes()].concat());
	let mut channel = prover_compiler.create_channel_from_transcript::<StdHashSuite, Challenger, _, _>(
		&mut transcript,
		rng,
		GlobalAllocator,
	);
	let handle = channel.send_oracle(oracle.as_view());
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
	transcript.observe().write_bytes(&[layout.statement_bytes(), DOMAIN_ZC.to_vec(), shape.bytes()].concat());
	{
		let mut channel =
			compiler.create_channel_from_transcript::<StdHashSuite, Challenger, _>(&mut transcript);
		let handle = channel.recv_oracle(1 << layout.log_elems, true).map_err(|e| anyhow!("oracle: {e}"))?;
		let claims = verify_zerocheck(&mut channel, shape, &cells)?;
		batch::verify_claims(&mut channel, handle, layout, &claims)?;
		channel.finish().map_err(|e| anyhow!("opening: {e}"))?;
	}
	transcript.finalize().map_err(|e| anyhow!("transcript: {e}"))?;
	Ok(())
}

#[cfg(test)]
mod tests;
