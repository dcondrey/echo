//! Build-order step 2: one Libra-masked sumcheck batches bit-level claims on `T` to one point.
//!
//! Each claim is `T`'s bit multilinear restricted to one aligned block of elements, at a point
//! `(bit_point, elem_point)` drawn after the commitment. Its transparent is rank one,
//! `eq(bit_point, x_bits) * eq(elem_point, x_elem - offset)` on the block and zero elsewhere, so
//! every batched transparent vanishes on the mask and pad blocks by construction
//! ([`check_specs`]). With `mu^i` weights the batch is `S = sum_x T_bits(x) * W(x)` over the
//! `ell + 7` bit variables.
//!
//! The sumcheck binds the 7 bit coordinates first, low to high. Those rounds need only one
//! 128-entry row fold per claim. `T` is then folded once to the `2^ell` table
//! `T'(r) = T_bits(r_bits, r)`, and the element rounds run on `T'` and the element part of `W`.
//! No table over the whole bit cube is ever built.
//!
//! The mask is the characteristic-2 staircase with constant terms (Wave61c):
//! `g(x) = c * prod_j x_j + sum_i g_i(x_i) * prod_(j>i) x_j`, `g_i` of degree [`MASK_DEGREE`],
//! where `j > i` are the variables bound after `x_i`. Its coefficients are cells of `T`'s mask
//! block. The prover sends `G = sum_x g(x)` before `rho` is sampled, then the rounds of
//! `T_bits * W + rho * g`, then `beta = g(P)`. The verifier derives `T_bits(P)` from the final
//! value and checks it with one ring-switch; `beta` is a second, L-linear relation on the mask
//! block. Both are opened by the one ZK BaseFold opening.

use std::ops::Range;

use binius_field::arithmetic_traits::InvertOrZero;

use super::*;

/// Degree of each univariate `g_i` of the staircase mask, that of the summand `T_bits * W`.
pub const MASK_DEGREE: usize = 2;
const DOMAIN_BATCH: &[u8] = b"ECHO-wave61-native-batch";

/// A claim on `T`'s bit multilinear over elements `[index * 2^log_len, (index + 1) * 2^log_len)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClaimSpec {
    pub log_len: usize,
    pub index: usize,
}

impl ClaimSpec {
    pub const fn range(&self) -> Range<usize> {
        self.index << self.log_len..(self.index + 1) << self.log_len
    }
}

/// Every claim block lies below the mask block, so no batched transparent reads mask or pad.
pub fn check_specs(layout: &Layout, specs: &[ClaimSpec]) -> Result<()> {
    ensure!(!specs.is_empty(), "no claims to batch");
    ensure!(specs.len() <= 1 << 16, "too many claims");
    for spec in specs {
        ensure!(
            spec.log_len <= layout.log_elems,
            "claim block 2^{} too large",
            spec.log_len
        );
        ensure!(
            spec.range().end <= layout.witness_capacity(),
            "claim block {:?} reaches the mask or pad block at {}",
            spec.range(),
            layout.witness_capacity()
        );
    }
    Ok(())
}

/// The staircase mask's coefficients: `c`, then `g[i][d]`, in the mask block's order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mask {
    pub c: B128,
    pub g: Vec<[B128; MASK_DEGREE + 1]>,
}

impl Mask {
    pub fn from_oracle(layout: &Layout, oracle: &FieldBuffer<P>) -> Self {
        let at = |j: usize| oracle.get(layout.mask_offset() + j);
        let g = (0..layout.n_bit_vars())
            .map(|i| std::array::from_fn(|d| at(1 + i * (MASK_DEGREE + 1) + d)))
            .collect();
        Self { c: at(0), g }
    }

    fn g_at(&self, i: usize, x: B128) -> B128 {
        self.g[i]
            .iter()
            .rev()
            .fold(B128::ZERO, |acc, &coeff| acc * x + coeff)
    }

    /// `sum_x g(x)` over the cube: `c + g_0(0) + g_0(1)`, since every other term cancels in
    /// characteristic 2.
    pub fn sum(&self) -> B128 {
        self.c + self.g[0][1..].iter().copied().sum::<B128>()
    }

    /// Round `i`'s polynomial `sum over the later variables of g(r_<i, X, x_>i)`, as coefficients
    /// `[c0, c1, c2]`. `acc` is [`MaskRounds::acc`] before the round.
    fn round(&self, i: usize, acc: B128) -> [B128; 3] {
        let tail = self
            .g
            .get(i + 1)
            .map_or(B128::ZERO, |g| g[1..].iter().copied().sum());
        let [g0, g1, g2] = self.g[i];
        [g0 + tail, acc + g1, g2]
    }

    /// `g(point)`.
    pub fn evaluate(&self, point: &[B128]) -> B128 {
        point
            .iter()
            .enumerate()
            .fold(self.c, |acc, (i, &r)| acc * r + self.g_at(i, r))
    }

    /// The weights of `g(point)` over the coefficients in mask-block order:
    /// `c -> prod_j r_j`, `g_(k,d) -> r_k^d * prod_(j>k) r_j`.
    pub fn weights(point: &[B128]) -> Vec<B128> {
        let v = point.len();
        let mut suffix = vec![B128::ONE; v + 1];
        for k in (0..v).rev() {
            suffix[k] = suffix[k + 1] * point[k];
        }
        let mut w = vec![suffix[0]];
        for k in 0..v {
            let mut pow = suffix[k + 1];
            for _ in 0..=MASK_DEGREE {
                w.push(pow);
                pow *= point[k];
            }
        }
        w
    }
}

/// `eq(a, b) = prod_j (a_j b_j + (1 - a_j)(1 - b_j))`.
fn eq(a: &[B128], b: &[B128]) -> B128 {
    a.iter()
        .zip(b)
        .map(|(&x, &y)| x * y + (B128::ONE - x) * (B128::ONE - y))
        .product()
}

/// `eq(point, bits(index))`, bit `j` of `index` against `point[j]`.
fn eq_index(point: &[B128], index: usize) -> B128 {
    point
        .iter()
        .enumerate()
        .map(|(j, &r)| {
            if index >> j & 1 == 1 {
                r
            } else {
                B128::ONE - r
            }
        })
        .product()
}

/// `s[b] = sum_r eq(elem_point, r) * bit_b(block_r)` for each of the 128 bit positions.
fn row_fold(block: &FieldBuffer<P>, elem_point: &[B128]) -> Vec<B128> {
    let (lo, hi) = elem_point.split_at(elem_point.len().min(LOG_PACKING));
    ring_switch::fold_1b_rows_for_b128_split(
        block,
        &FieldBuffer::from_values(&eq_scalars(lo)),
        &FieldBuffer::from_values(&eq_scalars(hi)),
    )
    .iter_scalars()
    .collect()
}

/// `T'(r) = sum_b eq(r_bits, b) * bit_b(T_r)` for every element, by 16 byte-indexed tables.
fn fold_bits(oracle: &FieldBuffer<P>, r_bits: &[B128]) -> Vec<B128> {
    let weights = eq_scalars(r_bits);
    let tables: Vec<[B128; 256]> = (0..16)
        .map(|j| {
            let mut t = [B128::ZERO; 256];
            for v in 1..256usize {
                let low = v & v.wrapping_neg();
                t[v] = t[v ^ low] + weights[8 * j + low.trailing_zeros() as usize];
            }
            t
        })
        .collect();
    oracle
        .iter_scalars()
        .map(|e| {
            let u = u128::from(e);
            tables
                .iter()
                .enumerate()
                .map(|(j, t)| t[(u >> (8 * j)) as usize & 0xff])
                .sum()
        })
        .collect()
}

fn block_buffer(oracle: &FieldBuffer<P>, spec: &ClaimSpec) -> FieldBuffer<P> {
    let values = spec.range().map(|i| oracle.get(i)).collect::<Vec<_>>();
    FieldBuffer::from_values(&values)
}

/// `[c0, c1, c2]` of `sum_pairs (a0 + X(a0 + a1)) * (b0 + X(b0 + b1))`, binding the lowest variable.
fn product_round(a: &[B128], b: &[B128]) -> [B128; 3] {
    let (mut c0, mut c2, mut p1) = (B128::ZERO, B128::ZERO, B128::ZERO);
    for (pa, pb) in a.chunks_exact(2).zip(b.chunks_exact(2)) {
        c0 += pa[0] * pb[0];
        p1 += pa[1] * pb[1];
        c2 += (pa[0] + pa[1]) * (pb[0] + pb[1]);
    }
    [c0, c0 + c2 + p1, c2]
}

fn fold_low(t: &mut Vec<B128>, r: B128) {
    *t = t
        .chunks_exact(2)
        .map(|p| p[0] + r * (p[0] + p[1]))
        .collect();
}

fn add3(a: [B128; 3], b: [B128; 3]) -> [B128; 3] {
    [a[0] + b[0], a[1] + b[1], a[2] + b[2]]
}

/// A claim's points and `mu^i` weight, as both parties hold them.
struct Claim {
    spec: ClaimSpec,
    bit_point: Vec<B128>,
    elem_point: Vec<B128>,
    weight: B128,
}

/// The summand's tables, by phase.
enum Engine {
    /// Bit rounds: per claim, `weight * eq(bit_point, ·)` and the row fold `s`.
    Bits {
        pairs: Vec<(Vec<B128>, Vec<B128>)>,
        bound: Vec<B128>,
    },
    /// Element rounds: `T'` and the element part of `W`.
    Elems { t: Vec<B128>, w: Vec<B128> },
    /// Test reference: `T_bits` and `W` over the whole bit cube.
    #[cfg(test)]
    Cube { t: Vec<B128>, w: Vec<B128> },
}

impl Engine {
    fn new(oracle: &FieldBuffer<P>, claims: &[Claim]) -> Self {
        let pairs = claims
            .iter()
            .map(|c| {
                let a = eq_scalars(&c.bit_point)
                    .into_iter()
                    .map(|e| e * c.weight)
                    .collect();
                (a, row_fold(&block_buffer(oracle, &c.spec), &c.elem_point))
            })
            .collect();
        Self::Bits {
            pairs,
            bound: Vec::new(),
        }
    }

    #[cfg(test)]
    fn cube(oracle: &FieldBuffer<P>, claims: &[Claim]) -> Self {
        let n = oracle.log_len() + LOG_PACKING;
        let t = (0..1usize << n)
            .map(|x| {
                if u128::from(oracle.get(x >> LOG_PACKING)) >> (x & 127) & 1 == 1 {
                    B128::ONE
                } else {
                    B128::ZERO
                }
            })
            .collect();
        let mut w = vec![B128::ZERO; 1 << n];
        for c in claims {
            let eb = eq_scalars(&c.bit_point);
            let ee = eq_scalars(&c.elem_point);
            for (k, r) in c.spec.range().enumerate() {
                for b in 0..128 {
                    w[r << LOG_PACKING | b] += c.weight * eb[b] * ee[k];
                }
            }
        }
        Self::Cube { t, w }
    }

    fn round(&self) -> [B128; 3] {
        match self {
            Self::Bits { pairs, .. } => pairs
                .iter()
                .map(|(a, s)| product_round(a, s))
                .fold([B128::ZERO; 3], add3),
            Self::Elems { t, w } => product_round(t, w),
            #[cfg(test)]
            Self::Cube { t, w } => product_round(t, w),
        }
    }

    fn fold(&mut self, r: B128, oracle: &FieldBuffer<P>, claims: &[Claim], layout: &Layout) {
        match self {
            Self::Bits { pairs, bound } => {
                for (a, s) in pairs.iter_mut() {
                    fold_low(a, r);
                    fold_low(s, r);
                }
                bound.push(r);
                if bound.len() == LOG_PACKING {
                    let mut w = vec![B128::ZERO; 1 << layout.log_elems];
                    for (c, (a, _)) in claims.iter().zip(pairs.iter()) {
                        let scale = a[0];
                        for (k, e) in c.spec.range().zip(eq_scalars(&c.elem_point)) {
                            w[k] += scale * e;
                        }
                    }
                    *self = Self::Elems {
                        t: fold_bits(oracle, bound),
                        w,
                    };
                }
            }
            Self::Elems { t, w } => {
                fold_low(t, r);
                fold_low(w, r);
            }
            #[cfg(test)]
            Self::Cube { t, w } => {
                fold_low(t, r);
                fold_low(w, r);
            }
        }
    }
}

fn statement_bytes(layout: &Layout, specs: &[ClaimSpec]) -> Vec<u8> {
    let mut bytes = layout.statement_bytes();
    bytes.extend_from_slice(DOMAIN_BATCH);
    bytes.extend_from_slice(&(specs.len() as u64).to_le_bytes());
    for s in specs {
        bytes.extend_from_slice(&(s.log_len as u64).to_le_bytes());
        bytes.extend_from_slice(&(s.index as u64).to_le_bytes());
    }
    bytes
}

/// The mask relation's transparent: the weights of `g(point)` on the mask block, zero elsewhere.
fn mask_transparent(layout: &Layout, point: &[B128]) -> FieldBuffer<P> {
    let mut values = vec![B128::ZERO; 1 << layout.log_elems];
    for (j, w) in Mask::weights(point).into_iter().enumerate() {
        values[layout.mask_offset() + j] = w;
    }
    FieldBuffer::from_values_in(&GlobalAllocator, &values)
}

/// Proves the claims of `specs` on the committed `T` through one batching sumcheck, one
/// ring-switch and the ZK BaseFold opening. `rng` supplies the BaseFold masks.
pub fn prove_batch(
    layout: &Layout,
    oracle: &FieldBuffer<P>,
    specs: &[ClaimSpec],
    rng: impl CryptoRng,
) -> Result<Vec<u8>> {
    prove_with(layout, oracle, specs, rng, Engine::new)
}

fn prove_with(
    layout: &Layout,
    oracle: &FieldBuffer<P>,
    specs: &[ClaimSpec],
    rng: impl CryptoRng,
    engine: fn(&FieldBuffer<P>, &[Claim]) -> Engine,
) -> Result<Vec<u8>> {
    check_specs(layout, specs)?;
    ensure!(
        oracle.log_len() == layout.log_elems,
        "oracle length does not match the layout"
    );
    let compiler = layout.compiler();
    let ntt =
        NeighborsLastSingleThread::new(GaoMateerOnTheFly::generate(compiler.max_log_domain_size()));
    let prover_compiler = BaseFoldProverCompiler::<P, _>::from_verifier_compiler(&compiler, ntt);

    let mut transcript = ProverTranscript::new(Challenger::default());
    transcript
        .observe()
        .write_bytes(&statement_bytes(layout, specs));
    let mut channel = prover_compiler
        .create_channel_from_transcript::<StdHashSuite, Challenger, _, _>(
            &mut transcript,
            rng,
            GlobalAllocator,
        );
    let handle = channel.send_oracle(oracle.as_view());

    let mut claims = Vec::with_capacity(specs.len());
    for &spec in specs {
        let bit_point = channel.sample_many(LOG_PACKING);
        let elem_point = channel.sample_many(spec.log_len);
        let value = evaluate_bits(
            &block_buffer(oracle, &spec),
            &[bit_point.as_slice(), &elem_point].concat(),
        );
        channel.send_one(value);
        claims.push(Claim {
            spec,
            bit_point,
            elem_point,
            weight: B128::ONE,
        });
    }
    let mu = channel.sample();
    let mut weight = B128::ONE;
    for c in &mut claims {
        c.weight = weight;
        weight *= mu;
    }

    let mask = Mask::from_oracle(layout, oracle);
    channel.send_one(mask.sum());
    let rho = channel.sample();

    let mut engine = engine(oracle, &claims);
    let mut acc = mask.c;
    let mut point = Vec::with_capacity(layout.n_bit_vars());
    for i in 0..layout.n_bit_vars() {
        let s = engine.round();
        let m = mask.round(i, acc);
        channel.send_many(&[s[0] + rho * m[0], s[2] + rho * m[2]]);
        let r = channel.sample();
        engine.fold(r, oracle, &claims, layout);
        acc = acc * r + mask.g_at(i, r);
        point.push(r);
    }
    channel.send_one(acc);

    let ring_switch::RingSwitchOutput {
        rs_eq_ind,
        sumcheck_claim,
    } = ring_switch::prove(&GlobalAllocator, oracle.as_view(), &point, &mut channel);
    channel.prove_oracle_relation(handle, rs_eq_ind, sumcheck_claim);
    channel.prove_oracle_relation(handle, mask_transparent(layout, &point), acc);
    channel.finish();
    Ok(transcript.finalize())
}

/// What a verified batch establishes for a later step: each claim's points and value, and the
/// batched point with `T_bits` there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchOutput {
    pub claims: Vec<(Vec<B128>, B128)>,
    pub point: Vec<B128>,
    pub t_at_point: B128,
}

/// Verifies a proof from [`prove_batch`].
pub fn verify_batch(layout: &Layout, specs: &[ClaimSpec], proof: Vec<u8>) -> Result<BatchOutput> {
    check_specs(layout, specs)?;
    let compiler = layout.compiler();
    let mut transcript = VerifierTranscript::new(Challenger::default(), proof);
    transcript
        .observe()
        .write_bytes(&statement_bytes(layout, specs));
    let out = {
        let mut channel =
            compiler.create_channel_from_transcript::<StdHashSuite, Challenger, _>(&mut transcript);
        let err = |what: &'static str| move |e: binius_ip::channel::Error| anyhow!("{what}: {e}");
        let handle = channel
            .recv_oracle(1 << layout.log_elems, true)
            .map_err(|e| anyhow!("oracle: {e}"))?;

        let mut claims = Vec::with_capacity(specs.len());
        let mut values = Vec::with_capacity(specs.len());
        for &spec in specs {
            let bit_point = channel.sample_many(LOG_PACKING);
            let elem_point = channel.sample_many(spec.log_len);
            values.push(channel.recv_one().map_err(err("claim"))?);
            claims.push(Claim {
                spec,
                bit_point,
                elem_point,
                weight: B128::ONE,
            });
        }
        let mu = channel.sample();
        let mut weight = B128::ONE;
        let mut batched = B128::ZERO;
        for (c, &v) in claims.iter_mut().zip(&values) {
            c.weight = weight;
            batched += weight * v;
            weight *= mu;
        }

        let mask_sum = channel.recv_one().map_err(err("mask sum"))?;
        let rho = channel.sample();
        let mut cur = batched + rho * mask_sum;
        let mut point = Vec::with_capacity(layout.n_bit_vars());
        for _ in 0..layout.n_bit_vars() {
            let [c0, c2] = <[B128; 2]>::try_from(channel.recv_many(2).map_err(err("round"))?)
                .map_err(|_| anyhow!("round: wrong length"))?;
            let c1 = cur + c2;
            let r = channel.sample();
            cur = c0 + r * (c1 + r * c2);
            point.push(r);
        }
        let beta = channel.recv_one().map_err(err("mask evaluation"))?;

        let (bits, elems) = point.split_at(LOG_PACKING);
        let w_at_point: B128 = claims
            .iter()
            .map(|c| {
                let (lo, hi) = elems.split_at(c.spec.log_len);
                c.weight
                    * eq(&c.bit_point, bits)
                    * eq(&c.elem_point, lo)
                    * eq_index(hi, c.spec.index)
            })
            .sum();
        ensure!(
            w_at_point != B128::ZERO,
            "batched transparent vanishes at the point"
        );
        let t_at_point = (cur - rho * beta) * w_at_point.invert_or_zero();

        let rs_verify::RingSwitchVerifyOutput {
            eq_r_double_prime,
            sumcheck_claim,
        } = rs_verify::verify(t_at_point, &point, &mut channel)
            .map_err(|e| anyhow!("ring switch: {e}"))?;
        let point_high = point[LOG_PACKING..].to_vec();
        channel
            .verify_oracle_relation(
                handle,
                Box::new(move |x: &[B128]| {
                    rs_verify::eval_rs_eq(&point_high, x, eq_r_double_prime.as_ref())
                }),
                sumcheck_claim,
            )
            .map_err(|e| anyhow!("ring-switch relation: {e}"))?;

        let (log_block, block) = (
            layout.log_mask_block(),
            layout.mask_offset() >> layout.log_mask_block(),
        );
        let weights = Mask::weights(&point);
        channel
            .verify_oracle_relation(
                handle,
                Box::new(move |x: &[B128]| {
                    let (lo, hi) = x.split_at(log_block);
                    let inner: B128 = weights
                        .iter()
                        .enumerate()
                        .map(|(j, &w)| w * eq_index(lo, j))
                        .sum();
                    inner * eq_index(hi, block)
                }),
                beta,
            )
            .map_err(|e| anyhow!("mask relation: {e}"))?;
        channel.finish().map_err(|e| anyhow!("opening: {e}"))?;

        let claims = claims
            .into_iter()
            .zip(values)
            .map(|(c, v)| ([c.bit_point, c.elem_point].concat(), v))
            .collect();
        BatchOutput {
            claims,
            point,
            t_at_point,
        }
    };
    transcript
        .finalize()
        .map_err(|e| anyhow!("transcript: {e}"))?;
    Ok(out)
}

#[cfg(test)]
mod tests;
