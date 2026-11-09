//! Wave61 native ECHO prover, build-order step 1.
//!
//! One packed ZK-BaseFold oracle `T` of `2^log_elems` GF(2^128) elements holds the witness bits
//! and a pad column. A claim on `T`'s bit multilinear at a transcript point is reduced by one
//! ring-switch (Diamond–Posen 2024/504) to an inner-product relation on `T`, which the BaseFold
//! ZK channel opens.
//!
//! Layout of `T`, in packed-element indices:
//!
//! ```text
//! [ witness: 0 .. len | zero slack | extra cells | batch block: 2^LOG_PAD | pad: 2^LOG_PAD ]
//! ```
//!
//! The pad is the top aligned block of `2^LOG_PAD` elements. It varies the low `LOG_PAD`
//! element-index coordinates, which are the ring-switch suffix coordinates
//! `point[7 .. 7 + LOG_PAD]`, and fixes the remaining element-index coordinates to 1. Its
//! contribution to `s_hat_v[b]` is `prod(point[7 + LOG_PAD ..]) * sum_y eq(point[7 .. 7 +
//! LOG_PAD], y) * bit_b(pad_y)`, uniform exactly when those `eq` values span GF(2^128) over GF(2)
//! (the Wave61b pad-span condition). The batching mask fills the start of the aligned block right
//! below the pad; block and pad form the top aligned slice of `2^LOG_SLICE` elements, and no
//! claim reads the slice ([`batch::check_terms`], [`Layout::vanishes_on_slice`]). The batch
//! sumcheck's summand `T_bits * W` therefore meets the slice only in the rounds that bind the
//! slice's `log_elems - LOG_SLICE` top coordinates, as `X (1 + X) * W(r, 0, 1, ..., 1) * tau`
//! with `tau` the slice's bit multilinear at the bound low coordinates, a value that `s_hat`
//! reveals in any case; the mask cells of every other sub-protocol are claimed and sit below.

use anyhow::{Result, anyhow, ensure};
use binius_compute::GlobalAllocator;
use binius_field::{Field, Ghash128b, Random};
use binius_hash::{StdDigest, StdHashSuite};
use binius_iop::{
    basefold::compiler::BaseFoldVerifierCompiler,
    channel::{IOPVerifierChannel, OracleSchedule, OracleSpec},
    fri::{ConstantArityStrategy, calculate_n_test_queries},
    merkle_tree::BinaryMerkleTreeScheme,
};
use binius_iop_prover::{basefold::compiler::BaseFoldProverCompiler, channel::IOPProverChannel};
use binius_ip::channel::IPVerifierChannel;
use binius_ip_prover::channel::IPProverChannel;
use binius_math::{
    FieldBuffer,
    ntt::{
        NeighborsLastMultiThread, NeighborsLastSingleThread,
        domain_context::{GaoMateerOnTheFly, GaoMateerPreExpanded},
    },
};
use binius_prover::{OptimalPackedB128, ring_switch};
use binius_transcript::{ProverTranscript, VerifierTranscript, fiat_shamir::HasherChallenger};
use binius_verifier::ring_switch as rs_verify;
use rand::CryptoRng;

pub type B128 = Ghash128b;

#[repr(C)]
struct Timeval {
    sec: i64,
    usec: i32,
}
#[repr(C)]
struct Rusage {
    utime: Timeval,
    stime: Timeval,
    maxrss: i64,
    rest: [i64; 13],
}
unsafe extern "C" {
    fn getrusage(who: i32, usage: *mut Rusage) -> i32;
}

/// The process's CPU seconds (user plus system) and peak resident set in MiB so far.
pub fn rusage() -> (f64, f64) {
    let mut ru = std::mem::MaybeUninit::<Rusage>::uninit();
    // SAFETY: getrusage fills the whole struct for RUSAGE_SELF (0); the layout matches macOS.
    let ru = unsafe {
        assert_eq!(getrusage(0, ru.as_mut_ptr()), 0);
        ru.assume_init()
    };
    let t = |tv: &Timeval| tv.sec as f64 + tv.usec as f64 * 1e-6;
    (t(&ru.utime) + t(&ru.stime), ru.maxrss as f64 / 1048576.0)
}
pub type P = OptimalPackedB128;
pub type Challenger = HasherChallenger<StdDigest>;

#[cfg(feature = "transcript-vectors")]
pub mod transcript_vectors;

#[macro_export]
macro_rules! vector_event {
    ($kind:expr, $($data:tt)+) => {
        #[cfg(feature = "transcript-vectors")]
        $crate::transcript_vectors::event($kind, serde_json::json!($($data)+));
    };
}

/// Base-2 log of the pad column's length in packed elements (Wave61b: failure at most ~2^-95).
pub const LOG_PAD: usize = 12;
/// Base-2 log of the top slice no claim reads: the batching mask's block and the pad above it.
pub const LOG_SLICE: usize = LOG_PAD + 1;
/// FRI soundness target, upstream's `SECURITY_BITS`.
pub const SECURITY_BITS: usize = 96;
/// Base-2 log of the bits per packed element.
pub const LOG_PACKING: usize = 7;
/// Domain separator observed before anything else.
const DOMAIN: &[u8] = b"ECHO-wave61-native-step1";

/// The shape of `T` and the code parameters, all fixed by the statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    pub log_elems: usize,
    pub log_inv_rate: usize,
    /// Mask cells beyond the batching mask, for the protocol steps before the batch.
    pub extra_cells: usize,
}

impl Layout {
    pub fn new(log_elems: usize, log_inv_rate: usize) -> Result<Self> {
        ensure!(
            log_elems > LOG_SLICE,
            "log_elems {log_elems} must exceed LOG_SLICE {LOG_SLICE}"
        );
        ensure!(log_elems <= 26, "log_elems {log_elems} too large");
        ensure!(
            (1..=4).contains(&log_inv_rate),
            "log_inv_rate {log_inv_rate} out of range"
        );
        let layout = Self {
            log_elems,
            log_inv_rate,
            extra_cells: 0,
        };
        let opened = layout.max_opened_positions();
        ensure!(
            opened + 128 <= 1 << LOG_PAD,
            "{opened} opened layer-0 positions and 128 ring-switch values exceed the 2^{LOG_PAD} pad"
        );
        Ok(layout)
    }

    /// A layout whose mask block also holds `extra_cells` cells after the batching mask.
    pub fn with_extra_cells(
        log_elems: usize,
        log_inv_rate: usize,
        extra_cells: usize,
    ) -> Result<Self> {
        let layout = Self {
            extra_cells,
            ..Self::new(log_elems, log_inv_rate)?
        };
        ensure!(
            extra_cells <= 1 << (log_elems - 2),
            "{extra_cells} mask cells do not fit"
        );
        Ok(layout)
    }

    /// The most layer-0 positions a proof opens: one aligned coset of the first fold's arity
    /// per query. Hiding needs this plus the 128 ring-switch values to fit in the pad.
    pub fn max_opened_positions(&self) -> usize {
        let params = self.compiler();
        calculate_n_test_queries(SECURITY_BITS, self.log_inv_rate)
            << params.fri_params().fold_arities()[0]
    }

    /// First packed-element index of the pad block.
    pub const fn pad_offset(&self) -> usize {
        (1 << self.log_elems) - (1 << LOG_PAD)
    }

    /// First packed-element index of the batch block, the aligned `2^LOG_PAD` block right below
    /// the pad; with the pad it is the top aligned slice of `2^LOG_SLICE` elements no claim reads.
    pub const fn batch_offset(&self) -> usize {
        (1 << self.log_elems) - (1 << LOG_SLICE)
    }

    /// Coefficients of the batching sumcheck's staircase Libra mask over the `n_bit_vars`
    /// variables, degree [`batch::MASK_DEGREE`] per variable: `c`, then `g_(i,d)` for each `i, d`.
    /// They fill the batch block from [`Self::batch_offset`]; the rest of the block is zero.
    pub const fn n_batch(&self) -> usize {
        sumcheck::Mask::n_cells(self.n_bit_vars(), batch::MASK_DEGREE)
    }

    /// First cell of the extra mask cells (the sub-protocols' masks), the start of the mask block.
    pub const fn extra_offset(&self) -> usize {
        self.mask_offset()
    }

    /// Base-2 log of the mask block holding the extra cells (0 without any).
    pub const fn log_mask_block(&self) -> usize {
        if self.extra_cells <= 1 {
            0
        } else {
            (usize::BITS - (self.extra_cells - 1).leading_zeros()) as usize
        }
    }

    /// First packed-element index of the mask block: the highest aligned block below the batch
    /// slice (zero slack fills any gap), or the slice itself when there are no extra cells.
    pub const fn mask_offset(&self) -> usize {
        if self.extra_cells == 0 {
            self.batch_offset()
        } else {
            ((self.batch_offset() >> self.log_mask_block()) - 1) << self.log_mask_block()
        }
    }

    /// The most witness elements `T` can hold below the mask block.
    pub const fn witness_capacity(&self) -> usize {
        self.mask_offset()
    }

    /// Variables of `T`'s bit multilinear: 7 bit coordinates, then the element index.
    pub const fn n_bit_vars(&self) -> usize {
        self.log_elems + LOG_PACKING
    }

    /// Whether a transparent over `T`'s packed elements is zero on the whole top slice (the batch
    /// block and the pad).
    pub fn vanishes_on_slice(&self, transparent: &FieldBuffer<P>) -> bool {
        transparent.log_len() == self.log_elems
            && (self.batch_offset()..1 << self.log_elems).all(|i| transparent.get(i) == B128::ZERO)
    }

    pub(crate) fn statement_bytes(&self) -> Vec<u8> {
        let mut bytes = DOMAIN.to_vec();
        bytes.extend_from_slice(&(self.log_elems as u64).to_le_bytes());
        bytes.extend_from_slice(&(self.log_inv_rate as u64).to_le_bytes());
        bytes.extend_from_slice(&(LOG_PAD as u64).to_le_bytes());
        bytes.extend_from_slice(&(LOG_SLICE as u64).to_le_bytes());
        bytes.extend_from_slice(&(self.extra_cells as u64).to_le_bytes());
        bytes
    }

    pub fn compiler(&self) -> BaseFoldVerifierCompiler<B128> {
        let merkle = BinaryMerkleTreeScheme::<B128, StdHashSuite>::new();
        let log_code_len = self.log_elems + self.log_inv_rate;
        let arity =
            ConstantArityStrategy::with_optimal_arity::<B128, _>(&merkle, log_code_len).arity;
        BaseFoldVerifierCompiler::new(
            &merkle,
            OracleSchedule::from_rounds([[OracleSpec::new_zk(1 << self.log_elems)]]),
            self.log_inv_rate,
            calculate_n_test_queries(SECURITY_BITS, self.log_inv_rate),
            &ConstantArityStrategy::new(arity),
        )
    }
}

/// Commitment order. A ZK leaf opens the committed message's codeword value at one position, and
/// message index `i` is the coefficient of novel-basis polynomial `X_(bitrev(i))`. The commitment
/// stores `M[i] = T[bitrev(i) ^ HIGH]`, where `HIGH` sets the element-index bits at and above
/// `LOG_PAD`, so the pad block (those bits all 1) lands on `X_0 .. X_(2^LOG_PAD - 1)`, a basis of
/// the polynomials of degree below `2^LOG_PAD`. Any `2^LOG_PAD` distinct opened positions then
/// read the pad through an invertible interpolation matrix, so the opened message values are
/// uniform whatever the rest of `T` holds. As multilinears, `T(e) = M(z)` with
/// `z[k] = e[l - 1 - k] + HIGH_(l - 1 - k)`.
pub const fn logical_index(log_elems: usize, i: usize) -> usize {
    let high = ((1usize << log_elems) - 1) & !((1usize << LOG_PAD) - 1);
    (i.reverse_bits() >> (usize::BITS as usize - log_elems)) ^ high
}

/// The commitment-order position of logical element `i` (the inverse of [`logical_index`]).
pub const fn commit_index(log_elems: usize, i: usize) -> usize {
    let high = ((1usize << log_elems) - 1) & !((1usize << LOG_PAD) - 1);
    (i ^ high).reverse_bits() >> (usize::BITS as usize - log_elems)
}

/// `T` in commitment order, the vector [`IOPProverChannel::send_oracle`] commits.
pub fn commit_order(oracle: &FieldBuffer<P>) -> FieldBuffer<P> {
    use binius_field::PackedField;
    use binius_utils::rayon::prelude::*;
    let log_elems = oracle.log_len();
    let mut out = FieldBuffer::<P>::zeros_in(&GlobalAllocator, log_elems);
    out.as_mut()
        .par_iter_mut()
        .enumerate()
        .with_min_len(1 << 10)
        .for_each(|(j, w)| {
            *w = P::from_fn(|k| {
                let i = (j << P::LOG_WIDTH) | k;
                if i < 1 << log_elems {
                    oracle.get(logical_index(log_elems, i))
                } else {
                    B128::ZERO
                }
            });
        });
    out
}

/// The commitment-order coordinates of an element-index point of `T`.
pub(crate) fn committed_coords(elems: &[B128]) -> Vec<B128> {
    let l = elems.len();
    (0..l)
        .map(|k| flip_high(elems[l - 1 - k], l - 1 - k))
        .collect()
}

/// The element-index point of `T` for commitment-order coordinates (the inverse map).
pub(crate) fn logical_coords(z: &[B128]) -> Vec<B128> {
    let l = z.len();
    (0..l).map(|j| flip_high(z[l - 1 - j], j)).collect()
}

fn flip_high(x: B128, logical_bit: usize) -> B128 {
    if logical_bit >= LOG_PAD {
        B128::ONE + x
    } else {
        x
    }
}

/// A bit-level point of `T` (7 bit coordinates, then the element index) in commitment order.
pub(crate) fn committed_point(point: &[B128]) -> Vec<B128> {
    let (bits, elems) = point.split_at(LOG_PACKING);
    [bits.to_vec(), committed_coords(elems)].concat()
}

/// Builds `T`: the witness elements, zero slack, the extra cells (uniform), the batch block (the
/// batching mask's coefficients uniform, zero past [`Layout::n_batch`]), then `2^LOG_PAD` uniform
/// pad elements, all random values from `rng`.
pub fn build_oracle(
    layout: &Layout,
    witness: &[B128],
    rng: &mut impl CryptoRng,
) -> Result<FieldBuffer<P>> {
    ensure!(
        witness.len() <= layout.witness_capacity(),
        "witness of {} elements exceeds capacity {}",
        witness.len(),
        layout.witness_capacity()
    );
    let mut values = vec![B128::ZERO; 1 << layout.log_elems];
    values[..witness.len()].copy_from_slice(witness);
    for i in random_cells(layout) {
        values[i] = B128::random(&mut *rng);
    }
    Ok(FieldBuffer::from_values(&values))
}

/// The cells [`build_oracle`] draws uniformly, in its order: the extra cells, the batch block's
/// first [`Layout::n_batch`] cells, then the pad.
pub fn random_cells(layout: &Layout) -> impl Iterator<Item = usize> {
    let extra = layout.extra_offset()..layout.extra_offset() + layout.extra_cells;
    let batch = layout.batch_offset()..layout.batch_offset() + layout.n_batch();
    extra
        .chain(batch)
        .chain(layout.pad_offset()..1 << layout.log_elems)
}

/// Proves knowledge of the committed `T` and the value of its bit multilinear at a point drawn
/// after the commitment. `rng` supplies the BaseFold masks and must be cryptographic.
pub fn prove(layout: &Layout, oracle: &FieldBuffer<P>, rng: impl CryptoRng) -> Result<Vec<u8>> {
    ensure!(
        oracle.log_len() == layout.log_elems,
        "oracle length does not match the layout"
    );
    let compiler = layout.compiler();
    let ntt = prover_ntt(compiler.max_log_domain_size());
    let prover_compiler = BaseFoldProverCompiler::<P, _>::from_verifier_compiler(&compiler, ntt);

    let mut transcript = ProverTranscript::new(Challenger::default());
    transcript.observe().write_bytes(&layout.statement_bytes());
    let mut channel = prover_compiler
        .create_channel_from_transcript::<StdHashSuite, Challenger, _, _>(
            &mut transcript,
            rng,
            GlobalAllocator,
        );

    let committed = commit_order(oracle);
    let handle = channel.send_oracle(committed.as_view());
    let point = channel.sample_many(layout.n_bit_vars());
    channel.send_one(evaluate_bits(oracle, &point));

    let ring_switch::RingSwitchOutput {
        rs_eq_ind,
        sumcheck_claim,
    } = ring_switch::prove(
        &GlobalAllocator,
        committed.as_view(),
        &committed_point(&point),
        &mut channel,
    );
    channel.prove_oracle_relation(handle, rs_eq_ind, sumcheck_claim);
    channel.finish();
    Ok(transcript.finalize())
}

/// Verifies a proof from [`prove`]. Returns the point and the evaluation of `T`'s bit
/// multilinear there, which a later protocol step consumes.
pub fn verify(layout: &Layout, proof: Vec<u8>) -> Result<(Vec<B128>, B128)> {
    let compiler = layout.compiler();
    let mut transcript = VerifierTranscript::new(Challenger::default(), proof);
    transcript.observe().write_bytes(&layout.statement_bytes());
    let (point, value) = {
        let mut channel =
            compiler.create_channel_from_transcript::<StdHashSuite, Challenger, _>(&mut transcript);
        let handle = channel
            .recv_oracle(1 << layout.log_elems, true)
            .map_err(|e| anyhow!("oracle: {e}"))?;
        let point = channel.sample_many(layout.n_bit_vars());
        let value = channel.recv_one().map_err(|e| anyhow!("claim: {e}"))?;

        let point_c = committed_point(&point);
        let rs_verify::RingSwitchVerifyOutput {
            eq_r_double_prime,
            sumcheck_claim,
        } = rs_verify::verify(value, &point_c, &mut channel)
            .map_err(|e| anyhow!("ring switch: {e}"))?;
        let point_high = point_c[LOG_PACKING..].to_vec();
        channel
            .verify_oracle_relation(
                handle,
                Box::new(move |x: &[B128]| {
                    rs_verify::eval_rs_eq(&point_high, x, eq_r_double_prime.as_ref())
                }),
                sumcheck_claim,
            )
            .map_err(|e| anyhow!("oracle relation: {e}"))?;
        channel.finish().map_err(|e| anyhow!("opening: {e}"))?;
        (point, value)
    };
    transcript
        .finalize()
        .map_err(|e| anyhow!("transcript: {e}"))?;
    Ok((point, value))
}

/// `T`'s bit multilinear at `point` (7 bit coordinates low, element index high), through the
/// ring-switch row fold: `sum_b eq(point_lo, b) * s_hat_v[b]`.
pub fn evaluate_bits(oracle: &FieldBuffer<P>, point: &[B128]) -> B128 {
    let (lo, hi) = point.split_at(LOG_PACKING);
    let (hi_lo, hi_hi) = hi.split_at(hi.len().min(LOG_PACKING));
    let s_hat_v = ring_switch::fold_1b_rows_for_b128_split(
        oracle,
        &FieldBuffer::from_values(&eq_scalars(hi_lo)),
        &FieldBuffer::from_values(&eq_scalars(hi_hi)),
    );
    s_hat_v
        .iter_scalars()
        .zip(eq_scalars(lo))
        .map(|(s, w)| s * w)
        .sum()
}

/// [`evaluate_bits`] by definition, bit by bit: `sum_r eq(point_hi, r) * sum_b eq(point_lo, b) *
/// bit_b(T_r)`.
pub fn evaluate_bits_reference(oracle: &FieldBuffer<P>, point: &[B128]) -> B128 {
    let (lo, hi) = point.split_at(LOG_PACKING);
    let eq_lo = eq_scalars(lo);
    let eq_hi = eq_scalars(hi);
    oracle
        .iter_scalars()
        .zip(&eq_hi)
        .map(|(elem, &w)| {
            let bits = u128::from(elem);
            w * (0..128)
                .filter(|b| bits >> b & 1 == 1)
                .map(|b| eq_lo[b])
                .sum::<B128>()
        })
        .sum()
}

/// `eq(point, x)` for every `x` in the cube, `x`'s bit `i` against `point[i]`.
pub(crate) fn eq_scalars(point: &[B128]) -> Vec<B128> {
    use binius_utils::rayon::prelude::*;
    let mut out = vec![B128::ZERO; 1 << point.len()];
    out[0] = B128::ONE;
    for (k, &r) in point.iter().enumerate() {
        let (lo, hi) = out[..2 << k].split_at_mut(1 << k);
        let step = |(l, h): (&mut B128, &mut B128)| {
            *h = *l * r;
            *l += *h;
        };
        if k < 12 {
            lo.iter_mut().zip(hi.iter_mut()).for_each(step);
        } else {
            lo.par_iter_mut()
                .zip(hi.par_iter_mut())
                .with_min_len(1 << 12)
                .for_each(step);
        }
    }
    out
}

pub mod andcheck;
pub mod batch;
pub mod composite;
pub mod device;
pub mod gkr;
pub mod heap;
pub mod keccak;
pub mod lookup;
pub mod lowmem;
pub mod relation;
pub mod sumcheck;
pub mod transparent;
pub mod wiring;
pub mod zerocheck;

#[cfg(test)]
mod tests;

/// Upstream's prover NTT (`binius_prover::Prover::setup`): pre-expanded Gao–Mateer twiddles,
/// split across the rayon threads. The output is identical to the single-thread NTT.
pub(crate) fn prover_ntt(
    log_domain: usize,
) -> NeighborsLastMultiThread<GaoMateerPreExpanded<B128>> {
    let log_num_shares = binius_utils::rayon::current_num_threads().ilog2() as usize;
    NeighborsLastMultiThread::new(GaoMateerPreExpanded::generate(log_domain), log_num_shares)
}

pub mod pad_guard;
mod salted;
