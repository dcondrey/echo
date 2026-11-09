//! Bounded-memory prover-side replacement for the ZK BaseFold commitment and combined opening,
//! producing the bytes the upstream channel produces.
//!
//! [`Channel`] implements `IPProverChannel<B128>` over the same transcript, so the sub-protocols run
//! on it unchanged; `commit`, `ring_switch`, `queue_mask_relation` and `finish` replace
//! `send_oracle`, `ring_switch::prove`, two `prove_oracle_relation` calls and `finish`.

use anyhow::{Result, anyhow};
use binius_compute::GlobalAllocator;
use binius_field::{Field, Random};
use binius_hash::StdHashSuite;
use binius_iop::channel::IOPVerifierChannel;
use binius_iop_prover::{basefold::compiler::BaseFoldProverCompiler, channel::IOPProverChannel};
use binius_ip::channel::IPVerifierChannel;
use binius_ip_prover::channel::IPProverChannel;
use binius_math::FieldBuffer;
use binius_prover::ring_switch;
use binius_transcript::{ProverTranscript, VerifierTranscript};
use binius_verifier::ring_switch as rs_verify;
use rand::{SeedableRng, rngs::StdRng};

use crate::{
    B128, Challenger, LOG_PACKING, Layout, P, commit_index, commit_order, committed_point,
    evaluate_bits, prover_ntt,
};

pub mod encode;
pub mod mask;
pub mod prove;
pub mod tree;

pub use mask::MaskKind;
pub use prove::{Channel, Config, Finished, Phase};

/// The sparse mask relation of a standalone run: random weights on the first cells of the batch
/// block (logical element index, weight).
pub fn random_mask_cells(layout: &Layout, seed: u64) -> Vec<(usize, B128)> {
    let mut rng = StdRng::seed_from_u64(seed);
    let n = layout.n_batch().clamp(1, 256);
    (0..n)
        .map(|j| (layout.batch_offset() + j, B128::random(&mut rng)))
        .collect()
}

/// `<T, mask>` for the sparse transparent.
pub fn mask_claim(t: &FieldBuffer<P>, cells: &[(usize, B128)]) -> B128 {
    cells.iter().map(|&(e, v)| v * t.get(e)).sum()
}

pub struct Proved {
    pub proof: Vec<u8>,
    pub finished: Option<Finished>,
    pub secs: f64,
}

/// Upstream's path: `send_oracle(commit_order(T))`, the evaluation, `ring_switch::prove`, the two
/// relations, `finish`.
pub fn reference_prove(
    layout: &Layout,
    t: &FieldBuffer<P>,
    seed: u64,
    cells: &[(usize, B128)],
) -> Result<Proved> {
    let start = std::time::Instant::now();
    let compiler = layout.compiler();
    let ntt = prover_ntt(compiler.max_log_domain_size());
    let prover_compiler = BaseFoldProverCompiler::<P, _>::from_verifier_compiler(&compiler, ntt);
    let mut transcript = ProverTranscript::new(Challenger::default());
    transcript.observe().write_bytes(&layout.statement_bytes());
    let mut channel = prover_compiler
        .create_channel_from_transcript::<StdHashSuite, Challenger, _, _>(
            &mut transcript,
            StdRng::seed_from_u64(seed),
            GlobalAllocator,
        );
    let committed = commit_order(t);
    let handle = channel.send_oracle(committed.as_view());
    let point = channel.sample_many(layout.n_bit_vars());
    channel.send_one(evaluate_bits(t, &point));
    let ring_switch::RingSwitchOutput {
        rs_eq_ind,
        sumcheck_claim,
    } = ring_switch::prove(
        &GlobalAllocator,
        committed.as_view(),
        &committed_point(&point),
        &mut channel,
    );
    drop(committed);
    channel.prove_oracle_relation(handle, rs_eq_ind, sumcheck_claim);
    let mut values = vec![B128::ZERO; 1 << layout.log_elems];
    for &(e, v) in cells {
        values[commit_index(layout.log_elems, e)] = v;
    }
    channel.prove_oracle_relation(
        handle,
        FieldBuffer::from_values_in(&GlobalAllocator, &values),
        mask_claim(t, cells),
    );
    drop(values);
    channel.finish();
    Ok(Proved {
        proof: transcript.finalize(),
        finished: None,
        secs: start.elapsed().as_secs_f64(),
    })
}

/// The same statement through [`Channel`].
pub fn lowmem_prove(
    layout: &Layout,
    t: &FieldBuffer<P>,
    seed: u64,
    cells: &[(usize, B128)],
    cfg: Config,
) -> Result<Proved> {
    let start = std::time::Instant::now();
    let mut transcript = ProverTranscript::new(Challenger::default());
    transcript.observe().write_bytes(&layout.statement_bytes());
    let mut channel = Channel::new(&mut transcript, layout, StdRng::seed_from_u64(seed), cfg);
    channel.commit(t)?;
    let point = channel.sample_many(layout.n_bit_vars());
    channel.send_one(evaluate_bits(t, &point));
    channel.ring_switch(t, &point);
    channel.queue_mask_relation(cells.to_vec());
    let finished = channel.finish(t)?;
    Ok(Proved {
        proof: transcript.finalize(),
        finished: Some(finished),
        secs: start.elapsed().as_secs_f64(),
    })
}

/// The verifier flow of [`crate::verify`] with the sparse mask relation queued after the
/// ring-switch relation. `claim` is `<T, mask>`.
pub fn verify_open(
    layout: &Layout,
    proof: Vec<u8>,
    cells: &[(usize, B128)],
    claim: B128,
) -> Result<()> {
    let compiler = layout.compiler();
    let l = layout.log_elems;
    let mut transcript = VerifierTranscript::new(Challenger::default(), proof);
    transcript.observe().write_bytes(&layout.statement_bytes());
    {
        let mut channel =
            compiler.create_channel_from_transcript::<StdHashSuite, Challenger, _>(&mut transcript);
        let handle = channel
            .recv_oracle(1 << l, true)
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
                handle.clone(),
                Box::new(move |x: &[B128]| {
                    rs_verify::eval_rs_eq(&point_high, x, eq_r_double_prime.as_ref())
                }),
                sumcheck_claim,
            )
            .map_err(|e| anyhow!("rs relation: {e}"))?;
        let idx: Vec<(usize, B128)> = cells
            .iter()
            .map(|&(e, v)| (commit_index(l, e), v))
            .collect();
        channel
            .verify_oracle_relation(
                handle,
                Box::new(move |x: &[B128]| {
                    idx.iter()
                        .map(|&(i, v)| {
                            v * x.iter().enumerate().fold(B128::ONE, |acc, (k, &xk)| {
                                acc * if i >> k & 1 == 1 { xk } else { B128::ONE + xk }
                            })
                        })
                        .sum()
                }),
                claim,
            )
            .map_err(|e| anyhow!("mask relation: {e}"))?;
        channel.finish().map_err(|e| anyhow!("opening: {e}"))?;
    }
    transcript
        .finalize()
        .map_err(|e| anyhow!("transcript: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests;
