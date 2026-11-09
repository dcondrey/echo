//! Wave62 item 3 pricing: upstream's packed AND-constraint reduction (univariate skip, fold,
//! remaining quadratic zerocheck) timed without criterion, which the offline vendor set lacks.
//! Mirrors crates/prover/benches/bitand.rs at ca91c46. Usage: echo-bitand-price LOG_WORDS REPS
use std::{iter::repeat_with, time::Instant};

use anyhow::{Result, ensure};
use binius_compute::BufferPool;
use binius_core::word::Word;
use binius_field::{Field, Random};
use binius_ip_prover::sumcheck::{common::MleCheckProver, quadratic_mlecheck_prover};
use binius_math::{BinarySubspace, univariate::EvaluationDomain};
use binius_prover::{
    OptimalPackedB128, fold_word::BitAxisFolder,
    protocols::bitand::sumcheck_round_messages::univariate_round_message_extension_domain,
};
use binius_verifier::{
    config::{B128, PROVER_SMALL_FIELD_ZEROCHECK_CHALLENGES},
    protocols::bitand::{ROWS_PER_HYPERCUBE_VERTEX, SKIPPED_VARS},
};
use rand::{RngExt, SeedableRng, rngs::StdRng};

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(f64::total_cmp);
    v[v.len() / 2]
}

fn main() -> Result<()> {
    let a: Vec<usize> = std::env::args()
        .skip(1)
        .map(|s| s.parse())
        .collect::<Result<_, _>>()?;
    ensure!(a.len() == 2, "usage: LOG_WORDS REPS");
    let (log_words, reps) = (a[0], a[1]);
    let mut rng = StdRng::seed_from_u64(62);
    let big: Vec<B128> = (0..log_words - PROVER_SMALL_FIELD_ZEROCHECK_CHALLENGES.len())
        .map(|_| B128::random(&mut rng))
        .collect();
    let a_words: Vec<Word> = repeat_with(|| Word(rng.random()))
        .take(1 << log_words)
        .collect();
    let b_words: Vec<Word> = repeat_with(|| Word(rng.random()))
        .take(1 << log_words)
        .collect();
    let msg_domain = BinarySubspace::with_dim(SKIPPED_VARS + 1);
    let uni_domain: BinarySubspace<B128> = msg_domain.reduce_dim(msg_domain.dim() - 1).isomorphic();
    let pool = BufferPool::new();
    let alloc = &pool;
    let (mut t_round, mut t_fold, mut t_zc) = (Vec::new(), Vec::new(), Vec::new());
    for _ in 0..reps {
        let t = Instant::now();
        let urm = univariate_round_message_extension_domain::<B128>(
            log_words,
            &a_words,
            &b_words,
            &big,
            &msg_domain,
        );
        t_round.push(t.elapsed().as_secs_f64());
        let r = B128::random(&mut rng);
        let t = Instant::now();
        let lagrange = uni_domain.lagrange_evals(&r);
        let polys = BitAxisFolder::new(&lagrange)
            .fold_bitand_operands::<OptimalPackedB128, _>(&alloc, &a_words, &b_words);
        t_fold.push(t.elapsed().as_secs_f64());
        let mut coeffs = vec![B128::ZERO; 2 * ROWS_PER_HYPERCUBE_VERTEX];
        coeffs[ROWS_PER_HYPERCUBE_VERTEX..].copy_from_slice(&urm);
        let claim = msg_domain
            .clone()
            .isomorphic::<B128>()
            .extrapolate(&coeffs, &r);
        let challenges: Vec<B128> = PROVER_SMALL_FIELD_ZEROCHECK_CHALLENGES
            .into_iter()
            .map(B128::from)
            .chain(big.iter().copied())
            .collect();
        let t = Instant::now();
        let mut prover = quadratic_mlecheck_prover(
            &alloc,
            polys,
            |[a, b, c]| a * b - c,
            |[a, b, _]| a * b,
            challenges,
            claim,
        );
        for _ in 0..log_words {
            let _ = prover.execute();
            prover.fold(B128::random(&mut rng));
        }
        let _ = prover.finish();
        t_zc.push(t.elapsed().as_secs_f64());
    }
    let (r, f, z) = (median(t_round), median(t_fold), median(t_zc));
    println!(
        "{}",
        serde_json::json!({"log_words": log_words, "reps": reps,
            "threads": std::env::var("RAYON_NUM_THREADS").unwrap_or_default(),
            "round_s": r, "fold_s": f, "zerocheck_s": z, "total_s": r + f + z,
            "ns_per_and": (r + f + z) * 1e9 / (64u64 << log_words) as f64})
    );
    Ok(())
}
