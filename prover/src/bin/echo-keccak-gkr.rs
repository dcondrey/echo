//! Measures the masked layered Keccak GKR on a chain of `64 << LB` permutations.
//!
//! Usage: `echo-keccak-gkr LB [--check]`. Prints one JSON line: the chain size, the layout, the
//! prover's wall and CPU seconds with its steps summed over the layers, the verifier's wall
//! seconds, the transcript size and the peak RSS. `--check` also evaluates every batch claim on
//! the oracle (slow) and reports whether all hold.

use std::time::Instant;

use anyhow::{Result, ensure};
use binius_transcript::{ProverTranscript, VerifierTranscript};
use echo_wave61_native_prover::{Challenger, build_oracle, keccak, rusage};
use rand::{SeedableRng, rngs::StdRng};

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    ensure!(args.len() >= 2, "usage: echo-keccak-gkr LB [--check]");
    let lb: usize = args[1].parse()?;
    ensure!((1..=10).contains(&lb), "LB out of range");
    let check = args.iter().any(|a| a == "--check");
    let mut rng = StdRng::seed_from_u64(1);

    let clock = Instant::now();
    let chain = keccak::Chain::random(lb, &mut rng);
    let layers = chain.layers();
    let (layout, cols, cells_base) = keccak::layout(lb, 1)?;
    let oracle = build_oracle(&layout, &chain.witness(), &mut rng)?;
    let setup_s = clock.elapsed().as_secs_f64();

    let (cpu0, _) = rusage();
    let clock = Instant::now();
    let mut pt = ProverTranscript::new(Challenger::default());
    let (claims, steps) = keccak::prove(&mut pt, &oracle, &cols, cells_base, &layers);
    let prove_s = clock.elapsed().as_secs_f64();
    let (cpu1, rss) = rusage();
    let proof = pt.finalize();

    let clock = Instant::now();
    let mut vt = VerifierTranscript::new(Challenger::default(), proof.clone());
    let verified = keccak::verify(&mut vt, &cols, cells_base)?;
    let verify_s = clock.elapsed().as_secs_f64();
    ensure!(
        verified == claims,
        "verifier's claims differ from the prover's"
    );

    let mut by_name: Vec<(&str, f64)> = Vec::new();
    for (name, t) in &steps {
        match by_name.iter_mut().find(|(n, _)| n == name) {
            Some((_, acc)) => *acc += t,
            None => by_name.push((name, *t)),
        }
    }
    let steps_json: Vec<String> = by_name
        .iter()
        .map(|(n, t)| format!("[\"{n}\",{t:.4}]"))
        .collect();
    let holds = if check {
        let all = claims.iter().all(|c| c.holds_on(&oracle));
        format!(",\"claims_hold\":{all}")
    } else {
        String::new()
    };
    println!(
        "{{\"lb\":{lb},\"instances\":{},\"rounds\":{},\"log_elems\":{},\"extra_cells\":{},\
         \"setup_s\":{setup_s:.4},\"prove_s\":{prove_s:.4},\"prove_cpu_s\":{:.4},\
         \"verify_s\":{verify_s:.5},\"transcript_bytes\":{},\"claims\":{},\"rss_mib\":{rss:.0},\
         \"steps\":[{}]{holds}}}",
        64 << lb,
        keccak::ROUNDS,
        layout.log_elems,
        layout.extra_cells,
        cpu1 - cpu0,
        proof.len(),
        claims.len(),
        steps_json.join(","),
    );
    Ok(())
}
