//! Bounded-memory ZK BaseFold commitment and combined opening at layout `l = L`.
//!
//! Usage: echo-lowmem-open L [--mask parrand|stream] [--chunk C] [--acc K] [--keep D]
//!        [--stream-rounds N] [--seed S] [--reference] [--no-verify]
//! Builds a random `T`, runs commit, point, evaluation, ring switch, mask relation and finish
//! through `lowmem` (or the upstream path with `--reference`), verifies, and prints JSON.
use anyhow::{Result, bail, ensure};
use binius_field::Random;
use binius_math::FieldBuffer;
use echo_wave61_native_prover::{
    B128, Layout, P,
    lowmem::{self, Config, MaskKind},
    rusage,
};
use rand::{SeedableRng, rngs::StdRng};
use serde_json::json;
use sha2::{Digest, Sha256};

#[global_allocator]
static HEAP: echo_wave61_native_prover::heap::Counting = echo_wave61_native_prover::heap::Counting;

fn build_t(layout: &Layout, seed: u64) -> FieldBuffer<P> {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut t = FieldBuffer::<P>::zeros(layout.log_elems);
    for i in 0..1usize << layout.log_elems {
        t.set(i, B128::random(&mut rng));
    }
    t
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let l: usize = args.next().ok_or_else(|| anyhow::anyhow!("L"))?.parse()?;
    let mut cfg = Config::default();
    let (mut reference, mut verify, mut seed) = (false, true, 1u64);
    while let Some(a) = args.next() {
        let mut val = || {
            args.next()
                .ok_or_else(|| anyhow::anyhow!("{a} needs a value"))
        };
        match a.as_str() {
            "--mask" => {
                cfg.mask = match val()?.as_str() {
                    "parrand" => MaskKind::ParRand,
                    "stream" => MaskKind::Stream,
                    m => bail!("unknown mask {m}"),
                }
            }
            "--chunk" => cfg.chunk_log = val()?.parse()?,
            "--acc" => cfg.accumulators = val()?.parse()?,
            "--keep" => cfg.keep = val()?.parse()?,
            "--stream-rounds" => cfg.stream_rounds = val()?.parse()?,
            "--seed" => seed = val()?.parse()?,
            "--reference" => reference = true,
            "--no-verify" => verify = false,
            other => bail!("unknown argument {other}"),
        }
    }
    let layout = Layout::new(l, 1)?;
    let t = build_t(&layout, seed);
    let cells = lowmem::random_mask_cells(&layout, seed ^ 0x5a);
    let claim = lowmem::mask_claim(&t, &cells);
    let built_rss = rusage().1;
    let heap_t = echo_wave61_native_prover::heap::take_peak() as f64 / 1048576.0;
    let heap_live = echo_wave61_native_prover::heap::current() as f64 / 1048576.0;
    let cpu0 = rusage().0;
    let proved = if reference {
        lowmem::reference_prove(&layout, &t, seed, &cells)?
    } else {
        lowmem::lowmem_prove(&layout, &t, seed, &cells, cfg)?
    };
    let prove_cpu = rusage().0 - cpu0;
    let prove_rss = rusage().1;
    let heap_prove = echo_wave61_native_prover::heap::take_peak() as f64 / 1048576.0;
    let proof_bytes = proved.proof.len();
    let proof_sha256: String = Sha256::digest(&proved.proof)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let verified = if verify {
        let ok = lowmem::verify_open(&layout, proved.proof, &cells, claim);
        ensure!(ok.is_ok(), "verification failed: {:?}", ok.err());
        true
    } else {
        false
    };
    let phases = proved.finished.as_ref().map(|f| {
        f.phases
            .iter()
            .map(|p| {
                json!({"phase": p.name, "secs": p.secs, "cpu_secs": p.cpu_secs,
                    "peak_rss_mib": p.peak_rss_mib, "rss_mib": p.rss_mib, "heap_peak_mib": p.heap_peak_mib})
            })
            .collect::<Vec<_>>()
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "l": l,
            "path": if reference { "reference" } else { "lowmem" },
            "mask": if reference { "parrand (upstream)".to_string() } else { format!("{:?}", cfg.mask) },
            "chunk_log": cfg.chunk_log, "accumulators": cfg.accumulators, "keep": cfg.keep,
            "stream_rounds": cfg.stream_rounds,
            "prove_secs": proved.secs,
            "prove_cpu_secs": prove_cpu,
            "proof_bytes": proof_bytes,
            "proof_sha256": proof_sha256,
            "verified": verified,
            "omega_passes": proved.finished.as_ref().map(|f| f.omega_passes),
            "rss_mib_after_building_t": built_rss,
            "heap_mib_live_after_t": heap_live,
            "heap_mib_peak_building_t": heap_t,
            "heap_mib_peak_prove": heap_prove,
            "rss_mib_after_prove": prove_rss,
            "rss_mib_final": rusage().1,
            "phases": phases,
        }))?
    );
    Ok(())
}
