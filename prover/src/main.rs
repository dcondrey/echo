//! Step-1 timing: commit T (witness + pad), ring-switch one evaluation claim, ZK BaseFold opening.
//! Usage: RAYON_NUM_THREADS=1 echo-wave61-native-prover LOG_ELEMS LOG_INV_RATE [batch]
//! `batch` runs step 2: four block claims through the batching sumcheck.
use std::time::Instant;

use anyhow::{Result, anyhow, ensure};
use echo_wave61_native_prover::{B128, Layout, batch::{ClaimSpec, prove_batch, verify_batch}, build_oracle, prove, verify};
use rand::{SeedableRng, rngs::{StdRng, SysRng}};

#[repr(C)]
struct Timeval { sec: i64, usec: i32 }
#[repr(C)]
struct Rusage { utime: Timeval, stime: Timeval, maxrss: i64, rest: [i64; 13] }
unsafe extern "C" { fn getrusage(who: i32, usage: *mut Rusage) -> i32; }

fn usage() -> (f64, f64) {
	let mut ru = std::mem::MaybeUninit::<Rusage>::uninit();
	// SAFETY: getrusage fills the whole struct for RUSAGE_SELF (0); the layout matches macOS.
	let ru = unsafe { assert_eq!(getrusage(0, ru.as_mut_ptr()), 0); ru.assume_init() };
	let t = |tv: &Timeval| tv.sec as f64 + tv.usec as f64 * 1e-6;
	(t(&ru.utime) + t(&ru.stime), ru.maxrss as f64 / 1048576.0)
}

fn main() -> Result<()> {
	let mut args: Vec<String> = std::env::args().skip(1).collect();
	let batch = args.last().is_some_and(|a| a == "batch");
	if batch {
		args.pop();
	}
	let a: Vec<usize> = args.iter().map(|s| s.parse()).collect::<Result<_, _>>()?;
	ensure!(a.len() == 2, "usage: LOG_ELEMS LOG_INV_RATE [batch]");
	let layout = Layout::new(a[0], a[1])?;
	let mut rng = StdRng::try_from_rng(&mut SysRng).map_err(|_| anyhow!("OS randomness unavailable"))?;
	let witness: Vec<B128> = (0..layout.witness_capacity()).map(|i| B128::new(i as u128 * 0x9E37_79B9_7F4A_7C15)).collect();
	let oracle = build_oracle(&layout, &witness, &mut rng)?;
	drop(witness);
	let (c0, _) = usage();
	let w0 = Instant::now();
	let l = layout.log_elems;
	let specs = [
		ClaimSpec { log_len: l - 1, index: 0 },
		ClaimSpec { log_len: l - 2, index: 2 },
		ClaimSpec { log_len: l - 3, index: 6 },
		ClaimSpec { log_len: 10, index: 7 << (l - 13) },
	];
	let prng = StdRng::try_from_rng(&mut SysRng).map_err(|_| anyhow!("OS randomness unavailable"))?;
	let proof = if batch { prove_batch(&layout, &oracle, &specs, prng)? } else { prove(&layout, &oracle, prng)? };
	let prove_wall = w0.elapsed().as_secs_f64();
	let (c1, rss) = usage();
	let n = proof.len();
	let w1 = Instant::now();
	if batch {
		verify_batch(&layout, &specs, proof)?;
	} else {
		verify(&layout, proof)?;
	}
	let verify_wall = w1.elapsed().as_secs_f64();
	let (c2, _) = usage();
	println!("{}", serde_json::json!({"log_elems": layout.log_elems, "log_inv_rate": layout.log_inv_rate, "mode": if batch { "batch" } else { "step1" },
		"prove_cpu_s": c1 - c0, "prove_wall_s": prove_wall, "verify_cpu_s": c2 - c1, "verify_wall_s": verify_wall,
		"proof_bytes": n, "peak_rss_MiB": rss}));
	Ok(())
}
