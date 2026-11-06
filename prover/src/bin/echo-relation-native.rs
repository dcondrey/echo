//! End-to-end native proof of the exported packed-bit ECHO relation ([`relation`]).
//!
//! Usage: echo-relation-native EXPORT.json
//! Prints one JSON line: sizes, prove and verify times, proof size, and a control that flips one
//! committed bit of `T` (the AND-check still runs on the honest columns) and must be rejected.

use std::{path::Path, time::Instant};

use anyhow::{Result, ensure};
use echo_wave61_native_prover::{B128, build_oracle, relation};
use rand::{SeedableRng, rngs::StdRng};

fn main() -> Result<()> {
	let path = std::env::args().nth(1).ok_or_else(|| anyhow::anyhow!("usage: echo-relation-native EXPORT.json"))?;
	let t0 = Instant::now();
	let domains = relation::load(Path::new(&path))?;
	let load_s = t0.elapsed().as_secs_f64();
	let t1 = Instant::now();
	let proven = relation::prove(&domains, StdRng::seed_from_u64(1))?;
	let prove_s = t1.elapsed().as_secs_f64();
	let t2 = Instant::now();
	relation::verify(&domains, proven.proof.clone())?;
	let verify_s = t2.elapsed().as_secs_f64();
	// control: flip row 1 of the first committed column a relation reads (columns read only by
	// lookups are not bound yet)
	let (layout, offsets, mut witness) = relation::place_for_test(&domains)?;
	let (di, c) = domains
		.iter()
		.enumerate()
		.find_map(|(di, d)| {
			d.rels.iter().flat_map(|r| r.iter().flat_map(|f| f.0.iter())).find(|(c, _)| !d.transparent[*c]).map(|&(c, _)| (di, c))
		})
		.ok_or_else(|| anyhow::anyhow!("no committed column in any relation"))?;
	let at = offsets[di][c].ok_or_else(|| anyhow::anyhow!("no offset"))?;
	witness[at] = witness[at] + B128::new(2);
	let mut rng = StdRng::seed_from_u64(2);
	let oracle = build_oracle(&layout, &witness, &mut rng)?;
	let bad = relation::prove_with_oracle(&domains, &layout, &offsets, &oracle, rng)?;
	let control_rejected = relation::verify(&domains, bad.proof).is_err();
	let out = serde_json::json!({"export": path, "log_elems": proven.log_elems, "wiring_terms": proven.n_terms,
		"load_s": load_s, "prove_s": prove_s, "verify_s": verify_s, "proof_bytes": proven.proof.len(),
		"control_flipped_bit_rejected": control_rejected});
	println!("{out}");
	ensure!(control_rejected, "a flipped committed bit was accepted");
	Ok(())
}
