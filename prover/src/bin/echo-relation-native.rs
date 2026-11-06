//! End-to-end native proof of the exported packed-bit ECHO relation ([`relation`]).
//!
//! Usage: echo-relation-native EXPORT.json
//! Prints one JSON line: sizes, prove and verify times, proof size, and two controls that must be
//! rejected: one committed bit of `T` flipped in a column a relation reads (the AND-check still
//! runs on the honest columns), and one multiplicity bit flipped (read only by its lookup).

use std::{path::Path, time::Instant};

use anyhow::{Result, ensure};
use echo_wave61_native_prover::{B128, build_oracle, relation};
use rand::{SeedableRng, rngs::StdRng};

fn main() -> Result<()> {
	let path = std::env::args().nth(1).ok_or_else(|| anyhow::anyhow!("usage: echo-relation-native EXPORT.json"))?;
	let t0 = Instant::now();
	let rel = relation::load(Path::new(&path))?;
	let domains = &rel.domains;
	let load_s = t0.elapsed().as_secs_f64();
	let t1 = Instant::now();
	let proven = relation::prove(&rel, StdRng::seed_from_u64(1))?;
	let prove_s = t1.elapsed().as_secs_f64();
	let t2 = Instant::now();
	let phases = relation::verify_timed(&rel, proven.proof.clone())?;
	let verify_s = t2.elapsed().as_secs_f64();
	// control: flip row 1 of the first committed column a relation reads (columns read only by
	// lookups are not bound yet)
	let (layout, offsets, honest) = relation::place_for_test(&rel)?;
	let mut witness = honest.clone();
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
	let bad = relation::prove_with_oracle(&rel, &layout, &offsets, &oracle, rng)?;
	let control_rejected = relation::verify(&rel, bad.proof).is_err();
	// control: flip bit 0 of row 0 of the first multiplicity column
	let mult = domains.iter().enumerate().find_map(|(di, _)| {
		rel.lookups.iter().flat_map(|lk| lk.sides[1].iter().filter(|b| lk.sets[b.set].0 == di)).find_map(|b| {
			b.gate.as_ref().and_then(|g| g.0.first()).map(|&(c, _)| (di, c))
		})
	});
	let mult_rejected = match mult {
		Some((di, c)) => {
			let mut w = honest.clone();
			let at = offsets[di][c].ok_or_else(|| anyhow::anyhow!("no offset"))?;
			w[at] = w[at] + B128::new(1);
			let mut rng = StdRng::seed_from_u64(3);
			let oracle = build_oracle(&layout, &w, &mut rng)?;
			let bad = relation::prove_with_oracle(&rel, &layout, &offsets, &oracle, rng)?;
			Some(relation::verify(&rel, bad.proof).is_err())
		}
		None => None,
	};
	// control: the honest proof against a statement whose public init rows differ in one bit
	let public_rejected = rel.lookups.iter().position(|lk| !lk.public.is_empty()).map(|li| {
		let mut altered = relation::Relation { domains: rel.domains.iter().map(|d| d.public()).collect(), lookups: rel.lookups.clone() };
		let v = &mut altered.lookups[li].public[0].value;
		let mid = v.len() / 2;
		v[mid] ^= true;
		relation::verify(&altered, proven.proof.clone()).is_err()
	});
	let out = serde_json::json!({"export": path, "log_elems": proven.log_elems, "wiring_terms": proven.n_terms,
		"load_s": load_s, "prove_s": prove_s, "verify_s": verify_s, "proof_bytes": proven.proof.len(),
		"control_flipped_bit_rejected": control_rejected, "control_multiplicity_rejected": mult_rejected,
		"control_public_init_rejected": public_rejected,
		"verify_phases_ms": phases.iter().map(|(n, t)| serde_json::json!([n, (t * 1e5).round() / 100.0])).collect::<Vec<_>>(),
		"lookups": proven.lookup_s.iter().map(|(n, d, t)| serde_json::json!({"name": n, "leaf_log": d, "prove_s": t})).collect::<Vec<_>>()});
	println!("{out}");
	ensure!(control_rejected, "a flipped committed bit was accepted");
	ensure!(mult_rejected != Some(false), "a flipped multiplicity bit was accepted");
	ensure!(public_rejected != Some(false), "an altered public init row was accepted");
	Ok(())
}
