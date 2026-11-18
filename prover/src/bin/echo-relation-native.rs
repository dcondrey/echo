//! End-to-end native proof of the exported packed-bit ECHO relation ([`relation`]).
//!
//! Usage: echo-relation-native EXPORT.json [--no-controls] [--salted-opening | --legacy-unsalted-opening]
//! Salted opening is the default. The legacy option selects only the archived opening format;
//! it does not select or enforce an archived relation.
//! (`--no-controls` proves and verifies once, so the process peak RSS is the honest proof's.)
//! Prints one JSON line: sizes, prove and verify times, proof size, and two controls that must be
//! rejected: one committed bit of `T` flipped in a column a relation reads (the AND-check still
//! runs on the honest columns), one multiplicity bit flipped (read only by its lookup), an altered
//! public init row, one bit of a sent AND-check univariate value and of a sent `A*(p)`; and a
//! second mask seed must verify with different AND-check values. Per Keccak chain, four altered
//! witnesses (an `in` bit and a `block` bit of row 1, a fin bit, a tag-row `block` bit) must be
//! refused by the prover or rejected by the verifier (`control_chains_rejected`), and so must a
//! fresh proof of the honest witness against a final text with one byte altered
//! (`control_final_text_fresh_proof`).

use std::{
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

use anyhow::{Context, Result, ensure};
use echo_wave61_native_prover::{B128, build_oracle, device, relation};
use rand::{SeedableRng, rngs::StdRng};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[global_allocator]
static HEAP: echo_wave61_native_prover::heap::Counting = echo_wave61_native_prover::heap::Counting;

struct Args {
    path: String,
    seed: Option<u64>,
    trace_out: Option<String>,
    proof_out: Option<String>,
    mask: Option<String>,
    no_controls: bool,
    salted: bool,
}

fn parse_args(argv: &[String]) -> Result<Args> {
    let path = argv
        .get(1)
        .filter(|s| !s.starts_with("--"))
        .context("usage: echo-relation-native EXPORT.json [options]")?
        .clone();
    let mut out = Args {
        path,
        seed: None,
        trace_out: None,
        proof_out: None,
        mask: None,
        no_controls: false,
        salted: true,
    };
    let mut opening_flag: Option<&str> = None;
    let mut i = 2;
    while i < argv.len() {
        let option = argv[i].as_str();
        match option {
            "--no-controls" => {
                ensure!(!out.no_controls, "duplicate option {option}");
                out.no_controls = true;
            }
            "--salted-opening" | "--legacy-unsalted-opening" => {
                if let Some(previous) = opening_flag {
                    ensure!(previous != option, "duplicate option {option}");
                    anyhow::bail!("--salted-opening and --legacy-unsalted-opening conflict");
                }
                opening_flag = Some(option);
                out.salted = option == "--salted-opening";
            }
            "--seed" | "--trace-out" | "--proof-out" | "--mask" => {
                let value = argv
                    .get(i + 1)
                    .filter(|v| !v.starts_with("--"))
                    .with_context(|| format!("{option} needs a value"))?;
                match option {
                    "--seed" => {
                        ensure!(out.seed.is_none(), "duplicate option {option}");
                        out.seed = Some(
                            value
                                .parse()
                                .context("--seed must be an unsigned integer")?,
                        );
                    }
                    "--trace-out" => {
                        ensure!(out.trace_out.is_none(), "duplicate option {option}");
                        out.trace_out = Some(value.clone());
                    }
                    "--proof-out" => {
                        ensure!(out.proof_out.is_none(), "duplicate option {option}");
                        out.proof_out = Some(value.clone());
                    }
                    "--mask" => {
                        ensure!(out.mask.is_none(), "duplicate option {option}");
                        ensure!(
                            matches!(value.as_str(), "parrand" | "stream" | "chacha20"),
                            "--mask parrand|stream|chacha20"
                        );
                        out.mask = Some(value.clone());
                    }
                    _ => unreachable!(),
                }
                i += 1;
            }
            _ => anyhow::bail!("unknown option or argument {option}"),
        }
        i += 1;
    }
    Ok(out)
}

fn resolved_path(path: &Path) -> Result<PathBuf> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path.file_name().context("output must name a file")?;
    Ok(parent.canonicalize()?.join(name))
}

fn paths_collide(a: &Path, b: &Path) -> Result<bool> {
    if resolved_path(a)? == resolved_path(b)? {
        return Ok(true);
    }
    let metadata = |p: &Path| -> Result<Option<std::fs::Metadata>> {
        match std::fs::metadata(p) {
            Ok(m) => Ok(Some(m)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    };
    Ok(match (metadata(a)?, metadata(b)?) {
        (Some(x), Some(y)) => x.dev() == y.dev() && x.ino() == y.ino(),
        _ => false,
    })
}

fn validate_output_paths(args: &Args) -> Result<Vec<PathBuf>> {
    let input = Path::new(&args.path);
    let bytes = echo_wave62_verifier::export::read_bounded(
        input,
        echo_wave62_verifier::export::MAX_EXPORT_BYTES,
    )?;
    let reserve = bytes
        .len()
        .max(1 << 16)
        .checked_mul(64)
        .context("export arena size overflow")?;
    // SAFETY: the parser retains allocations only in its result, which is read immutably.
    let parsed = unsafe {
        echo_wave61_native_prover::heap::Frozen::new(reserve, || {
            serde_json::from_slice::<serde_json::Value>(&bytes)
        })
    };
    drop(bytes);
    let name = parsed
        .as_ref()
        .map_err(|e| anyhow::anyhow!("export: {e}"))?["words_file"]
        .as_str()
        .map(str::to_owned);
    drop(parsed);
    echo_wave61_native_prover::heap::release();
    let mut protected = vec![input.to_path_buf()];
    if let Some(name) = name {
        let name = Path::new(&name);
        ensure!(
            matches!(
                (name.components().next(), name.components().nth(1)),
                (Some(std::path::Component::Normal(_)), None)
            ),
            "invalid words_file name"
        );
        protected.push(input.with_file_name(name));
    }
    let mut outputs = Vec::new();
    for output in [&args.proof_out, &args.trace_out].into_iter().flatten() {
        let output = PathBuf::from(output);
        for other in protected.iter().chain(&outputs) {
            ensure!(
                !paths_collide(&output, other)?,
                "output path collides with input or another output"
            );
        }
        outputs.push(output);
    }
    Ok(protected)
}

fn publish_file(path: &Path, bytes: &[u8], protected: &[PathBuf]) -> Result<()> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = None;
    for _ in 0..128 {
        let candidate = parent.join(format!(
            ".echo-output-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&candidate)
        {
            Ok(file) => {
                temp = Some((candidate, file));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    let (temp_path, mut file) = temp.context("could not create private output staging file")?;
    let result = (|| -> Result<()> {
        file.write_all(bytes)?;
        file.flush()?;
        drop(file);
        for input in protected {
            ensure!(
                !paths_collide(path, input)?,
                "output path collides with input"
            );
        }
        std::fs::rename(&temp_path, path)?;
        Ok(())
    })();
    if let Err(error) = result {
        if let Err(cleanup) = std::fs::remove_file(&temp_path)
            && cleanup.kind() != std::io::ErrorKind::NotFound
        {
            return Err(error.context(format!("removing output staging file failed: {cleanup}")));
        }
        return Err(error);
    }
    Ok(())
}

fn publish_outputs(
    args: &Args,
    protected: &[PathBuf],
    proof: &[u8],
    trace: Option<&[u8]>,
) -> Result<()> {
    if let Some(path) = &args.proof_out {
        publish_file(Path::new(path), proof, protected)?;
    }
    if let Some(path) = &args.trace_out {
        let mut other = protected.to_vec();
        if let Some(proof) = &args.proof_out {
            other.push(PathBuf::from(proof));
        }
        publish_file(
            Path::new(path),
            trace.context("missing transcript trace")?,
            &other,
        )?;
    }
    Ok(())
}

fn main() -> Result<()> {
    let args = parse_args(&std::env::args().collect::<Vec<_>>())?;
    if args.trace_out.is_some() {
        ensure!(
            args.seed.is_some(),
            "--trace-out requires --seed for diagnostic runs"
        );
    }
    let protected = if args.proof_out.is_some() || args.trace_out.is_some() {
        validate_output_paths(&args)?
    } else {
        Vec::new()
    };
    with_rank_retries(args.seed.is_none(), |overhead, retries| {
        run(&args, &protected, overhead, retries)
    })
}

fn with_rank_retries(retry: bool, mut attempt: impl FnMut(f64, usize) -> Result<()>) -> Result<()> {
    let mut overhead = 0.0;
    for attempts in 0..1024 {
        let start = Instant::now();
        match attempt(overhead, attempts) {
            Err(e) if retry && e.is::<echo_wave61_native_prover::pad_guard::Failure>() => {
                overhead += start.elapsed().as_secs_f64();
                echo_wave61_native_prover::heap::take_marks();
            }
            result => return result,
        }
    }
    anyhow::bail!("joint pad-rank guard failed on 1024 fresh attempts")
}

fn run(args: &Args, protected: &[PathBuf], retry_overhead: f64, retries: usize) -> Result<()> {
    let path = &args.path;
    let trace_out = args.trace_out.as_ref();
    if trace_out.is_some() {
        ensure!(
            cfg!(feature = "transcript-vectors"),
            "--trace-out requires --features transcript-vectors"
        );
        ensure!(args.no_controls, "--trace-out requires --no-controls");
        #[cfg(feature = "transcript-vectors")]
        echo_wave61_native_prover::transcript_vectors::start();
    }
    let seed = args.seed;
    let mut rng: StdRng = match seed {
        Some(s) => StdRng::seed_from_u64(s),
        None => rand::make_rng(),
    };
    // `--mask parrand` regenerates the opening mask as upstream's `par_rand` does (byte-identical
    // to archived proofs for a fixed `--seed`); r8 defaults to ChaCha20.
    let mut cfg = echo_wave61_native_prover::lowmem::Config {
        salted: args.salted,
        ..Default::default()
    };
    if cfg.salted {
        cfg.mask = echo_wave61_native_prover::lowmem::MaskKind::ChaCha20;
    }
    if let Some(mask) = args.mask.as_deref() {
        cfg.mask = match mask {
            "parrand" => echo_wave61_native_prover::lowmem::MaskKind::ParRand,
            "stream" => echo_wave61_native_prover::lowmem::MaskKind::Stream,
            "chacha20" => echo_wave61_native_prover::lowmem::MaskKind::ChaCha20,
            _ => unreachable!("validated by parse_args"),
        };
    }
    let t0 = Instant::now();
    // the export is read straight into T: building T (columns placed, random cells drawn) is
    // proving work and is added to prove_s below; the rest of the load is input parsing
    let rel = relation::load_for_proof(Path::new(&path), &mut rng)?;
    let domains = &rel.domains;
    let build_s = rel.placed.as_ref().map_or(0.0, |p| p.build_s);
    let load_s = t0.elapsed().as_secs_f64() - build_s;
    // verification step 1: the device's checkpoint signatures, checked natively, outside the proof
    let t_sig = Instant::now();
    let n_checkpoints = device::verify(&rel).context("checkpoint signatures")?;
    let signatures_s = t_sig.elapsed().as_secs_f64();
    let t1 = Instant::now();
    let proven = relation::prove_loaded(&rel, rng, cfg)?;
    #[cfg(feature = "transcript-vectors")]
    let trace = if trace_out.is_some() {
        Some(serde_json::to_vec(
            &echo_wave61_native_prover::transcript_vectors::finish(),
        )?)
    } else {
        None
    };
    #[cfg(not(feature = "transcript-vectors"))]
    let trace: Option<Vec<u8>> = None;
    let prove_s = t1.elapsed().as_secs_f64() + build_s + retry_overhead;
    // live-heap peak per prover phase (MiB), a diagnostic beside the process RSS
    let heap_phases: Vec<_> = echo_wave61_native_prover::heap::take_marks()
        .into_iter()
        .map(|(n, b)| serde_json::json!([n, (b as f64 / 1048576.0).round()]))
        .collect();
    let prove_phases: Vec<_> = proven
        .phases
        .iter()
        .map(|(n, t, rss)| serde_json::json!([n, (t * 1e3).round() / 1e3, rss.round()]))
        .collect();
    // the verifier's input is the public relation
    let public = rel.public();
    let t2 = Instant::now();
    let phases = if cfg.salted {
        relation::verify_salted_timed(&public, proven.proof.clone())?
    } else {
        relation::verify_timed(&public, proven.proof.clone())?
    };
    let verify_s = t2.elapsed().as_secs_f64();
    if args.no_controls {
        publish_outputs(args, protected, &proven.proof, trace.as_deref())?;
        println!(
            "{}",
            serde_json::json!({"export": path, "log_elems": proven.log_elems, "description_sha256": hex(&rel.description),
			"statement_sha256": hex(&proven.statement), "prove_s": prove_s, "rank_guard_retries": retries, "retry_overhead_s": retry_overhead, "and_check_prove_s": proven.and_s,
			"verify_s": verify_s, "checkpoints": n_checkpoints, "signatures_verify_s": signatures_s,
			"proof_bytes": proven.proof.len(), "prove_phases": prove_phases, "heap_phases_mib": heap_phases,
			"witness_build_s": build_s, "seed": seed,
			"verify_phases_ms": phases.iter().map(|(n, t)| serde_json::json!([n, (t * 1e5).round() / 100.0])).collect::<Vec<_>>()})
        );
        return Ok(());
    }
    // control: flip row 1 of the first committed column a relation reads (columns read only by
    // lookups are not bound yet)
    let (layout, offsets, honest) = relation::place_for_test(&rel)?;
    let mut witness = honest.clone();
    let (di, c) = domains
        .iter()
        .enumerate()
        .find_map(|(di, d)| {
            d.rels
                .iter()
                .flat_map(|r| r.iter().flat_map(|f| f.0.iter()))
                .find(|(c, _)| d.transparent[*c].is_none())
                .map(|&(c, _)| (di, c))
        })
        .ok_or_else(|| anyhow::anyhow!("no committed column in any relation"))?;
    let at = offsets[di][c].ok_or_else(|| anyhow::anyhow!("no offset"))?;
    witness[at] += B128::new(2);
    let mut rng = StdRng::seed_from_u64(2);
    let oracle = build_oracle(&layout, &witness, &mut rng)?;
    let bad = relation::prove_with_oracle(&rel, &layout, &offsets, &oracle, rng)?;
    let control_rejected = relation::verify(&public, bad.proof).is_err();
    // control: flip bit 0 of row 0 of the first multiplicity column
    let mult = domains.iter().enumerate().find_map(|(di, _)| {
        rel.lookups
            .iter()
            .flat_map(|lk| lk.sides[1].iter().filter(|b| lk.sets[b.set].0 == di))
            .find_map(|b| {
                b.gate
                    .as_ref()
                    .and_then(|g| g.0.first())
                    .map(|&(c, _)| (di, c))
            })
    });
    let mult_rejected = match mult {
        Some((di, c)) => {
            let mut w = honest.clone();
            let at = offsets[di][c].ok_or_else(|| anyhow::anyhow!("no offset"))?;
            w[at] += B128::new(1);
            let mut rng = StdRng::seed_from_u64(3);
            let oracle = build_oracle(&layout, &w, &mut rng)?;
            let bad = relation::prove_with_oracle(&rel, &layout, &offsets, &oracle, rng)?;
            Some(relation::verify(&public, bad.proof).is_err())
        }
        None => None,
    };
    // control: the honest proof against a statement whose public init rows differ in one bit
    let public_rejected = rel
        .lookups
        .iter()
        .position(|lk| !lk.public.is_empty())
        .map(|li| {
            let mut altered = rel.public();
            let v = &mut altered.lookups[li].public[0].value;
            let mid = v.len() / 2;
            v[mid] ^= true;
            (if cfg.salted {
                relation::verify_salted_timed(&altered, proven.proof.clone())
            } else {
                relation::verify_timed(&altered, proven.proof.clone())
            })
            .is_err()
        });
    // controls: one bit of a sent univariate value and of a sent A*(p), located by value
    let tamper = |v: B128| -> Option<bool> {
        let needle = u128::from(v.val()).to_le_bytes();
        let at = proven.proof.windows(16).position(|w| w == needle)?;
        let mut p = proven.proof.clone();
        p[at] ^= 1;
        Some(
            (if cfg.salted {
                relation::verify_salted_timed(&public, p)
            } else {
                relation::verify_timed(&public, p)
            })
            .is_err(),
        )
    };
    let [sent0, a_star] = proven.and_sent[0];
    let (univariate_rejected, a_star_rejected) = (tamper(sent0), tamper(a_star));
    // control: another mask seed proves the same witness with different revealed values
    let other = relation::prove(&rel, StdRng::seed_from_u64(4))?;
    let reseeded_verifies = relation::verify(&public, other.proof.clone()).is_ok();
    let reseeded_differs = other
        .and_sent
        .iter()
        .zip(&proven.and_sent)
        .all(|(a, b)| a[0] != b[0] && a[1] != b[1]);
    // controls per Keccak chain: the prover's own columns altered in one bit (the chain link into
    // row 1, a record or content bit of row 1's block, the fin block, a constant byte of the tag
    // row); the prover must refuse the witness or the verifier must reject the proof
    let consistent = |di: usize, c: usize, row: usize, seed: u64| -> Result<&'static str> {
        let mut rel2 = relation::load(Path::new(&path))?;
        rel2.domains[di].cols[c][row / 64].0 ^= 1 << (row % 64);
        Ok(match relation::prove(&rel2, StdRng::seed_from_u64(seed)) {
            Err(_) => "refused",
            Ok(p) => match relation::verify(&rel2.public(), p.proof) {
                Err(_) => "rejected",
                Ok(()) => "accepted",
            },
        })
    };
    // control: a fresh proof for an inconsistent statement, as a malicious prover would build it:
    // the honest witness, a final text with one byte altered (bit 0 of the middle value of field
    // `F`), and the public columns regenerated from the altered statement; the prover must refuse
    // the witness or the verifier must reject the proof, so the relation, not the transcript
    // binding, ties F to the replay
    let final_text_control = domains
        .iter()
        .position(|d| d.field_names.iter().any(|n| n == "F"))
        .map(|di| -> Result<&'static str> {
            let mut rel2 = relation::load(Path::new(&path))?;
            let d = &mut rel2.domains[di];
            let fi = d
                .field_names
                .iter()
                .position(|n| n == "F")
                .expect("found above");
            let f = &d.fields[fi];
            let mut values = f.values.clone();
            let mid = values.len() / 2;
            values[mid] ^= 1;
            d.fields[fi] = echo_wave61_native_prover::transparent::PublicField::new(
                f.offset, f.upto, f.start, values,
            );
            let (fields, n_blocks) = (d.fields.clone(), d.n_blocks());
            for (c, t) in d.transparent.iter().enumerate() {
                if let Some(t) = t {
                    d.cols[c] = t.words(&fields, n_blocks).into();
                }
            }
            Ok(match relation::prove(&rel2, StdRng::seed_from_u64(14)) {
                Err(_) => "refused",
                Ok(p) => match relation::verify(&rel2.public(), p.proof) {
                    Err(_) => "rejected",
                    Ok(()) => "accepted",
                },
            })
        })
        .transpose()?;
    let mut chain_controls = Vec::new();
    let mut chains_rejected = true;
    for (di, d) in domains.iter().enumerate() {
        let Some(ch) = &d.chain else { continue };
        let r = [
            ("in_row1", consistent(di, ch.inp + 7, 1, 10)?),
            ("block_row1", consistent(di, ch.block + 20, 1, 11)?),
            ("fin_bit5", consistent(ch.fin, 0, 5, 12)?),
            ("tag_byte0", consistent(di, ch.block + 3, 0, 13)?),
        ];
        chains_rejected &= r.iter().all(|(_, v)| *v != "accepted");
        let mut j = serde_json::Map::new();
        j.insert("domain".into(), serde_json::json!(d.name));
        for (k, v) in r {
            j.insert(k.into(), serde_json::json!(v));
        }
        chain_controls.push(serde_json::Value::Object(j));
    }
    // controls on the checkpoint signatures (native, outside the proof): a list the device did not
    // sign as a whole must be rejected
    let (session, values, content) = device::checkpoints(&rel)?;
    let (pk, sigs) = (&rel.device.public_key, &rel.device.signatures);
    let ok = |pk: &[u8; 32], s: &[u8; 32], v: &[[u8; 32]], g: &[[u8; 64]]| {
        device::verify_list(pk, s, v, &content, g).is_ok()
    };
    let n = values.len();
    let mut swapped = values.clone();
    swapped.swap(0, n - 1);
    let mut other_content = content;
    other_content[0] ^= 1;
    let mut flipped_sig = sigs.clone();
    flipped_sig[0][3] ^= 1;
    let mut other_session = session;
    other_session[0] ^= 1;
    let mut other_key = *pk;
    other_key[0] ^= 1;
    let sig_controls = serde_json::json!({
        "honest_verifies": ok(pk, &session, &values, sigs),
        "prefix_rejected": !ok(pk, &session, &values[..n - 1], &sigs[..n - 1]),
        // a single checkpoint (E = 0) has no other order
        "reordered_rejected": (n >= 2).then(|| !ok(pk, &session, &swapped, sigs)),
        "flipped_signature_rejected": !ok(pk, &session, &values, &flipped_sig),
        "other_session_rejected": !ok(pk, &other_session, &values, sigs),
        "other_key_rejected": !ok(&other_key, &session, &values, sigs),
        "other_content_value_rejected": device::verify_list(pk, &session, &values, &other_content, sigs).is_err(),
    });
    let out = serde_json::json!({"export": path, "log_elems": proven.log_elems, "description_sha256": hex(&rel.description),
		"statement_sha256": hex(&proven.statement), "wiring_terms": proven.n_terms, "and_check_prove_s": proven.and_s,
		"checkpoints": n_checkpoints, "signatures_verify_s": signatures_s, "control_signatures": sig_controls,
		"control_chains_rejected": chain_controls,
		"control_final_text_fresh_proof": final_text_control,
		"load_s": load_s, "prove_s": prove_s, "rank_guard_retries": retries, "retry_overhead_s": retry_overhead, "verify_s": verify_s, "proof_bytes": proven.proof.len(),
		"control_flipped_bit_rejected": control_rejected, "control_multiplicity_rejected": mult_rejected,
		"control_public_init_rejected": public_rejected,
		"control_univariate_byte_rejected": univariate_rejected, "control_a_star_byte_rejected": a_star_rejected,
		"control_reseeded_verifies": reseeded_verifies, "control_reseeded_and_values_differ": reseeded_differs,
		"prove_phases": prove_phases, "heap_phases_mib": heap_phases,
		"witness_build_s": build_s, "seed": seed,
		"verify_phases_ms": phases.iter().map(|(n, t)| serde_json::json!([n, (t * 1e5).round() / 100.0])).collect::<Vec<_>>(),
		"lookups": proven.lookup_s.iter().map(|(n, d, t)| serde_json::json!({"name": n, "leaf_log": d, "prove_s": t})).collect::<Vec<_>>()});
    ensure!(
        out["control_signatures"]
            .as_object()
            .expect("object")
            .values()
            .all(|v| v.as_bool() == Some(true) || v.is_null()),
        "a checkpoint-signature control failed"
    );
    ensure!(control_rejected, "a flipped committed bit was accepted");
    ensure!(
        mult_rejected != Some(false),
        "a flipped multiplicity bit was accepted"
    );
    ensure!(
        public_rejected != Some(false),
        "an altered public init row was accepted"
    );
    ensure!(
        univariate_rejected == Some(true) && a_star_rejected == Some(true),
        "a tampered AND-check value was accepted or not found"
    );
    ensure!(
        reseeded_verifies && reseeded_differs,
        "the reseeded proof failed or repeated an AND-check value"
    );
    ensure!(chains_rejected, "an altered chain column was accepted");
    ensure!(
        final_text_control != Some("accepted"),
        "a fresh proof against an altered final text was accepted"
    );
    publish_outputs(args, protected, &proven.proof, trace.as_deref())?;
    println!("{out}");
    Ok(())
}

#[cfg(test)]
mod retry_tests {
    use super::*;
    use echo_wave61_native_prover::pad_guard::Failure;

    #[test]
    fn output_paths_protect_sources_and_publish_privately() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("echo-output-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let input = dir.join("export.json");
        let words = dir.join("words.bin");
        let output = dir.join("proof.bin");
        let alias = dir.join("words-alias.bin");
        std::fs::write(&input, br#"{"words_file":"words.bin"}"#).unwrap();
        std::fs::write(&words, b"witness").unwrap();
        std::fs::hard_link(&words, &alias).unwrap();
        let check = |proof: &Path, trace: Option<&Path>| {
            let mut argv = vec![
                "bin".to_string(),
                input.to_string_lossy().into_owned(),
                "--proof-out".to_string(),
                proof.to_string_lossy().into_owned(),
            ];
            if let Some(trace) = trace {
                argv.extend([
                    "--trace-out".to_string(),
                    trace.to_string_lossy().into_owned(),
                ]);
            }
            validate_output_paths(&parse_args(&argv).unwrap())
        };
        assert!(check(&input, None).is_err());
        assert!(check(&words, None).is_err());
        assert!(check(&alias, None).is_err());
        assert!(check(&output, Some(&output)).is_err());
        let protected = check(&output, None).unwrap();
        std::fs::write(&output, b"old").unwrap();
        assert!(publish_file(&words, b"bad", &protected).is_err());
        assert_eq!(std::fs::read(&words).unwrap(), b"witness");
        assert_eq!(std::fs::read(&output).unwrap(), b"old");
        publish_file(&output, b"proof", &protected).unwrap();
        assert_eq!(std::fs::read(&output).unwrap(), b"proof");
        assert_eq!(
            std::fs::metadata(&output).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 4);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn parses_typed_options_and_rejects_duplicates_and_unknowns() {
        let check = |v: &[&str]| parse_args(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert!(
            check(&[
                "bin",
                "export",
                "--seed",
                "1",
                "--mask",
                "chacha20",
                "--no-controls"
            ])
            .is_ok()
        );
        assert!(check(&["bin", "export"]).unwrap().salted);
        assert!(
            check(&["bin", "export", "--salted-opening"])
                .unwrap()
                .salted
        );
        assert!(
            !check(&["bin", "export", "--legacy-unsalted-opening"])
                .unwrap()
                .salted
        );
        for args in [
            vec!["bin", "export", "--seed", "1", "--seed", "2"],
            vec!["bin", "export", "--proof-out", "--no-controls"],
            vec!["bin", "export", "--mask", "other"],
            vec!["bin", "export", "--no-controls", "--no-controls"],
            vec!["bin", "export", "--salted-opening", "--salted-opening"],
            vec![
                "bin",
                "export",
                "--legacy-unsalted-opening",
                "--legacy-unsalted-opening",
            ],
            vec![
                "bin",
                "export",
                "--salted-opening",
                "--legacy-unsalted-opening",
            ],
            vec![
                "bin",
                "export",
                "--legacy-unsalted-opening",
                "--salted-opening",
            ],
            vec!["bin", "export", "--unknown"],
            vec!["bin", "--seed", "1"],
        ] {
            assert!(check(&args).is_err());
        }
    }

    #[test]
    fn retry_only_the_rank_guard_with_fresh_randomness() {
        for retry in [false, true] {
            let mut calls = 0;
            let result = with_rank_retries(retry, |_, _| {
                calls += 1;
                anyhow::bail!("input rejected")
            });
            assert!(result.unwrap_err().to_string().contains("input rejected"));
            assert_eq!(calls, 1);
        }
        let mut calls = 0;
        let error = with_rank_retries(false, |_, _| {
            calls += 1;
            Err(Failure.into())
        })
        .unwrap_err();
        assert!(error.is::<Failure>());
        assert_eq!(calls, 1);
        for success_at in [0, 1023, 1024] {
            let mut calls = 0;
            let result = with_rank_retries(true, |overhead, retries| {
                assert_eq!(retries, calls);
                assert!(overhead >= 0.0);
                calls += 1;
                if retries == success_at {
                    Ok(())
                } else {
                    Err(Failure.into())
                }
            });
            assert_eq!(result.is_ok(), success_at < 1024);
            assert_eq!(calls, (success_at + 1).min(1024));
        }
    }
}
