//! Native AND-check of the exported uniform ECHO bit relation (transparent, no masks yet).
//!
//! Per domain, constraint k = b + 2^lb * j (block b < n_blocks, relation j < n_rel) has operand
//! words A_k, B_k built from the export's forms: a term (c, 0) is word b of column c, a term
//! (c, 1) is row z+1, `srl(w_b, 1) ^ sll(w_(b+1), 63)` with w_(n_blocks) = 0 (zero fill), and a
//! constant 1 is the all-ones word. Rows of padded blocks are zero. Upstream `bitand::prove`
//! reduces A & B = C to the claims (a, b, c) at (z, p), checked by upstream
//! `verify_bitand_reduction`.
//!
//! The uniform wiring is then checked succinctly: with X_c = col_c(z, p_lo) and
//! Y_c = next_c(z, p_lo) (the column and its row-shift as bit multilinears, z on the
//! 64-point bit axis by Lagrange weights, p_lo on the block axis), and P = sum_(b < n) eq(p_lo, b),
//!   a = sum_j eq(p_hi, j) (sum_(c,0) X_c + sum_(c,1) Y_c + k_j P),
//! and likewise b and c. The verifier's work is O(relation terms + columns * log), given the
//! X_c and Y_c, which a full prover proves as linear claims on T.
//!
//! Usage: echo-andcheck EXPORT.json [DOMAIN...]

use std::time::Instant;

use anyhow::{Context, Result, bail, ensure};
use binius_compute::GlobalAllocator;
use binius_core::word::Word;
use binius_field::{Field, Rijndael8b as B8};
use binius_math::{BinarySubspace, univariate::EvaluationDomain};
use binius_prover::{OptimalPackedB128, protocols::bitand};
use binius_verifier::{
    config::{B128, StdChallenger},
    transcript::{ProverTranscript, VerifierTranscript},
    verify_bitand_reduction,
};
use serde_json::Value;

/// One relation operand: its (column, shift) terms and a negation flag.
type RelTerm = (Vec<(usize, u8)>, bool);

struct Domain {
    name: String,
    n_blocks: usize,
    cols: Vec<Vec<Word>>,
    rels: Vec<[RelTerm; 3]>,
}

fn load(path: &str, chosen: &[String]) -> Result<Vec<Domain>> {
    let doc: Value = serde_json::from_slice(&std::fs::read(path)?)?;
    ensure!(
        doc["shift"] == "zero-fill" && doc["word_bits"] == 64,
        "unexpected export format"
    );
    let bin = match doc["words_file"].as_str() {
        Some(f) => Some(std::fs::read(std::path::Path::new(path).with_file_name(f))?),
        None => None,
    };
    let mut out = Vec::new();
    for (name, d) in doc["domains"].as_object().context("domains")? {
        if !chosen.is_empty() && !chosen.contains(name) {
            continue;
        }
        let n_blocks = d["rows"].as_u64().context("rows")? as usize / 64;
        let n_cols = d["columns"].as_array().context("columns")?.len();
        let mut cols = Vec::with_capacity(n_cols);
        for c in 0..n_cols {
            cols.push(match &bin {
                Some(b) => {
                    let off = d["word_offsets"][c].as_u64().context("offset")? as usize;
                    b.get(off * 8..(off + n_blocks) * 8)
                        .context("words file too short")?
                        .as_chunks::<8>()
                        .0
                        .iter()
                        .map(|x| Word(u64::from_le_bytes(*x)))
                        .collect()
                }
                None => d["words"][c]
                    .as_array()
                    .context("words")?
                    .iter()
                    .map(|s| Ok(Word(u64::from_str_radix(s.as_str().context("hex")?, 16)?)))
                    .collect::<Result<Vec<_>>>()?,
            });
        }
        let form = |f: &Value| -> Result<(Vec<(usize, u8)>, bool)> {
            let t = f["t"]
                .as_array()
                .context("terms")?
                .iter()
                .map(|t| {
                    Ok((
                        t[0].as_u64().context("col")? as usize,
                        t[1].as_u64().context("shift")? as u8,
                    ))
                })
                .collect::<Result<Vec<_>>>()?;
            Ok((t, f["k"].as_u64() == Some(1)))
        };
        let rels = d["relations"]
            .as_array()
            .context("relations")?
            .iter()
            .map(|r| Ok([form(&r["a"])?, form(&r["b"])?, form(&r["c"])?]))
            .collect::<Result<Vec<_>>>()?;
        out.push(Domain {
            name: name.clone(),
            n_blocks,
            cols,
            rels,
        });
    }
    Ok(out)
}

fn shifted(col: &[Word], b: usize, s: u8) -> u64 {
    if s == 0 {
        col[b].0
    } else {
        (col[b].0 >> 1) ^ col.get(b + 1).map_or(0, |w| w.0 << 63)
    }
}

fn operand_word(d: &Domain, form: &(Vec<(usize, u8)>, bool), b: usize) -> u64 {
    let mut v = if form.1 { u64::MAX } else { 0 };
    for &(c, s) in &form.0 {
        v ^= shifted(&d.cols[c], b, s);
    }
    v
}

fn eq_table(p: &[B128]) -> Vec<B128> {
    let mut t = vec![B128::ONE];
    for &x in p {
        let mut n = Vec::with_capacity(t.len() * 2);
        for &v in &t {
            n.push(v * (B128::ONE + x));
        }
        for &v in &t {
            n.push(v * x);
        }
        t = n;
    }
    t
}

/// Bit multilinear of a word column at (z via Lagrange weights, block point via eq table).
fn column_eval(col: &[Word], s: u8, lag: &[B128], eq_lo: &[B128]) -> B128 {
    let mut acc = B128::ZERO;
    for (b, e) in eq_lo.iter().enumerate().take(col.len()) {
        let w = shifted(col, b, s);
        if w == 0 {
            continue;
        }
        let mut v = B128::ZERO;
        for (i, l) in lag.iter().enumerate() {
            if w >> i & 1 == 1 {
                v += *l;
            }
        }
        acc += v * *e;
    }
    acc
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    ensure!(
        !args.is_empty(),
        "usage: echo-andcheck EXPORT.json [DOMAIN...]"
    );
    let t_load = Instant::now();
    let domains = load(&args[0], &args[1..])?;
    let load_s = t_load.elapsed().as_secs_f64();
    let skip = BinarySubspace::<B8>::with_dim(Word::LOG_BITS + 1);
    let mut reports = Vec::new();
    for d in &domains {
        let lb = d.n_blocks.next_power_of_two().trailing_zeros() as usize;
        let n = d.rels.len() << lb;
        let t0 = Instant::now();
        let mut a = vec![Word(0); n];
        let mut bcol = vec![Word(0); n];
        let mut direct_bad = 0usize;
        for (j, r) in d.rels.iter().enumerate() {
            for blk in 0..d.n_blocks {
                let (av, bv, cv) = (
                    operand_word(d, &r[0], blk),
                    operand_word(d, &r[1], blk),
                    operand_word(d, &r[2], blk),
                );
                direct_bad += usize::from(av & bv != cv);
                a[(j << lb) + blk] = Word(av);
                bcol[(j << lb) + blk] = Word(bv);
            }
        }
        if direct_bad != 0 {
            bail!(
                "{}: honest witness violates {direct_bad} word constraints",
                d.name
            );
        }
        let build_s = t0.elapsed().as_secs_f64();
        let log_n = n.next_power_of_two().trailing_zeros() as usize;
        let t1 = Instant::now();
        let mut pt = ProverTranscript::new(StdChallenger::default());
        let out = bitand::prove::<_, B128, OptimalPackedB128, _, _>(
            [a, bcol],
            &[],
            &mut pt,
            &GlobalAllocator,
        );
        let prove_s = t1.elapsed().as_secs_f64();
        let proof = pt.finalize();
        let t2 = Instant::now();
        let mut vt = VerifierTranscript::new(StdChallenger::default(), proof.clone());
        let vout = verify_bitand_reduction(log_n, &skip.isomorphic::<B128>(), &[], &mut vt)?;
        vt.finalize()?;
        let verify_s = t2.elapsed().as_secs_f64();
        ensure!(
            vout == out,
            "{}: verifier output differs from the prover's",
            d.name
        );
        // succinct uniform wiring against the reduction's claims
        let t3 = Instant::now();
        let p = &out.rerand.eval_point;
        let lag = skip
            .isomorphic::<B128>()
            .reduce_dim(Word::LOG_BITS)
            .lagrange_evals(&out.z_challenge);
        let eq_lo = eq_table(&p[..lb]);
        let eq_hi = eq_table(&p[lb..log_n]);
        let prefix: B128 = eq_lo[..d.n_blocks].iter().copied().sum();
        let mut xy = vec![[None::<B128>; 2]; d.cols.len()];
        let mut wired = [B128::ZERO; 3];
        for (j, r) in d.rels.iter().enumerate() {
            for (o, form) in r.iter().enumerate() {
                let mut v = if form.1 { prefix } else { B128::ZERO };
                for &(c, s) in &form.0 {
                    let slot = &mut xy[c][s as usize];
                    v += *slot.get_or_insert_with(|| column_eval(&d.cols[c], s, &lag, &eq_lo));
                }
                wired[o] += eq_hi[j] * v;
            }
        }
        let wiring_s = t3.elapsed().as_secs_f64();
        let ok = wired == out.rerand.bitand_evals;
        reports.push(serde_json::json!({"domain": d.name, "relations": d.rels.len(), "blocks": d.n_blocks,
			"constraints": d.rels.len() * d.n_blocks, "log_constraint_axis": log_n, "build_s": build_s,
			"prove_s": prove_s, "verify_s": verify_s, "proof_bytes": proof.len(), "wiring_matches": ok,
			"column_claims": xy.iter().flatten().filter(|x| x.is_some()).count(), "wiring_eval_s": wiring_s}));
        ensure!(
            ok,
            "{}: succinct wiring disagrees with the AND reduction's claims",
            d.name
        );
    }
    println!(
        "{}",
        serde_json::json!({"load_s": load_s, "threads": binius_utils::rayon::current_num_threads(), "domains": reports})
    );
    Ok(())
}
