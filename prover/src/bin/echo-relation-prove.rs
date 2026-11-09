//! Proves the AND part of the exported ECHO bit relation with unmodified upstream Binius64
//! (transparent, non-ZK prover), to check the word layout end to end.
//!
//! Input: the JSON written by `experiments/echo-wave62-export-bits.py`. Bit i of word k of a
//! column is row 64k + i. A relation A*B = C becomes one `AndConstraint` per 64-row block; a
//! term on row z+1 is `srl(w_k, 1) ^ sll(w_(k+1), 63)`, with no second term on the last word
//! (zero fill). Transparent columns and the all-ones word are constants; committed columns are
//! private words.
//!
//! Usage: echo-relation-prove EXPORT.json [DOMAIN...]
//! Prints one JSON line: counts, a direct word-wise check, prove and verify times, proof
//! size, and a control in which one committed bit is flipped and the direct check must fail.

use std::{collections::HashMap, time::Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use binius_core::{
    constraint_system::{AndConstraint, ConstraintSystem, Operand, ShiftedValueIndex, ValueIndex},
    word::Word,
};
use binius_hash::sha256::Sha256HashSuite;
use binius_prover::{OptimalPackedB128, Prover};
use binius_verifier::{
    Verifier,
    config::StdChallenger,
    transcript::{ProverTranscript, VerifierTranscript},
};
use serde_json::Value;

#[derive(Clone, Copy)]
enum Slot {
    Const(u32),
    Private(u32),
}

struct Layout {
    constants: Vec<Word>,
    private: Vec<Word>,
    /// (domain, column) -> first word slot
    base: HashMap<(String, usize), Slot>,
}

fn slot(s: Slot, k: usize) -> ValueIndex {
    match s {
        Slot::Const(b) => ValueIndex::constant(b + k as u32),
        Slot::Private(b) => ValueIndex::private(b + k as u32),
    }
}

fn word_of(l: &Layout, s: Slot, k: usize) -> Word {
    match s {
        Slot::Const(b) => l.constants[b as usize + k],
        Slot::Private(b) => l.private[b as usize + k],
    }
}

/// One operand as shifted indices, and its direct value from the layout.
fn operand(
    l: &Layout,
    dom: &str,
    form: &Value,
    k: usize,
    n_words: usize,
    ones: Slot,
) -> Result<(Operand, Word)> {
    let mut op = Operand::new();
    let mut val = 0u64;
    for t in form["t"].as_array().context("terms")? {
        let c = t[0].as_u64().context("col")? as usize;
        let sh = t[1].as_u64().context("shift")?;
        let s = *l.base.get(&(dom.to_string(), c)).context("column slot")?;
        if sh == 0 {
            op.push(ShiftedValueIndex::plain(slot(s, k)));
            val ^= word_of(l, s, k).0;
        } else {
            op.push(ShiftedValueIndex::srl(slot(s, k), 1));
            val ^= word_of(l, s, k).0 >> 1;
            if k + 1 < n_words {
                op.push(ShiftedValueIndex::sll(slot(s, k + 1), 63));
                val ^= word_of(l, s, k + 1).0 << 63;
            }
        }
    }
    if form["k"].as_u64() == Some(1) {
        op.push(ShiftedValueIndex::plain(slot(ones, 0)));
        val ^= u64::MAX;
    }
    Ok((op, Word(val)))
}

fn parse_word(s: &Value) -> Result<Word> {
    Ok(Word(u64::from_str_radix(s.as_str().context("word")?, 16)?))
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    ensure!(
        !args.is_empty(),
        "usage: echo-relation-prove EXPORT.json [DOMAIN...]"
    );
    let doc: Value = serde_json::from_slice(&std::fs::read(&args[0])?)?;
    ensure!(
        doc["shift"] == "zero-fill" && doc["word_bits"] == 64,
        "unexpected export format"
    );
    let domains = doc["domains"].as_object().context("domains")?;
    let bin = match doc["words_file"].as_str() {
        Some(f) => Some(std::fs::read(
            std::path::Path::new(&args[0]).with_file_name(f),
        )?),
        None => None,
    };
    let chosen: Vec<String> = if args.len() > 1 {
        args[1..].to_vec()
    } else {
        domains.keys().cloned().collect()
    };

    let mut l = Layout {
        constants: vec![Word(u64::MAX)],
        private: Vec::new(),
        base: HashMap::new(),
    };
    let ones = Slot::Const(0);
    for name in &chosen {
        let d = domains
            .get(name)
            .ok_or_else(|| anyhow!("no domain {name}"))?;
        let n_words = d["rows"].as_u64().context("rows")? as usize / 64;
        for (c, col) in d["columns"]
            .as_array()
            .context("columns")?
            .iter()
            .enumerate()
        {
            let ws: Vec<Word> = match &bin {
                Some(b) => {
                    let off = d["word_offsets"][c].as_u64().context("word offset")? as usize;
                    let bytes = b
                        .get(off * 8..(off + n_words) * 8)
                        .context("words file too short")?;
                    bytes
                        .as_chunks::<8>()
                        .0
                        .iter()
                        .map(|x| Word(u64::from_le_bytes(*x)))
                        .collect()
                }
                None => d["words"][c]
                    .as_array()
                    .context("column words")?
                    .iter()
                    .map(parse_word)
                    .collect::<Result<Vec<_>>>()?,
            };
            let s = if col["transparent"].as_bool() != Some(false) {
                let b = l.constants.len() as u32;
                l.constants.extend(ws);
                Slot::Const(b)
            } else {
                let b = l.private.len() as u32;
                l.private.extend(ws);
                Slot::Private(b)
            };
            l.base.insert((name.clone(), c), s);
        }
    }

    let build = |l: &Layout| -> Result<(Vec<AndConstraint>, usize)> {
        let mut cons = Vec::new();
        let mut violated = 0;
        for name in &chosen {
            let d = &domains[name];
            let n_words = d["rows"].as_u64().context("rows")? as usize / 64;
            for r in d["relations"].as_array().context("relations")? {
                for k in 0..n_words {
                    let (a, av) = operand(l, name, &r["a"], k, n_words, ones)?;
                    let (b, bv) = operand(l, name, &r["b"], k, n_words, ones)?;
                    let (c, cv) = operand(l, name, &r["c"], k, n_words, ones)?;
                    if (av.0 & bv.0) != cv.0 {
                        violated += 1;
                    }
                    cons.push(AndConstraint([a, b, c]));
                }
            }
        }
        Ok((cons, violated))
    };
    let (and_constraints, violated) = build(&l)?;
    if violated != 0 {
        bail!("honest witness violates {violated} word constraints");
    }
    // control: flip one committed bit of the middle private word; the direct check must fail
    let mut ctl = Layout {
        constants: l.constants.clone(),
        private: l.private.clone(),
        base: l.base.clone(),
    };
    let mid = ctl.private.len() / 2;
    ctl.private[mid].0 ^= 1;
    let (_, ctl_violated) = build(&ctl)?;

    let n_private = l.private.len().next_power_of_two().max(64);
    let mut private = l.private.clone();
    private.resize(n_private, Word(0));
    let cs = ConstraintSystem {
        constants: l.constants.clone(),
        n_inout: 0,
        n_private,
        zero_constraints: Vec::new(),
        and_constraints,
        imul_constraints: Vec::new(),
        bmul_constraints: Vec::new(),
    };
    let n_and = cs.and_constraints.len();
    let witness = cs.value_vec_from_data(&[], &private);
    let t0 = Instant::now();
    let verifier = Verifier::<Sha256HashSuite>::setup(cs, 1)?;
    let prover = Prover::<OptimalPackedB128, Sha256HashSuite>::setup(verifier.clone())?;
    let setup_s = t0.elapsed().as_secs_f64();
    let t1 = Instant::now();
    let mut pt = ProverTranscript::new(StdChallenger::default());
    prover.prove(&witness, &mut pt)?;
    let proof = pt.finalize();
    let prove_s = t1.elapsed().as_secs_f64();
    let t2 = Instant::now();
    let mut vt = VerifierTranscript::new(StdChallenger::default(), proof.clone());
    verifier.verify(witness.inout(), &mut vt)?;
    vt.finalize()?;
    let verify_s = t2.elapsed().as_secs_f64();
    // control at proof level: the flipped witness must not yield an accepted proof
    let mut bad = ctl.private.clone();
    bad.resize(n_private, Word(0));
    let bad_witness = verifier.constraint_system().value_vec_from_data(&[], &bad);
    let control_rejected =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
            let mut pt = ProverTranscript::new(StdChallenger::default());
            prover.prove(&bad_witness, &mut pt)?;
            let mut vt = VerifierTranscript::new(StdChallenger::default(), pt.finalize());
            verifier.verify(bad_witness.inout(), &mut vt)?;
            vt.finalize()?;
            Ok(())
        }))
        .map_or(true, |r| r.is_err());
    println!(
        "{}",
        serde_json::json!({"domains": chosen, "and_constraints": n_and, "constants": l.constants.len(),
			"private_words": l.private.len(), "direct_check_violations": violated,
			"control_flip_violations": ctl_violated, "setup_s": setup_s, "prove_s": prove_s,
			"verify_s": verify_s, "proof_bytes": proof.len(), "verified": true, "control_proof_rejected": control_rejected})
    );
    ensure!(
        ctl_violated > 0 && control_rejected,
        "control: a flipped committed bit went undetected"
    );
    Ok(())
}
