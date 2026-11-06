//! The packed-bit ECHO relation end to end: commit `T`, run the AND-check per domain, and bind its
//! operand claims to `T` through the uniform wiring ([`crate::wiring`]), then batch and open.
//!
//! Input is the export of `experiments/echo-wave62-export-bits.py --pow2`: per domain, columns of
//! `2^lb` words (committed or transparent) and relations `A & B = C` over XOR-forms of
//! (column, row shift 0 or 1) and a constant. Constraint `k = (j << lb) + b` is relation `j` on
//! block `b`. The AND-check messages are not masked yet; `T` is a ZK BaseFold oracle with the pad.

use std::path::Path;

use anyhow::{anyhow, ensure, Context, Result};
use binius_compute::GlobalAllocator;
use binius_core::word::Word;
use binius_field::{Field, Rijndael8b as B8};
use binius_iop::channel::IOPVerifierChannel;
use binius_iop_prover::{basefold::compiler::BaseFoldProverCompiler, channel::IOPProverChannel};
use binius_ip::channel::IPVerifierChannel;
use binius_ip_prover::channel::IPProverChannel;
use binius_math::{univariate::EvaluationDomain, BinarySubspace, FieldBuffer};
use binius_prover::protocols::bitand;
use binius_transcript::{ProverTranscript, VerifierTranscript};
use binius_verifier::{protocols::bitand::AndCheckOutput, verify_bitand_reduction};
use rand::CryptoRng;
use serde_json::Value;

use crate::{
    batch::{prove_claims, verify_claims, Claim},
    build_oracle, commit_order, prover_ntt,
    wiring::{pack_words, x_term, y_terms},
    Challenger, Layout, StdHashSuite, B128, P,
};

const DOMAIN_RELATION: &[u8] = b"ECHO-wave62-packed-relation";

/// An XOR-form: (column, row shift) terms and a constant bit.
pub type Form = (Vec<(usize, u8)>, bool);

pub struct Domain {
    pub name: String,
    pub lb: usize,
    pub cols: Vec<Vec<Word>>,
    pub transparent: Vec<bool>,
    pub rels: Vec<[Form; 3]>,
}

impl Domain {
    pub const fn n_blocks(&self) -> usize {
        1 << self.lb
    }

    /// The verifier's copy: forms and transparent columns only.
    pub fn public(&self) -> Self {
        let cols = self
            .cols
            .iter()
            .zip(&self.transparent)
            .map(|(c, &t)| if t { c.clone() } else { Vec::new() })
            .collect();
        Self {
            name: self.name.clone(),
            lb: self.lb,
            cols,
            transparent: self.transparent.clone(),
            rels: self.rels.clone(),
        }
    }
}

pub fn load(path: &Path) -> Result<Vec<Domain>> {
    let doc: Value = serde_json::from_slice(&std::fs::read(path)?)?;
    ensure!(
        doc["shift"] == "zero-fill" && doc["word_bits"] == 64,
        "unexpected export format"
    );
    let bin = match doc["words_file"].as_str() {
        Some(f) => Some(std::fs::read(path.with_file_name(f))?),
        None => None,
    };
    let mut out = Vec::new();
    for (name, d) in doc["domains"].as_object().context("domains")? {
        let n_blocks = d["rows"].as_u64().context("rows")? as usize / 64;
        ensure!(
            n_blocks >= 2 && n_blocks.is_power_of_two(),
            "{name}: export with --pow2"
        );
        let columns = d["columns"].as_array().context("columns")?;
        let mut cols = Vec::with_capacity(columns.len());
        for c in 0..columns.len() {
            cols.push(match &bin {
                Some(b) => {
                    let off = d["word_offsets"][c].as_u64().context("offset")? as usize;
                    b.get(off * 8..(off + n_blocks) * 8)
                        .context("words file too short")?
                        .chunks_exact(8)
                        .map(|x| Word(u64::from_le_bytes(x.try_into().expect("8 bytes"))))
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
        let transparent = columns
            .iter()
            .map(|c| c["transparent"].as_bool() == Some(true))
            .collect();
        let form = |f: &Value| -> Result<Form> {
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
            ensure!(
                t.iter().all(|&(c, s)| c < columns.len() && s <= 1),
                "{name}: bad term"
            );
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
            lb: n_blocks.trailing_zeros() as usize,
            cols,
            transparent,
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

fn operand_word(d: &Domain, form: &Form, b: usize) -> u64 {
    form.0
        .iter()
        .fold(if form.1 { u64::MAX } else { 0 }, |v, &(c, s)| {
            v ^ shifted(&d.cols[c], b, s)
        })
}

pub fn eq_table(p: &[B128]) -> Vec<B128> {
    let mut t = vec![B128::ONE];
    for &x in p {
        let lo: Vec<B128> = t.iter().map(|&v| v * (B128::ONE + x)).collect();
        let hi: Vec<B128> = t.iter().map(|&v| v * x).collect();
        t = [lo, hi].concat();
    }
    t
}

/// A transparent column's bit multilinear at (z by Lagrange weights, block point by eq table).
/// `sum_i lag[i] bit_i(w)` for every byte value at each of the 8 byte positions of a word.
fn lagrange_byte_tables(lag: &[B128; 64]) -> [[B128; 256]; 8] {
    std::array::from_fn(|j| {
        let mut t = [B128::ZERO; 256];
        for v in 1..256usize {
            let low = v & v.wrapping_neg();
            t[v] = t[v ^ low] + lag[8 * j + low.trailing_zeros() as usize];
        }
        t
    })
}

fn column_eval(col: &[Word], s: u8, tables: &[[B128; 256]; 8], eq_lo: &[B128]) -> B128 {
    (0..col.len())
        .filter_map(|b| {
            let w = shifted(col, b, s);
            (w != 0).then(|| {
                tables
                    .iter()
                    .enumerate()
                    .map(|(j, t)| t[(w >> (8 * j)) as usize & 0xff])
                    .sum::<B128>()
                    * eq_lo[b]
            })
        })
        .sum()
}

/// Element offsets of the committed columns and the layout, from the shapes alone. Largest domains
/// come first, so every column is aligned; a domain's committed columns are back to back.
fn placement(domains: &[Domain]) -> Result<(Layout, Vec<Vec<Option<usize>>>)> {
    let mut order: Vec<usize> = (0..domains.len()).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(domains[i].lb));
    let mut offsets = vec![Vec::new(); domains.len()];
    let mut next = 0usize;
    for &i in &order {
        let d = &domains[i];
        let size = 1usize << (d.lb - 1);
        offsets[i] = d
            .transparent
            .iter()
            .map(|&t| {
                (!t).then(|| {
                    let o = next;
                    next += size;
                    o
                })
            })
            .collect();
    }
    let mut log_elems = crate::LOG_PAD + 1;
    let layout = loop {
        let l = Layout::new(log_elems, 1)?;
        if l.witness_capacity() >= next {
            break l;
        }
        log_elems += 1;
    };
    Ok((layout, offsets))
}

/// The placement and the packed witness.
fn place(domains: &[Domain]) -> Result<(Layout, Vec<Vec<Option<usize>>>, Vec<B128>)> {
    let (layout, offsets) = placement(domains)?;
    let next = offsets
        .iter()
        .zip(domains)
        .flat_map(|(o, d)| o.iter().flatten().map(move |&x| x + (1 << (d.lb - 1))))
        .max()
        .unwrap_or(0);
    let mut witness = vec![B128::ZERO; next];
    for (d, offs) in domains.iter().zip(&offsets) {
        for (c, off) in offs.iter().enumerate() {
            if let Some(o) = off {
                let words: Vec<u64> = d.cols[c].iter().map(|w| w.0).collect();
                let packed = pack_words(&words);
                witness[*o..*o + packed.len()].copy_from_slice(&packed);
            }
        }
    }
    Ok((layout, offsets, witness))
}

fn statement_bytes(layout: &Layout, domains: &[Domain]) -> Vec<u8> {
    let mut b = layout.statement_bytes();
    b.extend_from_slice(DOMAIN_RELATION);
    let n = |b: &mut Vec<u8>, x: usize| b.extend_from_slice(&(x as u64).to_le_bytes());
    n(&mut b, domains.len());
    for d in domains {
        n(&mut b, d.name.len());
        b.extend_from_slice(d.name.as_bytes());
        n(&mut b, d.lb);
        n(&mut b, d.cols.len());
        for (c, &t) in d.transparent.iter().enumerate() {
            b.push(u8::from(t));
            if t {
                d.cols[c]
                    .iter()
                    .for_each(|w| b.extend_from_slice(&w.0.to_le_bytes()));
            }
        }
        n(&mut b, d.rels.len());
        for r in &d.rels {
            for (terms, k) in r {
                n(&mut b, terms.len());
                for &(c, s) in terms {
                    n(&mut b, c);
                    b.push(s);
                }
                b.push(u8::from(*k));
            }
        }
    }
    b
}

/// The placement, for controls that tamper with the witness before committing.
pub fn place_for_test(domains: &[Domain]) -> Result<(Layout, Vec<Vec<Option<usize>>>, Vec<B128>)> {
	place(domains)
}

const fn log_constraints(d: &Domain) -> usize {
    (d.rels.len() << d.lb).next_power_of_two().trailing_zeros() as usize
}

fn skip_domain() -> BinarySubspace<B128> {
    BinarySubspace::<B8>::with_dim(Word::LOG_BITS + 1).isomorphic::<B128>()
}

/// The domain's λ-combined wiring claim on `T`.
fn wiring_claim(
    d: &Domain,
    offs: &[Option<usize>],
    out: &AndCheckOutput<B128>,
    lambda: B128,
) -> Result<Claim> {
    let lb = d.lb;
    let log_n = log_constraints(d);
    let p = &out.rerand.eval_point;
    ensure!(p.len() == log_n, "{}: eval point length", d.name);
    let lag: [B128; 64] = skip_domain()
        .reduce_dim(Word::LOG_BITS)
        .lagrange_evals(&out.z_challenge)
        .try_into()
        .map_err(|_| anyhow!("64 Lagrange weights"))?;
    let eq_hi = eq_table(&p[lb..]);
    let pows = [B128::ONE, lambda, lambda * lambda];
    let mut alpha = vec![[B128::ZERO; 2]; d.cols.len()];
    let mut konst = B128::ZERO;
    for (j, r) in d.rels.iter().enumerate() {
        for (o, (terms, k)) in r.iter().enumerate() {
            let w = eq_hi[j] * pows[o];
            if *k {
                konst += w;
            }
            for &(c, s) in terms {
                alpha[c][s as usize] += w;
            }
        }
    }
    // sum_(b < 2^lb) eq(p_lo, b) = 1, so a constant contributes its weight
    let mut value = (0..3)
        .map(|o| pows[o] * out.rerand.bitand_evals[o])
        .sum::<B128>()
        + konst;
    let eq_lo = eq_table(&p[..lb]);
    let tables = lagrange_byte_tables(&lag);
    // committed columns are back to back from `first`, one coefficient each per shift
    let size = 1usize << (lb - 1);
    let first = offs.iter().flatten().copied().min();
    let n_committed = offs.iter().flatten().count();
    let mut coeffs = [vec![B128::ZERO; n_committed], vec![B128::ZERO; n_committed]];
    for (c, a) in alpha.iter().enumerate() {
        for s in 0..2u8 {
            let w = a[s as usize];
            if w == B128::ZERO {
                continue;
            }
            if d.transparent[c] {
                value += w * column_eval(&d.cols[c], s, &tables, &eq_lo);
            } else {
                let off = offs[c].context("committed column without an offset")?;
                let i = (off - first.context("no committed column")?) / size;
                ensure!(i < n_committed, "{}: committed columns are not back to back", d.name);
                coeffs[s as usize][i] = w;
            }
        }
    }
    let mut terms = Vec::new();
    if let Some(first) = first {
        if coeffs[0].iter().any(|&k| k != B128::ZERO) {
            terms.push(x_term(first, lb, &lag, &p[..lb], &coeffs[0]));
        }
        if coeffs[1].iter().any(|&k| k != B128::ZERO) {
            terms.extend(y_terms(first, lb, &lag, &p[..lb], &coeffs[1]));
        }
    }
    Ok(Claim { terms, value })
}

/// The A and B operand columns of a domain, constraint `(j << lb) + b`.
fn operand_columns(d: &Domain) -> Result<[Vec<Word>; 2]> {
    let n = d.rels.len() << d.lb;
    let (mut a, mut b) = (vec![Word(0); n], vec![Word(0); n]);
    for (j, r) in d.rels.iter().enumerate() {
        for blk in 0..d.n_blocks() {
            let (av, bv, cv) = (
                operand_word(d, &r[0], blk),
                operand_word(d, &r[1], blk),
                operand_word(d, &r[2], blk),
            );
            ensure!(
                av & bv == cv,
                "{}: relation {j} fails on block {blk}",
                d.name
            );
            a[(j << d.lb) + blk] = Word(av);
            b[(j << d.lb) + blk] = Word(bv);
        }
    }
    Ok([a, b])
}

pub struct Proven {
    pub proof: Vec<u8>,
    pub log_elems: usize,
    pub n_terms: usize,
}

pub fn prove(domains: &[Domain], mut rng: impl CryptoRng) -> Result<Proven> {
    let (layout, offsets, witness) = place(domains)?;
    let oracle = build_oracle(&layout, &witness, &mut rng)?;
    drop(witness);
    prove_with_oracle(domains, &layout, &offsets, &oracle, rng)
}

/// Proves with a given `T` (tests substitute a tampered one).
pub fn prove_with_oracle(
    domains: &[Domain],
    layout: &Layout,
    offsets: &[Vec<Option<usize>>],
    oracle: &FieldBuffer<P>,
    rng: impl CryptoRng,
) -> Result<Proven> {
    let compiler = layout.compiler();
    let prover_compiler = BaseFoldProverCompiler::<P, _>::from_verifier_compiler(
        &compiler,
        prover_ntt(compiler.max_log_domain_size()),
    );
    let mut transcript = ProverTranscript::new(Challenger::default());
    transcript
        .observe()
        .write_bytes(&statement_bytes(layout, domains));
    let mut channel = prover_compiler
        .create_channel_from_transcript::<StdHashSuite, Challenger, _, _>(
            &mut transcript,
            rng,
            GlobalAllocator,
        );
    let handle = channel.send_oracle(commit_order(oracle).as_view());
    let mut claims = Vec::new();
    for (d, offs) in domains.iter().zip(offsets) {
        let cols = operand_columns(d)?;
        let out = bitand::prove::<_, B128, P, _, _>(cols, &[], &mut channel, &GlobalAllocator);
        let lambda = IPProverChannel::sample(&mut channel);
        claims.push(wiring_claim(d, offs, &out, lambda)?);
    }
    let n_terms = claims.iter().map(|c| c.terms.len()).sum();
    debug_assert!(claims.iter().all(|c| c.holds_on(oracle)));
    prove_claims(&mut channel, handle, layout, oracle, &claims)?;
    channel.finish();
    Ok(Proven {
        proof: transcript.finalize(),
        log_elems: layout.log_elems,
        n_terms,
    })
}

/// Verifies with the public part of each domain only.
pub fn verify(domains: &[Domain], proof: Vec<u8>) -> Result<()> {
    let public: Vec<Domain> = domains.iter().map(Domain::public).collect();
    // the placement depends only on shapes and the transparent flags
    let (layout, offsets) = placement(&public)?;
    let compiler = layout.compiler();
    let mut transcript = VerifierTranscript::new(Challenger::default(), proof);
    transcript
        .observe()
        .write_bytes(&statement_bytes(&layout, &public));
    {
        let mut channel =
            compiler.create_channel_from_transcript::<StdHashSuite, Challenger, _>(&mut transcript);
        let handle = channel
            .recv_oracle(1 << layout.log_elems, true)
            .map_err(|e| anyhow!("oracle: {e}"))?;
        let mut claims = Vec::new();
        for (d, offs) in public.iter().zip(&offsets) {
            let out =
                verify_bitand_reduction(log_constraints(d), &skip_domain(), &[], &mut channel)
                    .map_err(|e| anyhow!("{}: AND-check: {e}", d.name))?;
            let lambda = IPVerifierChannel::sample(&mut channel);
            claims.push(wiring_claim(d, offs, &out, lambda)?);
        }
        verify_claims(&mut channel, handle, &layout, &claims)?;
        channel.finish().map_err(|e| anyhow!("opening: {e}"))?;
    }
    transcript
        .finalize()
        .map_err(|e| anyhow!("transcript: {e}"))?;
    Ok(())
}
