//! The packed-bit ECHO relation end to end: commit `T`, run the AND-check per domain, and bind its
//! operand claims to `T` through the uniform wiring ([`crate::wiring`]), then batch and open.
//!
//! Input is the export of `experiments/echo-wave62-export-bits.py --pow2`: per domain, columns of
//! `2^lb` words (committed or transparent) and relations `A & B = C` over XOR-forms of
//! (column, row shift 0 or 1) and a constant. Constraint `k = (j << lb) + b` is relation `j` on
//! block `b`. The AND-check is masked ([`crate::andcheck`]); `T` is a ZK BaseFold oracle with the pad.

use std::path::Path;

use anyhow::{anyhow, ensure, Context, Result};
use binius_compute::GlobalAllocator;
use binius_core::word::Word;
use binius_field::Field;
use binius_iop::channel::IOPVerifierChannel;
use binius_iop_prover::{basefold::compiler::BaseFoldProverCompiler, channel::IOPProverChannel};
use binius_ip::channel::IPVerifierChannel;
use binius_ip_prover::channel::IPProverChannel;
use binius_math::FieldBuffer;
use binius_transcript::{ProverTranscript, VerifierTranscript};
use binius_utils::rayon::prelude::*;
use rand::CryptoRng;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    andcheck::{self, AndCells, AndEnd},
    batch::{prove_claims_timed, verify_claims_timed, Claim, Term},
    build_oracle, commit_order,
    gkr::{prove_tree, tree_layers, verify_tree, Cells},
    lookup::{self, Lookup},
    prover_ntt,
    transparent::{parse_fields, PublicField, RowPoint, Transparent},
    wiring::{pack_words, x_term, y_terms},
    Challenger, Layout, StdHashSuite, B128, P,
};

const DOMAIN_RELATION: &[u8] = b"ECHO-wave62-packed-relation-3";

/// An XOR-form: (column, row shift) terms and a constant bit.
pub type Form = (Vec<(usize, u8)>, bool);

pub struct Domain {
    pub name: String,
    pub lb: usize,
    /// Every column's words; a transparent column's are derived from its descriptor.
    pub cols: Vec<Vec<Word>>,
    /// Per column, its descriptor if transparent.
    pub transparent: Vec<Option<Transparent>>,
    pub fields: Vec<PublicField>,
    pub rels: Vec<[Form; 3]>,
}

impl Domain {
    pub const fn n_blocks(&self) -> usize {
        1 << self.lb
    }

    /// The verifier's copy: forms and descriptors, no words.
    pub fn public(&self) -> Self {
        Self {
            name: self.name.clone(),
            lb: self.lb,
            cols: vec![Vec::new(); self.cols.len()],
            transparent: self.transparent.clone(),
            fields: self.fields.clone(),
            rels: self.rels.clone(),
        }
    }
}

/// The domains and the lookups between them.
pub struct Relation {
    pub domains: Vec<Domain>,
    pub lookups: Vec<Lookup>,
    /// SHA-256 of [`description_bytes`], computed once; the statement carries it.
    pub description: [u8; 32],
}

impl Relation {
    pub fn new(domains: Vec<Domain>, lookups: Vec<Lookup>) -> Self {
        let description = Sha256::digest(description_bytes(&domains, &lookups)).into();
        Self {
            domains,
            lookups,
            description,
        }
    }

    /// The verifier's copy: forms, descriptors and lookups only.
    pub fn public(&self) -> Self {
        Self {
            domains: self.domains.iter().map(Domain::public).collect(),
            lookups: self.lookups.clone(),
            description: self.description,
        }
    }
}

fn parse_form(f: &Value, n_cols: usize) -> Result<Form> {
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
    ensure!(t.iter().all(|&(c, s)| c < n_cols && s <= 1), "bad term");
    Ok((t, f["k"].as_u64() == Some(1)))
}

pub fn load(path: &Path) -> Result<Relation> {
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
        let rows = 64 * n_blocks as u64;
        let named = parse_fields(&d["fields"], rows).with_context(|| name.clone())?;
        let transparent = columns
            .iter()
            .enumerate()
            .map(|(c, col)| {
                Transparent::parse(&col["transparent"], &named, rows)
                    .with_context(|| format!("{name}: column {c}"))
            })
            .collect::<Result<Vec<_>>>()?;
        let fields: Vec<PublicField> = named.into_iter().map(|(_, f)| f).collect();
        for (c, t) in transparent.iter().enumerate() {
            if let Some(t) = t {
                ensure!(
                    t.words(&fields, n_blocks) == cols[c],
                    "{name}: transparent column {c} differs from its descriptor"
                );
            }
        }
        let form = |f: &Value| parse_form(f, columns.len()).with_context(|| name.clone());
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
            fields,
            rels,
        });
    }
    let lookups = lookup::parse(&doc, &out, |di, f| parse_form(f, out[di].cols.len()))?;
    Ok(Relation::new(out, lookups))
}

pub(crate) fn shifted(col: &[Word], b: usize, s: u8) -> u64 {
    if s == 0 {
        col[b].0
    } else {
        (col[b].0 >> 1) ^ col.get(b + 1).map_or(0, |w| w.0 << 63)
    }
}

pub(crate) fn operand_word(d: &Domain, form: &Form, b: usize) -> u64 {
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
pub(crate) fn lagrange_byte_tables(lag: &[B128; 64]) -> [[B128; 256]; 8] {
    std::array::from_fn(|j| {
        let mut t = [B128::ZERO; 256];
        for v in 1..256usize {
            let low = v & v.wrapping_neg();
            t[v] = t[v ^ low] + lag[8 * j + low.trailing_zeros() as usize];
        }
        t
    })
}

#[cfg(test)]
pub(crate) fn column_eval(col: &[Word], s: u8, tables: &[[B128; 256]; 8], eq_lo: &[B128]) -> B128 {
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
fn placement(rel: &Relation) -> Result<(Layout, Vec<Vec<Option<usize>>>)> {
    let domains = &rel.domains;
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
            .map(|t| {
                t.is_none().then(|| {
                    let o = next;
                    next += size;
                    o
                })
            })
            .collect();
    }
    let extra = rel
        .lookups
        .iter()
        .map(|lk| lk.n_cells(domains))
        .sum::<usize>()
        + domains
            .iter()
            .filter(|d| !d.rels.is_empty())
            .map(|d| AndCells::count(log_constraints(d)))
            .sum::<usize>();
    let mut log_elems = crate::LOG_PAD + 1;
    let layout = loop {
        // the mask cells must fit too, so a too-small layout is grown rather than an error
        if let Ok(l) = Layout::with_extra_cells(log_elems, 1, extra) {
            if l.witness_capacity() >= next {
                break l;
            }
        }
        ensure!(log_elems < 40, "no layout fits the witness and mask cells");
        log_elems += 1;
    };
    Ok((layout, offsets))
}

/// The placement and the packed witness.
fn place(rel: &Relation) -> Result<(Layout, Vec<Vec<Option<usize>>>, Vec<B128>)> {
    let domains = &rel.domains;
    let (layout, offsets) = placement(rel)?;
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

fn push_len(b: &mut Vec<u8>, x: usize) {
    b.extend_from_slice(&(x as u64).to_le_bytes());
}

/// The relation's structure, a protocol constant whose digest the statement carries: the domain
/// names and column counts, each column's kind (committed, range, or bit `i` of field `f`), which
/// fields are named constants, the relations' forms and the lookups' structure.
fn description_bytes(domains: &[Domain], lookups: &[Lookup]) -> Vec<u8> {
    let mut b = DOMAIN_RELATION.to_vec();
    push_len(&mut b, domains.len());
    for d in domains {
        push_len(&mut b, d.name.len());
        b.extend_from_slice(d.name.as_bytes());
        push_len(&mut b, d.cols.len());
        for t in &d.transparent {
            match t {
                None => b.push(0),
                Some(Transparent::Range { .. }) => b.push(1),
                Some(Transparent::Bit { bit, field }) => {
                    b.push(2);
                    b.push(*bit);
                    push_len(&mut b, *field);
                }
            }
        }
        push_len(&mut b, d.fields.len());
        for f in &d.fields {
            match f.constant {
                None => b.push(0),
                Some(c) => {
                    b.push(1);
                    push_len(&mut b, c.name().len());
                    b.extend_from_slice(c.name().as_bytes());
                }
            }
        }
        push_len(&mut b, d.rels.len());
        for r in &d.rels {
            for (terms, k) in r {
                push_len(&mut b, terms.len());
                for &(c, s) in terms {
                    push_len(&mut b, c);
                    b.push(s);
                }
                b.push(u8::from(*k));
            }
        }
    }
    push_len(&mut b, lookups.len());
    for lk in lookups {
        b.extend_from_slice(&lk.description_bytes());
    }
    b
}

/// The statement: the layout, the description digest, then per domain its size, the row ranges and
/// the fields that are not named constants, and per lookup its block sizes and public runs.
fn statement_bytes(layout: &Layout, rel: &Relation) -> Vec<u8> {
    let mut b = layout.statement_bytes();
    b.extend_from_slice(&rel.description);
    for d in &rel.domains {
        push_len(&mut b, d.lb);
        for t in d.transparent.iter().flatten() {
            if let Transparent::Range { lo, hi, neg } = t {
                push_len(&mut b, *lo as usize);
                push_len(&mut b, *hi as usize);
                b.push(u8::from(*neg));
            }
        }
        for f in d.fields.iter().filter(|f| f.constant.is_none()) {
            push_len(&mut b, f.offset as usize);
            push_len(&mut b, f.upto as usize);
            push_len(&mut b, f.start as usize);
            push_len(&mut b, f.values.len());
            // the values at their least width (one byte for text)
            if let Some(bytes) = f.bytes() {
                b.push(1);
                b.extend_from_slice(bytes);
                continue;
            }
            let width = f
                .values
                .iter()
                .map(|v| (8 - v.leading_zeros() / 8) as usize)
                .max()
                .unwrap_or(0)
                .max(1);
            b.push(width as u8);
            for v in &f.values {
                b.extend_from_slice(&v.to_le_bytes()[..width]);
            }
        }
    }
    for lk in &rel.lookups {
        b.extend_from_slice(&lk.instance_bytes());
    }
    b
}

/// The placement, for controls that tamper with the witness before committing.
pub fn place_for_test(rel: &Relation) -> Result<(Layout, Vec<Vec<Option<usize>>>, Vec<B128>)> {
    place(rel)
}

const fn log_constraints(d: &Domain) -> usize {
    (d.rels.len() << d.lb).next_power_of_two().trailing_zeros() as usize
}

/// The domain's λ-combined wiring claim on `T`: `Op(z, p) = Op*(p) + p_0 (1 + p_0) r_Op`.
fn wiring_claim(
    d: &Domain,
    offs: &[Option<usize>],
    end: &AndEnd,
    cells: AndCells,
    lambda: B128,
) -> Result<Claim> {
    let lb = d.lb;
    let p = &end.point;
    ensure!(
        p.len() == log_constraints(d),
        "{}: eval point length",
        d.name
    );
    let lag = andcheck::bit_weights(end.z);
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
    let value = (0..3).map(|o| pows[o] * end.evals[o]).sum::<B128>() + konst;
    let (mut terms, transparent) = linear_terms(d, offs, &lag, &p[..lb], &alpha)?;
    let q = p[0] * (B128::ONE + p[0]);
    terms.extend((0..3).map(|o| Term::cell(cells.r(o), pows[o] * q)));
    Ok(Claim {
        terms,
        value: value + transparent,
    })
}

/// As [`linear_terms`] on the first `2^(6 + p.len())` rows of the domain only: one term per
/// committed column, shift-0 forms only.
pub(crate) fn prefix_terms(
    d: &Domain,
    offs: &[Option<usize>],
    lag: &[B128; 64],
    p: &[B128],
    alpha: &[[B128; 2]],
) -> Result<(Vec<Term>, B128)> {
    let lbp = p.len();
    ensure!(lbp >= 1 && lbp < d.lb, "{}: prefix length", d.name);
    let point = RowPoint::new(lag, p);
    let mut value = B128::ZERO;
    let mut terms = Vec::new();
    for (c, a) in alpha.iter().enumerate() {
        ensure!(
            a[1] == B128::ZERO,
            "{}: shifted read in a prefix block",
            d.name
        );
        if a[0] == B128::ZERO {
            continue;
        }
        if let Some(t) = &d.transparent[c] {
            value += a[0] * t.eval(&d.fields, &point, 0);
        } else {
            let off = offs[c].context("committed column without an offset")?;
            terms.push(x_term(off, lbp, lag, p, &[a[0]]));
        }
    }
    Ok((terms, value))
}

/// `sum_(c, s) alpha[c][s] col_c^(s)(lag, p)` for the domain's columns at one row point (`lag` the
/// 64 bit-axis weights, `p` the `lb` block coordinates): the committed part as terms on `T`, one run
/// per shift class, and the transparent part as a value the verifier computes.
pub(crate) fn linear_terms(
    d: &Domain,
    offs: &[Option<usize>],
    lag: &[B128; 64],
    p: &[B128],
    alpha: &[[B128; 2]],
) -> Result<(Vec<Term>, B128)> {
    let lb = d.lb;
    ensure!(p.len() == lb, "{}: block point length", d.name);
    let mut value = B128::ZERO;
    let point = RowPoint::new(lag, p);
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
            if let Some(t) = &d.transparent[c] {
                value += w * t.eval(&d.fields, &point, s);
            } else {
                let off = offs[c].context("committed column without an offset")?;
                let i = (off - first.context("no committed column")?) / size;
                ensure!(
                    i < n_committed,
                    "{}: committed columns are not back to back",
                    d.name
                );
                coeffs[s as usize][i] = w;
            }
        }
    }
    let mut terms = Vec::new();
    if let Some(first) = first {
        if coeffs[0].iter().any(|&k| k != B128::ZERO) {
            terms.push(x_term(first, lb, lag, p, &coeffs[0]));
        }
        if coeffs[1].iter().any(|&k| k != B128::ZERO) {
            terms.extend(y_terms(first, lb, lag, p, &coeffs[1]));
        }
    }
    Ok((terms, value))
}

/// The A and B operand columns of a domain, constraint `(j << lb) + b`.
fn operand_columns(d: &Domain) -> Result<[Vec<Word>; 2]> {
    let nb = d.n_blocks();
    let n = d.rels.len() << d.lb;
    let (mut a, mut b) = (vec![Word(0); n], vec![Word(0); n]);
    a.par_chunks_exact_mut(nb)
        .zip(b.par_chunks_exact_mut(nb))
        .zip(d.rels.par_iter())
        .enumerate()
        .try_for_each(|(j, ((aj, bj), r))| {
            for blk in 0..nb {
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
                aj[blk] = Word(av);
                bj[blk] = Word(bv);
            }
            Ok(())
        })?;
    Ok([a, b])
}

pub struct Proven {
    pub proof: Vec<u8>,
    pub log_elems: usize,
    pub n_terms: usize,
    /// Per lookup: name, leaf-space dimension, prover seconds.
    pub lookup_s: Vec<(String, usize, f64)>,
    /// AND-check prover seconds, all domains.
    pub and_s: f64,
    /// Per AND-check, the first univariate value and `A*(p)` as sent (tamper controls).
    pub and_sent: Vec<[B128; 2]>,
    /// Per prover phase: name, wall seconds, and the process's peak RSS (MiB) at its end.
    pub phases: Vec<(String, f64, f64)>,
}

fn lap(phases: &mut Vec<(String, f64, f64)>, clock: &mut std::time::Instant, name: &str) {
    phases.push((
        name.to_string(),
        clock.elapsed().as_secs_f64(),
        crate::rusage().1,
    ));
    *clock = std::time::Instant::now();
}

pub fn prove(rel: &Relation, mut rng: impl CryptoRng) -> Result<Proven> {
    let mut phases = Vec::new();
    let mut clock = std::time::Instant::now();
    let (layout, offsets, witness) = place(rel)?;
    lap(&mut phases, &mut clock, "place");
    let oracle = build_oracle(&layout, &witness, &mut rng)?;
    drop(witness);
    lap(&mut phases, &mut clock, "oracle");
    let mut proven = prove_with_oracle(rel, &layout, &offsets, &oracle, rng)?;
    phases.append(&mut proven.phases);
    proven.phases = phases;
    Ok(proven)
}

/// The mask cells of each lookup's tree, in order after the layout's extra offset.
fn lookup_cells(layout: &Layout, rel: &Relation) -> Vec<Cells> {
    let mut base = layout.extra_offset();
    rel.lookups
        .iter()
        .map(|lk| {
            let n = lk.placement(&rel.domains).n;
            let c = Cells::new(base, n + 1);
            base += Cells::count(n + 1);
            c
        })
        .collect()
}

/// Each domain's AND-check cells, after the lookups' (none for a domain without relations).
fn and_cells(layout: &Layout, rel: &Relation) -> Vec<Option<AndCells>> {
    let mut base = layout.extra_offset()
        + rel
            .lookups
            .iter()
            .map(|lk| lk.n_cells(&rel.domains))
            .sum::<usize>();
    rel.domains
        .iter()
        .map(|d| {
            (!d.rels.is_empty()).then(|| {
                let c = AndCells { base };
                base += AndCells::count(log_constraints(d));
                c
            })
        })
        .collect()
}

/// Proves with a given `T` (tests substitute a tampered one).
pub fn prove_with_oracle(
    rel: &Relation,
    layout: &Layout,
    offsets: &[Vec<Option<usize>>],
    oracle: &FieldBuffer<P>,
    rng: impl CryptoRng,
) -> Result<Proven> {
    let domains = &rel.domains;
    let mut phases = Vec::new();
    let mut clock = std::time::Instant::now();
    let compiler = layout.compiler();
    let prover_compiler = BaseFoldProverCompiler::<P, _>::from_verifier_compiler(
        &compiler,
        prover_ntt(compiler.max_log_domain_size()),
    );
    let mut transcript = ProverTranscript::new(Challenger::default());
    transcript
        .observe()
        .write_bytes(&statement_bytes(layout, rel));
    let mut channel = prover_compiler
        .create_channel_from_transcript::<StdHashSuite, Challenger, _, _>(
            &mut transcript,
            rng,
            GlobalAllocator,
        );
    lap(&mut phases, &mut clock, "ntt and channel");
    let committed = commit_order(oracle);
    let handle = channel.send_oracle(committed.as_view());
    lap(&mut phases, &mut clock, "commit");
    let mut claims = Vec::new();
    let t_and = std::time::Instant::now();
    let mut and_sent = Vec::new();
    for ((d, offs), cells) in domains.iter().zip(offsets).zip(and_cells(layout, rel)) {
        let Some(cells) = cells else { continue };
        let cols = operand_columns(d)?;
        lap(&mut phases, &mut clock, &format!("{}: operands", d.name));
        let end = andcheck::prove(&mut channel, oracle, cells, &cols);
        drop(cols);
        for (step, secs) in &end.steps {
            phases.push((format!("{}: and {step}", d.name), *secs, crate::rusage().1));
        }
        lap(&mut phases, &mut clock, &format!("{}: and-check", d.name));
        and_sent.push([end.sent0, end.evals[0]]);
        let lambda = IPProverChannel::sample(&mut channel);
        claims.push(wiring_claim(d, offs, &end, cells, lambda)?);
        claims.push(end.claim);
    }
    let and_s = t_and.elapsed().as_secs_f64();
    lap(&mut phases, &mut clock, "and-check");
    let n_terms = claims.iter().map(|c| c.terms.len()).sum();
    let mut lookup_s = Vec::new();
    for (lk, cells) in rel.lookups.iter().zip(lookup_cells(layout, rel)) {
        let t = std::time::Instant::now();
        let gamma = IPProverChannel::sample(&mut channel);
        let alpha = IPProverChannel::sample(&mut channel);
        let pl = lk.placement(domains);
        let bottom = lookup::bottom(lk, domains, &pl, oracle.get(cells.delta), gamma, alpha);
        lap(&mut phases, &mut clock, &format!("{}: bottom", lk.name));
        let v = tree_layers(bottom, true);
        lap(&mut phases, &mut clock, &format!("{}: layers", lk.name));
        let end = prove_tree(&mut channel, oracle, &cells, &v);
        drop(v);
        lap(&mut phases, &mut clock, &format!("{}: tree", lk.name));
        let leaf = lookup::leaf_claim(lk, domains, offsets, &pl, &cells, gamma, alpha, &end)?;
        lap(&mut phases, &mut clock, &format!("{}: leaf", lk.name));
        claims.extend(end.claims);
        claims.push(leaf);
        lookup_s.push((lk.name.clone(), pl.n, t.elapsed().as_secs_f64()));
    }
    lap(&mut phases, &mut clock, "lookups");
    debug_assert!(claims.iter().all(|c| c.holds_on(oracle)));
    prove_claims_timed(
        &mut channel,
        handle,
        layout,
        oracle,
        &committed,
        &claims,
        &mut phases,
    )?;
    lap(&mut phases, &mut clock, "batch (total)");
    channel.finish();
    lap(&mut phases, &mut clock, "opening");
    Ok(Proven {
        proof: transcript.finalize(),
        log_elems: layout.log_elems,
        n_terms,
        lookup_s,
        and_s,
        and_sent,
        phases,
    })
}

/// Verifies against the public relation ([`Relation::public`]); column words, if present, are
/// never read.
pub fn verify(public: &Relation, proof: Vec<u8>) -> Result<()> {
    verify_timed(public, proof).map(|_| ())
}

/// [`verify`], returning the seconds spent in each phase.
pub fn verify_timed(public: &Relation, proof: Vec<u8>) -> Result<Vec<(String, f64)>> {
    let mut phases = Vec::new();
    let mut clock = std::time::Instant::now();
    let mut lap = |phases: &mut Vec<(String, f64)>, name: &str| {
        phases.push((name.to_string(), clock.elapsed().as_secs_f64()));
        clock = std::time::Instant::now();
    };
    // the placement depends only on shapes and the transparent flags
    let (layout, offsets) = placement(public)?;
    let compiler = layout.compiler();
    lap(&mut phases, "setup: placement and compiler");
    let mut transcript = VerifierTranscript::new(Challenger::default(), proof);
    let statement = statement_bytes(&layout, public);
    transcript.observe().write_bytes(&statement);
    lap(
        &mut phases,
        &format!("setup: statement ({} B)", statement.len()),
    );
    {
        let mut channel =
            compiler.create_channel_from_transcript::<StdHashSuite, Challenger, _>(&mut transcript);
        let handle = channel
            .recv_oracle(1 << layout.log_elems, true)
            .map_err(|e| anyhow!("oracle: {e}"))?;
        lap(&mut phases, "setup: oracle");
        let mut claims = Vec::new();
        for ((d, offs), cells) in public
            .domains
            .iter()
            .zip(&offsets)
            .zip(and_cells(&layout, public))
        {
            let Some(cells) = cells else { continue };
            let end = andcheck::verify(&mut channel, cells, log_constraints(d))
                .with_context(|| format!("{}: AND-check", d.name))?;
            let lambda = IPVerifierChannel::sample(&mut channel);
            claims.push(wiring_claim(d, offs, &end, cells, lambda)?);
            claims.push(end.claim);
        }
        lap(&mut phases, "and-check");
        for (lk, cells) in public.lookups.iter().zip(lookup_cells(&layout, public)) {
            let gamma = IPVerifierChannel::sample(&mut channel);
            let alpha = IPVerifierChannel::sample(&mut channel);
            let pl = lk.placement(&public.domains);
            let factor = lookup::public_factor(&lk.public, lk.sets[0].1.len(), gamma, alpha);
            lap(&mut phases, &format!("{} public", lk.name));
            let end = verify_tree(&mut channel, &cells, pl.n + 1, true, factor)
                .with_context(|| format!("lookup {}", lk.name))?;
            let leaf = lookup::leaf_claim(
                lk,
                &public.domains,
                &offsets,
                &pl,
                &cells,
                gamma,
                alpha,
                &end,
            )?;
            claims.extend(end.claims);
            claims.push(leaf);
            lap(&mut phases, &format!("{} tree", lk.name));
        }
        verify_claims_timed(&mut channel, handle, &layout, &claims, &mut phases)?;
        lap(&mut phases, "batch (total)");
        channel.finish().map_err(|e| anyhow!("opening: {e}"))?;
        lap(&mut phases, "opening");
    }
    transcript
        .finalize()
        .map_err(|e| anyhow!("transcript: {e}"))?;
    Ok(phases)
}
