//! The packed-bit ECHO relation end to end: commit `T`, run the AND-check per domain, and bind its
//! operand claims to `T` through the uniform wiring ([`crate::wiring`]), then batch and open.
//!
//! Input is the export of `experiments/echo-wave62-export-bits.py --pow2`: per domain, columns of
//! `2^lb` words (committed or transparent) and relations `A & B = C` over XOR-forms of
//! (column, row shift 0 or 1) and a constant. Constraint `k = (j << lb) + b` is relation `j` on
//! block `b`. The AND-check is masked ([`crate::andcheck`]); `T` is a ZK BaseFold oracle with the pad.

use std::path::Path;

use anyhow::{Context, Result, anyhow, ensure};
use binius_compute::GlobalAllocator;
use binius_core::word::Word;
use binius_field::Field;
use binius_iop::channel::IOPVerifierChannel;
use binius_iop_prover::{basefold::compiler::BaseFoldProverCompiler, channel::IOPProverChannel};
use binius_ip::channel::IPVerifierChannel;
use binius_ip_prover::channel::IPProverChannel;
use binius_math::FieldBuffer;
use binius_transcript::{ProverTranscript, VerifierTranscript};
use echo_wave62_verifier::export as input_limits;
use rand::CryptoRng;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    B128, Challenger, Layout, P, StdHashSuite,
    andcheck::{self, AndCells, AndEnd},
    batch::{Claim, Term, prove_claims_timed, verify_claims_timed},
    build_oracle, commit_order,
    device::Device,
    gkr::{Cells, verify_tree},
    keccak::{self, FIN_ELEMS, LayerCells, RATE_BITS, ROUNDS, STATE_BITS},
    lookup::{self, Lookup},
    prover_ntt,
    transparent::{PublicField, RowPoint, Transparent, parse_fields},
    wiring::{pack_words, x_term, y_terms},
};

const DOMAIN_RELATION: &[u8] = b"ECHO-wave62-packed-relation-6";

/// An XOR-form: (column, row shift) terms and a constant bit.
pub type Form = (Vec<(usize, u8)>, bool);

/// A Keccak chain over a domain's rows ([`crate::keccak`]): the first columns of its `in` and
/// `block` runs, and the domain whose single column is the fin block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainSpec {
    pub inp: usize,
    pub block: usize,
    pub fin: usize,
}

/// GF(2) equations on row 0: equation `e` is the XOR of the listed `(domain, column, e)` bits and
/// its constant (1 when `e` is in `konst`). All are proved as one random linear combination.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Row0 {
    pub terms: Vec<(usize, usize, u32)>,
    pub konst: Vec<u32>,
}

/// A column's words: owned, or a read-only view of a committed column inside the relation's `T`
/// ([`Placed::oracle`]). A mutable access turns a view into an owned copy, so a view never writes.
pub enum Col {
    Owned(Vec<Word>),
    View(ColumnView),
}

/// A view whose backing allocation remains alive independently of its relation.
pub struct ColumnView {
    oracle: std::sync::Arc<FieldBuffer<P>>,
    offset: usize,
    len: usize,
}

impl std::ops::Deref for Col {
    type Target = [Word];
    fn deref(&self) -> &[Word] {
        match self {
            Self::Owned(v) => v,
            Self::View(view) => {
                let base = view.oracle.as_ref().as_ref().as_ptr().cast::<Word>();
                // SAFETY: views are constructed only for ranges inside the retained oracle.
                unsafe { std::slice::from_raw_parts(base.add(view.offset), view.len) }
            }
        }
    }
}

impl std::ops::DerefMut for Col {
    fn deref_mut(&mut self) -> &mut [Word] {
        if let Self::View(_) = self {
            *self = Self::Owned(self.to_vec());
        }
        match self {
            Self::Owned(v) => v,
            Self::View(_) => unreachable!("converted above"),
        }
    }
}

impl Clone for Col {
    fn clone(&self) -> Self {
        Self::Owned(self.to_vec())
    }
}

impl From<Vec<Word>> for Col {
    fn from(v: Vec<Word>) -> Self {
        Self::Owned(v)
    }
}

/// `T` with the committed columns already in place, and where they are.
pub struct Placed {
    pub layout: Layout,
    pub offsets: Vec<Vec<Option<usize>>>,
    /// Shared with the column views; its random cells are drawn by [`prove_loaded`].
    pub oracle: std::sync::Arc<FieldBuffer<P>>,
    random_filled: bool,
    /// Wall seconds spent placing the columns into `T` and drawing its random cells (the work
    /// [`prove`] does in its `place` and `oracle` steps), so callers can count it as proving.
    pub build_s: f64,
}

pub struct Domain {
    pub name: String,
    pub lb: usize,
    /// Every column's words; a transparent column's are derived from its descriptor.
    pub cols: Vec<Col>,
    /// Per column, its descriptor if transparent.
    pub transparent: Vec<Option<Transparent>>,
    pub fields: Vec<PublicField>,
    /// The fields' names, in the same (statement) order.
    pub field_names: Vec<String>,
    pub rels: Vec<[Form; 3]>,
    pub chain: Option<ChainSpec>,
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
            cols: (0..self.cols.len())
                .map(|_| Col::Owned(Vec::new()))
                .collect(),
            transparent: self.transparent.clone(),
            fields: self.fields.clone(),
            field_names: self.field_names.clone(),
            rels: self.rels.clone(),
            chain: self.chain.clone(),
        }
    }
}

/// The domains, the lookups between them, and the row-0 equations.
pub struct Relation {
    pub domains: Vec<Domain>,
    pub lookups: Vec<Lookup>,
    pub row0: Row0,
    /// SHA-256 of [`description_bytes`], computed once; the statement carries it.
    pub description: [u8; 32],
    /// The capture device's public key, carried by the statement, and its checkpoint signatures,
    /// checked natively ([`crate::device`]).
    pub device: Device,
    /// `T` built at load time; the committed columns retain their backing allocation.
    pub placed: Option<Placed>,
}

impl Relation {
    pub fn new(domains: Vec<Domain>, lookups: Vec<Lookup>, row0: Row0, device: Device) -> Self {
        let description = Sha256::digest(description_bytes(&domains, &lookups, &row0)).into();
        Self {
            domains,
            lookups,
            row0,
            description,
            device,
            placed: None,
        }
    }

    /// The verifier's copy: forms, descriptors, lookups and equations only.
    pub fn public(&self) -> Self {
        Self {
            domains: self.domains.iter().map(Domain::public).collect(),
            lookups: self.lookups.clone(),
            row0: self.row0.clone(),
            description: self.description,
            device: self.device.clone(),
            placed: None,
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
                usize::try_from(t[0].as_u64().context("col")?).context("column overflow")?,
                u8::try_from(t[1].as_u64().context("shift")?).context("shift overflow")?,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    ensure!(t.iter().all(|&(c, s)| c < n_cols && s <= 1), "bad term");
    let k = f["k"].as_u64().context("form constant")?;
    ensure!(k <= 1, "form constant is not a bit");
    Ok((t, k == 1))
}

/// Loads an export with `T` built in place: committed columns are read into their offsets and
/// viewed there. `T`'s random cells stay zero, so [`prove_loaded`] refuses it; [`prove`] works.
pub fn load(path: &Path) -> Result<Relation> {
    load_inner::<rand::rngs::StdRng>(path, None)
}

/// [`load`], then `T`'s random cells drawn from `rng` in [`build_oracle`]'s order, ready for
/// [`prove_loaded`] with the same `rng` (the draws then match [`prove`]'s exactly).
pub fn load_for_proof(path: &Path, rng: &mut impl CryptoRng) -> Result<Relation> {
    load_inner(path, Some(rng))
}

fn load_inner<R: CryptoRng>(path: &Path, rng: Option<&mut R>) -> Result<Relation> {
    let bytes = echo_wave62_verifier::export::read_bounded(path, input_limits::MAX_EXPORT_BYTES)?;
    // the parsed tree lives in an arena unmapped with it, so its small blocks do not stay resident
    // for the proof; the reserve is address space (the tree takes ~20x its text)
    // SAFETY: `from_slice` keeps nothing it allocates beyond the result it returns.
    let parsed = unsafe {
        crate::heap::Frozen::new(
            bytes
                .len()
                .max(1 << 16)
                .checked_mul(64)
                .context("export arena size overflow")?,
            || serde_json::from_slice::<Value>(&bytes),
        )
    };
    drop(bytes);
    let doc: &Value = match &*parsed {
        Ok(v) => v,
        Err(e) => return Err(anyhow!("{}: {e}", path.display())),
    };
    ensure!(
        doc["shift"] == "zero-fill" && doc["word_bits"] == 64,
        "unexpected export format"
    );
    // the words file is read column by column (positioned reads), never held whole
    let bin = match doc["words_file"].as_str() {
        Some(f) => {
            let name = Path::new(f);
            ensure!(
                matches!(
                    (name.components().next(), name.components().nth(1)),
                    (Some(std::path::Component::Normal(_)), None)
                ),
                "invalid words_file name"
            );
            Some(std::fs::File::open(path.with_file_name(name))?)
        }
        None => None,
    };
    let bin_len = bin
        .as_ref()
        .map(|f| f.metadata().map(|m| m.len()))
        .transpose()?;
    let read_words = |d: &Value, c: usize, n_blocks: usize, out: &mut [Word]| -> Result<()> {
        match &bin {
            Some(f) => {
                use std::os::unix::fs::FileExt;
                let off = d["word_offsets"][c].as_u64().context("offset")?;
                let end = off
                    .checked_add(n_blocks as u64)
                    .and_then(|e| e.checked_mul(8))
                    .context("offset")?;
                ensure!(Some(end) <= bin_len, "words file too short");
                let mut bytes = vec![0u8; out.len() * 8];
                f.read_exact_at(&mut bytes, off * 8)?;
                for (w, x) in out.iter_mut().zip(bytes.as_chunks::<8>().0) {
                    *w = Word(u64::from_le_bytes(*x));
                }
            }
            None => {
                let v = d["words"][c].as_array().context("words")?;
                ensure!(v.len() == n_blocks, "inline words of column {c}");
                for (w, s) in out.iter_mut().zip(v) {
                    *w = Word(u64::from_str_radix(s.as_str().context("hex")?, 16)?);
                }
            }
        }
        Ok(())
    };
    let domains = doc["domains"].as_object().context("domains")?;
    ensure!(
        domains.len() <= input_limits::MAX_DOMAINS,
        "too many domains"
    );
    let mut cells = 0u128;
    let mut out = Vec::new();
    for (name, d) in domains {
        let rows = d["rows"].as_u64().context("rows")?;
        ensure!(rows % 64 == 0, "{name}: rows must be divisible by 64");
        let n_blocks = usize::try_from(rows / 64).context("rows overflow")?;
        ensure!(
            n_blocks >= 2 && n_blocks.is_power_of_two() && n_blocks <= 1 << input_limits::MAX_LB,
            "{name}: export with --pow2"
        );
        let columns = d["columns"].as_array().context("columns")?;
        ensure!(
            columns.len() <= input_limits::MAX_COLS,
            "{name}: too many columns"
        );
        cells += u128::from(rows) * columns.len() as u128;
        ensure!(
            cells <= input_limits::MAX_CELLS,
            "{name}: too many column cells"
        );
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
        let (field_names, fields): (Vec<String>, Vec<PublicField>) = named.into_iter().unzip();
        // a canonical statement: a field that bit columns read carries no bit above the highest
        // bit read (draft, Implementation Pitfalls), so equal columns mean equal statement bytes
        let mut top = vec![None::<u8>; fields.len()];
        for t in transparent.iter().flatten() {
            if let Transparent::Bit { bit, field } = *t {
                top[field] = Some(top[field].map_or(bit, |b| b.max(bit)));
            }
        }
        for ((f, fname), t) in fields.iter().zip(&field_names).zip(&top) {
            if let Some(t) = *t {
                ensure!(
                    f.values.iter().all(|&v| t >= 63 || v >> (t + 1) == 0),
                    "{name}: field {fname} has a value above bit {t}"
                );
            }
        }
        // transparent columns are read and checked here; committed ones go straight into `T`
        let mut cols = Vec::with_capacity(columns.len());
        for (c, t) in transparent.iter().enumerate() {
            cols.push(match t {
                Some(t) => {
                    let mut w = vec![Word(0); n_blocks];
                    read_words(d, c, n_blocks, &mut w)?;
                    ensure!(
                        t.words(&fields, n_blocks) == w,
                        "{name}: transparent column {c} differs from its descriptor"
                    );
                    Col::Owned(w)
                }
                None => Col::Owned(Vec::new()),
            });
        }
        let form = |f: &Value| parse_form(f, columns.len()).with_context(|| name.clone());
        let relations = d["relations"].as_array().context("relations")?;
        ensure!(
            relations.len() <= input_limits::MAX_RELS,
            "{name}: too many relations"
        );
        let rels = relations
            .iter()
            .map(|r| Ok([form(&r["a"])?, form(&r["b"])?, form(&r["c"])?]))
            .collect::<Result<Vec<_>>>()?;
        out.push(Domain {
            name: name.clone(),
            lb: n_blocks.trailing_zeros() as usize,
            cols,
            transparent,
            fields,
            field_names,
            rels,
            chain: None,
        });
    }
    let names: Vec<String> = out.iter().map(|d| d.name.clone()).collect();
    let index = |v: &Value| -> Result<usize> {
        let name = v.as_str().context("domain name")?;
        names
            .iter()
            .position(|n| n == name)
            .with_context(|| format!("no domain {name}"))
    };
    let empty = Vec::new();
    let mut chains = Vec::new();
    for ch in doc["chains"].as_array().unwrap_or(&empty) {
        let di = index(&ch["domain"])?;
        let fin = index(&ch["fin"])?;
        let d = &out[di];
        let col = |k: &str| -> Result<usize> {
            usize::try_from(ch[k].as_u64().context("chain column")?)
                .context("chain column overflow")
        };
        let (inp, block) = (col("in")?, col("block")?);
        let committed = |from: usize, n: usize| {
            from.checked_add(n).is_some_and(|end| {
                end <= d.cols.len() && d.transparent[from..end].iter().all(Option::is_none)
            })
        };
        ensure!(
            committed(inp, STATE_BITS) && committed(block, RATE_BITS),
            "{}: chain columns",
            d.name
        );
        let f = &out[fin];
        ensure!(
            fin != di
                && f.cols.len() == 1
                && f.transparent[0].is_none()
                && f.rels.is_empty()
                && (1usize << (f.lb - 1)) >= FIN_ELEMS,
            "{}: fin domain {}",
            d.name,
            f.name
        );
        chains.push((di, ChainSpec { inp, block, fin }));
    }
    for (di, spec) in chains {
        ensure!(out[di].chain.is_none(), "{}: two chains", out[di].name);
        out[di].chain = Some(spec);
    }
    let mut row0 = Row0::default();
    for t in doc["row0"]["terms"].as_array().unwrap_or(&empty) {
        let di = index(&t[0])?;
        let c = usize::try_from(t[1].as_u64().context("row0 column")?)
            .context("row0 column overflow")?;
        ensure!(c < out[di].cols.len(), "row0 column {c}");
        let e = t[2].as_u64().context("row0 equation")?;
        ensure!(
            e < input_limits::MAX_RELS as u64,
            "row0 equation exceeds limit"
        );
        row0.terms.push((di, c, e as u32));
    }
    for e in doc["row0"]["konst"].as_array().unwrap_or(&empty) {
        let e = e.as_u64().context("row0 constant")?;
        ensure!(
            e < input_limits::MAX_RELS as u64,
            "row0 constant exceeds limit"
        );
        row0.konst.push(e as u32);
    }
    if let Some(lookups) = doc["lookups"].as_array() {
        ensure!(
            lookups.len() <= input_limits::MAX_LOOKUPS,
            "too many lookups"
        );
    }
    let lookups = lookup::parse(doc, &out, |di, f| parse_form(f, out[di].cols.len()))?;
    let device = Device::parse(&doc["device"])?;
    let mut rel = Relation::new(out, lookups, row0, device);
    // only the column sources outlive the parsed export, whose pages go back to the system
    // before `T` is allocated
    let domains_doc: Vec<Value> = doc["domains"]
        .as_object()
        .context("domains")?
        .values()
        .map(|d| {
            let mut s = serde_json::Map::new();
            s.insert("word_offsets".into(), d["word_offsets"].clone());
            if bin.is_none() {
                s.insert("words".into(), d["words"].clone());
            }
            Value::Object(s)
        })
        .collect();
    drop(parsed);
    crate::heap::release();
    // `T`: each committed column read into its offset, then viewed there
    let t_build = std::time::Instant::now();
    let (layout, offsets) = placement(&rel)?;
    let mut oracle = FieldBuffer::<P>::zeros(layout.log_elems);
    let mut buf = Vec::new();
    for ((d, offs), dd) in rel.domains.iter().zip(&offsets).zip(&domains_doc) {
        let nb = d.n_blocks();
        for (c, off) in offs.iter().enumerate() {
            let Some(o) = *off else { continue };
            buf.resize(nb, Word(0));
            read_words(dd, c, nb, &mut buf)?;
            for (k, pair) in buf.chunks(2).enumerate() {
                let hi = pair.get(1).map_or(0, |w| w.0);
                oracle.set(
                    o + k,
                    B128::new(u128::from(pair[0].0) | u128::from(hi) << 64),
                );
            }
        }
    }
    drop(buf);
    let random_filled = rng.is_some();
    if let Some(rng) = rng {
        for i in crate::random_cells(&layout) {
            oracle.set(i, <B128 as binius_field::Random>::random(&mut *rng));
        }
    }
    let oracle = std::sync::Arc::new(oracle);
    const { assert!(std::mem::size_of::<P>() == 2 * std::mem::size_of::<Word>()) };
    for (d, offs) in rel.domains.iter_mut().zip(&offsets) {
        let nb = d.n_blocks();
        for (c, off) in offs.iter().enumerate() {
            let Some(o) = *off else { continue };
            // SAFETY: the column's 2^(lb-1) elements lie inside T (placement), and an element's
            // memory is its two words low first (checked on the first element below).
            d.cols[c] = Col::View(ColumnView {
                oracle: oracle.clone(),
                offset: 2 * o,
                len: nb,
            });
            let v: u128 = oracle.get(o).val().into();
            ensure!(
                d.cols[c][0].0 == v as u64 && d.cols[c][1].0 == (v >> 64) as u64,
                "T's element layout is not two little-endian words"
            );
        }
    }
    rel.placed = Some(Placed {
        layout,
        offsets,
        oracle,
        random_filled,
        build_s: t_build.elapsed().as_secs_f64(),
    });
    Ok(rel)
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
            let low = v.isolate_lowest_one();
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
    input_limits::check_constant_row0(&rel.row0.terms, &rel.row0.konst)?;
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
            .sum::<usize>()
        + domains
            .iter()
            .filter(|d| d.chain.is_some())
            .map(|d| chain_cell_count(d.lb))
            .sum::<usize>();
    let mut log_elems = crate::LOG_SLICE + 1;
    let layout = loop {
        // the mask cells must fit too, so a too-small layout is grown rather than an error
        if let Ok(l) = Layout::with_extra_cells(log_elems, 1, extra)
            && l.witness_capacity() >= next
        {
            break l;
        }
        ensure!(log_elems < 40, "no layout fits the witness and mask cells");
        log_elems += 1;
    };
    Ok((layout, offsets))
}

/// The layout, the per-domain cell offsets and the packed witness.
pub type PlacedWitness = (Layout, Vec<Vec<Option<usize>>>, Vec<B128>);

/// The placement and the packed witness.
fn place(rel: &Relation) -> Result<PlacedWitness> {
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
/// fields are named constants, the relations' forms, the chains, the lookups' structure and the
/// row-0 equations.
fn description_bytes(domains: &[Domain], lookups: &[Lookup], row0: &Row0) -> Vec<u8> {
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
        match &d.chain {
            None => b.push(0),
            Some(ch) => {
                b.push(1);
                push_len(&mut b, ch.inp);
                push_len(&mut b, ch.block);
                push_len(&mut b, ch.fin);
            }
        }
    }
    push_len(&mut b, lookups.len());
    for lk in lookups {
        b.extend_from_slice(&lk.description_bytes());
    }
    push_len(&mut b, row0.terms.len());
    for &(d, c, e) in &row0.terms {
        push_len(&mut b, d);
        push_len(&mut b, c);
        push_len(&mut b, e as usize);
    }
    push_len(&mut b, row0.konst.len());
    for &e in &row0.konst {
        push_len(&mut b, e as usize);
    }
    b
}

const fn chain_cell_count(lb: usize) -> usize {
    ROUNDS * LayerCells::count(lb) + 1
}

/// Each chain domain's first mask cell, after the lookups' and the AND-checks' cells.
fn chain_cells(layout: &Layout, rel: &Relation) -> Vec<Option<usize>> {
    let mut base = layout.extra_offset()
        + rel
            .lookups
            .iter()
            .map(|lk| lk.n_cells(&rel.domains))
            .sum::<usize>()
        + rel
            .domains
            .iter()
            .filter(|d| !d.rels.is_empty())
            .map(|d| AndCells::count(log_constraints(d)))
            .sum::<usize>();
    rel.domains
        .iter()
        .map(|d| {
            d.chain.as_ref().map(|_| {
                let c = base;
                base += chain_cell_count(d.lb);
                c
            })
        })
        .collect()
}

/// The chain's column offsets in `T`.
fn chain_columns(
    rel: &Relation,
    offsets: &[Vec<Option<usize>>],
    di: usize,
) -> Result<keccak::Columns> {
    let d = &rel.domains[di];
    let ch = d.chain.as_ref().context("no chain")?;
    let off = |di: usize, c: usize| offsets[di][c].context("chain column without an offset");
    Ok(keccak::Columns {
        lb: d.lb,
        inp: off(di, ch.inp)?,
        block: off(di, ch.block)?,
        fin: off(ch.fin, 0)?,
    })
}

/// The row-0 equations as one claim: `sum_e lambda^e (XOR of equation e's bits + k_e) = 0`, the
/// committed bits as terms at the row-0 point and the transparent bits and constants as the value.
fn row0_claim(rel: &Relation, offsets: &[Vec<Option<usize>>], lambda: B128) -> Result<Claim> {
    let r = &rel.row0;
    let n_eq = r
        .terms
        .iter()
        .map(|t| t.2)
        .chain(r.konst.iter().copied())
        .max()
        .map_or(0, |m| m as usize + 1);
    let mut pows = Vec::with_capacity(n_eq);
    let mut x = B128::ONE;
    for _ in 0..n_eq {
        pows.push(x);
        x *= lambda;
    }
    let mut lag = [B128::ZERO; 64];
    lag[0] = B128::ONE;
    let mut alphas: Vec<Option<Vec<[B128; 2]>>> = vec![None; rel.domains.len()];
    for &(d, c, e) in &r.terms {
        let a = alphas[d].get_or_insert_with(|| vec![[B128::ZERO; 2]; rel.domains[d].cols.len()]);
        a[c][0] += pows[e as usize];
    }
    let mut terms = Vec::new();
    let mut value: B128 = r.konst.iter().map(|&e| pows[e as usize]).sum();
    for (di, a) in alphas.iter().enumerate() {
        let Some(a) = a else { continue };
        let d = &rel.domains[di];
        let p = vec![B128::ZERO; d.lb];
        let (t, transparent) = linear_terms(d, &offsets[di], &lag, &p, a)?;
        terms.extend(t);
        value += transparent;
    }
    Ok(Claim { terms, value })
}

/// The statement: the layout, the description digest, the device's public key, then per domain
/// its size, the row ranges and the fields that are not named constants, and per lookup its block
/// sizes and public runs.
fn statement_bytes(layout: &Layout, rel: &Relation) -> Vec<u8> {
    let mut b = layout.statement_bytes();
    b.extend_from_slice(&rel.description);
    b.extend_from_slice(&rel.device.public_key);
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
pub fn place_for_test(rel: &Relation) -> Result<PlacedWitness> {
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
    /// SHA-256 of the statement bytes the transcript observed.
    pub statement: [u8; 32],
}

fn lap(phases: &mut Vec<(String, f64, f64)>, clock: &mut std::time::Instant, name: &str) {
    crate::heap::mark(name);
    // what this phase freed leaves the resident set before the next phase allocates
    crate::heap::release();
    phases.push((
        name.to_string(),
        clock.elapsed().as_secs_f64(),
        crate::rusage().1,
    ));
    *clock = std::time::Instant::now();
}

/// Proves with the `T` that [`load_for_proof`] built, with no second copy of the witness and the
/// bounded-memory commitment and opening. `rng` must be the generator that drew `T`'s random
/// cells.
pub fn prove_loaded(
    rel: &Relation,
    rng: impl CryptoRng,
    cfg: crate::lowmem::Config,
) -> Result<Proven> {
    let mut phases = Vec::new();
    let mut clock = std::time::Instant::now();
    let placed = rel.placed.as_ref().context("relation loaded without T")?;
    ensure!(
        placed.random_filled,
        "T's random cells were not drawn (use load_for_proof)"
    );
    lap(&mut phases, &mut clock, "oracle");
    let mut proven = prove_with_oracle_lowmem(
        rel,
        &placed.layout,
        &placed.offsets,
        &placed.oracle,
        rng,
        cfg,
    )?;
    phases.append(&mut proven.phases);
    proven.phases = phases;
    Ok(proven)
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
    let mut phases = Vec::new();
    let mut clock = std::time::Instant::now();
    let compiler = layout.compiler();
    let prover_compiler = BaseFoldProverCompiler::<P, _>::from_verifier_compiler(
        &compiler,
        prover_ntt(compiler.max_log_domain_size()),
    );
    let mut transcript = ProverTranscript::new(Challenger::default());
    let statement = statement_bytes(layout, rel);
    transcript.observe().write_bytes(&statement);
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
    let sub = prove_subprotocols(
        &mut channel,
        rel,
        layout,
        offsets,
        oracle,
        (&mut phases, &mut clock),
        false,
    )?;
    debug_assert!(sub.claims.iter().all(|c| c.holds_on(oracle)));
    prove_claims_timed(
        &mut channel,
        handle,
        layout,
        oracle,
        &committed,
        &sub.claims,
        &mut phases,
    )?;
    lap(&mut phases, &mut clock, "batch (total)");
    channel.finish();
    lap(&mut phases, &mut clock, "opening");
    Ok(sub.proven(transcript.finalize(), layout, phases, &statement))
}

/// [`prove_with_oracle`] with the bounded-memory commitment and opening ([`crate::lowmem`]): the
/// same transcript, with the commitment streamed from `T` and the mask regenerated per pass.
pub fn prove_with_oracle_lowmem(
    rel: &Relation,
    layout: &Layout,
    offsets: &[Vec<Option<usize>>],
    oracle: &FieldBuffer<P>,
    rng: impl CryptoRng,
    cfg: crate::lowmem::Config,
) -> Result<Proven> {
    let mut phases = Vec::new();
    let mut clock = std::time::Instant::now();
    let mut transcript = ProverTranscript::new(Challenger::default());
    let mut statement = statement_bytes(layout, rel);
    if cfg.salted {
        echo_wave62_verifier::opening::bind_statement(&mut statement);
    }
    crate::vector_event!("statement", crate::transcript_vectors::hex(&statement));
    transcript.observe().write_bytes(&statement);
    let mut channel = crate::lowmem::Channel::new(&mut transcript, layout, rng, cfg);
    lap(&mut phases, &mut clock, "ntt and channel");
    channel.commit(oracle)?;
    lap(&mut phases, &mut clock, "commit");
    let sub = prove_subprotocols(
        &mut channel,
        rel,
        layout,
        offsets,
        oracle,
        (&mut phases, &mut clock),
        cfg.salted,
    )?;
    debug_assert!(sub.claims.iter().all(|c| c.holds_on(oracle)));
    crate::batch::prove_claims_lowmem(&mut channel, layout, oracle, &sub.claims, &mut phases)?;
    lap(&mut phases, &mut clock, "batch (total)");
    channel.finish(oracle)?;
    lap(&mut phases, &mut clock, "opening");
    Ok(sub.proven(transcript.finalize(), layout, phases, &statement))
}

/// The claims the sub-protocols leave for the batching, and their records.
struct SubProofs {
    claims: Vec<Claim>,
    n_terms: usize,
    lookup_s: Vec<(String, usize, f64)>,
    and_s: f64,
    and_sent: Vec<[B128; 2]>,
}

impl SubProofs {
    fn proven(
        self,
        proof: Vec<u8>,
        layout: &Layout,
        phases: Vec<(String, f64, f64)>,
        statement: &[u8],
    ) -> Proven {
        Proven {
            proof,
            log_elems: layout.log_elems,
            n_terms: self.n_terms,
            lookup_s: self.lookup_s,
            and_s: self.and_s,
            and_sent: self.and_sent,
            phases,
            statement: Sha256::digest(statement).into(),
        }
    }
}

/// The AND-checks, the chains, the row-0 claim and the lookups, in transcript order.
fn prove_subprotocols<C: IPProverChannel<B128>>(
    channel: &mut C,
    rel: &Relation,
    layout: &Layout,
    offsets: &[Vec<Option<usize>>],
    oracle: &FieldBuffer<P>,
    timing: (&mut Vec<(String, f64, f64)>, &mut std::time::Instant),
    joint: bool,
) -> Result<SubProofs> {
    input_limits::check_constant_row0(&rel.row0.terms, &rel.row0.konst)?;
    let (phases, clock) = timing;
    let domains = &rel.domains;
    let mut claims = Vec::new();
    let t_and = std::time::Instant::now();
    let mut and_sent = Vec::new();
    for ((d, offs), cells) in domains.iter().zip(offsets).zip(and_cells(layout, rel)) {
        let Some(cells) = cells else { continue };
        crate::vector_event!("andcheck", {"domain": d.name, "variables": log_constraints(d)});
        let end = andcheck::prove_domain(channel, oracle, d, cells)?;
        for (step, secs) in &end.steps {
            phases.push((format!("{}: and {step}", d.name), *secs, crate::rusage().1));
        }
        lap(phases, clock, &format!("{}: and-check", d.name));
        and_sent.push([end.sent0, end.evals[0]]);
        let lambda = IPProverChannel::sample(channel);
        claims.push(wiring_claim(d, offs, &end, cells, lambda)?);
        claims.push(end.claim);
    }
    let and_s = t_and.elapsed().as_secs_f64();
    lap(phases, clock, "and-check");
    for (di, base) in chain_cells(layout, rel).into_iter().enumerate() {
        let Some(base) = base else { continue };
        let d = &domains[di];
        let ch = d.chain.as_ref().context("chain")?;
        crate::vector_event!("chain", {"domain": d.name, "lb": d.lb});
        let cols = chain_columns(rel, offsets, di)?;
        let words = (0..STATE_BITS)
            .flat_map(|c| d.cols[ch.inp + c].iter().map(|w| w.0))
            .collect();
        let inp = keccak::Cols { lb: d.lb, words };
        lap(phases, clock, &format!("{}: layers", d.name));
        let (cl, steps) = keccak::prove(channel, oracle, &cols, base, inp);
        let mut by_step: Vec<(&str, f64)> = Vec::new();
        for (step, secs) in steps {
            match by_step.iter_mut().find(|(s, _)| *s == step) {
                Some(e) => e.1 += secs,
                None => by_step.push((step, secs)),
            }
        }
        for (step, secs) in by_step {
            phases.push((
                format!("{}: keccak {step}", d.name),
                secs,
                crate::rusage().1,
            ));
        }
        claims.extend(cl);
        lap(phases, clock, &format!("{}: keccak", d.name));
    }
    if !rel.row0.terms.is_empty() {
        crate::vector_event!("row0", {});
        let lambda = IPProverChannel::sample(channel);
        claims.push(row0_claim(rel, offsets, lambda)?);
    }
    let n_terms = claims.iter().map(|c| c.terms.len()).sum();
    let mut lookup_s = Vec::new();
    let challenges = if joint {
        crate::vector_event!(
            "lookup_challenges",
            rel.lookups.iter().map(|lk| &lk.name).collect::<Vec<_>>()
        );
        Some(IPProverChannel::sample_many(channel, 2 * rel.lookups.len()))
    } else {
        None
    };
    for (i, (lk, cells)) in rel
        .lookups
        .iter()
        .zip(lookup_cells(layout, rel))
        .enumerate()
    {
        crate::vector_event!("lookup", {"name": lk.name});
        let t = std::time::Instant::now();
        let (gamma, alpha) = match &challenges {
            Some(c) => (c[2 * i], c[2 * i + 1]),
            None => (
                IPProverChannel::sample(channel),
                IPProverChannel::sample(channel),
            ),
        };
        let pl = lk.placement(domains);
        let (tree_claims, leaf) = lookup::prove_lookup(
            channel,
            oracle,
            lk,
            domains,
            offsets,
            &pl,
            &cells,
            gamma,
            alpha,
            &mut |step| lap(phases, clock, &format!("{}: {step}", lk.name)),
        )?;
        claims.extend(tree_claims);
        claims.push(leaf);
        lookup_s.push((lk.name.clone(), pl.n, t.elapsed().as_secs_f64()));
    }
    lap(phases, clock, "lookups");
    Ok(SubProofs {
        claims,
        n_terms,
        lookup_s,
        and_s,
        and_sent,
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
        let claims =
            verify_subprotocols(&mut channel, public, &layout, &offsets, &mut phases, false)?;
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

fn verify_subprotocols<C: IPVerifierChannel<B128, Elem = B128>>(
    channel: &mut C,
    public: &Relation,
    layout: &Layout,
    offsets: &[Vec<Option<usize>>],
    phases: &mut Vec<(String, f64)>,
    joint: bool,
) -> Result<Vec<Claim>> {
    let mut clock = std::time::Instant::now();
    let mut lap = |phases: &mut Vec<(String, f64)>, name: &str| {
        phases.push((name.to_string(), clock.elapsed().as_secs_f64()));
        clock = std::time::Instant::now();
    };
    let mut claims = Vec::new();
    for ((d, offs), cells) in public
        .domains
        .iter()
        .zip(offsets)
        .zip(and_cells(layout, public))
    {
        let Some(cells) = cells else { continue };
        let end = andcheck::verify(channel, cells, log_constraints(d))
            .with_context(|| format!("{}: AND-check", d.name))?;
        let lambda = IPVerifierChannel::sample(channel);
        claims.push(wiring_claim(d, offs, &end, cells, lambda)?);
        claims.push(end.claim);
    }
    lap(phases, "and-check");
    for (di, base) in chain_cells(layout, public).into_iter().enumerate() {
        let Some(base) = base else { continue };
        let cols = chain_columns(public, offsets, di)?;
        let cl = keccak::verify(channel, &cols, base)
            .with_context(|| format!("{}: keccak", public.domains[di].name))?;
        claims.extend(cl);
    }
    if !public.row0.terms.is_empty() {
        let lambda = IPVerifierChannel::sample(channel);
        claims.push(row0_claim(public, offsets, lambda)?);
    }
    lap(phases, "keccak and row 0");
    let challenges =
        joint.then(|| IPVerifierChannel::sample_many(channel, 2 * public.lookups.len()));
    for (i, (lk, cells)) in public
        .lookups
        .iter()
        .zip(lookup_cells(layout, public))
        .enumerate()
    {
        let (gamma, alpha) = match &challenges {
            Some(c) => (c[2 * i], c[2 * i + 1]),
            None => (
                IPVerifierChannel::sample(channel),
                IPVerifierChannel::sample(channel),
            ),
        };
        let pl = lk.placement(&public.domains);
        let factor = lookup::public_factor(&lk.public, lk.sets[0].1.len(), gamma, alpha);
        lap(phases, &format!("{} public", lk.name));
        let end = verify_tree(channel, &cells, pl.n + 1, true, factor)
            .with_context(|| format!("lookup {}", lk.name))?;
        let leaf = lookup::leaf_claim(
            lk,
            &public.domains,
            offsets,
            &pl,
            &cells,
            gamma,
            alpha,
            &end,
        )?;
        claims.extend(end.claims);
        claims.push(leaf);
        lap(phases, &format!("{} tree", lk.name));
    }
    Ok(claims)
}

pub fn verify_salted_timed(public: &Relation, proof: Vec<u8>) -> Result<Vec<(String, f64)>> {
    use echo_wave62_verifier::{B128 as F, opening, transcript::Reader};
    let mut phases = Vec::new();
    let (layout, offsets) = placement(public)?;
    let mut statement = statement_bytes(&layout, public);
    opening::bind_statement(&mut statement);
    let mut channel = crate::salted::Channel(Reader::new(proof, &statement));
    let first_root = channel.0.root()?;
    let claims = verify_subprotocols(&mut channel, public, &layout, &offsets, &mut phases, true)?;
    let (point, t, beta) =
        crate::batch::verify_claims_ip(&mut channel, &layout, &claims, &mut phases)?;
    let start = std::time::Instant::now();
    opening::verify_profile(
        &mut channel.0,
        first_root,
        &point
            .into_iter()
            .map(|x| F::new(x.into()))
            .collect::<Vec<_>>(),
        F::new(t.into()),
        F::new(beta.into()),
        true,
    )?;
    phases.push(("opening".into(), start.elapsed().as_secs_f64()));
    Ok(phases)
}

#[cfg(test)]
mod column_view_tests {
    use super::*;

    #[test]
    fn constant_only_false_relation_is_rejected_before_placement() {
        for konst in [vec![0], vec![0, 1], vec![0, 0, 0]] {
            let rel = Relation::new(
                vec![],
                vec![],
                Row0 {
                    terms: vec![],
                    konst,
                },
                Device {
                    public_key: [0; 32],
                    signatures: vec![],
                },
            );
            assert!(
                placement(&rel)
                    .unwrap_err()
                    .to_string()
                    .contains("inconsistent constant-only equation")
            );
        }
        for konst in [vec![], vec![0, 0], vec![0, 1, 0, 1]] {
            let rel = Relation::new(
                vec![],
                vec![],
                Row0 {
                    terms: vec![],
                    konst,
                },
                Device {
                    public_key: [0; 32],
                    signatures: vec![],
                },
            );
            assert!(placement(&rel).is_ok());
        }
    }

    #[test]
    fn extracted_view_retains_the_backing_allocation_and_copies_on_write() {
        let mut buffer = FieldBuffer::<P>::zeros(1);
        buffer.set(0, B128::new(0x1234));
        let oracle = std::sync::Arc::new(buffer);
        let mut column = Col::View(ColumnView {
            oracle: oracle.clone(),
            offset: 0,
            len: 2,
        });
        drop(oracle);
        assert_eq!(column[0].0, 0x1234);
        let copy = column.clone();
        column[0].0 = 9;
        assert_eq!(column[0].0, 9);
        assert_eq!(copy[0].0, 0x1234);
    }
    #[test]
    fn rejects_non_bit_forms_and_shift_overflow() {
        for k in [serde_json::json!(0), serde_json::json!(1)] {
            assert!(parse_form(&serde_json::json!({"t": [], "k": k}), 1).is_ok());
        }
        for k in [
            serde_json::json!(2),
            serde_json::json!(null),
            serde_json::json!(true),
        ] {
            assert!(parse_form(&serde_json::json!({"t": [], "k": k}), 1).is_err());
        }
        assert!(parse_form(&serde_json::json!({"t": [[0, 256]], "k": 0}), 1).is_err());
    }

    #[test]
    fn rejects_words_file_paths() {
        let dir = std::env::temp_dir().join(format!("echo-words-file-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("export.json");
        for name in ["../escape", "/absolute", ".", "a/b"] {
            std::fs::write(
                &path,
                serde_json::to_vec(&serde_json::json!({
                    "shift": "zero-fill", "word_bits": 64, "words_file": name
                }))
                .unwrap(),
            )
            .unwrap();
            assert!(
                load(&path)
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("invalid words_file")
            );
        }
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
}
