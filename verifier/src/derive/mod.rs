//! The relation description derived from the statement's ten declared integers (draft,
//! "Relation Description"), built exactly as the draft's reference program
//! `spec/ietf/echo-relation-description.py` does, and the check of an export against it.
//!
//! [`Shape::from_json`] validates the declared integers against the draft's bounds before
//! anything is sized from them; [`derive`] builds the description and the instance data the
//! shape determines; [`Derived::bind_statement`] takes the statement data (the final text, the
//! session, the checkpoint values and the content value) from an export, after checking the ties
//! the draft states; [`compare`] says where a derived relation and an export differ.

mod binding;
mod domains;
mod sys;

use std::collections::{BTreeSet, HashMap};

use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;

use crate::export::{Block, Chain, Descriptor, Domain, Field, Form, Lookup, Relation, Row0};
use sys::Kind;

pub const WP: usize = 25;
pub const WR: usize = 18;
pub const WT: usize = 21;
pub const WE: usize = 17;
pub const BYTE_W: usize = 9;
pub const DFA_W: usize = 4;
pub const UNSET: u64 = 256;
pub const MAX_DOCUMENT: u64 = 1 << 20;
pub const MAX_INSERTED: u64 = 16 << 20;
pub const MAX_EVENTS: u64 = 100_000;
/// Rows of the largest domain a statement may have: the STEP domain (the clock has 21 bits).
pub const MAX_STEP_ROWS: u64 = 1 << 20;
/// An implementation limit, not the draft's: CKPT has at most this many rows.
pub const MAX_CKPT_ROWS: u64 = 1 << 20;
pub const SHAPE_KEYS: [&str; 10] = [
    "E",
    "C",
    "final_len",
    "step_budget",
    "checkpoints",
    "anchor",
    "focus",
    "focused",
    "live_pieces",
    "record_rows",
];

/// `max(128, 2^ceil(log2 x))`.
pub fn size(x: u64) -> u64 {
    x.max(1).next_power_of_two().max(128)
}

/// The number of bits of `x`.
pub fn bitlen(x: u64) -> usize {
    (64 - x.leading_zeros()) as usize
}

/// The ten declared integers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shape {
    pub e: u64,
    pub c: u64,
    pub f: u64,
    pub k: u64,
    pub n: u64,
    pub p0: u64,
    pub p1: u64,
    pub foc: bool,
    pub nb: u64,
    pub rb: u64,
}

impl Shape {
    /// The ten integers of an export's `shape` object; any other key is an error.
    pub fn from_json(v: &Value) -> Result<Shape> {
        let obj = v.as_object().context("no shape object")?;
        for key in obj.keys() {
            ensure!(
                SHAPE_KEYS.contains(&key.as_str()),
                "shape: unknown key {key}"
            );
        }
        let get = |key: &str| -> Result<u64> {
            obj.get(key)
                .with_context(|| format!("shape: no {key}"))?
                .as_u64()
                .with_context(|| format!("shape: {key} is not a non-negative integer"))
        };
        let foc = get("focused")?;
        ensure!(foc <= 1, "shape: focused {foc} is not 0 or 1");
        let sh = Shape {
            e: get("E")?,
            c: get("C")?,
            f: get("final_len")?,
            k: get("step_budget")?,
            n: get("checkpoints")?,
            p0: get("anchor")?,
            p1: get("focus")?,
            foc: foc == 1,
            nb: get("live_pieces")?,
            rb: get("record_rows")?,
        };
        sh.validate()?;
        Ok(sh)
    }

    /// The bounds of the draft's "Declared Inputs". Nothing is sized before they hold.
    pub fn validate(&self) -> Result<()> {
        ensure!(self.e <= MAX_EVENTS, "E = {} exceeds {MAX_EVENTS}", self.e);
        ensure!(
            self.c.is_power_of_two() && (64..=1 << 24).contains(&self.c),
            "C = {} is not a power of two in 64 ..= 2^24",
            self.c
        );
        ensure!(
            self.f <= MAX_DOCUMENT,
            "|F| = {} exceeds {MAX_DOCUMENT}",
            self.f
        );
        ensure!(self.k >= 1, "step budget k = 0");
        let step = u128::from(self.k) * u128::from(self.e) + 4;
        ensure!(
            step <= u128::from(MAX_STEP_ROWS),
            "k E + 4 = {step} needs more than 2^20 STEP rows"
        );
        ensure!(self.n >= 1, "no checkpoint");
        ensure!(
            self.n < MAX_CKPT_ROWS,
            "{} checkpoints exceed the implementation limit {}",
            self.n,
            MAX_CKPT_ROWS - 1
        );
        ensure!(
            self.p0 <= self.f && self.p1 <= self.f,
            "selection ({}, {}) outside the {}-byte text",
            self.p0,
            self.p1,
            self.f
        );
        if self.f == 0 {
            ensure!(self.nb == 0, "nb = {} for an empty text", self.nb);
        } else {
            ensure!(
                (1..=self.f.min(2 * self.e + 1)).contains(&self.nb),
                "nb = {} outside 1 ..= min(|F|, 2E + 1) = {}",
                self.nb,
                self.f.min(2 * self.e + 1)
            );
        }
        ensure!(
            self.rb.is_power_of_two() && self.rb >= 128,
            "RB = {} is not a power of two >= 128",
            self.rb
        );
        // RB = size(n_blocks + 2) with ceil(E / 9) <= n_blocks <= E: every block holds at most
        // nine records and every active row at least one
        let (lo, hi) = (size(self.e.div_ceil(9) + 2), size(self.e + 2));
        ensure!(
            (lo..=hi).contains(&self.rb),
            "RB = {} outside {lo} ..= {hi} for E = {}",
            self.rb,
            self.e
        );
        Ok(())
    }

    pub fn r(&self) -> u64 {
        2 * self.e + 1
    }
    pub fn head(&self) -> u64 {
        self.r()
    }
    pub fn tail(&self) -> u64 {
        self.r() + 1
    }
    pub fn dummy(&self) -> u64 {
        self.r() + 2
    }
    /// The clock of STEP row 0.
    pub fn base(&self) -> u64 {
        self.r() + 4
    }
    /// Steps: `k E + 3`.
    pub fn t(&self) -> u64 {
        self.k * self.e + 3
    }
}

/// A derived relation with the names of its columns and relations, for diagnostics.
pub struct Derived {
    pub rel: Relation,
    pub col_names: Vec<Vec<String>>,
    pub rel_names: Vec<Vec<String>>,
}

type RawField = (u64, u64, u64, Vec<u64>);

fn ramp(n: u64, width: usize, offset: u64) -> RawField {
    (offset & ((1u64 << width) - 1), n, 0, Vec::new())
}

/// The canonical encoding of a public array (draft, "Instance Data"): `(offset, upto, start,
/// values)`.
pub fn canonical_field(v: &[u64], width: usize) -> RawField {
    let mask = if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    };
    let ramp_at = |z: usize, off: u64| (z as u64).wrapping_add(off) & mask;
    let mut offset = v.first().copied().unwrap_or(0);
    let mut upto = (0..v.len())
        .find(|&z| v[z] != ramp_at(z, offset))
        .unwrap_or(v.len());
    if upto < 64 {
        offset = 0;
        upto = 0;
    }
    let rest = |z: usize| {
        if z < upto {
            v[z] ^ ramp_at(z, offset)
        } else {
            v[z]
        }
    };
    match (0..v.len()).find(|&z| rest(z) != 0) {
        Some(a) => {
            let b = (a..v.len()).rfind(|&z| rest(z) != 0).unwrap_or(a);
            (offset, upto as u64, a as u64, (a..=b).map(rest).collect())
        }
        None => (offset, upto as u64, 0, Vec::new()),
    }
}

/// The array a field stands for on `rows` rows.
pub fn decode_field(f: &Field, rows: u64, width: usize) -> Result<Vec<u64>> {
    ensure!(f.upto <= rows, "field {}: ramp past the rows", f.name);
    let mask = if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    };
    let mut v = vec![0u64; rows as usize];
    for (z, x) in v.iter_mut().enumerate().take(f.upto as usize) {
        *x = (z as u64).wrapping_add(f.offset) & mask;
    }
    for (i, &x) in f.values.iter().enumerate() {
        let z = f.start as usize + i;
        ensure!((z as u64) < rows, "field {}: run past the rows", f.name);
        v[z] ^= x;
    }
    ensure!(
        v.iter().all(|&x| x <= mask),
        "field {}: a value wider than {width} bits",
        f.name
    );
    Ok(v)
}

fn raw_field(name: &str, raw: RawField) -> Field {
    Field {
        name: name.to_string(),
        offset: raw.0,
        upto: raw.1,
        start: raw.2,
        values: raw.3,
    }
}

/// The instance data the shape determines for a field of a domain; the fields that carry
/// statement data (the final text, the checkpoint values, the content value and the session)
/// are empty here and taken from the export by [`Derived::bind_statement`].
fn instance_field(sh: &Shape, domain: &str, group: &str, n: u64) -> Field {
    let raw: RawField = match (domain, group) {
        ("step", "clk") => ramp(n, WT, sh.base()),
        ("event", "lk.idx") => ramp(n, WE, 0),
        ("event", g) if g.starts_with("rk.i") => {
            let j: u64 = g[4..].parse().expect("rk.i field");
            ramp(n, WE, (1u64 << WE) - 1 - j)
        }
        ("content", "lk.addr") => ramp(n, WP, 0),
        ("final", "cell") => {
            let cells = sh.r() + 3;
            let v: Vec<u64> = (0..n).map(|z| if z < cells { z } else { 0 }).collect();
            canonical_field(&v, WR)
        }
        ("fbyte", "idx") => ramp(n, WP, 0),
        ("dfa", "dfa") => (0, 0, 1, crate::statement::utf8_dfa_values()),
        ("lkpub", "csent") => {
            let csent = sh.c | ((1u64 << (BYTE_W + 1)) - 1) << WP;
            canonical_field(
                &std::iter::once(csent)
                    .chain((1..n).map(|_| 0))
                    .collect::<Vec<_>>(),
                WP + BYTE_W + 1,
            )
        }
        ("lkpub", "vtail") => {
            let vtail = sh.tail() | sh.f << WR | 1 << (WR + WP);
            let v: Vec<u64> = (0..n).map(|z| if z == 1 { vtail } else { 0 }).collect();
            canonical_field(&v, WR + WP + 1)
        }
        ("rblk", "rk.idx") | ("cblk", "ck.idx") => ramp(n, n.trailing_zeros() as usize, 0),
        ("fbyte", "F") | ("ckpt", _) => (0, 0, 0, Vec::new()),
        _ => panic!("no instance data for field {group} of {domain}"),
    };
    raw_field(group, raw)
}

fn lb_of(rows: u64) -> usize {
    (rows / 64).trailing_zeros() as usize
}

/// The description and the instance data of a shape, with empty statement-data fields.
pub fn derive(sh: &Shape) -> Derived {
    derive_with_profile(sh, false)
}

/// Legacy r7 omits the record-trailer constraints; only explicit archival checks may select it.
pub fn derive_with_profile(sh: &Shape, legacy_r7: bool) -> Derived {
    let mut step = domains::build_step(sh);
    let mut event = domains::build_event(sh);
    let mut content = domains::build_content(sh);
    let fin = domains::build_final(sh);
    domains::build_scalars(sh, &mut event);
    let qs = binding::Queries {
        step: std::mem::take(&mut step.queries),
        fin: fin.fin_queries,
        fbyte: fin.fbyte_queries,
        event: std::mem::take(&mut event.queries),
        content: std::mem::take(&mut content.queries),
        view_table: fin.view_table,
        fb_table: fin.fb_table,
    };
    let mut doms: binding::Doms = HashMap::new();
    doms.insert("step", step.sys);
    doms.insert("event", event.sys);
    doms.insert("content", content.sys);
    doms.insert("final", fin.fin);
    doms.insert("fbyte", fin.fbyte);
    let mut specs = binding::attach(sh, &mut doms, &qs);
    let (bind_specs, chains, eqs) = binding::build_binding(sh, &mut doms, legacy_r7);
    specs.extend(bind_specs);
    let mem = binding::memory_spec(sh, &doms);

    let names: Vec<&'static str> = {
        let mut n: Vec<&'static str> = doms.keys().copied().collect();
        n.sort_unstable();
        n
    };
    let at = |name: &str| names.iter().position(|&n| n == name).expect("domain");
    let form = |l: &sys::Lin| -> Form { l.to_form() };

    let mut domains_out = Vec::new();
    let mut col_names = Vec::new();
    let mut rel_names = Vec::new();
    for &name in &names {
        let d = &doms[name];
        let groups: Vec<String> = d
            .kinds
            .iter()
            .filter_map(|k| match k {
                Kind::Bit(_, g) => Some(g.clone()),
                _ => None,
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let transparent = d
            .kinds
            .iter()
            .map(|k| match k {
                Kind::Committed => None,
                Kind::Range(lo, hi) => Some(Descriptor::Range {
                    lo: *lo,
                    hi: *hi,
                    neg: false,
                }),
                Kind::Bit(bit, g) => Some(Descriptor::Bit {
                    bit: *bit,
                    field: groups.iter().position(|x| x == g).expect("group"),
                }),
            })
            .collect();
        let fields = groups
            .iter()
            .map(|g| instance_field(sh, name, g, d.n))
            .collect();
        let chain = chains.iter().find(|c| c.domain == name).map(|c| Chain {
            inp: d.col_index("in.0"),
            block: d.col_index("block.0"),
            fin: at(c.fin),
        });
        domains_out.push(Domain {
            name: name.to_string(),
            lb: lb_of(d.n),
            n_cols: d.names.len(),
            transparent,
            fields,
            rels: d
                .rels
                .iter()
                .map(|r| [form(&r.a), form(&r.b), form(&r.c)])
                .collect(),
            chain,
        });
        let d = doms.remove(name).expect("domain");
        col_names.push(d.names);
        rel_names.push(d.rels.into_iter().map(|r| r.name).collect());
    }

    let mut lookups = Vec::new();
    for sp in &specs {
        let mut sets = Vec::new();
        let mut sides: [Vec<Block>; 2] = [Vec::new(), Vec::new()];
        for q in &sp.queries {
            sets.push((at(q.domain), q.coords.iter().map(form).collect()));
            sides[0].push(Block {
                set: sets.len() - 1,
                gate: q.gate.as_ref().map(form),
                twist: 0,
                rows_log: None,
            });
        }
        for t in &sp.table {
            sets.push((at(t.domain), t.coords.iter().map(form).collect()));
            for (k, m) in t.mult.iter().enumerate() {
                sides[1].push(Block {
                    set: sets.len() - 1,
                    gate: Some(form(m)),
                    twist: k as u32,
                    rows_log: None,
                });
            }
        }
        lookups.push(Lookup {
            name: sp.name.to_string(),
            sets,
            sides,
            public: Vec::new(),
        });
    }
    let mut sets = Vec::new();
    let mut sides: [Vec<Block>; 2] = [Vec::new(), Vec::new()];
    for (s, side) in mem.sides.iter().enumerate() {
        for (dom, gate, coords, rows) in side {
            sets.push((at(dom), coords.iter().map(form).collect()));
            sides[s].push(Block {
                set: sets.len() - 1,
                gate: gate.as_ref().map(form),
                twist: 0,
                rows_log: rows.map(|r| r.trailing_zeros() as usize),
            });
        }
    }
    lookups.push(Lookup {
        name: "MEMORY".to_string(),
        sets,
        sides,
        public: mem.public,
    });
    if !legacy_r7 {
        let repeated = lookups
            .iter()
            .cloned()
            .map(|mut lk| {
                lk.name.push_str(".repeat");
                lk
            })
            .collect::<Vec<_>>();
        lookups.extend(repeated);
    }

    let mut row0 = Row0::default();
    for (e, (terms, k)) in eqs.iter().enumerate() {
        for &(dom, col) in terms {
            row0.terms.push((at(dom), col, e as u32));
        }
        if *k {
            row0.konst.push(e as u32);
        }
    }
    Derived {
        rel: Relation {
            domains: domains_out,
            lookups,
            row0,
            device: Default::default(),
        },
        col_names,
        rel_names,
    }
}

impl Derived {
    pub fn description_digest(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        Sha256::digest(crate::statement::description_bytes(&self.rel)).into()
    }

    /// Takes the statement data from an export, after the ties the draft states: the final text
    /// has |F| bytes (no byte at or past row |F|), the checkpoint values `h_k` sit at rows
    /// `k < N`, the content value `g` at row `N - 1` alone, the session at row 0 alone, and every
    /// field is the canonical encoding of its array. Also takes the device (key and signatures).
    pub fn bind_statement(&mut self, export: &Relation, sh: &Shape) -> Result<()> {
        let find = |rel: &Relation, dom: &str| -> Result<usize> {
            rel.domains
                .iter()
                .position(|d| d.name == dom)
                .with_context(|| format!("no domain {dom}"))
        };
        let mut take = |dom: &str,
                        name: &str,
                        width: usize,
                        live: &dyn Fn(usize) -> bool|
         -> Result<()> {
            let di = find(&self.rel, dom)?;
            let ei = find(export, dom)?;
            let rows = self.rel.domains[di].rows();
            let slot = self.rel.domains[di]
                .fields
                .iter()
                .position(|f| f.name == name)
                .with_context(|| format!("{dom}: derived relation has no field {name}"))?;
            let f = export.domains[ei]
                .fields
                .iter()
                .find(|f| f.name == name)
                .with_context(|| format!("{dom}: export has no field {name}"))?;
            let arr = decode_field(f, rows, width)?;
            if let Some(z) = arr
                .iter()
                .enumerate()
                .position(|(z, &x)| x != 0 && !live(z))
            {
                bail!(
                    "{dom}: field {name} has a value at row {z}, which the statement leaves empty"
                );
            }
            let canon = raw_field(name, canonical_field(&arr, width));
            ensure!(
                canon == *f,
                "{dom}: field {name} is not the canonical encoding of its values"
            );
            self.rel.domains[di].fields[slot] = canon;
            Ok(())
        };
        take("fbyte", "F", 8, &|z| (z as u64) < sh.f).context("final text")?;
        let n = sh.n as usize;
        for i in 0..4 {
            take("ckpt", &format!("h{i}"), 64, &|z| z < n).context("checkpoint values")?;
            take("ckpt", &format!("g{i}"), 64, &|z| z == n - 1).context("content value")?;
            take("ckpt", &format!("sess{i}"), 64, &|z| z == 0).context("session")?;
        }
        self.rel.device = export.device.clone();
        Ok(())
    }
}

/// The first difference between the relation derived from the declared inputs and the export's,
/// as a reason; `Ok` if they agree in description and instance data.
pub fn compare(d: &Derived, export: &Relation) -> Result<()> {
    let g = &d.rel;
    ensure!(
        g.domains.len() == export.domains.len(),
        "{} domains in the export, {} derived",
        export.domains.len(),
        g.domains.len()
    );
    for (i, (a, b)) in g.domains.iter().zip(&export.domains).enumerate() {
        let n = &a.name;
        ensure!(
            a.name == b.name,
            "domain {i}: {} in the export, {n} derived",
            b.name
        );
        ensure!(
            a.rows() == b.rows(),
            "domain {n}: {} rows in the export, {} derived",
            b.rows(),
            a.rows()
        );
        ensure!(
            a.n_cols == b.n_cols,
            "domain {n}: {} columns in the export, {} derived",
            b.n_cols,
            a.n_cols
        );
        for c in 0..a.n_cols {
            ensure!(
                a.transparent[c] == b.transparent[c],
                "domain {n}: column {c} ({}) is {:?} in the export, {:?} derived",
                d.col_names[i][c],
                b.transparent[c],
                a.transparent[c]
            );
        }
        ensure!(
            a.fields.len() == b.fields.len(),
            "domain {n}: {} fields in the export, {} derived",
            b.fields.len(),
            a.fields.len()
        );
        for (fa, fb) in a.fields.iter().zip(&b.fields) {
            ensure!(
                fa == fb,
                "domain {n}: instance data of field {} differs (derived offset {}, upto {}, start {}, {} values; export offset {}, upto {}, start {}, {} values)",
                fa.name,
                fa.offset,
                fa.upto,
                fa.start,
                fa.values.len(),
                fb.offset,
                fb.upto,
                fb.start,
                fb.values.len()
            );
        }
        ensure!(
            a.rels.len() == b.rels.len(),
            "domain {n}: {} relations in the export, {} derived",
            b.rels.len(),
            a.rels.len()
        );
        for (r, (ra, rb)) in a.rels.iter().zip(&b.rels).enumerate() {
            if ra != rb {
                let part = (0..3).find(|&p| ra[p] != rb[p]).unwrap_or(0);
                let which = ["A", "B", "C"][part];
                let (fa, fb) = (&ra[part], &rb[part]);
                let what = if fa.0 == fb.0 {
                    "constant bit"
                } else {
                    "reads"
                };
                bail!(
                    "domain {n}: relation {r} ({:?}), operand {which}: {what} differs (export {fb:?}, derived {fa:?})",
                    d.rel_names[i][r]
                );
            }
        }
        ensure!(
            a.chain == b.chain,
            "domain {n}: chain differs ({:?} in the export, {:?} derived)",
            b.chain,
            a.chain
        );
    }
    ensure!(
        g.lookups.len() == export.lookups.len(),
        "{} lookups in the export, {} derived",
        export.lookups.len(),
        g.lookups.len()
    );
    for (a, b) in g.lookups.iter().zip(&export.lookups) {
        ensure!(
            a.name == b.name,
            "lookup {} in the export where {} is derived",
            b.name,
            a.name
        );
        ensure!(
            a.sets.len() == b.sets.len(),
            "lookup {}: {} coordinate sets in the export, {} derived",
            a.name,
            b.sets.len(),
            a.sets.len()
        );
        for (s, (sa, sb)) in a.sets.iter().zip(&b.sets).enumerate() {
            ensure!(
                sa.0 == sb.0,
                "lookup {}: set {s} is on another domain",
                a.name
            );
            ensure!(
                sa.1.len() == sb.1.len(),
                "lookup {}: set {s} has {} coordinates, derived {}",
                a.name,
                sb.1.len(),
                sa.1.len()
            );
            if let Some(c) = (0..sa.1.len()).find(|&c| sa.1[c] != sb.1[c]) {
                bail!(
                    "lookup {}: set {s}, coordinate {c} differs (export {:?}, derived {:?})",
                    a.name,
                    sb.1[c],
                    sa.1[c]
                );
            }
        }
        for side in 0..2 {
            ensure!(
                a.sides[side].len() == b.sides[side].len(),
                "lookup {}: side {side} has {} blocks, derived {}",
                a.name,
                b.sides[side].len(),
                a.sides[side].len()
            );
            if let Some(j) =
                (0..a.sides[side].len()).find(|&j| a.sides[side][j] != b.sides[side][j])
            {
                bail!(
                    "lookup {}: side {side}, block {j} differs (export {:?}, derived {:?})",
                    a.name,
                    b.sides[side][j],
                    a.sides[side][j]
                );
            }
        }
        ensure!(
            a.public == b.public,
            "lookup {}: public runs differ",
            a.name
        );
    }
    if g.row0.terms != export.row0.terms {
        let at = (0..g.row0.terms.len().min(export.row0.terms.len()))
            .find(|&j| g.row0.terms[j] != export.row0.terms[j])
            .unwrap_or(0);
        bail!(
            "row-0 equations: terms differ ({} in the export, {} derived; first at {at})",
            export.row0.terms.len(),
            g.row0.terms.len()
        );
    }
    if g.row0.konst != export.row0.konst {
        let bad: Vec<u32> = g
            .row0
            .konst
            .iter()
            .chain(&export.row0.konst)
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter(|e| g.row0.konst.contains(e) != export.row0.konst.contains(e))
            .take(4)
            .collect();
        bail!("row-0 equations: the constant bit differs at equations {bad:?}");
    }
    Ok(())
}

#[cfg(test)]
mod tests;
