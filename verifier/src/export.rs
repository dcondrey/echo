//! The public part of an export: domain shapes, column descriptors, fields, relations and
//! lookups. Column words are never read.

use std::path::Path;

use anyhow::{bail, ensure, Context, Result};
use serde_json::Value;

/// An XOR-form: `(column, shift)` reads and a constant bit.
pub type Form = (Vec<(usize, u8)>, bool);

/// A public column's descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Descriptor {
    /// `neg XOR (lo <= z < hi)` on row `z`.
    Range { lo: u64, hi: u64, neg: bool },
    /// Bit `bit` of field `field`'s value on the row.
    Bit { bit: u8, field: usize },
}

/// A public field: value `z + offset` on rows `z < upto`, XOR `values[z - start]` on the data run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    pub offset: u64,
    pub upto: u64,
    pub start: u64,
    pub values: Vec<u64>,
}

pub struct Domain {
    pub name: String,
    /// `2^lb` word blocks of 64 rows.
    pub lb: usize,
    pub n_cols: usize,
    /// Per column, its descriptor when public.
    pub transparent: Vec<Option<Descriptor>>,
    /// In the statement's order (by name).
    pub fields: Vec<Field>,
    pub rels: Vec<[Form; 3]>,
}

impl Domain {
    pub const fn n_blocks(&self) -> usize {
        1 << self.lb
    }

    pub const fn rows(&self) -> u64 {
        64 << self.lb
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub set: usize,
    /// `None` is the constant 1.
    pub gate: Option<Form>,
    pub twist: u32,
    /// Only the first `2^rows_log` rows of the domain; `None` is all rows.
    pub rows_log: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicRun {
    pub start: u64,
    pub count: u64,
    pub value: Vec<bool>,
    /// (first coordinate, width) of the row index bits.
    pub addr: (usize, usize),
    /// (first coordinate, width, offset) of the bits of `row + offset`.
    pub ts: (usize, usize, u64),
}

pub struct Lookup {
    pub name: String,
    /// (domain, coordinate forms), numbered in the order the blocks appear.
    pub sets: Vec<(usize, Vec<Form>)>,
    /// Queries, then table bits.
    pub sides: [Vec<Block>; 2],
    pub public: Vec<PublicRun>,
}

pub struct Relation {
    /// In the statement's order (by name).
    pub domains: Vec<Domain>,
    pub lookups: Vec<Lookup>,
}

fn u64_of(v: &Value, what: &str) -> Result<u64> {
    v.as_u64()
        .with_context(|| format!("{what}: not an integer"))
}

fn parse_form(f: &Value, n_cols: usize) -> Result<Form> {
    let reads = f["t"]
        .as_array()
        .context("form terms")?
        .iter()
        .map(|t| {
            let c = u64_of(&t[0], "column")? as usize;
            let s = u64_of(&t[1], "shift")?;
            ensure!(c < n_cols && s <= 1, "read ({c}, {s}) out of range");
            Ok((c, s as u8))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((reads, f["k"].as_u64() == Some(1)))
}

/// Object keys in byte order: the statement's order for domains and fields.
fn sorted_keys(v: &Value, what: &str) -> Result<Vec<String>> {
    let mut keys: Vec<String> = v
        .as_object()
        .with_context(|| format!("{what}: not an object"))?
        .keys()
        .cloned()
        .collect();
    keys.sort();
    Ok(keys)
}

pub fn load(path: &Path) -> Result<Relation> {
    let doc: Value = serde_json::from_slice(&std::fs::read(path)?)?;
    ensure!(
        doc["shift"] == "zero-fill" && doc["word_bits"] == 64,
        "not a zero-fill 64-bit export"
    );
    let mut domains = Vec::new();
    for name in sorted_keys(&doc["domains"], "domains")? {
        let d = &doc["domains"][&name];
        let rows = u64_of(&d["rows"], "rows")?;
        ensure!(
            rows % 64 == 0 && (rows / 64).is_power_of_two() && rows >= 128,
            "{name}: {rows} rows"
        );
        let lb = (rows / 64).trailing_zeros() as usize;
        let mut fields = Vec::new();
        if !d["fields"].is_null() {
            for fname in sorted_keys(&d["fields"], "fields")? {
                let f = &d["fields"][&fname];
                let values = f["values"]
                    .as_array()
                    .context("field values")?
                    .iter()
                    .map(|x| u64_of(x, "value"))
                    .collect::<Result<Vec<_>>>()?;
                let field = Field {
                    name: fname.clone(),
                    offset: u64_of(&f["offset"], "offset")?,
                    upto: u64_of(&f["upto"], "upto")?,
                    start: u64_of(&f["start"], "start")?,
                    values,
                };
                ensure!(
                    field.upto <= rows && field.start + field.values.len() as u64 <= rows,
                    "{name}: field {fname} exceeds the rows"
                );
                ensure!(
                    field.offset.checked_add(field.upto).is_some(),
                    "{name}: field {fname} index overflow"
                );
                fields.push(field);
            }
        }
        let columns = d["columns"].as_array().context("columns")?;
        let transparent = columns
            .iter()
            .enumerate()
            .map(|(c, col)| {
                let t = &col["transparent"];
                if t.as_bool() == Some(false) {
                    return Ok(None);
                }
                if let Some(r) = t["range"].as_array() {
                    ensure!(r.len() == 3, "{name}: column {c}: range");
                    let (lo, hi) = (u64_of(&r[0], "lo")?, u64_of(&r[1], "hi")?);
                    let neg = r[2].as_bool().context("neg")?;
                    ensure!(lo <= hi && hi <= rows, "{name}: column {c}: range bounds");
                    return Ok(Some(Descriptor::Range { lo, hi, neg }));
                }
                let bit = u64_of(&t["bit"], "bit")?;
                ensure!(bit < 64, "{name}: column {c}: bit {bit}");
                let fname = t["field"].as_str().context("field name")?;
                let field = fields
                    .iter()
                    .position(|f| f.name == fname)
                    .with_context(|| format!("{name}: column {c}: no field {fname}"))?;
                Ok(Some(Descriptor::Bit {
                    bit: bit as u8,
                    field,
                }))
            })
            .collect::<Result<Vec<_>>>()?;
        let rels = d["relations"]
            .as_array()
            .context("relations")?
            .iter()
            .map(|r| {
                Ok([
                    parse_form(&r["a"], columns.len())?,
                    parse_form(&r["b"], columns.len())?,
                    parse_form(&r["c"], columns.len())?,
                ])
            })
            .collect::<Result<Vec<_>>>()?;
        domains.push(Domain {
            name,
            lb,
            n_cols: columns.len(),
            transparent,
            fields,
            rels,
        });
    }
    let lookups = parse_lookups(&doc, &domains)?;
    Ok(Relation { domains, lookups })
}

fn parse_lookups(doc: &Value, domains: &[Domain]) -> Result<Vec<Lookup>> {
    let Some(list) = doc["lookups"].as_array() else {
        return Ok(Vec::new());
    };
    let index = |v: &Value| -> Result<usize> {
        let name = v.as_str().context("lookup domain name")?;
        domains
            .iter()
            .position(|d| d.name == name)
            .with_context(|| format!("no domain {name}"))
    };
    let coords = |d: usize, v: &Value| -> Result<Vec<Form>> {
        v.as_array()
            .context("coords")?
            .iter()
            .map(|f| parse_form(f, domains[d].n_cols))
            .collect()
    };
    let gate = |d: usize, v: &Value| -> Result<Option<Form>> {
        if v.is_null() {
            Ok(None)
        } else {
            Ok(Some(parse_form(v, domains[d].n_cols)?))
        }
    };
    let empty = Vec::new();
    let mut out = Vec::new();
    for lk in list {
        let name = lk["name"].as_str().context("lookup name")?.to_string();
        let mut sets: Vec<(usize, Vec<Form>)> = Vec::new();
        let mut sides: [Vec<Block>; 2] = [Vec::new(), Vec::new()];
        for (s, side) in lk["sides"].as_array().unwrap_or(&empty).iter().enumerate() {
            ensure!(s < 2, "{name}: more than two sides");
            for b in side.as_array().context("side")? {
                let d = index(&b["domain"])?;
                sets.push((d, coords(d, &b["coords"])?));
                let g = gate(d, &b["gate"])?;
                let rows_log = match b["rows"].as_u64() {
                    None => None,
                    Some(r) => {
                        ensure!(r.is_power_of_two() && r >= 128, "{name}: block rows {r}");
                        let a = r.trailing_zeros() as usize;
                        ensure!(
                            a <= 6 + domains[d].lb,
                            "{name}: block longer than its domain"
                        );
                        let (_, forms) = sets.last().expect("just pushed");
                        ensure!(
                            forms
                                .iter()
                                .chain(&g)
                                .flat_map(|f| &f.0)
                                .all(|&(_, sh)| sh == 0),
                            "{name}: a prefix block reads a shifted row"
                        );
                        Some(a)
                    }
                };
                sides[s].push(Block {
                    set: sets.len() - 1,
                    gate: g,
                    twist: 0,
                    rows_log,
                });
            }
        }
        for q in lk["queries"].as_array().unwrap_or(&empty) {
            let d = index(&q["domain"])?;
            sets.push((d, coords(d, &q["coords"])?));
            sides[0].push(Block {
                set: sets.len() - 1,
                gate: gate(d, &q["gate"])?,
                twist: 0,
                rows_log: None,
            });
        }
        for t in lk["table"].as_array().unwrap_or(&empty) {
            let d = index(&t["domain"])?;
            sets.push((d, coords(d, &t["coords"])?));
            for (k, m) in t["mult"].as_array().context("mult")?.iter().enumerate() {
                sides[1].push(Block {
                    set: sets.len() - 1,
                    gate: Some(parse_form(m, domains[d].n_cols)?),
                    twist: k as u32,
                    rows_log: None,
                });
            }
        }
        let mut public = Vec::new();
        for r in lk["public"].as_array().unwrap_or(&empty) {
            let at = |v: &Value, i: usize| u64_of(&v[i], "public run field");
            public.push(PublicRun {
                start: u64_of(&r["start"], "start")?,
                count: u64_of(&r["count"], "count")?,
                value: r["value"]
                    .as_array()
                    .context("value")?
                    .iter()
                    .map(|b| b.as_u64() == Some(1))
                    .collect(),
                addr: (at(&r["addr"], 0)? as usize, at(&r["addr"], 1)? as usize),
                ts: (
                    at(&r["ts"], 0)? as usize,
                    at(&r["ts"], 1)? as usize,
                    at(&r["ts"], 2)?,
                ),
            });
        }
        if sets.is_empty() {
            bail!("{name}: no coordinate sets");
        }
        let width = sets[0].1.len();
        ensure!(
            sets.iter().all(|(_, c)| c.len() == width),
            "{name}: coordinate widths differ"
        );
        ensure!(
            !sides[0].is_empty() && !sides[1].is_empty(),
            "{name}: an empty side"
        );
        for r in &public {
            ensure!(
                r.value.len() == width
                    && r.addr.0 + r.addr.1 <= width
                    && r.ts.0 + r.ts.1 <= width
                    && r.addr.1 <= 64
                    && r.ts.1 <= 64,
                "{name}: public run layout"
            );
        }
        out.push(Lookup {
            name,
            sets,
            sides,
            public,
        });
    }
    Ok(out)
}
