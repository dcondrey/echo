//! The public part of an export: domain shapes, column descriptors, fields, relations and
//! lookups. Column words are never read.

use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;

use crate::device::{self, Device};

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

/// A Keccak chain over the domain's rows: the first columns of the 1,600 `in` and 1,344 `block`
/// runs, and the domain whose one committed column is the fin block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    pub inp: usize,
    pub block: usize,
    pub fin: usize,
}

/// The row-0 equations: equation `e` is the XOR of the listed `(domain, column)` bits of row 0
/// and of its constant, 1 when `e` is in `konst`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Row0 {
    pub terms: Vec<(usize, usize, u32)>,
    pub konst: Vec<u32>,
}

pub fn check_constant_row0(terms: &[(usize, usize, u32)], konst: &[u32]) -> Result<()> {
    if !terms.is_empty() {
        return Ok(());
    }
    let mut odd = std::collections::BTreeSet::new();
    for &equation in konst {
        if !odd.insert(equation) {
            odd.remove(&equation);
        }
    }
    ensure!(odd.is_empty(), "row0: inconsistent constant-only equation");
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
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
    pub chain: Option<Chain>,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lookup {
    pub name: String,
    /// (domain, coordinate forms), numbered in the order the blocks appear.
    pub sets: Vec<(usize, Vec<Form>)>,
    /// Queries, then table bits.
    pub sides: [Vec<Block>; 2],
    pub public: Vec<PublicRun>,
}

#[derive(Debug, Clone)]
pub struct Relation {
    /// In the statement's order (by name).
    pub domains: Vec<Domain>,
    pub lookups: Vec<Lookup>,
    pub row0: Row0,
    /// The capture device's public key (in the statement) and checkpoint signatures.
    pub device: Device,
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
            let c = usize::try_from(u64_of(&t[0], "column")?).context("column overflow")?;
            let s = u64_of(&t[1], "shift")?;
            ensure!(c < n_cols && s <= 1, "read ({c}, {s}) out of range");
            Ok((c, s as u8))
        })
        .collect::<Result<Vec<_>>>()?;
    let k = f["k"].as_u64().context("form constant")?;
    ensure!(k <= 1, "form constant is not a bit");
    Ok((reads, k == 1))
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

/// Limits on an untrusted description, checked before anything is sized from it: the file, the
/// rows (`2^(6 + MAX_LB)`) and columns of a domain, its relations, the domain and lookup counts,
/// and the column cells of all domains together (the 100,000-event layouts have about 2^31).
pub const MAX_EXPORT_BYTES: usize = 1 << 28;
/// Maximum proof size accepted by the release API and CLI.
pub const MAX_PROOF_BYTES: usize = 2 << 20;
pub const MAX_LB: usize = 24;
pub const MAX_COLS: usize = 1 << 16;
pub const MAX_RELS: usize = 1 << 20;
pub const MAX_DOMAINS: usize = 256;
pub const MAX_LOOKUPS: usize = 256;
pub const MAX_CELLS: u128 = 1 << 36;

/// Read at most `limit` bytes, including for files that grow while being read.
pub fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    let cap = u64::try_from(limit)?
        .checked_add(1)
        .context("file limit overflow")?;
    std::fs::File::open(path)?
        .take(cap)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "file exceeds {limit} bytes");
    Ok(bytes)
}

pub fn load(path: &Path) -> Result<Relation> {
    let bytes = read_bounded(path, MAX_EXPORT_BYTES)?;
    parse(&serde_json::from_slice(&bytes)?)
}

pub fn parse(doc: &Value) -> Result<Relation> {
    ensure!(
        doc["shift"] == "zero-fill" && doc["word_bits"] == 64,
        "not a zero-fill 64-bit export"
    );
    let names = sorted_keys(&doc["domains"], "domains")?;
    ensure!(names.len() <= MAX_DOMAINS, "{} domains", names.len());
    let mut domains = Vec::new();
    let mut cells: u128 = 0;
    for name in names {
        let d = &doc["domains"][&name];
        let rows = u64_of(&d["rows"], "rows")?;
        ensure!(
            rows % 64 == 0 && (rows / 64).is_power_of_two() && rows >= 128,
            "{name}: {rows} rows"
        );
        let lb = (rows / 64).trailing_zeros() as usize;
        ensure!(lb <= MAX_LB, "{name}: {rows} rows exceed 2^{}", 6 + MAX_LB);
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
                    field.upto <= rows
                        && field
                            .start
                            .checked_add(field.values.len() as u64)
                            .is_some_and(|end| end <= rows),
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
        ensure!(
            columns.len() <= MAX_COLS,
            "{name}: {} columns",
            columns.len()
        );
        cells += u128::from(rows) * columns.len() as u128;
        ensure!(
            cells <= MAX_CELLS,
            "{name}: more than 2^36 column cells in all"
        );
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
        // a canonical statement: a field that bit columns read carries no bit above the highest
        // bit read, so two statements with the same columns have the same bytes
        let mut top = vec![None::<u8>; fields.len()];
        for t in transparent.iter().flatten() {
            if let Descriptor::Bit { bit, field } = *t {
                top[field] = Some(top[field].map_or(bit, |b| b.max(bit)));
            }
        }
        for (f, t) in fields.iter().zip(&top) {
            if let Some(t) = *t {
                ensure!(
                    f.values.iter().all(|&v| t >= 63 || v >> (t + 1) == 0),
                    "{name}: field {} has a value above bit {t}",
                    f.name
                );
            }
        }
        let relations = d["relations"].as_array().context("relations")?;
        ensure!(
            relations.len() <= MAX_RELS,
            "{name}: {} relations",
            relations.len()
        );
        let rels = relations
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
            chain: None,
        });
    }
    parse_chains(doc, &mut domains)?;
    let row0 = parse_row0(doc, &domains)?;
    let lookups = parse_lookups(doc, &domains)?;
    let device = device::parse(&doc["device"])?;
    Ok(Relation {
        domains,
        lookups,
        row0,
        device,
    })
}

fn domain_index(domains: &[Domain], v: &Value) -> Result<usize> {
    let name = v.as_str().context("domain name")?;
    domains
        .iter()
        .position(|d| d.name == name)
        .with_context(|| format!("no domain {name}"))
}

/// `chains: [{domain, in, block, fin}]`: committed `in` and `block` runs, a fin domain of one
/// committed column, no relations and at least 2,048 rows, different from the chain's domain.
fn parse_chains(doc: &Value, domains: &mut [Domain]) -> Result<()> {
    let empty = Vec::new();
    for ch in doc["chains"].as_array().unwrap_or(&empty) {
        let di = domain_index(domains, &ch["domain"])?;
        let fin = domain_index(domains, &ch["fin"])?;
        let col = |k: &str| ch[k].as_u64().with_context(|| format!("chain {k}"));
        let inp = usize::try_from(col("in")?).context("chain input column overflow")?;
        let block = usize::try_from(col("block")?).context("chain block column overflow")?;
        let d = &domains[di];
        let committed = |from: usize, n: usize| {
            from.checked_add(n).is_some_and(|end| {
                end <= d.n_cols && d.transparent[from..end].iter().all(Option::is_none)
            })
        };
        ensure!(
            committed(inp, crate::chain::STATE_BITS) && committed(block, crate::chain::RATE_BITS),
            "{}: chain columns are not committed runs",
            d.name
        );
        let f = &domains[fin];
        ensure!(
            fin != di
                && f.n_cols == 1
                && f.transparent[0].is_none()
                && f.rels.is_empty()
                && f.rows() >= 2048,
            "{}: fin domain {} is not one committed column of 2,048 rows without relations",
            d.name,
            f.name
        );
        ensure!(domains[di].chain.is_none(), "{}: two chains", d.name);
        domains[di].chain = Some(Chain { inp, block, fin });
    }
    Ok(())
}

/// `row0: {terms: [[domain, column, equation]], konst: [equation]}`.
fn parse_row0(doc: &Value, domains: &[Domain]) -> Result<Row0> {
    let empty = Vec::new();
    let mut row0 = Row0::default();
    for t in doc["row0"]["terms"].as_array().unwrap_or(&empty) {
        let di = domain_index(domains, &t[0])?;
        let c = usize::try_from(u64_of(&t[1], "row0 column")?).context("row0 column overflow")?;
        ensure!(
            c < domains[di].n_cols,
            "row0: column {c} of {}",
            domains[di].name
        );
        let e = u64_of(&t[2], "row0 equation")?;
        ensure!(e < MAX_RELS as u64, "row0: equation {e} exceeds limit");
        row0.terms.push((di, c, e as u32));
    }
    for e in doc["row0"]["konst"].as_array().unwrap_or(&empty) {
        let e = u64_of(e, "row0 constant")?;
        ensure!(e < MAX_RELS as u64, "row0: equation {e} exceeds limit");
        row0.konst.push(e as u32);
    }
    Ok(row0)
}

fn parse_lookups(doc: &Value, domains: &[Domain]) -> Result<Vec<Lookup>> {
    let Some(list) = doc["lookups"].as_array() else {
        return Ok(Vec::new());
    };
    ensure!(list.len() <= MAX_LOOKUPS, "{} lookups", list.len());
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
                    twist: u32::try_from(k).context("lookup multiplicity index overflow")?,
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
                addr: (
                    usize::try_from(at(&r["addr"], 0)?)?,
                    usize::try_from(at(&r["addr"], 1)?)?,
                ),
                ts: (
                    usize::try_from(at(&r["ts"], 0)?)?,
                    usize::try_from(at(&r["ts"], 1)?)?,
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
                    && r.addr
                        .0
                        .checked_add(r.addr.1)
                        .is_some_and(|end| end <= width)
                    && r.ts.0.checked_add(r.ts.1).is_some_and(|end| end <= width)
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn doc(rows: u64, n_cols: usize) -> Value {
        json!({
            "shift": "zero-fill", "word_bits": 64,
            "domains": {"d": {"rows": rows, "fields": null,
                "columns": vec![json!({"name": "c", "transparent": false}); n_cols],
                "relations": []}},
            "device": {"algorithm": "Ed25519", "public_key": "00".repeat(32), "signatures": []}
        })
    }

    #[test]
    fn forms_require_a_bit_constant() {
        for k in [json!(0), json!(1)] {
            assert!(parse_form(&json!({"t": [], "k": k}), 0).is_ok());
        }
        for k in [json!(2), json!(null), json!(true), json!(-1)] {
            assert!(parse_form(&json!({"t": [], "k": k}), 0).is_err());
        }
    }

    #[test]
    fn row0_equation_index_is_bounded() {
        for e in [MAX_RELS - 1, MAX_RELS, MAX_RELS + 1] {
            let mut value = doc(128, 1);
            value["row0"] = json!({"terms": [["d", 0, e]], "konst": []});
            assert_eq!(parse(&value).is_ok(), e < MAX_RELS);
        }
    }

    #[test]
    fn constant_only_row0_checks_each_equation_over_gf2() {
        for constants in [vec![], vec![0, 0], vec![0, 1, 0, 1]] {
            assert!(check_constant_row0(&[], &constants).is_ok());
        }
        for constants in [vec![0], vec![0, 1], vec![0, 0, 0]] {
            assert!(check_constant_row0(&[], &constants).is_err());
        }
        assert!(check_constant_row0(&[(0, 0, 0)], &[0]).is_ok());
    }

    #[test]
    fn oversized_form_and_chain_indices_are_rejected() {
        assert!(parse_form(&json!({"t": [[u64::MAX, 0]], "k": 0}), 1).is_err());
        let mut value = doc(2048, 1);
        value["domains"]["fin"] = value["domains"]["d"].clone();
        value["chains"] = json!([{"domain": "d", "fin": "fin", "in": u64::MAX, "block": 0}]);
        assert!(parse(&value).is_err());
    }

    #[test]
    fn oversized_descriptions_are_rejected_before_use() {
        assert!(parse(&doc(128, 1)).is_ok());
        let err = |v: Value| match parse(&v) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("accepted"),
        };
        assert!(err(doc(64 << (MAX_LB + 1), 1)).contains("rows exceed"));
        assert!(err(doc(128, MAX_COLS + 1)).contains("columns"));
        // 2^30 rows times 2^7 columns is 2^37 cells
        assert!(err(doc(64 << MAX_LB, 128)).contains("column cells"));
        let mut wide = doc(128, 1);
        wide["domains"]["d"]["fields"] =
            json!({"F": {"offset": 0, "upto": 0, "start": 0, "values": [255]}});
        wide["domains"]["d"]["columns"] = json!(
            (0..8)
                .map(|b| json!({"name": format!("F.{b}"), "transparent": {"bit": b, "field": "F"}}))
                .collect::<Vec<_>>()
        );
        assert!(parse(&wide).is_ok());
        wide["domains"]["d"]["fields"]["F"]["values"] = json!([256]);
        assert!(err(wide).contains("above bit 7"));
        let mut lookups = doc(128, 1);
        lookups["lookups"] = json!(vec![json!({"name": "L"}); MAX_LOOKUPS + 1]);
        assert!(err(lookups).contains("lookups"));
    }
}
