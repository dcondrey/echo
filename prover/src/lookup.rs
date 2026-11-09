//! Lookups of the packed-bit relation as exponent-bit product identities on `T`.
//!
//! A lookup proves `prod_q F(q) = prod_t F(t)^(m_t)` with `F(x) = gamma + sum_i alpha^i x_i`
//! (`experiments/echo-wave62-lookups-bits.py`). Integer-multiplicity LogUp is unsound in
//! characteristic 2; this product form is exact. `m_t = sum_k 2^k m_(t,k)` has committed bit
//! columns, and `F(t)^(2^k)` is `F` under `(gamma, alpha)^(2^k)`, because the coordinates are bits.
//!
//! Every leaf is `1 + u v`:
//! - a query has `u` its gate (or 1) and `v = 1 + F(q)`;
//! - table bit `k` has `u = m_(t,k)` and `v = 1 + F(t)^(2^k)`;
//! - padding has `u = v = 0`.
//!
//! Each side's blocks of `2^a` leaves (one per domain row) sit at aligned offsets in `2^n` leaves,
//! largest first. The last leaf of both sides is the mask cell `delta` (`u = 1 + delta`, `v = 1`).
//! The two sides are one masked product tree ([`crate::gkr`]) of depth `n + 1`, whose bottom
//! combine is `1 + u v`. Its final claim is therefore linear in the columns, `delta` and the bottom
//! mask, with one run of terms per domain.

use anyhow::{Context, Result, ensure};
use binius_field::{Field, arithmetic_traits::Square};
use binius_utils::rayon::prelude::*;
use serde_json::Value;

use binius_ip_prover::channel::IPProverChannel;
use binius_math::FieldBuffer;

use crate::{
    B128, P,
    batch::{Claim, Term, eq_index},
    gkr::{Bottom, Cells, Tree, TreeEnd, prove_tree, z_factor},
    relation::{Domain, Form, eq_table, linear_terms, operand_word, prefix_terms},
};

/// `2^a` leaves: the rows of a coordinate set's domain, with gate `u` and twist `k`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub set: usize,
    /// `None` is the constant 1.
    pub gate: Option<Form>,
    pub twist: u32,
    /// Only the first `2^rows_log` rows of the domain (shift-0 forms only); `None` is all rows.
    pub rows_log: Option<usize>,
}

/// Public rows of side 1 kept out of the tree: rows `a` in `start..start + count` with
/// coordinates `value`, plus the bits of `a` at `addr` and of `a + ts.2` at `ts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicRun {
    pub start: u64,
    pub count: u64,
    pub value: Vec<bool>,
    pub addr: (usize, usize),
    pub ts: (usize, usize, u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lookup {
    pub name: String,
    /// (domain, coordinate forms); queries and table segments have the same width.
    pub sets: Vec<(usize, Vec<Form>)>,
    /// Queries (or reads), then table bits (or writes).
    pub sides: [Vec<Block>; 2],
    pub public: Vec<PublicRun>,
}

/// Where each block's leaves start, per side, and the leaf-space dimension `n`.
pub struct Placement {
    pub n: usize,
    pub offsets: [Vec<usize>; 2],
}

fn log_rows(d: &Domain) -> usize {
    6 + d.lb
}

impl Block {
    fn log_rows(&self, domains: &[Domain], sets: &[(usize, Vec<Form>)]) -> usize {
        self.rows_log
            .unwrap_or_else(|| log_rows(&domains[sets[self.set].0]))
    }
}

/// `prod` over the public rows of `F(row) = gamma + sum_i alpha^i row_i`.
pub fn public_factor(runs: &[PublicRun], width: usize, gamma: B128, alpha: B128) -> B128 {
    let mut pows = Vec::with_capacity(width);
    let mut x = B128::ONE;
    for _ in 0..width {
        pows.push(x);
        x *= alpha;
    }
    let table = |at: usize, w: usize| -> Vec<[B128; 256]> {
        (0..w.div_ceil(8))
            .map(|g| {
                let mut t = [B128::ZERO; 256];
                for v in 1..256usize {
                    let low = v.isolate_lowest_one();
                    let i = 8 * g + low.trailing_zeros() as usize;
                    t[v] = t[v ^ low] + if i < w { pows[at + i] } else { B128::ZERO };
                }
                t
            })
            .collect()
    };
    let lookup = |t: &[[B128; 256]], x: u64| -> B128 {
        t.iter()
            .enumerate()
            .map(|(g, t)| t[(x >> (8 * g)) as usize & 0xff])
            .sum()
    };
    let mut prod = B128::ONE;
    for r in runs {
        let base = r
            .value
            .iter()
            .zip(&pows)
            .filter(|(b, _)| **b)
            .fold(gamma, |acc, (_, &p)| acc + p);
        let (ta, tt) = (table(r.addr.0, r.addr.1), table(r.ts.0, r.ts.1));
        prod *= (r.start..r.start + r.count)
            .into_par_iter()
            .map(|a| base + lookup(&ta, a) + lookup(&tt, a + r.ts.2))
            .reduce(|| B128::ONE, |x, y| x * y);
    }
    prod
}

impl Lookup {
    pub fn placement(&self, domains: &[Domain]) -> Placement {
        let rows = |b: &Block| b.log_rows(domains, &self.sets);
        let mut n = 1;
        let offsets = std::array::from_fn(|s| {
            let side = &self.sides[s];
            let mut order: Vec<usize> = (0..side.len()).collect();
            order.sort_by_key(|&i| std::cmp::Reverse(rows(&side[i])));
            let mut offs = vec![0; side.len()];
            let mut next = 0usize;
            for i in order {
                offs[i] = next;
                next += 1 << rows(&side[i]);
            }
            // one more leaf for delta
            n = n.max((next + 1).next_power_of_two().trailing_zeros() as usize);
            offs
        });
        Placement { n, offsets }
    }

    /// Mask cells for the tree of depth `n + 1`.
    pub fn n_cells(&self, domains: &[Domain]) -> usize {
        Cells::count(self.placement(domains).n + 1)
    }

    /// The structure: name, coordinate forms, blocks (set, twist, gate) and the number of public
    /// runs. Part of the relation description.
    pub fn description_bytes(&self) -> Vec<u8> {
        let mut b = Vec::new();
        let n = |b: &mut Vec<u8>, x: usize| b.extend_from_slice(&(x as u64).to_le_bytes());
        let form = |b: &mut Vec<u8>, f: &Form| {
            n(b, f.0.len());
            for &(c, s) in &f.0 {
                n(b, c);
                b.push(s);
            }
            b.push(u8::from(f.1));
        };
        n(&mut b, self.name.len());
        b.extend_from_slice(self.name.as_bytes());
        n(&mut b, self.sets.len());
        for (d, forms) in &self.sets {
            n(&mut b, *d);
            n(&mut b, forms.len());
            forms.iter().for_each(|f| form(&mut b, f));
        }
        for side in &self.sides {
            n(&mut b, side.len());
            for blk in side {
                n(&mut b, blk.set);
                n(&mut b, blk.twist as usize);
                match &blk.gate {
                    None => b.push(0),
                    Some(f) => {
                        b.push(1);
                        form(&mut b, f);
                    }
                }
            }
        }
        n(&mut b, self.public.len());
        b
    }

    /// The instance data: each block's row count and the public runs. Part of the statement.
    pub fn instance_bytes(&self) -> Vec<u8> {
        let mut b = Vec::new();
        for blk in self.sides.iter().flatten() {
            b.extend_from_slice(&(blk.rows_log.map_or(0, |a| a as u64 + 1)).to_le_bytes());
        }
        for r in &self.public {
            for x in [
                r.start,
                r.count,
                r.addr.0 as u64,
                r.addr.1 as u64,
                r.ts.0 as u64,
                r.ts.1 as u64,
                r.ts.2,
            ] {
                b.extend_from_slice(&x.to_le_bytes());
            }
            b.extend(r.value.iter().map(|&v| u8::from(v)));
        }
        b
    }
}

/// Parses the export's `lookups` against the loaded domains.
pub fn parse(
    doc: &Value,
    domains: &[Domain],
    form: impl Fn(usize, &Value) -> Result<Form>,
) -> Result<Vec<Lookup>> {
    let Some(list) = doc["lookups"].as_array() else {
        return Ok(Vec::new());
    };
    let index = |name: &Value| -> Result<usize> {
        let name = name.as_str().context("lookup domain")?;
        domains
            .iter()
            .position(|d| d.name == name)
            .with_context(|| format!("no domain {name}"))
    };
    let mut out = Vec::new();
    for lk in list {
        let mut sets = Vec::new();
        let mut sides: [Vec<Block>; 2] = [Vec::new(), Vec::new()];
        let coords = |d: usize, v: &Value| -> Result<Vec<Form>> {
            v.as_array()
                .context("coords")?
                .iter()
                .map(|f| form(d, f))
                .collect()
        };
        let empty = Vec::new();
        for (s, side) in lk["sides"].as_array().unwrap_or(&empty).iter().enumerate() {
            ensure!(s < 2, "a lookup has two sides");
            for b in side.as_array().context("side")? {
                let d = index(&b["domain"])?;
                sets.push((d, coords(d, &b["coords"])?));
                let gate = if b["gate"].is_null() {
                    None
                } else {
                    Some(form(d, &b["gate"])?)
                };
                let rows_log = match b["rows"].as_u64() {
                    None => None,
                    Some(r) => {
                        ensure!(r.is_power_of_two() && r >= 128, "block rows {r}");
                        let a = r.trailing_zeros() as usize;
                        ensure!(a <= log_rows(&domains[d]), "block longer than its domain");
                        let forms = sets.last().into_iter().flat_map(|(_, c)| c).chain(&gate);
                        ensure!(
                            forms.flat_map(|f| &f.0).all(|&(_, sh)| sh == 0),
                            "a prefix block reads no shifted rows"
                        );
                        Some(a)
                    }
                };
                sides[s].push(Block {
                    set: sets.len() - 1,
                    gate,
                    twist: 0,
                    rows_log,
                });
            }
        }
        let mut public = Vec::new();
        for r in lk["public"].as_array().unwrap_or(&empty) {
            let pair = |v: &Value, i: usize| v[i].as_u64().context("public run field");
            public.push(PublicRun {
                start: r["start"].as_u64().context("start")?,
                count: r["count"].as_u64().context("count")?,
                value: r["value"]
                    .as_array()
                    .context("value")?
                    .iter()
                    .map(|b| b.as_u64() == Some(1))
                    .collect(),
                addr: (pair(&r["addr"], 0)? as usize, pair(&r["addr"], 1)? as usize),
                ts: (
                    pair(&r["ts"], 0)? as usize,
                    pair(&r["ts"], 1)? as usize,
                    pair(&r["ts"], 2)?,
                ),
            });
        }
        for q in lk["queries"].as_array().unwrap_or(&empty) {
            let d = index(&q["domain"])?;
            sets.push((d, coords(d, &q["coords"])?));
            let gate = if q["gate"].is_null() {
                None
            } else {
                Some(form(d, &q["gate"])?)
            };
            sides[0].push(Block {
                set: sets.len() - 1,
                gate,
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
                    gate: Some(form(d, m)?),
                    twist: k as u32,
                    rows_log: None,
                });
            }
        }
        let width = sets[0].1.len();
        ensure!(
            sets.iter().all(|(_, c)| c.len() == width),
            "lookup coordinate widths differ"
        );
        ensure!(
            !sides[0].is_empty() && !sides[1].is_empty(),
            "empty lookup side"
        );
        for r in &public {
            ensure!(
                r.value.len() == width
                    && r.addr.0 + r.addr.1 <= width
                    && r.ts.0 + r.ts.1 <= width
                    && r.addr.1 <= 64
                    && r.ts.1 <= 64,
                "public run layout"
            );
        }
        out.push(Lookup {
            name: lk["name"].as_str().context("name")?.to_string(),
            sets,
            sides,
            public,
        });
    }
    Ok(out)
}

fn square_times(mut x: B128, t: u32) -> B128 {
    for _ in 0..t {
        x = x.square();
    }
    x
}

/// `sum` over the set bits of each byte value, at each group of 8 forms: `alpha^i` for form `i`.
fn byte_tables(width: usize, alpha: B128) -> Vec<[B128; 256]> {
    let mut pow = B128::ONE;
    (0..width.div_ceil(8))
        .map(|g| {
            let mut a = [B128::ZERO; 8];
            for x in a.iter_mut().take((width - 8 * g).min(8)) {
                *x = pow;
                pow *= alpha;
            }
            let mut t = [B128::ZERO; 256];
            for v in 1..256usize {
                let low = v.isolate_lowest_one();
                t[v] = t[v ^ low] + a[low.trailing_zeros() as usize];
            }
            t
        })
        .collect()
}

/// A block placed in the leaf space.
struct Placed<'a> {
    side: usize,
    off: usize,
    rows: usize,
    set: usize,
    twist: u32,
    gate: Option<&'a Form>,
    /// A twist deeper than the set has byte groups is read off tables of `(gamma, alpha)^(2^twist)`
    /// instead of squaring `F` `twist` times.
    direct: Option<(B128, Vec<[B128; 256]>)>,
}

/// A coordinate set's columns and fingerprint tables (`F(row)`, byte by byte).
struct SetTables<'a> {
    domain: &'a Domain,
    forms: &'a [Form],
    tables: Vec<[B128; 256]>,
}

/// The tree's bottom layer over `(s, z, c)`, index `s + 2 z + 2^(n + 1) c`: `u` at `c = 0`, `v` at
/// `c = 1`, computed from the domain columns for any range. A twisted block's `v` is its set's
/// `F` squared `twist` times.
pub struct Leaves<'a> {
    id: u64,
    n: usize,
    delta: B128,
    gamma: B128,
    sets: Vec<SetTables<'a>>,
    blocks: Vec<Placed<'a>>,
}

/// The untwisted fingerprints of recently used row ranges, per worker: the blocks of one set at
/// different twists read the same rows, and a streamed pass visits them back to back.
#[derive(Default)]
struct RowsCache {
    leaves: u64,
    set: usize,
    r0: usize,
    /// `F` squared `twist` times.
    twist: u32,
    f: Vec<B128>,
}

const CACHED_RANGES: usize = 4;

thread_local! {
    static ROWS: std::cell::RefCell<Vec<RowsCache>> = const { std::cell::RefCell::new(Vec::new()) };
}

impl<'a> Leaves<'a> {
    pub fn new(
        lk: &'a Lookup,
        domains: &'a [Domain],
        pl: &Placement,
        delta: B128,
        gamma: B128,
        alpha: B128,
    ) -> Self {
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let sets = lk
            .sets
            .iter()
            .map(|(di, forms)| SetTables {
                domain: &domains[*di],
                forms,
                tables: byte_tables(forms.len(), alpha),
            })
            .collect();
        let blocks = (0..2)
            .flat_map(|s| lk.sides[s].iter().enumerate().map(move |(i, b)| (s, i, b)))
            .map(|(side, i, b)| Placed {
                side,
                off: pl.offsets[side][i],
                rows: (1usize << b.log_rows(domains, &lk.sets))
                    .min(domains[lk.sets[b.set].0].n_blocks() * 64),
                set: b.set,
                twist: b.twist,
                gate: b.gate.as_ref(),
                direct: (lk.sets[b.set].1.len().div_ceil(8) <= 2 * b.twist as usize).then(|| {
                    let (g, a) = (square_times(gamma, b.twist), square_times(alpha, b.twist));
                    (g, byte_tables(lk.sets[b.set].1.len(), a))
                }),
            })
            .collect();
        Self {
            id: NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            n: pl.n,
            delta,
            gamma,
            sets,
            blocks,
        }
    }

    /// `gamma + sum_i alpha^i coord_i(row)` (by `gamma` and the byte `tables` of `alpha`) for rows
    /// `r0..r1` of a set, passed to `sink` with their offset from `r0`.
    fn fingerprints(
        &self,
        set: usize,
        gamma: B128,
        tables: &[[B128; 256]],
        r0: usize,
        r1: usize,
        mut sink: impl FnMut(usize, B128),
    ) {
        let st = &self.sets[set];
        let mut words = Vec::new();
        let mut cols: Vec<[u64; 8]> = Vec::new();
        for b in r0 / 64..=(r1 - 1) / 64 {
            let (lo, hi) = (r0.max(64 * b) - 64 * b, r1.min(64 * b + 64) - 64 * b);
            words.clear();
            words.extend(st.forms.iter().map(|x| operand_word(st.domain, x, b)));
            cols.clear();
            cols.extend(words.chunks(8).map(|g| {
                let mut w = [0u64; 8];
                w[..g.len()].copy_from_slice(g);
                transpose_bits(&mut w);
                w
            }));
            for i in lo..hi {
                let shift = 8 * (i / 8);
                let mut acc = gamma;
                for (w, t) in cols.iter().zip(tables) {
                    acc += t[(w[i % 8] >> shift) as usize & 0xff];
                }
                sink(64 * b + i - r0, acc);
            }
        }
    }
}

/// Transposes the 8x8 bit matrix inside each byte column of 8 words: afterwards byte `c` of
/// `w[i]` has bit `j` equal to bit `8 c + i` of the original `w[j]`.
fn transpose_bits(w: &mut [u64; 8]) {
    for (d, mask) in [
        (1, 0x5555_5555_5555_5555u64),
        (2, 0x3333_3333_3333_3333),
        (4, 0x0f0f_0f0f_0f0f_0f0f),
    ] {
        for a in (0..8).filter(|a| a & d == 0) {
            let t = ((w[a] >> d) ^ w[a + d]) & mask;
            w[a + d] ^= t;
            w[a] ^= t << d;
        }
    }
}

impl Bottom for Leaves<'_> {
    /// Twisted blocks of one set sit one block size apart.
    fn align(&self) -> usize {
        let rows = self.blocks.iter().filter(|b| b.twist > 0).map(|b| b.rows);
        2 * rows.max().unwrap_or(0).max(1)
    }

    fn fill(&self, start: usize, out: &mut [B128]) {
        let half = 1usize << (self.n + 1);
        let (is_v, p0) = if start >= half {
            (true, start - half)
        } else {
            (false, start)
        };
        let p1 = p0 + out.len();
        assert!(p1 <= half, "a fill range stays inside one half");
        out.fill(B128::ZERO);
        for blk in &self.blocks {
            // leaf `s + 2 z` of the block's row `z - off`
            let s = blk.side;
            let z_of = |p: usize| if p <= s { 0 } else { (p - s).div_ceil(2) };
            let (z0, z1) = (z_of(p0).max(blk.off), z_of(p1).min(blk.off + blk.rows));
            if z0 >= z1 {
                continue;
            }
            let (r0, r1) = (z0 - blk.off, z1 - blk.off);
            let at = |r: usize| 2 * (blk.off + r) + s - p0;
            if is_v {
                if let Some((gamma, tables)) = &blk.direct {
                    self.fingerprints(blk.set, *gamma, tables, r0, r1, |i, x| {
                        out[at(r0 + i)] = B128::ONE + x;
                    });
                    continue;
                }
                ROWS.with_borrow_mut(|cache| {
                    let hit = cache.iter().position(|c| {
                        (c.leaves, c.set, c.r0, c.f.len()) == (self.id, blk.set, r0, r1 - r0)
                            && c.twist <= blk.twist
                    });
                    let k = hit.unwrap_or_else(|| {
                        let mut e = if cache.len() < CACHED_RANGES {
                            RowsCache::default()
                        } else {
                            cache.remove(0)
                        };
                        e.f.clear();
                        let st = &self.sets[blk.set];
                        self.fingerprints(blk.set, self.gamma, &st.tables, r0, r1, |_, x| {
                            e.f.push(x)
                        });
                        (e.leaves, e.set, e.r0, e.twist) = (self.id, blk.set, r0, 0);
                        cache.push(e);
                        cache.len() - 1
                    });
                    let e = &mut cache[k];
                    for x in &mut e.f {
                        for _ in e.twist..blk.twist {
                            *x = x.square();
                        }
                    }
                    e.twist = blk.twist;
                    for (i, &x) in e.f.iter().enumerate() {
                        out[at(r0 + i)] = B128::ONE + x;
                    }
                });
            } else if let Some(g) = blk.gate {
                let d = self.sets[blk.set].domain;
                for b in r0 / 64..=(r1 - 1) / 64 {
                    let w = operand_word(d, g, b);
                    for r in r0.max(64 * b)..r1.min(64 * b + 64) {
                        if w >> (r - 64 * b) & 1 == 1 {
                            out[at(r)] = B128::ONE;
                        }
                    }
                }
            } else {
                (r0..r1).for_each(|r| out[at(r)] = B128::ONE);
            }
        }
        let last = (1usize << self.n) - 1;
        for s in 0..2 {
            let p = s + 2 * last;
            if (p0..p1).contains(&p) {
                out[p - p0] = if is_v {
                    B128::ONE
                } else {
                    B128::ONE + self.delta
                };
            }
        }
    }
}

/// The bottom check `h(c_w) = (1 + c_w) V(p) + Z(p) R(p_c, c_w)` as a claim on the columns,
/// `delta` and the bottom mask `R`.
#[allow(clippy::too_many_arguments)]
pub fn leaf_claim(
    lk: &Lookup,
    domains: &[Domain],
    offsets: &[Vec<Option<usize>>],
    pl: &Placement,
    cells: &Cells,
    gamma: B128,
    alpha: B128,
    end: &TreeEnd,
) -> Result<Claim> {
    let n = pl.n;
    let p = &end.point;
    ensure!(p.len() == n + 2, "{}: bottom point length", lk.name);
    let (p0, pz, pc) = (p[0], &p[1..=n], p[n + 1]);
    let lead = B128::ONE + end.cw;
    let depth = n + 1;
    let zn = z_factor(&p[..depth]);
    let mut terms: Vec<Term> = [B128::ONE, pc, end.cw, pc * end.cw]
        .into_iter()
        .enumerate()
        .map(|(k, w)| Term::cell(cells.r[depth] + k, zn * w))
        .collect();
    let mut value = end.h_cw;
    // one accumulator per (domain, block rows): the blocks of a domain share the row point
    let mut acc: Vec<(usize, usize, Vec<[B128; 2]>)> = Vec::new();
    let add = |acc: &mut Vec<(usize, usize, Vec<[B128; 2]>)>,
               value: &mut B128,
               di: usize,
               a: usize,
               f: &Form,
               c: B128| {
        let k = match acc.iter().position(|e| e.0 == di && e.1 == a) {
            Some(k) => k,
            None => {
                acc.push((di, a, vec![[B128::ZERO; 2]; domains[di].cols.len()]));
                acc.len() - 1
            }
        };
        for &(col, s) in &f.0 {
            acc[k].2[col][s as usize] += c;
        }
        if f.1 {
            *value += c;
        }
    };
    let twisted: Vec<(B128, Vec<B128>)> = {
        let max_twist = lk
            .sides
            .iter()
            .flatten()
            .map(|b| b.twist)
            .max()
            .unwrap_or(0);
        let width = lk.sets[0].1.len();
        (0..=max_twist)
            .map(|t| {
                let at = square_times(alpha, t);
                let mut pows = Vec::with_capacity(width);
                let mut x = B128::ONE;
                for _ in 0..width {
                    pows.push(x);
                    x *= at;
                }
                (square_times(gamma, t), pows)
            })
            .collect()
    };
    for s in 0..2 {
        let sel = if s == 1 { p0 } else { B128::ONE + p0 };
        for (i, b) in lk.sides[s].iter().enumerate() {
            let (di, forms) = &lk.sets[b.set];
            let a = b.log_rows(domains, &lk.sets);
            let e = eq_index(&pz[a..], pl.offsets[s][i] >> a);
            let su = lead * sel * (B128::ONE + pc) * e;
            let sv = lead * sel * pc * e;
            match &b.gate {
                // sum over the block of eq(p_lo, z) is 1
                None => value += su,
                Some(g) => add(&mut acc, &mut value, *di, a, g, su),
            }
            let (g_t, pows) = &twisted[b.twist as usize];
            value += sv * (B128::ONE + *g_t);
            for (f, &w) in forms.iter().zip(pows) {
                add(&mut acc, &mut value, *di, a, f, sv * w);
            }
        }
        let e_last: B128 = pz.iter().copied().product();
        let su = lead * sel * (B128::ONE + pc) * e_last;
        value += su + lead * sel * pc * e_last;
        terms.push(Term::cell(cells.delta, su));
    }
    let lag: [B128; 64] = eq_table(&pz[..6]).try_into().expect("64 weights");
    for (di, a, coeffs) in &acc {
        let d = &domains[*di];
        let (t, tv) = if *a == log_rows(d) {
            linear_terms(d, &offsets[*di], &lag, &pz[6..*a], coeffs)?
        } else {
            prefix_terms(d, &offsets[*di], &lag, &pz[6..*a], coeffs)?
        };
        terms.extend(t);
        value += tv;
    }
    Ok(Claim { terms, value })
}

/// Proves one lookup after its `(gamma, alpha)`: the leaves, the masked product tree and the
/// leaf claim. Returns the tree's layer claims and the leaf claim; `lap` marks each step's end.
#[allow(clippy::too_many_arguments)]
pub fn prove_lookup<C: IPProverChannel<B128>>(
    channel: &mut C,
    oracle: &FieldBuffer<P>,
    lk: &Lookup,
    domains: &[Domain],
    offsets: &[Vec<Option<usize>>],
    pl: &Placement,
    cells: &Cells,
    gamma: B128,
    alpha: B128,
    lap: &mut dyn FnMut(&str),
) -> Result<(Vec<Claim>, Claim)> {
    let leaves = Leaves::new(lk, domains, pl, oracle.get(cells.delta), gamma, alpha);
    lap("bottom");
    let tree = Tree::streamed(&leaves, pl.n + 1, B128::ONE);
    lap("layers");
    let end = prove_tree(channel, oracle, cells, tree);
    lap("tree");
    let leaf = leaf_claim(lk, domains, offsets, pl, cells, gamma, alpha, &end)?;
    lap("leaf");
    Ok((end.claims, leaf))
}

#[cfg(test)]
mod tests {
    use binius_core::word::Word;
    use binius_field::Random;
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    use super::*;
    use crate::relation::Col;

    fn domain(name: &str, lb: usize, rng: &mut StdRng) -> Domain {
        Domain {
            name: name.into(),
            lb,
            cols: (0..4)
                .map(|_| Col::Owned((0..1 << lb).map(|_| Word(rng.random::<u64>())).collect()))
                .collect(),
            transparent: vec![None; 4],
            fields: Vec::new(),
            field_names: Vec::new(),
            rels: Vec::new(),
            chain: None,
        }
    }

    /// The whole bottom layer by the definition: `F(row)` field by field, no tables.
    fn reference(
        lk: &Lookup,
        domains: &[Domain],
        pl: &Placement,
        delta: B128,
        gamma: B128,
        alpha: B128,
    ) -> Vec<B128> {
        let half = 1usize << (pl.n + 1);
        let mut out = vec![B128::ZERO; 2 * half];
        let bit = |d: &Domain, f: &Form, r: usize| operand_word(d, f, r / 64) >> (r % 64) & 1 == 1;
        for s in 0..2 {
            for (i, b) in lk.sides[s].iter().enumerate() {
                let (di, forms) = &lk.sets[b.set];
                let d = &domains[*di];
                let rows = 1usize << b.log_rows(domains, &lk.sets);
                for r in 0..rows {
                    let at = s + 2 * (pl.offsets[s][i] + r);
                    let u = b.gate.as_ref().is_none_or(|g| bit(d, g, r));
                    out[at] = if u { B128::ONE } else { B128::ZERO };
                    let mut f = gamma;
                    let mut pow = B128::ONE;
                    for form in forms {
                        if bit(d, form, r) {
                            f += pow;
                        }
                        pow *= alpha;
                    }
                    out[half + at] = B128::ONE + square_times(f, b.twist);
                }
            }
        }
        let last = (1usize << pl.n) - 1;
        for s in 0..2 {
            out[s + 2 * last] = B128::ONE + delta;
            out[half + s + 2 * last] = B128::ONE;
        }
        out
    }

    #[test]
    fn transposed_words_give_each_rows_bytes() {
        let mut rng = StdRng::seed_from_u64(3);
        let w: [u64; 8] = std::array::from_fn(|_| rng.random());
        let mut t = w;
        transpose_bits(&mut t);
        for r in 0..64 {
            let byte = (0..8).fold(0u64, |acc, j| acc | (w[j] >> r & 1) << j);
            assert_eq!(t[r % 8] >> (8 * (r / 8)) & 0xff, byte, "row {r}");
        }
    }

    #[test]
    fn leaves_fill_any_range_as_the_whole_bottom_layer() {
        let mut rng = StdRng::seed_from_u64(11);
        let domains = [domain("a", 2, &mut rng), domain("b", 3, &mut rng)];
        let form = |cols: &[(usize, u8)], c: bool| -> Form { (cols.to_vec(), c) };
        // 40 coordinates: five byte-table groups, so twists 1 and 2 square a shared `F` and the
        // deeper ones would not; set 1 reads shifted rows
        let coords = |shift: u8| -> Vec<Form> {
            (0..40)
                .map(|i| form(&[(i % 4, if i % 3 == 0 { shift } else { 0 })], i == 7))
                .collect()
        };
        let block = |set, gate, twist, rows_log| Block {
            set,
            gate,
            twist,
            rows_log,
        };
        let lk = Lookup {
            name: "t".into(),
            sets: vec![(0, coords(0)), (1, coords(1)), (0, coords(0))],
            sides: [
                vec![
                    block(0, None, 0, None),
                    block(2, Some(form(&[(1, 0), (2, 0)], false)), 0, Some(7)),
                ],
                vec![
                    block(1, Some(form(&[(3, 1)], true)), 0, None),
                    block(1, Some(form(&[(0, 0)], false)), 1, None),
                    block(1, None, 2, None),
                    block(1, None, 3, None),
                    block(1, None, 6, None),
                ],
            ],
            public: Vec::new(),
        };
        let pl = lk.placement(&domains);
        let (delta, gamma, alpha) = (
            B128::random(&mut rng),
            B128::random(&mut rng),
            B128::random(&mut rng),
        );
        let want = reference(&lk, &domains, &pl, delta, gamma, alpha);
        let leaves = Leaves::new(&lk, &domains, &pl, delta, gamma, alpha);
        let half = 1usize << (pl.n + 1);
        for h in 0..2 {
            for chunk in [1, 2, 3, 64, 100, 128, 1000, half] {
                let mut got = vec![B128::ZERO; half];
                for (c, out) in got.chunks_mut(chunk).enumerate() {
                    leaves.fill(h * half + c * chunk, out);
                }
                assert!(
                    got == want[h * half..(h + 1) * half],
                    "half {h} chunk {chunk}"
                );
            }
        }
    }
}
