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

use anyhow::{ensure, Context, Result};
use binius_field::{arithmetic_traits::Square, Field};
use binius_utils::rayon::prelude::*;
use serde_json::Value;

use binius_ip_prover::channel::IPProverChannel;
use binius_math::FieldBuffer;

use crate::{
    batch::{eq_index, Claim, Term},
    gkr::{prove_tree, tree_layers, z_factor, Cells, TreeEnd},
    relation::{eq_table, linear_terms, operand_word, prefix_terms, Domain, Form},
    B128, P,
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
                    let low = v & v.wrapping_neg();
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

/// `F(row) = gamma + sum_i alpha^i coord_i(row)` for every row of the domain.
fn fingerprint(d: &Domain, forms: &[Form], gamma: B128, alpha: B128) -> Vec<B128> {
    let nb = d.n_blocks();
    let words: Vec<Vec<u64>> = forms
        .par_iter()
        .map(|f| (0..nb).map(|b| operand_word(d, f, b)).collect())
        .collect();
    let mut pow = B128::ONE;
    let tables: Vec<[B128; 256]> = words
        .chunks(8)
        .map(|g| {
            let mut a = [B128::ZERO; 8];
            for x in a.iter_mut().take(g.len()) {
                *x = pow;
                pow *= alpha;
            }
            let mut t = [B128::ZERO; 256];
            for v in 1..256usize {
                let low = v & v.wrapping_neg();
                t[v] = t[v ^ low] + a[low.trailing_zeros() as usize];
            }
            t
        })
        .collect();
    let mut out = vec![B128::ZERO; nb * 64];
    out.par_chunks_exact_mut(64)
        .enumerate()
        .for_each(|(b, rows)| {
            for (i, o) in rows.iter_mut().enumerate() {
                let mut acc = gamma;
                for (g, t) in words.chunks(8).zip(&tables) {
                    let mut byte = 0usize;
                    for (j, w) in g.iter().enumerate() {
                        byte |= ((w[b] >> i) as usize & 1) << j;
                    }
                    acc += t[byte];
                }
                *o = acc;
            }
        });
    out
}

/// The tree's bottom layer over `(s, z, c)`, index `s + 2 z + 2^(n + 1) c`: `u` at `c = 0`, `v` at
/// `c = 1`.
pub fn bottom(
    lk: &Lookup,
    domains: &[Domain],
    pl: &Placement,
    delta: B128,
    gamma: B128,
    alpha: B128,
) -> Vec<B128> {
    let n = pl.n;
    let half = 1usize << (n + 1);
    let mut out = vec![B128::ZERO; 2 * half];
    let (u, v) = out.split_at_mut(half);
    for (set, (di, forms)) in lk.sets.iter().enumerate() {
        let d = &domains[*di];
        let mut f = fingerprint(d, forms, gamma, alpha);
        let mut twist = 0;
        let mut blocks: Vec<(usize, usize)> = (0..2)
            .flat_map(|s| {
                lk.sides[s]
                    .iter()
                    .enumerate()
                    .filter(move |(_, b)| b.set == set)
                    .map(move |(i, _)| (s, i))
            })
            .collect();
        blocks.sort_by_key(|&(s, i)| lk.sides[s][i].twist);
        for (s, i) in blocks {
            let b = &lk.sides[s][i];
            while twist < b.twist {
                f.par_iter_mut().for_each(|x| *x = x.square());
                twist += 1;
            }
            let gate: Option<Vec<u64>> = b.gate.as_ref().map(|g| {
                (0..d.n_blocks())
                    .into_par_iter()
                    .map(|w| operand_word(d, g, w))
                    .collect()
            });
            let off = pl.offsets[s][i];
            let rows = (1usize << b.log_rows(domains, &lk.sets)).min(f.len());
            u[2 * off..2 * (off + rows)]
                .par_chunks_exact_mut(2)
                .zip(v[2 * off..2 * (off + rows)].par_chunks_exact_mut(2))
                .zip(f[..rows].par_iter())
                .enumerate()
                .with_min_len(1 << 10)
                .for_each(|(r, ((up, vp), &fr))| {
                    up[s] = match &gate {
                        None => B128::ONE,
                        Some(g) if g[r / 64] >> (r % 64) & 1 == 1 => B128::ONE,
                        Some(_) => B128::ZERO,
                    };
                    vp[s] = B128::ONE + fr;
                });
        }
    }
    let last = (1usize << n) - 1;
    for s in 0..2 {
        u[s + 2 * last] = B128::ONE + delta;
        v[s + 2 * last] = B128::ONE;
    }
    out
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
    let leaves = bottom(lk, domains, pl, oracle.get(cells.delta), gamma, alpha);
    lap("bottom");
    let v = tree_layers(leaves, true);
    lap("layers");
    let end = prove_tree(channel, oracle, cells, &v);
    drop(v);
    lap("tree");
    let leaf = leaf_claim(lk, domains, offsets, pl, cells, gamma, alpha, &end)?;
    lap("leaf");
    Ok((end.claims, leaf))
}
