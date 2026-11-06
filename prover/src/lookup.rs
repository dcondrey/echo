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
use binius_field::{Field, arithmetic_traits::Square};
use binius_utils::rayon::prelude::*;
use serde_json::Value;

use crate::{
    batch::{eq_index, Claim, Term},
    gkr::{z_factor, Cells, TreeEnd},
    relation::{eq_table, linear_terms, operand_word, Domain, Form},
    B128,
};

/// `2^a` leaves: the rows of a coordinate set's domain, with gate `u` and twist `k`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub set: usize,
    /// `None` is the constant 1.
    pub gate: Option<Form>,
    pub twist: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lookup {
    pub name: String,
    /// (domain, coordinate forms); queries and table segments have the same width.
    pub sets: Vec<(usize, Vec<Form>)>,
    /// Queries, then table bits.
    pub sides: [Vec<Block>; 2],
}

/// Where each block's leaves start, per side, and the leaf-space dimension `n`.
pub struct Placement {
    pub n: usize,
    pub offsets: [Vec<usize>; 2],
}

fn log_rows(d: &Domain) -> usize {
    6 + d.lb
}

impl Lookup {
    pub fn placement(&self, domains: &[Domain]) -> Placement {
        let rows = |b: &Block| log_rows(&domains[self.sets[b.set].0]);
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

    pub fn bytes(&self) -> Vec<u8> {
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
        for q in lk["queries"].as_array().context("queries")? {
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
            });
        }
        for t in lk["table"].as_array().context("table")? {
            let d = index(&t["domain"])?;
            sets.push((d, coords(d, &t["coords"])?));
            for (k, m) in t["mult"].as_array().context("mult")?.iter().enumerate() {
                sides[1].push(Block {
                    set: sets.len() - 1,
                    gate: Some(form(d, m)?),
                    twist: k as u32,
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
        out.push(Lookup {
            name: lk["name"].as_str().context("name")?.to_string(),
            sets,
            sides,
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
            let gate: Option<Vec<u64>> = b
                .gate
                .as_ref()
                .map(|g| (0..d.n_blocks()).map(|w| operand_word(d, g, w)).collect());
            let off = pl.offsets[s][i];
            for (r, &fr) in f.iter().enumerate() {
                let at = s + 2 * (off + r);
                out[at] = match &gate {
                    None => B128::ONE,
                    Some(g) if g[r / 64] >> (r % 64) & 1 == 1 => B128::ONE,
                    Some(_) => B128::ZERO,
                };
                out[at + half] = B128::ONE + fr;
            }
        }
    }
    let last = (1usize << n) - 1;
    for s in 0..2 {
        out[s + 2 * last] = B128::ONE + delta;
        out[s + 2 * last + half] = B128::ONE;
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
    let mut acc: Vec<Option<Vec<[B128; 2]>>> = vec![None; domains.len()];
    let add =
        |acc: &mut Vec<Option<Vec<[B128; 2]>>>, value: &mut B128, di: usize, f: &Form, c: B128| {
            let a = acc[di].get_or_insert_with(|| vec![[B128::ZERO; 2]; domains[di].cols.len()]);
            for &(col, s) in &f.0 {
                a[col][s as usize] += c;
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
            let a = log_rows(&domains[*di]);
            let e = eq_index(&pz[a..], pl.offsets[s][i] >> a);
            let su = lead * sel * (B128::ONE + pc) * e;
            let sv = lead * sel * pc * e;
            match &b.gate {
                // sum over the block of eq(p_lo, z) is 1
                None => value += su,
                Some(g) => add(&mut acc, &mut value, *di, g, su),
            }
            let (g_t, pows) = &twisted[b.twist as usize];
            value += sv * (B128::ONE + *g_t);
            for (f, &w) in forms.iter().zip(pows) {
                add(&mut acc, &mut value, *di, f, sv * w);
            }
        }
        let e_last: B128 = pz.iter().copied().product();
        let su = lead * sel * (B128::ONE + pc) * e_last;
        value += su + lead * sel * pc * e_last;
        terms.push(Term::cell(cells.delta, su));
    }
    for (di, a) in acc.iter().enumerate() {
        let Some(a) = a else { continue };
        let d = &domains[di];
        let lag: [B128; 64] = eq_table(&pz[..6]).try_into().expect("64 weights");
        let (t, tv) = linear_terms(d, &offsets[di], &lag, &pz[6..log_rows(d)], a)?;
        terms.extend(t);
        value += tv;
    }
    Ok(Claim { terms, value })
}
