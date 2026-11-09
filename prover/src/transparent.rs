//! Transparent columns of the packed relation. The compact statement carries a descriptor per
//! column, not its words: a row range, or one bit of a public integer field. The verifier reads a
//! range or a bit of an index in `O(lb^2 + 64)` field operations and a field's data run in one
//! pass over its bytes ([`Transparent::eval`]); it never derives a column's words.

use std::cell::OnceCell;

use anyhow::{Context, Result, ensure};
use binius_core::word::Word;
use binius_field::Field;
use serde_json::Value;

use crate::{
    B128,
    relation::{eq_table, lagrange_byte_tables},
};

/// A row point: the 64 bit-axis weights and the block coordinates, with their byte tables and
/// `eq` table built on first use (only a data run reads them).
pub struct RowPoint<'a> {
    pub lag: &'a [B128; 64],
    pub p: &'a [B128],
    tables: OnceCell<Box<[[B128; 256]; 8]>>,
    eq_lo: OnceCell<Vec<B128>>,
}

impl<'a> RowPoint<'a> {
    pub fn new(lag: &'a [B128; 64], p: &'a [B128]) -> Self {
        Self {
            lag,
            p,
            tables: OnceCell::new(),
            eq_lo: OnceCell::new(),
        }
    }

    fn tables(&self) -> &[[B128; 256]; 8] {
        self.tables
            .get_or_init(|| Box::new(lagrange_byte_tables(self.lag)))
    }

    fn eq_lo(&self) -> &[B128] {
        self.eq_lo.get_or_init(|| eq_table(self.p))
    }
}

/// A transparent column, as the compact statement describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transparent {
    /// `neg ^ (lo <= z < hi)` on row `z`.
    Range { lo: u64, hi: u64, neg: bool },
    /// Bit `bit` of the value of [`PublicField`] `field` on the row.
    Bit { bit: u8, field: usize },
}

/// Named protocol constants. A field equal to one is bound by its name in the statement, not by
/// its values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Constant {
    /// The UTF-8 (RFC 3629) transition table: row `256 s + b` holds `s | b << 4 | dfa(s, b) << 12`
    /// for the 4-bit state `s` (0 accepts, 8 rejects) and the byte `b`.
    Utf8Dfa,
}

impl Constant {
    pub const ALL: [Self; 1] = [Self::Utf8Dfa];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Utf8Dfa => "UTF8-DFA-RFC3629",
        }
    }

    /// The constant as a field; its data run starts at the first nonzero row.
    pub fn field(self) -> PublicField {
        match self {
            Self::Utf8Dfa => PublicField::plain(
                0,
                0,
                1,
                (1..4096u64)
                    .map(|r| {
                        let (s, b) = ((r >> 8) as u8, r as u8);
                        u64::from(s) | u64::from(b) << 4 | u64::from(utf8_dfa(s, b)) << 12
                    })
                    .collect(),
            ),
        }
    }
}

/// The UTF-8 DFA of `echo-wave61-air.py::dfa`: state 0 accepts, 8 rejects.
fn utf8_dfa(s: u8, b: u8) -> u8 {
    let (lo, hi, next) = match s {
        0 => {
            return match b {
                0x00..=0x7F => 0,
                0xC2..=0xDF => 1,
                0xE0 => 2,
                0xE1..=0xEC | 0xEE..=0xEF => 3,
                0xED => 4,
                0xF0 => 5,
                0xF1..=0xF3 => 6,
                0xF4 => 7,
                _ => 8,
            };
        }
        1 => (0x80, 0xBF, 0),
        2 => (0xA0, 0xBF, 1),
        3 => (0x80, 0xBF, 1),
        4 => (0x80, 0x9F, 1),
        5 => (0x90, 0xBF, 3),
        6 => (0x80, 0xBF, 3),
        7 => (0x80, 0x8F, 3),
        _ => return 8,
    };
    if (lo..=hi).contains(&b) { next } else { 8 }
}

/// A public integer column: `z + offset` on rows `z < upto`, XOR `values[z - start]` on rows
/// `start <= z < start + values.len()`, zero elsewhere. The bit columns of one field share it,
/// so the statement carries each public array once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicField {
    pub offset: u64,
    pub upto: u64,
    pub start: u64,
    pub values: Vec<u64>,
    /// The values as bytes when they all fit one: the data path then reads 8 rows at a time.
    bytes: Option<Vec<u8>>,
    /// The protocol constant this field equals, if any.
    pub constant: Option<Constant>,
}

/// Bits `lo..hi` of a word, `lo <= hi <= 64`.
const fn span(lo: u64, hi: u64) -> u64 {
    if hi <= lo {
        0
    } else {
        (u64::MAX >> (64 - (hi - lo))) << lo
    }
}

/// The rows `lo..hi` that fall in the word of rows `base..base + 64`.
fn clip(lo: u64, hi: u64, base: u64) -> u64 {
    let at = |x: u64| x.saturating_sub(base).min(64);
    span(at(lo), at(hi))
}

impl PublicField {
    pub fn new(offset: u64, upto: u64, start: u64, values: Vec<u64>) -> Self {
        let mut f = Self::plain(offset, upto, start, values);
        f.constant = Constant::ALL.into_iter().find(|c| c.field() == f);
        f
    }

    /// The values as bytes, when they all fit one.
    pub fn bytes(&self) -> Option<&[u8]> {
        self.bytes.as_deref()
    }

    fn plain(offset: u64, upto: u64, start: u64, values: Vec<u64>) -> Self {
        let bytes = values
            .iter()
            .all(|&v| v < 256)
            .then(|| values.iter().map(|&v| v as u8).collect());
        Self {
            offset,
            upto,
            start,
            values,
            bytes,
            constant: None,
        }
    }

    /// The index part of bit `i`, packed into `n_blocks` words.
    fn index_words(&self, i: u32, n_blocks: usize) -> Vec<Word> {
        // bit i of j for j in 0..64, for the periodic low bits
        let pattern: u64 = (0..64u32)
            .filter(|j| j.checked_shr(i).unwrap_or(0) & 1 == 1)
            .fold(0, |w, j| w | 1 << j);
        (0..n_blocks)
            .map(|b| {
                let base = 64 * b as u64;
                let valid = clip(0, self.upto, base);
                if valid == 0 {
                    return Word(0);
                }
                let v0 = base.wrapping_add(self.offset);
                let w = if i < 6 {
                    // bit i of v0 + j has period 2^(i + 1), which divides 64
                    pattern.rotate_right((v0 % 64) as u32)
                } else {
                    // bit i changes at most once over 64 consecutive values
                    let (period, half) = (1u128 << (i + 1), 1u128 << i);
                    let r = u128::from(v0) & (period - 1);
                    if r < half {
                        span((half - r).min(64) as u64, 64)
                    } else {
                        span(0, (period - r).min(64) as u64)
                    }
                };
                Word(w & valid)
            })
            .collect()
    }

    /// Bit `i` of the value on every row, packed into `n_blocks` words.
    pub fn bit_words(&self, i: u8, n_blocks: usize) -> Vec<Word> {
        let mut out = self.index_words(u32::from(i), n_blocks);
        for (k, &v) in self.values.iter().enumerate() {
            if v >> i & 1 == 1 {
                let z = self.start + k as u64;
                out[(z / 64) as usize].0 ^= 1 << (z % 64);
            }
        }
        out
    }

    /// `sum_z eq(p, z / 64) lag[z % 64] bit_i(values[z + s - start])` over the rows `z` whose
    /// read row `z + s` is in the data run and below `rows`.
    fn data_eval(&self, i: u32, point: &RowPoint, s: u8, rows: u64) -> B128 {
        if self.bytes.is_some() && i >= 8 {
            return B128::ZERO;
        }
        let s = u64::from(s);
        let lo = self.start.max(s);
        let hi = (self.start + self.values.len() as u64).min(rows);
        if hi <= lo {
            return B128::ZERO;
        }
        let (z_lo, z_hi) = (lo - s, hi - s);
        let (lag, eq_lo) = (point.lag, point.eq_lo());
        let mut v = B128::ZERO;
        for b in z_lo / 64..=(z_hi - 1) / 64 {
            let (from, to) = ((64 * b).max(z_lo), (64 * b + 64).min(z_hi));
            let mut acc = B128::ZERO;
            match &self.bytes {
                Some(bytes) => {
                    let tables = point.tables();
                    // 8 rows at a time: bit i of each byte, gathered into one byte, weighs the
                    // group's 8 Lagrange weights through its table
                    let mut z = from;
                    while z < to {
                        let g = ((z % 64) / 8) as usize;
                        let end = (64 * b + 8 * (g as u64 + 1)).min(to);
                        let k = (z + s - self.start) as usize;
                        let n = (end - z) as usize;
                        let x = if n == 8 {
                            u64::from_le_bytes(bytes[k..k + 8].try_into().expect("8 bytes"))
                        } else {
                            let mut x = [0u8; 8];
                            x[(z % 8) as usize..][..n].copy_from_slice(&bytes[k..k + n]);
                            u64::from_le_bytes(x)
                        };
                        let m = (x >> i) & 0x0101_0101_0101_0101;
                        acc += tables[g][(m.wrapping_mul(0x0102_0408_1020_4080) >> 56) as usize];
                        z = end;
                    }
                }
                None => {
                    for z in from..to {
                        if self.values[(z + s - self.start) as usize] >> i & 1 == 1 {
                            acc += lag[(z % 64) as usize];
                        }
                    }
                }
            }
            v += eq_lo[b as usize] * acc;
        }
        v
    }
}

/// `eq(p, b)` for one block index `b` (bit `k` of `b` against `p[k]`).
fn eq_block(p: &[B128], b: u64) -> B128 {
    p.iter().enumerate().fold(B128::ONE, |acc, (k, &x)| {
        acc * if b >> k & 1 == 1 { x } else { B128::ONE + x }
    })
}

/// `sum_(b < big) eq(p_(<m), b)` over the first `m` coordinates, `big <= 2^m`.
fn prefix_eq(p: &[B128], m: usize, big: u64) -> B128 {
    if big >> m & 1 == 1 {
        return B128::ONE;
    }
    let (mut acc, mut suffix) = (B128::ZERO, B128::ONE);
    for k in (0..m).rev() {
        let set = big >> k & 1 == 1;
        if set {
            acc += suffix * (B128::ONE + p[k]);
        }
        suffix *= if set { p[k] } else { B128::ONE + p[k] };
    }
    acc
}

fn bit_of(x: u64, k: usize) -> B128 {
    if x >> k & 1 == 1 {
        B128::ONE
    } else {
        B128::ZERO
    }
}

/// `sum_(b < big) eq(p, b) bit_k(b + q)` over the `p.len()` block coordinates, `big <= 2^p.len()`,
/// `k < 58`. Here `bit_k(b + q) = bit_k(b) + bit_k(q) + carry`, and the carry is the threshold
/// `b mod 2^k >= 2^k - (q mod 2^k)`; the sum walks the bits of `big` as [`prefix_eq`] does, and on
/// each block of free low coordinates the threshold is a prefix sum of `eq`.
fn bit_sum(p: &[B128], big: u64, k: usize, q: u64) -> B128 {
    let lb = p.len();
    let low = q & ((1u64 << k) - 1);
    let bq = bit_of(q, k);
    // sum over the m low coordinates of eq(p_(<m), c) [c >= t], t <= 2^m
    let at_least = |m: usize, t: u64| B128::ONE + prefix_eq(p, m, t);
    if big >> lb & 1 == 1 {
        // the whole cube: the coordinates above bit k sum to 1
        let m = k.min(lb);
        let mut v = bq;
        if k < lb {
            v += p[k];
        }
        if low != 0 {
            v += at_least(m, ((1u64 << k) - low).min(1u64 << m));
        }
        return v;
    }
    let (mut acc, mut suffix) = (B128::ZERO, B128::ONE);
    for j in (0..lb).rev() {
        let set = big >> j & 1 == 1;
        if set {
            // b has big's bits above j, bit j clear and j free low bits
            let w = if j > k {
                // the k + 1 low coordinates are free: the whole-cube sum over them
                let mut v = p[k] + bq;
                if low != 0 {
                    v += at_least(k, (1u64 << k) - low);
                }
                v
            } else if j == k {
                // bit k of b is clear; the carry needs the free bits to reach 2^k - low
                let mut v = bq;
                if low != 0 {
                    v += at_least(k, (1u64 << k) - low);
                }
                v
            } else {
                // bits j+1..k of b are big's; the carry needs the free bits to make up the rest
                let fixed = big & ((1u64 << k) - 1) & !((1u64 << (j + 1)) - 1);
                let need = (1i128 << k) - i128::from(low) - i128::from(fixed);
                let carry = if need <= 0 {
                    B128::ONE
                } else if need >= 1i128 << j {
                    B128::ZERO
                } else {
                    at_least(j, need as u64)
                };
                bit_of(big, k) + bq + carry
            };
            acc += suffix * (B128::ONE + p[j]) * w;
        }
        suffix *= if set { p[j] } else { B128::ONE + p[j] };
    }
    acc
}

impl Transparent {
    /// The column's words over `n_blocks` blocks of 64 rows.
    pub fn words(&self, fields: &[PublicField], n_blocks: usize) -> Vec<Word> {
        match *self {
            Self::Range { lo, hi, neg } => (0..n_blocks)
                .map(|b| {
                    let m = clip(lo, hi, 64 * b as u64);
                    Word(if neg { !m } else { m })
                })
                .collect(),
            Self::Bit { bit, field } => fields[field].bit_words(bit, n_blocks),
        }
    }

    /// The column's bit multilinear at the row point over the first `2^p.len()` blocks, read with
    /// row shift `s` (zero past the last row), without the words.
    pub fn eval(&self, fields: &[PublicField], point: &RowPoint, s: u8) -> B128 {
        let (lag, p) = (point.lag, point.p);
        let lb = p.len();
        let rows = 64u64 << lb;
        let mut prefix = [B128::ZERO; 65];
        for j in 0..64 {
            prefix[j + 1] = prefix[j] + lag[j];
        }
        let total = prefix[64];
        // sum of the row weights eq(p, z / 64) lag[z % 64] below t
        let below = |t: u64| -> B128 {
            let (blk, j) = (t / 64, (t % 64) as usize);
            let mut v = prefix_eq(p, lb, blk) * total;
            if blk < 1 << lb {
                v += eq_block(p, blk) * prefix[j];
            }
            v
        };
        let readable = rows - u64::from(s);
        match *self {
            Self::Range { lo, hi, neg } => {
                let (a, b) = (
                    lo.saturating_sub(u64::from(s)).min(readable),
                    hi.saturating_sub(u64::from(s)).min(readable),
                );
                let inside = if b > a {
                    below(b) + below(a)
                } else {
                    B128::ZERO
                };
                if neg {
                    below(readable) + inside
                } else {
                    inside
                }
            }
            Self::Bit { bit, field } => {
                let f = &fields[field];
                let i = u32::from(bit);
                let mut v = f.data_eval(i, point, s, rows);
                // rows z < u read bit i of the index z + o
                let u = f.upto.min(rows).saturating_sub(u64::from(s));
                if u == 0 {
                    return v;
                }
                let o = f.offset + u64::from(s);
                let (q, r) = (o / 64, (o % 64) as usize);
                // full blocks below bf, then rows j < part of block bf
                let (bf, part) = (u / 64, (u % 64) as usize);
                if i < 6 {
                    // bit i of 64 (b + q) + j + r is bit i of (j + r) mod 64
                    let pattern = |n: usize| -> B128 {
                        (0..n)
                            .filter(|j| ((j + r) % 64) >> i & 1 == 1)
                            .map(|j| lag[j])
                            .sum()
                    };
                    v += prefix_eq(p, lb, bf) * pattern(64);
                    if part > 0 {
                        v += eq_block(p, bf) * pattern(part);
                    }
                } else {
                    // bit i of 64 (b + q) + j + r is bit k of b + q, or of b + q + 1 once j + r >= 64
                    let (k, cut) = ((i - 6) as usize, 64 - r);
                    v += bit_sum(p, bf, k, q) * prefix[cut]
                        + bit_sum(p, bf, k, q + 1) * (total + prefix[cut]);
                    if part > 0 {
                        let at = part.min(cut);
                        v += eq_block(p, bf)
                            * (prefix[at] * bit_of(bf + q, k)
                                + (prefix[part] + prefix[at]) * bit_of(bf + q + 1, k));
                    }
                }
                v
            }
        }
    }

    pub fn parse(v: &Value, fields: &[(String, PublicField)], rows: u64) -> Result<Option<Self>> {
        if v.as_bool() == Some(false) {
            return Ok(None);
        }
        if let Some(r) = v["range"].as_array() {
            ensure!(r.len() == 3, "range");
            let (lo, hi) = (r[0].as_u64().context("lo")?, r[1].as_u64().context("hi")?);
            let neg = r[2].as_bool().context("neg")?;
            ensure!(lo <= hi && hi <= rows, "range {lo}..{hi} over {rows} rows");
            return Ok(Some(Self::Range { lo, hi, neg }));
        }
        let bit = v["bit"].as_u64().context("bit")?;
        ensure!(bit < 64, "bit {bit}");
        let name = v["field"].as_str().context("field")?;
        let field = fields
            .iter()
            .position(|(n, _)| n == name)
            .with_context(|| format!("field {name}"))?;
        Ok(Some(Self::Bit {
            bit: bit as u8,
            field,
        }))
    }
}

/// The domain's fields by name, in the statement's order.
pub fn parse_fields(v: &Value, rows: u64) -> Result<Vec<(String, PublicField)>> {
    let Some(map) = v.as_object() else {
        return Ok(Vec::new());
    };
    map.iter()
        .map(|(name, f)| {
            let n = |k: &str| f[k].as_u64().with_context(|| format!("field {name}: {k}"));
            let values = f["values"]
                .as_array()
                .context("values")?
                .iter()
                .map(|x| x.as_u64().context("value"))
                .collect::<Result<Vec<_>>>()?;
            let field = PublicField::new(n("offset")?, n("upto")?, n("start")?, values);
            ensure!(
                field.upto <= rows && field.start + field.values.len() as u64 <= rows,
                "field {name} exceeds {rows} rows"
            );
            ensure!(
                field.upto.checked_add(field.offset).is_some(),
                "field {name}: index overflow"
            );
            Ok((name.clone(), field))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use binius_field::Random;
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    use super::*;
    use crate::relation::column_eval;

    const OFFSETS: [u64; 7] = [0, 7, 63, 64, 100, 1 << 40, u64::MAX - 300];

    /// The packed derivation against the row-by-row definition, across word boundaries, the
    /// periodic (`< 6`) and the carried bit positions, and bit 63.
    #[test]
    fn words_match_the_row_definition() {
        let mut rng = StdRng::seed_from_u64(5);
        let n_blocks = 4;
        let rows = 64 * n_blocks as u64;
        for _ in 0..200 {
            let len = rng.random_range(0..40u64);
            let field = PublicField::new(
                OFFSETS[rng.random_range(0..OFFSETS.len())],
                rng.random_range(0..=rows),
                rng.random_range(0..=rows - len),
                (0..len)
                    .map(|_| rng.random::<u64>() >> rng.random_range(0..64))
                    .collect(),
            );
            let value = |z: u64| {
                let idx = if z < field.upto {
                    z.wrapping_add(field.offset)
                } else {
                    0
                };
                let data = if z >= field.start && z < field.start + len {
                    field.values[(z - field.start) as usize]
                } else {
                    0
                };
                idx ^ data
            };
            for bit in [0u8, 1, 3, 5, 6, 7, 12, 40, 62, 63] {
                let words = Transparent::Bit { bit, field: 0 }
                    .words(std::slice::from_ref(&field), n_blocks);
                for z in 0..rows {
                    let got = words[(z / 64) as usize].0 >> (z % 64) & 1;
                    assert_eq!(
                        got,
                        value(z) >> bit & 1,
                        "bit {bit} row {z} field {field:?}"
                    );
                }
            }
            let (lo, hi) = (rng.random_range(0..=rows), rng.random_range(0..=rows));
            let (lo, hi) = (lo.min(hi), lo.max(hi));
            for neg in [false, true] {
                let words = Transparent::Range { lo, hi, neg }.words(&[], n_blocks);
                for z in 0..rows {
                    let got = words[(z / 64) as usize].0 >> (z % 64) & 1;
                    assert_eq!(
                        got,
                        u64::from(neg ^ (lo <= z && z < hi)),
                        "{lo}..{hi} neg {neg} row {z}"
                    );
                }
            }
        }
    }

    /// The closed forms against the evaluation over the derived words, both shifts: ranges touching
    /// the ends; indices through every row, cut at a row (at a word boundary or inside a word, at
    /// the ends, shorter than a word) or absent, with every offset class (none, within a word, a
    /// multiple of 64, a carry chain) and bits across the lb boundary; data runs that are short,
    /// long byte-valued (the 8-row path with partial groups at both ends) or long and wide.
    #[test]
    fn eval_matches_the_words() {
        let mut rng = StdRng::seed_from_u64(9);
        for lb in [1usize, 3, 5] {
            let n_blocks = 1 << lb;
            let rows = 64 * n_blocks as u64;
            for trial in 0..30 {
                let p: Vec<B128> = (0..lb).map(|_| B128::random(&mut rng)).collect();
                let lag: [B128; 64] = std::array::from_fn(|_| B128::random(&mut rng));
                let (tables, eq_lo) = (lagrange_byte_tables(&lag), eq_table(&p));
                let point = RowPoint::new(&lag, &p);
                let check = |t: &Transparent, fields: &[PublicField]| {
                    let words = t.words(fields, n_blocks);
                    for s in 0..2u8 {
                        let want = column_eval(&words, s, &tables, &eq_lo);
                        assert_eq!(
                            t.eval(fields, &point, s),
                            want,
                            "{t:?} shift {s} lb {lb} fields {fields:?}"
                        );
                    }
                };
                let ends = [0, 1, 7, 63, 64, 65, rows - 65, rows - 64, rows - 1, rows];
                let pick = |rng: &mut StdRng| {
                    if rng.random_bool(0.5) {
                        ends[rng.random_range(0..ends.len())]
                    } else {
                        rng.random_range(0..=rows)
                    }
                };
                let (a, b) = (pick(&mut rng), pick(&mut rng));
                for neg in [false, true] {
                    check(
                        &Transparent::Range {
                            lo: a.min(b),
                            hi: a.max(b),
                            neg,
                        },
                        &[],
                    );
                }
                let offset = OFFSETS[rng.random_range(0..OFFSETS.len() - 1)];
                let upto = match trial % 3 {
                    0 => rng.random_range(rows..=rows + 5),
                    1 => pick(&mut rng),
                    _ => 0,
                };
                let short = rng.random_range(1..40u64);
                let short_start = rng.random_range(0..=rows - short);
                let long_start = rng.random_range(0..9u64);
                let long = rows - long_start - rng.random_range(0..9u64);
                let wide = |rng: &mut StdRng| rng.random::<u64>() >> rng.random_range(0..64);
                let fields = [
                    PublicField::new(offset, upto, 0, Vec::new()),
                    PublicField::new(
                        offset,
                        upto,
                        short_start,
                        (0..short).map(|_| wide(&mut rng)).collect(),
                    ),
                    PublicField::new(
                        offset,
                        upto,
                        long_start,
                        (0..long).map(|_| rng.random::<u8>().into()).collect(),
                    ),
                    PublicField::new(
                        offset,
                        upto,
                        long_start,
                        (0..long).map(|_| wide(&mut rng)).collect(),
                    ),
                ];
                for field in 0..fields.len() {
                    for bit in [
                        0u8,
                        2,
                        5,
                        6,
                        7,
                        lb as u8 + 5,
                        lb as u8 + 6,
                        lb as u8 + 7,
                        20,
                        41,
                        62,
                        63,
                    ] {
                        check(&Transparent::Bit { bit, field }, &fields);
                    }
                }
            }
        }
    }

    /// The named table reproduces the exported `dfa` field and is recognised by content.
    #[test]
    fn the_utf8_dfa_is_a_named_constant() {
        let f = Constant::Utf8Dfa.field();
        assert_eq!(f.values.len(), 4095);
        assert_eq!(&f.values[..4], &[16, 32, 48, 64]);
        // row 256 s + b: state s, byte b, next state
        let at = |s: u64, b: u64| f.values[(256 * s + b - 1) as usize] >> 12;
        assert_eq!(at(0, b'a'.into()), 0);
        assert_eq!(at(0, 0xC3), 1);
        assert_eq!(at(1, 0xA9), 0);
        assert_eq!(at(0, 0xE2), 3);
        assert_eq!(at(3, 0x82), 1);
        assert_eq!(at(0, 0xF4), 7);
        assert_eq!(at(7, 0x90), 8);
        assert_eq!(at(0, 0xC0), 8);
        assert_eq!(at(9, 0x80), 8);
        let named = PublicField::new(0, 0, 1, f.values.clone());
        assert_eq!(named.constant, Some(Constant::Utf8Dfa));
        let mut other = f.values.clone();
        other[100] ^= 1 << 12;
        assert_eq!(PublicField::new(0, 0, 1, other).constant, None);
    }
}
