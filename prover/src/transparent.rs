//! Transparent columns of the packed relation. The compact statement carries a descriptor per
//! column, not its words: a row range, or one bit of a public integer field. The verifier reads a
//! range or a bit of an index in `O(lb + 64)` field operations ([`Transparent::eval`]); only a
//! field with data (the final text, a table) is expanded to words.

use anyhow::{ensure, Context, Result};
use binius_core::word::Word;
use binius_field::Field;
use serde_json::Value;

use crate::B128;

/// A transparent column, as the compact statement describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transparent {
    /// `neg ^ (lo <= z < hi)` on row `z`.
    Range { lo: u64, hi: u64, neg: bool },
    /// Bit `bit` of the value of [`PublicField`] `field` on the row.
    Bit { bit: u8, field: usize },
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
    /// Whether the value is `z + offset` on every row below `rows`.
    pub fn is_index_through(&self, rows: u64) -> bool {
        self.values.is_empty() && self.upto >= rows
    }

    /// The index part of bit `i`, packed into `n_blocks` words.
    fn index_words(&self, i: u32, n_blocks: usize) -> Vec<Word> {
        // bit i of j for j in 0..64, for the periodic low bits
        let pattern: u64 = (0..64u32)
            .filter(|j| j >> i & 1 == 1)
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

    /// The words of several bit columns at once (one pass over the data).
    pub fn columns(&self, bits: &[u8], n_blocks: usize) -> Vec<Vec<Word>> {
        let mut out: Vec<Vec<Word>> = bits
            .iter()
            .map(|&i| self.index_words(u32::from(i), n_blocks))
            .collect();
        let mut at = [usize::MAX; 64];
        for (c, &i) in bits.iter().enumerate() {
            at[usize::from(i)] = c;
        }
        for (k, &v) in self.values.iter().enumerate() {
            let z = self.start + k as u64;
            let mut v = v;
            while v != 0 {
                let i = v.trailing_zeros() as usize;
                v &= v - 1;
                if at[i] != usize::MAX {
                    out[at[i]][(z / 64) as usize].0 ^= 1 << (z % 64);
                }
            }
        }
        out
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

    /// Whether [`Self::eval`] needs the words (a truncated index or data) over `rows` rows.
    pub fn needs_words(&self, fields: &[PublicField], rows: u64) -> bool {
        match *self {
            Self::Range { .. } => false,
            Self::Bit { field, .. } => !fields[field].is_index_through(rows),
        }
    }

    /// The column's bit multilinear at the bit point (`lag`, the 64 weights) and the block point
    /// `p` over the first `2^p.len()` blocks, read with row shift `s` (zero past the last row),
    /// without the words. `None` when [`Self::needs_words`].
    pub fn eval(
        &self,
        fields: &[PublicField],
        lag: &[B128; 64],
        p: &[B128],
        s: u8,
    ) -> Option<B128> {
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
        Some(match *self {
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
                if !f.is_index_through(rows) {
                    return None;
                }
                let o = f.offset + u64::from(s);
                let i = u32::from(bit);
                let (q, r) = (o / 64, (o % 64) as usize);
                let mut v = if i < 6 {
                    (0..64)
                        .filter(|j| ((j + r) % 64) >> i & 1 == 1)
                        .map(|j| lag[j])
                        .sum()
                } else {
                    // bit i of 64 (b + q) + j + r is bit k of b + q, or of b + q + 1 past the word
                    let k = (i - 6) as usize;
                    let shifted = |q: u64| -> B128 {
                        // bit_k(b + q) = bit_k(b) + bit_k(q) + carry, carry = [b mod 2^k >= t]
                        let mut v = if k < lb { p[k] } else { B128::ZERO };
                        if q >> k & 1 == 1 {
                            v += B128::ONE;
                        }
                        let low = q & ((1u64 << k) - 1);
                        if low != 0 {
                            let t = (1u64 << k) - low;
                            let m = k.min(lb);
                            v += B128::ONE + prefix_eq(p, m, t.min(1u64 << m));
                        }
                        v
                    };
                    prefix[64 - r] * shifted(q) + (total + prefix[64 - r]) * shifted(q + 1)
                };
                if s == 1 && (rows - 1 + o) >> i & 1 == 1 {
                    // the last row reads zero, not bit i of rows - 1 + o
                    v += eq_block(p, (rows - 1) / 64) * lag[63];
                }
                v
            }
        })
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
            let field = PublicField {
                offset: n("offset")?,
                upto: n("upto")?,
                start: n("start")?,
                values,
            };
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
    use rand::{rngs::StdRng, RngExt, SeedableRng};

    use super::*;
    use crate::relation::{column_eval, eq_table, lagrange_byte_tables};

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
            let field = PublicField {
                offset: OFFSETS[rng.random_range(0..OFFSETS.len())],
                upto: rng.random_range(0..=rows),
                start: rng.random_range(0..=rows - len),
                values: (0..len)
                    .map(|_| rng.random::<u64>() >> rng.random_range(0..64))
                    .collect(),
            };
            let value = |z: u64| {
                let idx = if z < field.upto {
                    z.wrapping_add(field.offset)
                } else {
                    0
                };
                let data = (z >= field.start && z < field.start + len)
                    .then(|| field.values[(z - field.start) as usize])
                    .unwrap_or(0);
                idx ^ data
            };
            let bits = [0u8, 1, 3, 5, 6, 7, 12, 40, 62, 63];
            let all = field.columns(&bits, n_blocks);
            for (c, &bit) in bits.iter().enumerate() {
                let words = Transparent::Bit { bit, field: 0 }.words(&[field.clone()], n_blocks);
                assert_eq!(words, all[c], "columns() bit {bit}");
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

    /// The closed forms against the evaluation over the derived words, both shifts, ranges
    /// touching the ends, and index fields with every offset class (none, within a word, a
    /// multiple of 64, a carry chain) and bits across the lb boundary.
    #[test]
    fn eval_matches_the_words() {
        let mut rng = StdRng::seed_from_u64(9);
        for lb in [1usize, 3, 5] {
            let n_blocks = 1 << lb;
            let rows = 64 * n_blocks as u64;
            for _ in 0..30 {
                let p: Vec<B128> = (0..lb).map(|_| B128::random(&mut rng)).collect();
                let lag: [B128; 64] = std::array::from_fn(|_| B128::random(&mut rng));
                let (tables, eq_lo) = (lagrange_byte_tables(&lag), eq_table(&p));
                let check = |t: &Transparent, fields: &[PublicField]| {
                    assert!(!t.needs_words(fields, rows), "{t:?}");
                    let words = t.words(fields, n_blocks);
                    for s in 0..2u8 {
                        let want = column_eval(&words, s, &tables, &eq_lo);
                        assert_eq!(
                            t.eval(fields, &lag, &p, s),
                            Some(want),
                            "{t:?} shift {s} lb {lb}"
                        );
                    }
                };
                let ends = [0, 1, 63, 64, 65, rows - 65, rows - 1, rows];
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
                let field = PublicField {
                    offset: OFFSETS[rng.random_range(0..OFFSETS.len() - 1)],
                    upto: rng.random_range(rows..=rows + 5),
                    start: 0,
                    values: Vec::new(),
                };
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
                ] {
                    check(&Transparent::Bit { bit, field: 0 }, &[field.clone()]);
                }
            }
        }
    }

    /// A truncated index and a field with data need the words.
    #[test]
    fn data_needs_words() {
        let rows = 256;
        let data = PublicField {
            offset: 0,
            upto: 0,
            start: 3,
            values: vec![1, 2],
        };
        let cut = PublicField {
            offset: 0,
            upto: 100,
            start: 0,
            values: Vec::new(),
        };
        let full = PublicField {
            offset: 9,
            upto: rows,
            start: 0,
            values: Vec::new(),
        };
        let fields = [data, cut, full];
        assert!(Transparent::Bit { bit: 0, field: 0 }.needs_words(&fields, rows));
        assert!(Transparent::Bit { bit: 0, field: 1 }.needs_words(&fields, rows));
        assert!(!Transparent::Bit { bit: 0, field: 2 }.needs_words(&fields, rows));
        assert!(!Transparent::Bit { bit: 0, field: 1 }.needs_words(&fields, 64));
    }
}
