//! Public columns: their words from the descriptors, and their bit multilinears, evaluated word
//! by word (draft, "Domains, Columns and Forms").

use crate::B128;
use crate::export::{Descriptor, Domain, Field};
use binius_field::Field as _;

/// The value of a field on row `z`.
fn field_value(f: &Field, z: u64) -> u64 {
    let index = if z < f.upto {
        z.wrapping_add(f.offset)
    } else {
        0
    };
    let data = match z.checked_sub(f.start) {
        Some(k) if (k as usize) < f.values.len() => f.values[k as usize],
        _ => 0,
    };
    index ^ data
}

/// The column's words over the domain's rows.
pub fn words(d: &Domain, t: &Descriptor) -> Vec<u64> {
    let n = d.n_blocks();
    let mut out = vec![0u64; n];
    for (b, w) in out.iter_mut().enumerate() {
        for i in 0..64u64 {
            let z = 64 * b as u64 + i;
            let bit = match *t {
                Descriptor::Range { lo, hi, neg } => neg ^ (lo <= z && z < hi),
                Descriptor::Bit { bit, field } => field_value(&d.fields[field], z) >> bit & 1 == 1,
            };
            if bit {
                *w |= 1 << i;
            }
        }
    }
    out
}

/// Word `b` of the column read at shift `s`.
pub fn shifted(col: &[u64], b: usize, s: u8) -> u64 {
    if s == 0 {
        col[b]
    } else {
        (col[b] >> 1) ^ col.get(b + 1).map_or(0, |w| w << 63)
    }
}

/// A row point: 64 weights over the rows of a word, and a point over the first `2^blocks.len()`
/// blocks.
pub struct RowPoint {
    pub bits: [B128; 64],
    pub blocks: Vec<B128>,
}

impl RowPoint {
    /// `sum_(i in word) bits[i]` for every byte value at each of the 8 byte positions.
    fn byte_tables(&self) -> Vec<[B128; 256]> {
        (0..8)
            .map(|j| {
                let mut t = [B128::ZERO; 256];
                for v in 1..256usize {
                    let low = v.isolate_lowest_one();
                    t[v] = t[v ^ low] + self.bits[8 * j + low.trailing_zeros() as usize];
                }
                t
            })
            .collect()
    }
}

/// `sum_b eq(blocks, b) sum_i bits[i] bit_i(word_b^(s))` over the first `2^blocks.len()` words.
pub fn eval(col: &[u64], s: u8, point: &RowPoint) -> B128 {
    let tables = point.byte_tables();
    let eq_blocks = crate::eq_scalars(&point.blocks);
    assert!(
        eq_blocks.len() <= col.len(),
        "row point over more blocks than the column"
    );
    eq_blocks
        .iter()
        .enumerate()
        .map(|(b, &e)| {
            let w = shifted(col, b, s);
            if w == 0 {
                return B128::ZERO;
            }
            let v: B128 = tables
                .iter()
                .enumerate()
                .map(|(j, t)| t[(w >> (8 * j)) as usize & 0xff])
                .sum();
            e * v
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::export::Form;

    fn domain(lb: usize, fields: Vec<Field>) -> Domain {
        Domain {
            name: "t".into(),
            lb,
            n_cols: 0,
            transparent: Vec::new(),
            fields,
            rels: Vec::<[Form; 3]>::new(),
            chain: None,
        }
    }

    #[test]
    fn words_follow_the_descriptor_semantics() {
        let f = Field {
            name: "f".into(),
            offset: 5,
            upto: 70,
            start: 60,
            values: vec![0xff, 0, 0x81, 0x80],
        };
        let d = domain(1, vec![f]);
        let range = words(
            &d,
            &Descriptor::Range {
                lo: 3,
                hi: 66,
                neg: true,
            },
        );
        assert_eq!(range[0], !(u64::MAX << 3));
        assert_eq!(range[1], !0b11);
        let bit0 = words(&d, &Descriptor::Bit { bit: 0, field: 0 });
        // row z < 70 has bit 0 of z + 5; rows 60..64 also XOR the data
        for z in 0..128u64 {
            let mut expect = if z < 70 { (z + 5) & 1 == 1 } else { false };
            if (60..64).contains(&z) {
                expect ^= [0xff, 0, 0x81, 0x80][(z - 60) as usize] & 1 == 1;
            }
            assert_eq!(
                bit0[(z / 64) as usize] >> (z % 64) & 1 == 1,
                expect,
                "row {z}"
            );
        }
    }

    #[test]
    fn eval_matches_the_row_sum() {
        let col = [0x8000_0000_0000_0001u64, 0x1234_5678_9abc_def0, 0, 0xffff];
        let bits: [B128; 64] = std::array::from_fn(|i| B128::new(i as u128 * 7 + 3));
        let blocks = vec![B128::new(11), B128::new(29)];
        let point = RowPoint { bits, blocks };
        for s in 0..2u8 {
            let direct: B128 = (0..4)
                .map(|b| {
                    let w = shifted(&col, b, s);
                    crate::eq_index(&point.blocks, b as u64)
                        * (0..64)
                            .filter(|i| w >> i & 1 == 1)
                            .map(|i| bits[i])
                            .sum::<B128>()
                })
                .sum();
            assert_eq!(eval(&col, s, &point), direct);
        }
        // shift 1 reads row z + 1, the last row reads zero
        assert_eq!(shifted(&col, 0, 1) & 1 << 63, 0);
        assert_eq!(shifted(&col, 0, 1) & 1, 0);
        assert_eq!(shifted(&col, 3, 1), 0xffff >> 1);
    }
}
