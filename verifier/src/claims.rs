//! Claims on T's bits, `<T_bits, w> = value`, kept as cell terms and column reads, and the
//! evaluation of the batched weight vector's multilinear extension `W(P)` (draft, "Batching,
//! Ring Switch and Opening").

use std::collections::HashMap;
use std::rc::Rc;

use crate::export::Relation;
use crate::layout::Placement;
use crate::public::{self, RowPoint};
use crate::{B128, LOG_PACKING, eq, eq_index, eq_scalars, eq1};

/// `coeff * col^(shift)(point)` of a committed column.
pub struct Read {
    pub domain: usize,
    pub col: usize,
    pub shift: u8,
    pub coeff: B128,
    pub point: Rc<RowPoint>,
}

/// `coeffs[e] * bits[beta]` on bit `beta` of element `elem + e`: a block of whole elements read
/// with one weight table per bit position (the fin block of a chain).
pub struct ElemTable {
    pub elem: usize,
    pub coeffs: Vec<B128>,
    /// 128 weights.
    pub bits: Vec<B128>,
}

#[derive(Default)]
pub struct Claim {
    pub value: B128,
    /// `(cell, scale)`: `scale` times the element.
    pub cells: Vec<(usize, B128)>,
    pub reads: Vec<Read>,
    pub tables: Vec<ElemTable>,
}

impl Claim {
    pub fn new(value: B128) -> Self {
        Self {
            value,
            ..Self::default()
        }
    }

    pub fn cell(&mut self, cell: usize, scale: B128) {
        self.cells.push((cell, scale));
    }
}

/// The relation's columns: where the committed ones sit, and the public ones' words.
pub struct Columns<'a> {
    pub rel: &'a Relation,
    pub place: &'a Placement,
    words: Vec<Vec<Option<Vec<u64>>>>,
}

impl<'a> Columns<'a> {
    pub fn new(rel: &'a Relation, place: &'a Placement) -> Self {
        let words = rel
            .domains
            .iter()
            .map(|d| {
                d.transparent
                    .iter()
                    .map(|t| t.as_ref().map(|t| public::words(d, t)))
                    .collect()
            })
            .collect();
        Self { rel, place, words }
    }

    /// Adds `coeff * col^(s)(point)` to the claim: evaluated for a public column, a read for a
    /// committed one.
    pub fn read(
        &self,
        claim: &mut Claim,
        domain: usize,
        col: usize,
        shift: u8,
        coeff: B128,
        point: &Rc<RowPoint>,
    ) {
        if coeff == B128::ZERO {
            return;
        }
        match &self.words[domain][col] {
            Some(words) => claim.value += coeff * public::eval(words, shift, point),
            None => claim.reads.push(Read {
                domain,
                col,
                shift,
                coeff,
                point: Rc::clone(point),
            }),
        }
    }
}

/// `sum_b basis(b) eq(bits, b)`: the multilinear of "the element itself" over its bit positions.
fn xi(eq_bits: &[B128]) -> B128 {
    (0..1 << LOG_PACKING)
        .map(|b| B128::new(1u128 << b) * eq_bits[b])
        .sum()
}

fn carry_weight(q: &[B128], p: &[B128]) -> B128 {
    assert_eq!(q.len(), p.len());
    let mut suffix = vec![B128::ONE; q.len() + 1];
    for i in (0..q.len()).rev() {
        suffix[i] = suffix[i + 1] * (B128::ONE + q[i] + p[i]);
    }
    let mut prefix = B128::ONE;
    let mut sum = B128::ZERO;
    for i in 0..q.len() {
        sum += prefix * (B128::ONE + q[i]) * p[i] * suffix[i + 1];
        prefix *= q[i] * (B128::ONE + p[i]);
    }
    sum
}

/// `W(P) = sum_i mu^i w_i(P)` over the claims, `P` the 7 bit coordinates then the element index.
pub fn batched_weight(claims: &[Claim], mu: B128, point: &[B128], cols: &Columns) -> B128 {
    let (bits, elems) = point.split_at(LOG_PACKING);
    let eq_bits = eq_scalars(bits);
    let eq6 = eq_scalars(&bits[..6]);
    let p6 = bits[6];
    let xi = xi(&eq_bits);
    // the carry sum of a shifted read depends only on its row point
    let mut carries: HashMap<*const RowPoint, B128> = HashMap::new();
    let mut total = B128::ZERO;
    let mut weight = B128::ONE;
    for claim in claims {
        for &(cell, scale) in &claim.cells {
            total += weight * scale * xi * eq_index(elems, cell as u64);
        }
        for t in &claim.tables {
            debug_assert_eq!(t.bits.len(), 1 << LOG_PACKING);
            let bit_part: B128 = t.bits.iter().zip(&eq_bits).map(|(&w, &e)| w * e).sum();
            let elem_part: B128 = t
                .coeffs
                .iter()
                .enumerate()
                .map(|(e, &c)| c * eq_index(elems, (t.elem + e) as u64))
                .sum();
            total += weight * bit_part * elem_part;
        }
        for r in &claim.reads {
            let d = &cols.rel.domains[r.domain];
            let off =
                cols.place.offsets[r.domain][r.col].expect("a committed column has an offset");
            let q = &r.point.blocks;
            let lbp = q.len();
            assert!(
                lbp >= 1 && lbp <= d.lb,
                "row point over {lbp} block coordinates"
            );
            // word 2e + h of the column is half h of element off + e
            let half = eq1(q[0], true) * p6 + eq1(q[0], false) * (B128::ONE + p6);
            let in_block = eq(&q[1..], &elems[..lbp - 1]);
            let block_index = eq_index(&elems[lbp - 1..], (off >> (lbp - 1)) as u64);
            let value = match r.shift {
                0 => {
                    let bit_part: B128 = (0..64).map(|i| r.point.bits[i] * eq6[i]).sum();
                    bit_part * half * in_block
                }
                _ => {
                    assert_eq!(lbp, d.lb, "a shifted read spans the whole column");
                    // row z reads row z + 1: bit j >= 1 of a word takes weight j - 1, and bit 0
                    // of word b takes weight 63 of word b - 1
                    let in_word: B128 = (1..64).map(|j| r.point.bits[j - 1] * eq6[j]).sum();
                    let carry = *carries.entry(Rc::as_ptr(&r.point)).or_insert_with(|| {
                        let pb: Vec<B128> = std::iter::once(p6)
                            .chain(elems[..lbp - 1].iter().copied())
                            .collect();
                        carry_weight(q, &pb)
                    });
                    in_word * half * in_block + r.point.bits[63] * eq6[0] * carry
                }
            };
            total += weight * r.coeff * value * block_index;
        }
        weight *= mu;
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::export::{Domain, Form};
    use crate::layout::Layout;

    /// The weight vector of a read over the bit cube of a toy T, by definition.
    fn direct_read(
        words_per_col: usize,
        off: usize,
        shift: u8,
        point: &RowPoint,
        log_elems: usize,
        p: &[B128],
    ) -> B128 {
        let mut total = B128::ZERO;
        let rows = 64 * (1usize << point.blocks.len());
        for z in 0..rows {
            let src = z + shift as usize;
            if src >= 64 * words_per_col {
                continue;
            }
            // bit (src % 64) of word (src / 64) sits in element off + word / 2, half word % 2
            let (word, i) = (src / 64, src % 64);
            let elem = off + word / 2;
            let beta = 64 * (word % 2) + i;
            let w = point.bits[z % 64] * eq_index(&point.blocks, (z / 64) as u64);
            let x = beta | elem << LOG_PACKING;
            let mut e = B128::ONE;
            for (k, &c) in p.iter().enumerate().take(LOG_PACKING + log_elems) {
                e *= eq1(c, x >> k & 1 == 1);
            }
            total += w * e;
        }
        total
    }

    #[test]
    fn carry_weight_matches_dense_cube() {
        for dim in 0..=8 {
            for mode in 0..4 {
                let q: Vec<_> = (0..dim)
                    .map(|i| match mode {
                        0 => B128::ZERO,
                        1 => B128::ONE,
                        _ => B128::new((3 + i * 7 + mode * 11) as u128),
                    })
                    .collect();
                let p: Vec<_> = (0..dim)
                    .map(|i| match mode {
                        0 => B128::ONE,
                        1 => B128::ZERO,
                        _ => B128::new((5 + i * 13 + mode * 17) as u128),
                    })
                    .collect();
                let eq_q = eq_scalars(&q);
                let eq_p = eq_scalars(&p);
                let expected: B128 = (1..1usize << dim).map(|b| eq_q[b - 1] * eq_p[b]).sum();
                assert_eq!(carry_weight(&q, &p), expected, "dim {dim} mode {mode}");
            }
        }
    }

    #[test]
    fn the_weight_of_a_read_matches_its_definition() {
        let lb = 3;
        let d = Domain {
            name: "d".into(),
            lb,
            n_cols: 3,
            transparent: vec![None, None, None],
            fields: Vec::new(),
            rels: Vec::<[Form; 3]>::new(),
            chain: None,
        };
        let rel = Relation {
            domains: vec![d],
            lookups: Vec::new(),
            row0: Default::default(),
            device: Default::default(),
        };
        let place = Placement {
            layout: Layout {
                log_elems: 13,
                log_inv_rate: 1,
                extra_cells: 0,
            },
            offsets: vec![vec![Some(0), Some(4), Some(8)]],
            witness_len: 12,
        };
        let cols = Columns::new(&rel, &place);
        let bits: [B128; 64] = std::array::from_fn(|i| B128::new(1 + 3 * i as u128));
        let p: Vec<B128> = (0..7 + 13)
            .map(|k| B128::new(100 + 7 * k as u128))
            .collect();
        for (lbp, shift) in [(3, 0u8), (2, 0), (1, 0), (3, 1)] {
            let point = Rc::new(RowPoint {
                bits,
                blocks: (0..lbp).map(|k| B128::new(5 + k as u128)).collect(),
            });
            let mut claim = Claim::new(B128::ZERO);
            let coeff = B128::new(77);
            cols.read(&mut claim, 0, 1, shift, coeff, &point);
            let got = batched_weight(&[claim], B128::new(2), &p, &cols);
            let want = coeff * direct_read(1 << lb, 4, shift, &point, 13, &p);
            assert_eq!(got, want, "lbp {lbp} shift {shift}");
        }
    }

    #[test]
    fn a_cell_term_weighs_the_element_itself() {
        let rel = Relation {
            domains: Vec::new(),
            lookups: Vec::new(),
            row0: Default::default(),
            device: Default::default(),
        };
        let place = Placement {
            layout: Layout {
                log_elems: 13,
                log_inv_rate: 1,
                extra_cells: 0,
            },
            offsets: Vec::new(),
            witness_len: 0,
        };
        let cols = Columns::new(&rel, &place);
        let p: Vec<B128> = (0..20).map(|k| B128::new(3 + k as u128)).collect();
        let mut claim = Claim::new(B128::ZERO);
        claim.cell(1234, B128::new(9));
        let got = batched_weight(&[claim], B128::ONE, &p, &cols);
        let direct: B128 = (0..128)
            .map(|b| {
                let x = b | 1234 << LOG_PACKING;
                let e: B128 = p
                    .iter()
                    .enumerate()
                    .map(|(k, &c)| eq1(c, x >> k & 1 == 1))
                    .product();
                B128::new(9) * B128::new(1u128 << b) * e
            })
            .sum();
        assert_eq!(got, direct);
    }
}
