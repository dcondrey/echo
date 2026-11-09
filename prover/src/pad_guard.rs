use binius_field::{
    Field,
    arithmetic_traits::{InvertOrZero, Square},
};

use crate::B128;

const COLUMNS: usize = 512;

#[derive(Debug)]
pub struct Failure;

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("joint pad-rank guard failed; discard the proof and use fresh randomness")
    }
}

impl std::error::Error for Failure {}

fn basis() -> [B128; 128] {
    let mut beta = [B128::ZERO; 128];
    beta[127] = B128::new(1 << 121);
    for i in (1..128).rev() {
        beta[i - 1] = beta[i].square() + beta[i];
    }
    beta
}

fn evaluation(position: usize, beta: &[B128; 128]) -> Vec<B128> {
    let mut x: B128 = beta
        .iter()
        .take(32)
        .enumerate()
        .filter(|(b, _)| position >> b & 1 != 0)
        .map(|(_, &x)| x)
        .sum();
    let mut row = vec![B128::ONE];
    for _ in 0..9 {
        let n = row.len();
        for j in 0..n {
            row.push(row[j] * x);
        }
        x = x.square() + x;
    }
    row
}

fn insert(mut row: Vec<B128>, echelon: &mut Vec<(usize, Vec<B128>)>) -> bool {
    for (pivot, previous) in echelon.iter() {
        let factor = row[*pivot];
        if factor != B128::ZERO {
            row[*pivot] = B128::ZERO;
            for j in pivot + 1..COLUMNS {
                row[j] += factor * previous[j];
            }
        }
    }
    let Some(pivot) = row.iter().position(|&v| v != B128::ZERO) else {
        return false;
    };
    let scale = row[pivot].invert_or_zero();
    for cell in &mut row[pivot..] {
        *cell *= scale;
    }
    echelon.push((pivot, row));
    true
}

pub fn check(point: &[B128], positions: &[usize]) -> bool {
    if !(14..=26).contains(&point.len())
        || positions.len() > 232
        || positions.iter().any(|&p| p >= 1 << (point.len() + 1))
    {
        return false;
    }
    let mut unique = positions.to_vec();
    unique.sort_unstable();
    unique.dedup();
    let mut rows = Vec::with_capacity(unique.len() + 128);
    let beta = basis();
    for p in unique {
        if !insert(evaluation(p, &beta), &mut rows) {
            return false;
        }
    }
    let weights: Vec<u128> = (0..COLUMNS)
        .map(|j| {
            let value: B128 = point
                .iter()
                .enumerate()
                .map(|(b, &z)| {
                    if b >= 12 || j >> b & 1 != 0 {
                        z
                    } else {
                        B128::ONE + z
                    }
                })
                .product();
            value.into()
        })
        .collect();
    for b in 0..128 {
        let row = weights.iter().map(|&w| B128::new((w >> b) & 1)).collect();
        if !insert(row, &mut rows) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Layout, P,
        lowmem::{
            encode::{Code, Input, Src, Which, Workspace},
            mask::{MaskKind, MaskSource},
        },
    };
    use binius_field::Random;
    use binius_math::FieldBuffer;
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    #[test]
    fn random_points_pass_and_boolean_points_fail() {
        let mut rng = StdRng::seed_from_u64(801);
        let point: Vec<_> = (0..17).map(|_| B128::random(&mut rng)).collect();
        let positions: Vec<_> = (0..232).map(|_| rng.random_range(0..1 << 18)).collect();
        assert!(check(&point, &positions));
        assert!(check(&point, &[7; 232]));
        assert!(!check(&[B128::ONE; 17], &positions));
        assert!(!check(&[B128::ZERO; 17], &positions));
        for count in [231, 232, 233] {
            assert_eq!(check(&point, &vec![7; count]), count <= 232);
        }
        assert!(!check(&point, &[1 << 18]));
    }

    #[test]
    fn novel_basis_rows_match_streamed_codeword() {
        let layout = Layout::new(14, 1).unwrap();
        let mut rng = StdRng::seed_from_u64(802);
        let mut t = FieldBuffer::<P>::zeros(14);
        let pad: Vec<_> = (0..COLUMNS).map(|_| B128::random(&mut rng)).collect();
        for (j, &v) in pad.iter().enumerate() {
            t.set(layout.pad_offset() + j, v);
        }
        let mask = MaskSource::draw(MaskKind::Stream, &mut rng, 14);
        let src = Src {
            t: &t,
            mask: &mask,
            l: 14,
        };
        let code = Code::new(14, 1, 10);
        let mut ws = Workspace::default();
        for p in [0, 1, 1023, 1024, 16383, 16384, 32767] {
            code.encode_group(&mut ws, Input::Masked(src), p >> 10, 0, Which::Pair);
            let expected: B128 = evaluation(p, &basis())
                .iter()
                .zip(&pad)
                .map(|(&a, &b)| a * b)
                .sum();
            assert_eq!(ws.chunk(0).pi[p & 1023], expected, "position {p}");
        }
    }
}
