use anyhow::{Result, ensure};

use crate::{B128, eq_index, opening::cantor_basis};

pub fn verify(point: &[B128], queries: &[usize]) -> Result<()> {
    ensure!(
        (14..=26).contains(&point.len()) && queries.len() <= 232,
        "pad guard dimensions"
    );
    let mut queries = queries.to_vec();
    queries.sort_unstable();
    queries.dedup();
    ensure!(
        queries
            .iter()
            .all(|&position| position < 1 << (point.len() + 1)),
        "pad guard query"
    );

    let high = ((1 << point.len()) - 1) & !4095;
    let weights: Vec<u128> = (0..512).map(|k| eq_index(point, high | k).into()).collect();
    let mut binary = vec![[0u64; 8]; 128];
    for (col, &value) in weights.iter().enumerate() {
        for (bit, row) in binary.iter_mut().enumerate() {
            row[col / 64] |= (((value >> bit) & 1) as u64) << (col % 64);
        }
    }
    let mut pivots = Vec::with_capacity(128);
    let mut rank = 0;
    for col in 0..512 {
        let Some(pivot) = (rank..128).find(|&i| binary[i][col / 64] >> (col % 64) & 1 != 0) else {
            continue;
        };
        binary.swap(rank, pivot);
        let pivot = binary[rank];
        for row in &mut binary[rank + 1..] {
            if row[col / 64] >> (col % 64) & 1 != 0 {
                for (v, &p) in row.iter_mut().zip(&pivot) {
                    *v ^= p;
                }
            }
        }
        pivots.push(col);
        rank += 1;
        if rank == 128 {
            break;
        }
    }
    ensure!(rank == 128, "joint pad-rank guard failed");

    let beta = cantor_basis();
    let mut matrix = Vec::with_capacity(queries.len());
    for &position in &queries {
        let mut w: B128 = (0..point.len() + 1)
            .filter(|&j| position >> j & 1 == 1)
            .map(|j| beta[j])
            .sum();
        let mut row = vec![B128::ONE];
        for _ in 0..9 {
            let len = row.len();
            for i in 0..len {
                row.push(row[i] * w);
            }
            w = w.square() + w;
        }
        for (pivot, &col) in binary.iter().zip(&pivots) {
            let factor = row[col];
            if factor != B128::ZERO {
                for c in col..512 {
                    if pivot[c / 64] >> (c % 64) & 1 != 0 {
                        row[c] += factor;
                    }
                }
            }
        }
        matrix.push(row);
    }
    let mut rank = 0;
    for column in 0..512 {
        if pivots.binary_search(&column).is_ok() {
            continue;
        }
        let Some(pivot) = (rank..matrix.len()).find(|&i| matrix[i][column] != B128::ZERO) else {
            continue;
        };
        matrix.swap(rank, pivot);
        let inverse = matrix[rank][column].invert_or_zero();
        for entry in &mut matrix[rank][column..] {
            *entry *= inverse;
        }
        let (previous, remaining) = matrix.split_at_mut(rank + 1);
        let pivot = &previous[rank];
        for row in remaining {
            let coefficient = row[column];
            if coefficient != B128::ZERO {
                for (cell, &value) in row[column..].iter_mut().zip(&pivot[column..]) {
                    *cell += coefficient * value;
                }
            }
        }
        rank += 1;
        if rank == matrix.len() {
            return Ok(());
        }
    }
    ensure!(rank == matrix.len(), "joint pad-rank guard failed");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dense_reference(point: &[B128], queries: &[usize]) -> Result<()> {
        ensure!(
            (14..=26).contains(&point.len()) && queries.len() <= 232,
            "pad guard dimensions"
        );
        let mut queries = queries.to_vec();
        queries.sort_unstable();
        queries.dedup();
        let mut matrix = Vec::with_capacity(queries.len() + 128);
        let beta = cantor_basis();
        for &position in &queries {
            ensure!(position < 1 << (point.len() + 1), "pad guard query");
            let mut w: B128 = (0..point.len() + 1)
                .filter(|&j| position >> j & 1 == 1)
                .map(|j| beta[j])
                .sum();
            let mut twiddles = Vec::with_capacity(9);
            for _ in 0..9 {
                twiddles.push(w);
                w = w.square() + w;
            }
            matrix.push(
                (0..512)
                    .map(|k| {
                        (0..9)
                            .filter(|&j| k >> j & 1 == 1)
                            .map(|j| twiddles[j])
                            .product()
                    })
                    .collect::<Vec<B128>>(),
            );
        }
        let high = ((1 << point.len()) - 1) & !4095;
        let weights: Vec<u128> = (0..512).map(|k| eq_index(point, high | k).into()).collect();
        for bit in 0..128 {
            matrix.push(weights.iter().map(|&v| B128::new((v >> bit) & 1)).collect());
        }
        let mut rank = 0;
        for column in 0..512 {
            let Some(pivot) = (rank..matrix.len()).find(|&i| matrix[i][column] != B128::ZERO)
            else {
                continue;
            };
            matrix.swap(rank, pivot);
            let inverse = matrix[rank][column].invert_or_zero();
            for entry in &mut matrix[rank][column..] {
                *entry *= inverse;
            }
            let (previous, remaining) = matrix.split_at_mut(rank + 1);
            let pivot = &previous[rank];
            for row in remaining {
                let coefficient = row[column];
                if coefficient != B128::ZERO {
                    for (cell, &value) in row[column..].iter_mut().zip(&pivot[column..]) {
                        *cell += coefficient * value;
                    }
                }
            }
            rank += 1;
            if rank == matrix.len() {
                return Ok(());
            }
        }
        anyhow::bail!("joint pad-rank guard failed")
    }

    #[test]
    fn binary_elimination_matches_dense_reference() {
        for dimension in [14, 17, 26] {
            let mut state = 0x91f6382a7bc10d54f02e987364abcde1u128;
            let point: Vec<_> = (0..dimension)
                .map(|_| {
                    state ^= state << 23;
                    state ^= state >> 29;
                    state ^= state << 31;
                    B128::new(state)
                })
                .collect();
            let cases = [
                vec![],
                vec![0],
                vec![0, 1, 2, 3],
                vec![3; 232],
                vec![(1usize << (dimension + 1)) - 1],
                vec![1usize << (dimension + 1)],
            ];
            for queries in cases {
                assert_eq!(
                    verify(&point, &queries).is_ok(),
                    dense_reference(&point, &queries).is_ok()
                );
            }
            if dimension == 14 {
                for count in [231, 232] {
                    let queries: Vec<_> = (0..count).collect();
                    assert!(
                        dense_reference(&point, &queries).is_ok(),
                        "dense case {count} must accept"
                    );
                    assert!(
                        verify(&point, &queries).is_ok(),
                        "optimized case {count} must accept"
                    );
                }
                assert!(verify(&point, &(0..233).collect::<Vec<_>>()).is_err());
            }
            for bit in [B128::ZERO, B128::ONE] {
                let point = vec![bit; dimension];
                for queries in [vec![], vec![1, 1, 2]] {
                    assert_eq!(
                        verify(&point, &queries).is_ok(),
                        dense_reference(&point, &queries).is_ok()
                    );
                }
            }
        }
    }

    #[test]
    fn boolean_point_and_out_of_range_query_fail() {
        assert!(verify(&[B128::ONE; 17], &[3; 232]).is_err());
        assert!(verify(&[B128::ZERO; 17], &[3; 232]).is_err());
        assert!(verify(&[B128::ONE; 17], &[1 << 18]).is_err());
        assert!(verify(&[B128::ONE; 13], &[]).is_err());
        assert!(verify(&[B128::ONE; 17], &[3; 233]).is_err());
    }
}
