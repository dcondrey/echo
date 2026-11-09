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
    anyhow::bail!("joint pad-rank guard failed")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boolean_point_and_out_of_range_query_fail() {
        assert!(verify(&[B128::ONE; 17], &[3; 232]).is_err());
        assert!(verify(&[B128::ZERO; 17], &[3; 232]).is_err());
        assert!(verify(&[B128::ONE; 17], &[1 << 18]).is_err());
        assert!(verify(&[B128::ONE; 13], &[]).is_err());
        assert!(verify(&[B128::ONE; 17], &[3; 233]).is_err());
    }
}
