use rand::{SeedableRng, rngs::StdRng};

use super::*;

/// Commitment root (SHA-256), then the claim, then `s_hat_v`.
const CLAIM_OFFSET: usize = 32;
const S_HAT_OFFSET: usize = CLAIM_OFFSET + 16;
const S_HAT_LEN: usize = 128 * 16;

fn layout() -> Layout {
    Layout::new(LOG_SLICE + 1, 1).unwrap()
}

fn witness(n: usize, seed: u64) -> Vec<B128> {
    let mut rng = StdRng::seed_from_u64(seed);
    (0..n).map(|_| B128::random(&mut rng)).collect()
}

fn proof_for(layout: &Layout, seed: u64) -> (FieldBuffer<P>, Vec<u8>) {
    let mut rng = StdRng::seed_from_u64(seed);
    let oracle = build_oracle(layout, &witness(layout.witness_capacity(), 7), &mut rng).unwrap();
    let proof = prove(layout, &oracle, StdRng::seed_from_u64(seed + 1)).unwrap();
    (oracle, proof)
}

fn flip(proof: &[u8], at: usize) -> Vec<u8> {
    let mut p = proof.to_vec();
    p[at] ^= 1;
    p
}

#[test]
fn round_trip_returns_the_claimed_evaluation() {
    let layout = layout();
    let (oracle, proof) = proof_for(&layout, 1);
    let claim = B128::from(u128::from_le_bytes(
        proof[CLAIM_OFFSET..S_HAT_OFFSET].try_into().unwrap(),
    ));
    let (point, value) = verify(&layout, proof).unwrap();
    assert_eq!(
        value, claim,
        "the claim sits right after the commitment root"
    );
    assert_eq!(value, evaluate_bits_reference(&oracle, &point));
}

#[test]
fn proofs_are_deterministic_in_the_rng_and_hide_through_it() {
    let layout = layout();
    let (_, a) = proof_for(&layout, 1);
    let (_, b) = proof_for(&layout, 1);
    let (_, c) = proof_for(&layout, 3);
    assert_eq!(a, b);
    assert_ne!(
        a[..32],
        c[..32],
        "fresh pad and masks change the commitment"
    );
}

#[test]
fn tampered_claim_is_rejected() {
    let layout = layout();
    let (_, proof) = proof_for(&layout, 1);
    assert!(verify(&layout, flip(&proof, CLAIM_OFFSET)).is_err());
}

#[test]
fn tampered_s_hat_is_rejected() {
    let layout = layout();
    let (_, proof) = proof_for(&layout, 1);
    for at in [
        S_HAT_OFFSET,
        S_HAT_OFFSET + S_HAT_LEN / 2,
        S_HAT_OFFSET + S_HAT_LEN - 1,
    ] {
        assert!(
            verify(&layout, flip(&proof, at)).is_err(),
            "s_hat byte {at}"
        );
    }
}

#[test]
fn tampered_openings_are_rejected() {
    let layout = layout();
    let (_, proof) = proof_for(&layout, 1);
    let n = proof.len();
    for at in [n - 1, n - 33, n - 200, n / 2] {
        assert!(
            verify(&layout, flip(&proof, at)).is_err(),
            "byte {at} of {n}"
        );
    }
}

#[test]
fn truncated_or_extended_proofs_are_rejected() {
    let layout = layout();
    let (_, proof) = proof_for(&layout, 1);
    assert!(verify(&layout, proof[..proof.len() - 1].to_vec()).is_err());
    let mut longer = proof.clone();
    longer.push(0);
    let err = verify(&layout, longer).unwrap_err().to_string();
    assert!(
        err.starts_with("transcript"),
        "unconsumed byte must fail at finalize: {err}"
    );
}

#[test]
fn a_different_statement_is_rejected() {
    let (_, proof) = proof_for(&layout(), 1);
    assert!(verify(&Layout::new(LOG_SLICE + 1, 2).unwrap(), proof).is_err());
}

#[test]
fn a_committed_witness_cannot_be_swapped_after_the_fact() {
    // Splice a claim and s_hat from a proof of a different witness into this proof.
    let layout = layout();
    let (_, a) = proof_for(&layout, 1);
    let mut rng = StdRng::seed_from_u64(1);
    let other = build_oracle(&layout, &witness(layout.witness_capacity(), 8), &mut rng).unwrap();
    let b = prove(&layout, &other, StdRng::seed_from_u64(2)).unwrap();
    let mut spliced = b[..32].to_vec();
    spliced.extend_from_slice(&a[32..]);
    assert!(verify(&layout, spliced).is_err());
}

#[test]
fn layout_bounds_and_pad_check() {
    assert!(Layout::new(LOG_SLICE, 1).is_err());
    let layout = layout();
    assert_eq!(layout.pad_offset(), (1 << (LOG_SLICE + 1)) - (1 << LOG_PAD));
    assert_eq!(layout.batch_offset(), 1 << LOG_SLICE);
    let mut rng = StdRng::seed_from_u64(0);
    assert!(
        build_oracle(
            &layout,
            &witness(layout.witness_capacity() + 1, 0),
            &mut rng
        )
        .is_err()
    );

    let mut t = FieldBuffer::<P>::zeros(layout.log_elems);
    assert!(layout.vanishes_on_slice(&t));
    t.set(layout.batch_offset() - 1, B128::ONE);
    assert!(layout.vanishes_on_slice(&t));
    t.set(layout.batch_offset(), B128::ONE);
    assert!(!layout.vanishes_on_slice(&t));
}

#[test]
fn the_row_fold_evaluation_matches_the_definition() {
    let layout = layout();
    let mut rng = StdRng::seed_from_u64(5);
    let oracle = build_oracle(&layout, &witness(1000, 9), &mut rng).unwrap();
    let point: Vec<B128> = (0..layout.n_bit_vars())
        .map(|_| B128::random(&mut rng))
        .collect();
    assert_eq!(
        evaluate_bits(&oracle, &point),
        evaluate_bits_reference(&oracle, &point)
    );
}

/// GF(2) rank of a set of 128-bit vectors.
fn gf2_rank(vectors: impl IntoIterator<Item = u128>) -> u32 {
    let mut basis = [0u128; 128];
    let mut rank = 0;
    for mut v in vectors {
        while v != 0 {
            let top = 127 - v.leading_zeros() as usize;
            if basis[top] == 0 {
                basis[top] = v;
                rank += 1;
                break;
            }
            v ^= basis[top];
        }
    }
    rank
}

#[test]
fn the_pad_weights_at_the_protocol_point_span_the_field() {
    // The pad's weights in s_hat_v are prod(point[7 + LOG_PAD..]) * eq(point[7..7 + LOG_PAD], y).
    let layout = layout();
    for seed in 0..4 {
        let (_, proof) = proof_for(&layout, seed);
        let (point, _) = verify(&layout, proof).unwrap();
        let pad_coords = &point[LOG_PACKING..LOG_PACKING + LOG_PAD];
        let scale: B128 = point[LOG_PACKING + LOG_PAD..].iter().copied().product();
        let weights = eq_scalars(pad_coords)
            .into_iter()
            .map(|w| u128::from(w * scale));
        assert_eq!(gf2_rank(weights), 128, "seed {seed}");
    }
    // Control: coordinates of degree at most 3 keep every weight below degree 37, so no span.
    let sub: Vec<B128> = (0..LOG_PAD).map(|i| B128::new(1 + i as u128)).collect();
    assert!(gf2_rank(eq_scalars(&sub).into_iter().map(u128::from)) < 128);
}

pub(crate) fn rank(mut m: Vec<Vec<B128>>) -> usize {
    use binius_field::arithmetic_traits::InvertOrZero;
    let cols = m.first().map_or(0, Vec::len);
    let mut r = 0;
    for c in 0..cols {
        let Some(p) = (r..m.len()).find(|&i| m[i][c] != B128::ZERO) else {
            continue;
        };
        m.swap(r, p);
        let inv = m[r][c].invert_or_zero();
        let pivot: Vec<B128> = m[r].iter().map(|&x| x * inv).collect();
        for (i, row) in m.iter_mut().enumerate() {
            if i != r && row[c] != B128::ZERO {
                let f = row[c];
                row.iter_mut().zip(&pivot).for_each(|(a, &b)| *a += f * b);
            }
        }
        m[r] = pivot;
        r += 1;
    }
    r
}

/// The message half of each opened ZK leaf at `positions`, as linear functions of the logical
/// cells `cells`, with `T` committed in commitment order or, for the control, as is.
fn opened_rows(
    layout: &Layout,
    cells: &[usize],
    positions: &[usize],
    ordered: bool,
) -> Vec<Vec<B128>> {
    let compiler = layout.compiler();
    let ntt =
        NeighborsLastSingleThread::new(GaoMateerOnTheFly::generate(compiler.max_log_domain_size()));
    let n = 1usize << layout.log_elems;
    let cols: Vec<Vec<B128>> = cells
        .iter()
        .map(|&c| {
            let mut t = FieldBuffer::<P>::zeros(layout.log_elems);
            t.set(c, B128::ONE);
            let m = if ordered { commit_order(&t) } else { t };
            let mut v: Vec<B128> = m.iter_scalars().collect();
            v.resize(2 * n, B128::ZERO);
            let cw = binius_iop_prover::fri::encode_interleaved(
                compiler.fri_params(),
                0,
                &ntt,
                FieldBuffer::<P>::from_values(&v).as_view(),
                &GlobalAllocator,
            );
            let vals: Vec<B128> = cw.iter_scalars().collect();
            positions.iter().map(|&x| vals[2 * x]).collect()
        })
        .collect();
    (0..positions.len())
        .map(|r| cols.iter().map(|c| c[r]).collect())
        .collect()
}

/// A query count of distinct opened positions reads 2^8 pad cells through a full-rank matrix in
/// commitment order (the cells are novel-basis polynomials of degree below 2^8, so any 2^8
/// distinct positions interpolate); committed as is, the same cells leave a kernel.
#[test]
fn opened_message_values_are_covered_by_the_pad() {
    use rand::RngExt;
    let layout = layout();
    let total = 1usize << (layout.log_elems + layout.log_inv_rate);
    let queries = calculate_n_test_queries(SECURITY_BITS, layout.log_inv_rate);
    let cells: Vec<usize> = (0..256).map(|k| layout.pad_offset() + k).collect();
    let mut rng = StdRng::seed_from_u64(3);
    for _ in 0..3 {
        let mut all: Vec<usize> = (0..total).collect();
        for i in 0..queries {
            let j = rng.random_range(i..total);
            all.swap(i, j);
        }
        let xs = &all[..queries];
        assert_eq!(rank(opened_rows(&layout, &cells, xs, true)), queries);
        assert!(rank(opened_rows(&layout, &cells, xs, false)) < queries);
    }
}
