use rand::{RngExt, SeedableRng, rngs::StdRng};

use super::*;

const N: usize = 8;

fn shape() -> Shape {
    let col = |index| Column { index, log_bits: 5 };
    Shape {
        n: N,
        sides: [vec![col(0), col(1)], vec![col(2), col(3)]],
    }
}

fn layout() -> Layout {
    Layout::with_extra_cells(LOG_SLICE + 1, 1, Cells::count(N)).unwrap()
}

/// Side 1 holds side 0's rows 1.. in a shuffled order, unless `break_row` changes one value.
fn oracle(layout: &Layout, seed: u64, break_row: bool) -> FieldBuffer<P> {
    let shape = shape();
    let mut rng = StdRng::seed_from_u64(seed);
    let rows = 1usize << N;
    let a: Vec<u128> = (0..rows)
        .map(|z| {
            if z == 0 {
                0
            } else {
                rng.random::<u32>() as u128
            }
        })
        .collect();
    let b: Vec<u128> = (0..rows)
        .map(|z| {
            if z == 0 {
                0
            } else {
                rng.random::<u32>() as u128
            }
        })
        .collect();
    let mut perm: Vec<usize> = (1..rows).collect();
    for i in (1..perm.len()).rev() {
        perm.swap(i, rng.random_range(0..=i));
    }
    let mut c = vec![0u128; rows];
    let mut d = vec![0u128; rows];
    for (z, &src) in perm.iter().enumerate() {
        c[z + 1] = a[src];
        d[z + 1] = b[src];
    }
    if break_row {
        d[5] ^= 1;
    }
    let mut elems = vec![B128::ZERO; layout.witness_capacity()];
    for (col, vals) in shape.sides.iter().flatten().zip([&a, &b, &c, &d]) {
        place_column(&mut elems, &shape, col, vals);
    }
    build_oracle(layout, &elems, &mut rng).unwrap()
}

fn proof(layout: &Layout, t: &FieldBuffer<P>) -> Vec<u8> {
    prove_multiset(layout, t, &shape(), StdRng::seed_from_u64(3)).unwrap()
}

#[test]
fn columns_round_trip_through_the_packing() {
    let layout = layout();
    let shape = shape();
    let mut rng = StdRng::seed_from_u64(1);
    for log_bits in [0, 3, 5, 7] {
        let col = Column { index: 1, log_bits };
        let s = Shape {
            n: N,
            sides: [vec![col], vec![col]],
        };
        let width = 1u32 << log_bits;
        let vals: Vec<u128> = (0..1 << N)
            .map(|_| {
                if width == 128 {
                    rng.random::<u128>()
                } else {
                    rng.random::<u128>() & ((1u128 << width) - 1)
                }
            })
            .collect();
        let mut elems = vec![B128::ZERO; layout.witness_capacity()];
        place_column(&mut elems, &s, &col, &vals);
        let t = build_oracle(&layout, &elems, &mut rng).unwrap();
        let back: Vec<u128> = read_column(&t, &s, &col)
            .into_iter()
            .map(u128::from)
            .collect();
        assert_eq!(back, vals, "log_bits {log_bits}");
    }
    assert!(shape.check(&layout).is_ok());
}

#[test]
fn a_permutation_is_accepted_and_every_claim_holds_on_t() {
    let layout = layout();
    let t = oracle(&layout, 1, false);
    let shape = shape();
    let cells = Cells::new(layout.extra_offset(), N);
    let mut transcript = ProverTranscript::new(Challenger::default());
    let gamma = B128::new(0x1234_5678);
    let alpha = B128::new(0x9abc_def0_1111);
    let claims = prove_gkr(&mut transcript, &t, &shape, &cells, gamma, alpha);
    assert_eq!(claims.len(), N + 1);
    for (j, c) in claims.iter().enumerate() {
        assert!(c.holds_on(&t), "claim {j}");
    }
    verify_multiset(&layout, &shape, proof(&layout, &t)).unwrap();
}

#[test]
fn unequal_multisets_are_rejected() {
    let layout = layout();
    let t = oracle(&layout, 2, true);
    let err = verify_multiset(&layout, &shape(), proof(&layout, &t))
        .unwrap_err()
        .to_string();
    assert!(err.contains("unequal roots"), "{err}");
}

#[test]
fn a_zero_delta_is_rejected() {
    let layout = layout();
    let t = oracle(&layout, 3, false);
    let cells = Cells::new(layout.extra_offset(), N);
    let mut values: Vec<B128> = t.iter_scalars().collect();
    values[cells.delta] = B128::ZERO;
    let t = FieldBuffer::from_values(&values);
    let err = verify_multiset(&layout, &shape(), proof(&layout, &t))
        .unwrap_err()
        .to_string();
    assert!(err.contains("zero root"), "{err}");
}

#[test]
fn forged_leaves_with_equal_roots_are_rejected() {
    // Unequal committed multisets, but the prover runs the GKR on side 0's leaves twice.
    let layout = layout();
    let t = oracle(&layout, 4, true);
    let forged = prove_multiset_on(
        &layout,
        &t,
        &shape(),
        StdRng::seed_from_u64(3),
        Some(|l| [l[0].clone(), l[0].clone()]),
    )
    .unwrap();
    assert!(verify_multiset(&layout, &shape(), forged).is_err());
}

#[test]
fn every_gkr_message_is_bound() {
    let layout = layout();
    let p = proof(&layout, &oracle(&layout, 5, false));
    let roots = 32;
    let first_layer = roots + 32;
    // Layer 0: mask sum, then one round of c0 + 4 coefficients, then e0, e1.
    let layer0_round = first_layer + 16;
    let layer0_e = layer0_round + 5 * 16;
    for (what, at) in [
        ("root", roots),
        ("mask sum", first_layer),
        ("round", layer0_round + 16),
        ("e0", layer0_e),
        ("e1", layer0_e + 16),
    ] {
        assert!(
            verify_multiset(&layout, &shape(), p_flip(&p, at)).is_err(),
            "{what} at {at}"
        );
    }
    let n = p.len();
    for at in [n / 3, n / 2] {
        assert!(
            verify_multiset(&layout, &shape(), p_flip(&p, at)).is_err(),
            "byte {at}"
        );
    }
}

fn p_flip(p: &[u8], at: usize) -> Vec<u8> {
    let mut q = p.to_vec();
    q[at] ^= 1;
    q
}

/// A tree whose large layers are recomputed from the bottom layer proves the same transcript as
/// the fully stored one, for one-chunk, boundary-sized and small chunks and for tables folded
/// early or late.
#[test]
fn streamed_trees_prove_the_stored_transcript() {
    let layout = layout();
    let t = oracle(&layout, 4, false);
    let cells = Cells::new(layout.extra_offset(), N);
    let mut rng = StdRng::seed_from_u64(9);
    let bottom: Vec<B128> = (0..1 << (N + 1)).map(|_| B128::random(&mut rng)).collect();
    let run = |tree: Tree| {
        let mut transcript = ProverTranscript::new(Challenger::default());
        let end = prove_tree(&mut transcript, &t, &cells, tree);
        (transcript.finalize(), end.point, end.cw, end.h_cw)
    };
    for one in [B128::ZERO, B128::ONE] {
        let want = run(Tree::stored(tree_layers(bottom.clone(), one == B128::ONE)));
        for (store_log, table_log, chunk_log) in [
            (1, 1, 1),
            (1, 1, N + 1),
            (3, 2, 2),
            (4, 5, N),
            (5, 3, 6),
            (5, 6, 7),
            (6, 7, 4),
            (N + 2, 4, 3),
        ] {
            let lim = Limits {
                store_log,
                table_log,
                chunk_log,
            };
            let got = run(Tree::streamed_with(&bottom, N, one, lim));
            assert!(got == want, "limits {store_log} {table_log} {chunk_log}");
        }
    }
}

#[test]
fn fold_in_place_equals_the_pairwise_fold() {
    let mut rng = StdRng::seed_from_u64(5);
    let r = B128::random(&mut rng);
    for log in [1, 5, 12, 13, 14, 17] {
        let t: Vec<B128> = (0..1 << log).map(|_| B128::random(&mut rng)).collect();
        let want: Vec<B128> = t
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| p[0] + r * (p[0] + p[1]))
            .collect();
        let mut got = t;
        fold_in_place(&mut got, r);
        assert!(got == want, "2^{log}");
    }
}
