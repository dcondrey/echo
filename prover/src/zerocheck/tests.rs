use rand::{rngs::StdRng, RngExt, SeedableRng};

use super::*;
use crate::gkr::{place_column, read_column};

const N: usize = 8;

fn shape() -> ZeroShape {
    // A * B + E = 0 in GF(2^128): A, B 32-bit, E a full field element.
    ZeroShape {
        n: N,
        columns: vec![
            Column {
                index: 0,
                log_bits: 5,
            },
            Column {
                index: 1,
                log_bits: 5,
            },
            Column {
                index: 1,
                log_bits: 7,
            },
        ],
        shifted: vec![],
        transparent: vec![],
        constraints: vec![Constraint {
            degree: 2,
            eval: |v| v[0] * v[1] + v[2],
        }],
    }
}

fn layout() -> Layout {
    Layout::with_extra_cells(LOG_SLICE + 1, 1, ZCells::count(&shape())).unwrap()
}

fn oracle(layout: &Layout, seed: u64, break_row: Option<usize>) -> FieldBuffer<P> {
    let shape = shape();
    let s = Shape {
        n: N,
        sides: [shape.columns.clone(), vec![]],
    };
    let mut rng = StdRng::seed_from_u64(seed);
    let a: Vec<u128> = (0..1 << N).map(|_| rng.random::<u32>() as u128).collect();
    let b: Vec<u128> = (0..1 << N).map(|_| rng.random::<u32>() as u128).collect();
    let mut e: Vec<u128> = a
        .iter()
        .zip(&b)
        .map(|(&x, &y)| u128::from(B128::new(x) * B128::new(y)))
        .collect();
    if let Some(z) = break_row {
        e[z] ^= 1;
    }
    let mut elems = vec![B128::ZERO; layout.witness_capacity()];
    for (c, vals) in shape.columns.iter().zip([&a, &b, &e]) {
        place_column(&mut elems, &s, c, vals);
    }
    build_oracle(layout, &elems, &mut rng).unwrap()
}

fn proof(layout: &Layout, t: &FieldBuffer<P>) -> Vec<u8> {
    prove_zero(layout, t, &shape(), StdRng::seed_from_u64(3)).unwrap()
}

#[test]
fn a_satisfied_constraint_verifies_and_every_claim_holds_on_t() {
    let layout = layout();
    let t = oracle(&layout, 1, None);
    let cells = ZCells::new(layout.extra_offset(), &shape());
    let mut transcript = ProverTranscript::new(Challenger::default());
    let claims = prove_zerocheck(&mut transcript, &t, &shape(), &cells);
    assert_eq!(claims.len(), 1 + shape().columns.len());
    for (k, c) in claims.iter().enumerate() {
        assert!(c.holds_on(&t), "claim {k}");
    }
    verify_zero(&layout, &shape(), proof(&layout, &t)).unwrap();
}

#[test]
fn one_violated_row_is_rejected() {
    let layout = layout();
    for z in [0, 77, (1 << N) - 1] {
        let t = oracle(&layout, 2, Some(z));
        assert!(
            verify_zero(&layout, &shape(), proof(&layout, &t)).is_err(),
            "row {z}"
        );
    }
}

#[test]
fn every_zerocheck_message_is_bound() {
    let layout = layout();
    let p = proof(&layout, &oracle(&layout, 4, None));
    let d = shape().mask_degree();
    let start = 32;
    let stars = start + 16 + N * 16 * d;
    for (what, at) in [
        ("mask sum", start),
        ("round 0", start + 16),
        ("last round", stars - 16),
        ("star 0", stars),
        ("star 2", stars + 32),
    ] {
        let mut q = p.clone();
        q[at] ^= 1;
        assert!(verify_zero(&layout, &shape(), q).is_err(), "{what} at {at}");
    }
}

/// `A(z+1) = A(z)^2` on all but the last row, and `B(z) in {0, 1}`, batched by one `lambda`.
fn transition_shape() -> ZeroShape {
    ZeroShape {
        n: N,
        columns: vec![
            Column {
                index: 0,
                log_bits: 7,
            },
            Column {
                index: 1,
                log_bits: 7,
            },
        ],
        shifted: vec![0],
        transparent: vec![NOT_LAST],
        constraints: vec![
            Constraint {
                degree: 3,
                eval: |v| v[3] * (v[2] + v[0] * v[0]),
            },
            Constraint {
                degree: 2,
                eval: |v| v[1] * (v[1] + B128::ONE),
            },
        ],
    }
}

fn transition_oracle(
    layout: &Layout,
    seed: u64,
    break_a: Option<usize>,
    break_b: Option<usize>,
) -> FieldBuffer<P> {
    let shape = transition_shape();
    let s = Shape {
        n: N,
        sides: [shape.columns.clone(), vec![]],
    };
    let mut rng = StdRng::seed_from_u64(seed);
    let mut a = vec![B128::random(&mut rng)];
    for z in 1..1 << N {
        a.push(a[z - 1] * a[z - 1]);
    }
    let mut a: Vec<u128> = a.into_iter().map(u128::from).collect();
    let mut b: Vec<u128> = (0..1 << N).map(|_| rng.random::<bool>() as u128).collect();
    if let Some(z) = break_a {
        a[z] ^= 1 << 64;
    }
    if let Some(z) = break_b {
        b[z] = 3;
    }
    let mut elems = vec![B128::ZERO; layout.witness_capacity()];
    for (c, vals) in shape.columns.iter().zip([&a, &b]) {
        place_column(&mut elems, &s, c, vals);
    }
    build_oracle(layout, &elems, &mut rng).unwrap()
}

#[test]
fn shifted_terms_read_the_next_row_across_packed_elements() {
    let layout = layout();
    let t = oracle(&layout, 5, None);
    let s = Shape {
        n: N,
        sides: [shape().columns.clone(), vec![]],
    };
    let mut rng = StdRng::seed_from_u64(6);
    let point: Vec<B128> = (0..N).map(|_| B128::random(&mut rng)).collect();
    let eqp = eq_scalars(&point);
    for c in &shape().columns {
        let col = read_column(&t, &s, c);
        let want: B128 = (0..(1 << N) - 1).map(|z| col[z + 1] * eqp[z]).sum();
        let got: B128 = shifted_terms(N, c, &point, B128::ONE)
            .iter()
            .map(|term| term.evaluate(&t))
            .sum();
        assert_eq!(got, want, "column {c:?}");
    }
}

#[test]
fn batched_transition_and_public_columns_verify_and_violations_reject() {
    let shape = transition_shape();
    let layout = Layout::with_extra_cells(LOG_SLICE + 1, 1, ZCells::count(&shape)).unwrap();
    let t = transition_oracle(&layout, 7, None, None);
    let cells = ZCells::new(layout.extra_offset(), &shape);
    let mut transcript = ProverTranscript::new(Challenger::default());
    for (k, c) in prove_zerocheck(&mut transcript, &t, &shape, &cells)
        .iter()
        .enumerate()
    {
        assert!(c.holds_on(&t), "claim {k}");
    }
    let prove =
        |t: &FieldBuffer<P>| prove_zero(&layout, t, &shape, StdRng::seed_from_u64(8)).unwrap();
    verify_zero(&layout, &shape, prove(&t)).unwrap();
    for z in [0, 77, (1 << N) - 1] {
        let bad = transition_oracle(&layout, 7, Some(z), None);
        assert!(
            verify_zero(&layout, &shape, prove(&bad)).is_err(),
            "transition broken at row {z}"
        );
        let bad = transition_oracle(&layout, 7, None, Some(z));
        assert!(
            verify_zero(&layout, &shape, prove(&bad)).is_err(),
            "booleanity broken at row {z}"
        );
    }
}
