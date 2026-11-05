use rand::{RngExt, SeedableRng, rngs::StdRng};

use super::*;
use crate::gkr::place_column;

const N: usize = 8;

fn shape() -> ZeroShape {
    // A * B + E = 0 in GF(2^128): A, B 32-bit, E a full field element.
    ZeroShape {
        n: N,
        columns: vec![Column { index: 0, log_bits: 5 }, Column { index: 1, log_bits: 5 }, Column { index: 1, log_bits: 7 }],
        constraint: Constraint { degree: 2, eval: |v| v[0] * v[1] + v[2] },
    }
}

fn layout() -> Layout {
    Layout::with_extra_cells(LOG_PAD + 1, 1, ZCells::count(&shape())).unwrap()
}

fn oracle(layout: &Layout, seed: u64, break_row: Option<usize>) -> FieldBuffer<P> {
    let shape = shape();
    let s = Shape { n: N, sides: [shape.columns.clone(), vec![]] };
    let mut rng = StdRng::seed_from_u64(seed);
    let a: Vec<u128> = (0..1 << N).map(|_| rng.random::<u32>() as u128).collect();
    let b: Vec<u128> = (0..1 << N).map(|_| rng.random::<u32>() as u128).collect();
    let mut e: Vec<u128> = a.iter().zip(&b).map(|(&x, &y)| u128::from(B128::new(x) * B128::new(y))).collect();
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
        assert!(verify_zero(&layout, &shape(), proof(&layout, &t)).is_err(), "row {z}");
    }
}

#[test]
fn every_zerocheck_message_is_bound() {
    let layout = layout();
    let p = proof(&layout, &oracle(&layout, 4, None));
    let d = shape().mask_degree();
    let start = 32;
    let stars = start + 16 + N * 16 * d;
    for (what, at) in [("mask sum", start), ("round 0", start + 16), ("last round", stars - 16), ("star 0", stars), ("star 2", stars + 32)] {
        let mut q = p.clone();
        q[at] ^= 1;
        assert!(verify_zero(&layout, &shape(), q).is_err(), "{what} at {at}");
    }
}
