use rand::{rngs::StdRng, SeedableRng};

use super::*;

fn layout() -> Layout {
    Layout::new(LOG_PAD + 1, 1).unwrap()
}

/// Three blocks of different sizes below the mask block (capacity 4032 at ell = 13).
const SPECS: [ClaimSpec; 3] = [
    ClaimSpec {
        log_len: 11,
        index: 0,
    },
    ClaimSpec {
        log_len: 10,
        index: 2,
    },
    ClaimSpec {
        log_len: 5,
        index: 100,
    },
];

fn oracle(layout: &Layout, seed: u64) -> FieldBuffer<P> {
    let mut rng = StdRng::seed_from_u64(seed);
    let witness: Vec<B128> = (0..layout.witness_capacity())
        .map(|_| B128::random(&mut rng))
        .collect();
    build_oracle(layout, &witness, &mut rng).unwrap()
}

fn proof(layout: &Layout, t: &FieldBuffer<P>) -> Vec<u8> {
    prove_batch(layout, t, &SPECS, StdRng::seed_from_u64(11)).unwrap()
}

fn rand_point(rng: &mut StdRng, n: usize) -> Vec<B128> {
    (0..n).map(|_| B128::random(&mut *rng)).collect()
}

/// Offsets of the prover messages after the 32-byte root, in 16-byte elements.
fn offsets(layout: &Layout) -> (usize, usize, usize, usize) {
    let claims = 32;
    let mask_sum = claims + 16 * SPECS.len();
    let rounds = mask_sum + 16;
    let beta = rounds + 32 * layout.n_bit_vars();
    (claims, mask_sum, rounds, beta)
}

fn flip(proof: &[u8], at: usize) -> Vec<u8> {
    let mut p = proof.to_vec();
    p[at] ^= 1;
    p
}

#[test]
fn round_trip_binds_each_claim_and_the_batched_point() {
    let layout = layout();
    let t = oracle(&layout, 1);
    let out = verify_batch(&layout, &SPECS, proof(&layout, &t)).unwrap();
    for (spec, (point, value)) in SPECS.iter().zip(&out.claims) {
        assert_eq!(
            *value,
            evaluate_bits_reference(&block_buffer(&t, spec), point)
        );
    }
    assert_eq!(out.t_at_point, evaluate_bits_reference(&t, &out.point));
}

#[test]
fn the_split_prover_matches_the_whole_cube_prover() {
    let layout = layout();
    let t = oracle(&layout, 2);
    let cube =
        prove_batch_with(&layout, &t, &SPECS, StdRng::seed_from_u64(11), Kind::Cube).unwrap();
    assert_eq!(proof(&layout, &t), cube);
}

#[test]
fn every_prover_message_is_bound() {
    let layout = layout();
    let p = proof(&layout, &oracle(&layout, 3));
    let (claims, mask_sum, rounds, beta) = offsets(&layout);
    let n = layout.n_bit_vars();
    let sites = [
        ("claim 0", claims),
        ("claim 2", claims + 32),
        ("mask sum", mask_sum),
        ("first round c0", rounds),
        ("first round c2", rounds + 16),
        ("bit/element boundary round", rounds + 32 * LOG_PACKING),
        ("last round", rounds + 32 * (n - 1) + 16),
        ("beta", beta),
        ("s_hat", beta + 16),
    ];
    for (what, at) in sites {
        assert!(
            verify_batch(&layout, &SPECS, flip(&p, at)).is_err(),
            "{what} at {at}"
        );
    }
}

#[test]
fn the_statement_and_transcript_are_bound() {
    let layout = layout();
    let p = proof(&layout, &oracle(&layout, 4));
    let mut other = SPECS;
    other[2].index += 1;
    assert!(verify_batch(&layout, &other, p.clone()).is_err());
    assert!(verify_batch(&layout, &SPECS[..2], p.clone()).is_err());
    let mut longer = p;
    longer.push(0);
    let err = verify_batch(&layout, &SPECS, longer)
        .unwrap_err()
        .to_string();
    assert!(err.starts_with("transcript"), "{err}");
}

#[test]
fn claim_blocks_cannot_reach_mask_or_pad() {
    let layout = layout();
    assert_eq!(layout.witness_capacity(), 4032);
    assert!(check_specs(
        &layout,
        &[ClaimSpec {
            log_len: 6,
            index: 62
        }]
    )
    .is_ok());
    assert!(check_specs(
        &layout,
        &[ClaimSpec {
            log_len: 6,
            index: 63
        }]
    )
    .is_err());
    assert!(check_specs(
        &layout,
        &[ClaimSpec {
            log_len: 12,
            index: 1
        }]
    )
    .is_err());
    assert!(check_specs(&layout, &[]).is_err());
}

#[test]
fn the_mask_block_holds_the_coefficients_and_its_relation_reads_only_them() {
    let layout = layout();
    let t = oracle(&layout, 5);
    let mask = batch_mask(&layout, &t);
    assert_eq!(1 + 3 * mask.g.len(), layout.n_mask());
    assert_eq!(
        layout.extra_offset(),
        layout.mask_offset() + layout.n_mask()
    );
    for j in layout.n_mask()..1 << layout.log_mask_block() {
        assert_eq!(
            t.get(layout.mask_offset() + j),
            B128::ZERO,
            "slack cell {j}"
        );
    }
    let mut rng = StdRng::seed_from_u64(0);
    let point = rand_point(&mut rng, layout.n_bit_vars());
    let transparent = mask_transparent(&layout, &point);
    assert!(layout.vanishes_on_pad(&transparent));
    let committed = mask_transparent_committed(&layout, &point);
    assert!(
        (0..1 << layout.log_elems).all(|i| committed.get(i) == commit_order(&transparent).get(i))
    );
    assert!((0..layout.mask_offset()).all(|i| transparent.get(i) == B128::ZERO));
    let inner: B128 = (0..1 << layout.log_elems)
        .map(|i| t.get(i) * transparent.get(i))
        .sum();
    assert_eq!(inner, mask.evaluate(&point));
}

#[test]
fn a_cell_term_reads_the_element_itself() {
    let layout = layout();
    let t = oracle(&layout, 6);
    let basis = basis_table();
    for i in [0, 17, 4000] {
        let e = t.get(i);
        let bits = u128::from(e);
        let rebuilt: B128 = (0..128)
            .filter(|b| bits >> b & 1 == 1)
            .map(|b| basis[b])
            .sum();
        assert_eq!(rebuilt, e, "element {i}");
        let s = B128::new(0x5555);
        assert_eq!(Term::cell(i, s).evaluate(&t), s * e);
    }
}
