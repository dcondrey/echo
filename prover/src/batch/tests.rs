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
    let cube = prove_with(&layout, &t, &SPECS, StdRng::seed_from_u64(11), Engine::cube).unwrap();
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
    let mask = Mask::from_oracle(&layout, &t);
    assert_eq!(1 + 3 * mask.g.len(), layout.n_mask());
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
    assert!((0..layout.mask_offset()).all(|i| transparent.get(i) == B128::ZERO));
    let inner: B128 = (0..1 << layout.log_elems)
        .map(|i| t.get(i) * transparent.get(i))
        .sum();
    assert_eq!(inner, mask.evaluate(&point));
}

/// `sum over x_(>i) of f(r_(<i), X, x_(>i))` by brute force.
fn cube_round(f: impl Fn(&[B128]) -> B128, bound: &[B128], x: B128, v: usize) -> B128 {
    let rest = v - bound.len() - 1;
    (0..1usize << rest)
        .map(|b| {
            let mut pt = bound.to_vec();
            pt.push(x);
            pt.extend((0..rest).map(|j| {
                if b >> j & 1 == 1 {
                    B128::ONE
                } else {
                    B128::ZERO
                }
            }));
            f(&pt)
        })
        .sum()
}

fn eval3(c: [B128; 3], x: B128) -> B128 {
    c[0] + x * (c[1] + x * c[2])
}

#[test]
fn the_staircase_rounds_match_brute_force_and_every_round_depends_on_the_mask() {
    let v = 5;
    let mut rng = StdRng::seed_from_u64(9);
    let mask = Mask {
        c: B128::random(&mut rng),
        g: (0..v)
            .map(|_| std::array::from_fn(|_| B128::random(&mut rng)))
            .collect(),
    };
    let other = Mask {
        c: B128::random(&mut rng),
        g: (0..v)
            .map(|_| std::array::from_fn(|_| B128::random(&mut rng)))
            .collect(),
    };
    let xs = [B128::ZERO, B128::ONE, B128::new(2), B128::new(0x1234)];
    let total = cube_round(|p| mask.evaluate(p), &[], B128::ZERO, v)
        + cube_round(|p| mask.evaluate(p), &[], B128::ONE, v);
    assert_eq!(total, mask.sum());

    let point = rand_point(&mut rng, v);
    let (mut acc, mut acc_other) = (mask.c, other.c);
    for i in 0..v {
        let round = mask.round(i, acc);
        for &x in &xs {
            assert_eq!(
                eval3(round, x),
                cube_round(|p| mask.evaluate(p), &point[..i], x, v),
                "round {i}"
            );
        }
        assert_ne!(
            round,
            other.round(i, acc_other),
            "round {i} must depend on the mask"
        );
        acc = acc * point[i] + mask.g_at(i, point[i]);
        acc_other = acc_other * point[i] + other.g_at(i, point[i]);
    }
    assert_eq!(acc, mask.evaluate(&point));
    let flat: Vec<B128> = std::iter::once(mask.c)
        .chain(mask.g.iter().flatten().copied())
        .collect();
    let dot: B128 = Mask::weights(&point)
        .iter()
        .zip(&flat)
        .map(|(w, c)| *w * *c)
        .sum();
    assert_eq!(dot, acc);
}

#[test]
fn control_a_plain_separable_mask_hides_only_the_last_round() {
    // g(x) = c + sum_i g_i(x_i) leaves every round before the last unmasked in X.
    let v = 5;
    let mut rng = StdRng::seed_from_u64(10);
    let c = B128::random(&mut rng);
    let g: Vec<[B128; 3]> = (0..v)
        .map(|_| std::array::from_fn(|_| B128::random(&mut rng)))
        .collect();
    let plain = |p: &[B128]| {
        c + p
            .iter()
            .zip(&g)
            .map(|(&x, gi)| gi[0] + x * (gi[1] + x * gi[2]))
            .sum::<B128>()
    };
    let point = rand_point(&mut rng, v);
    // Before the last round the X-dependent part is zero; round v - 2 alone gets the constant
    // g_(v-1)(0) + g_(v-1)(1), from the one free variable left.
    for i in 0..v - 1 {
        let at0 = cube_round(plain, &point[..i], B128::ZERO, v);
        for x in [B128::ONE, B128::new(7)] {
            assert_eq!(cube_round(plain, &point[..i], x, v), at0, "round {i}");
        }
        let expect = if i == v - 2 { g[v - 1][1] + g[v - 1][2] } else { B128::ZERO };
        assert_eq!(at0, expect, "round {i}");
    }
    let last = &point[..v - 1];
    assert_ne!(cube_round(plain, last, B128::new(7), v), cube_round(plain, last, B128::ZERO, v));
}
