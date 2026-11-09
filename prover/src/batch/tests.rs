use rand::{SeedableRng, rngs::StdRng};

use super::*;

fn layout() -> Layout {
    Layout::new(LOG_SLICE + 1, 1).unwrap()
}

/// Three blocks of different sizes below the top slice (capacity 8192 at ell = 14).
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
    assert_eq!(layout.witness_capacity(), 8192);
    assert!(
        check_specs(
            &layout,
            &[ClaimSpec {
                log_len: 6,
                index: 127
            }]
        )
        .is_ok()
    );
    assert!(
        check_specs(
            &layout,
            &[ClaimSpec {
                log_len: 6,
                index: 128
            }]
        )
        .is_err()
    );
    assert!(
        check_specs(
            &layout,
            &[ClaimSpec {
                log_len: 13,
                index: 1
            }]
        )
        .is_err()
    );
    assert!(check_specs(&layout, &[]).is_err());
}

#[test]
fn the_batch_block_holds_the_coefficients_and_its_relation_reads_only_them() {
    let layout = layout();
    let t = oracle(&layout, 5);
    let mask = batch_mask(&layout, &t);
    assert_eq!(1 + 3 * mask.g.len(), layout.n_batch());
    assert_eq!(layout.extra_offset(), layout.mask_offset());
    assert_eq!(layout.mask_offset(), layout.batch_offset());
    assert_eq!(layout.batch_offset() + (1 << LOG_PAD), layout.pad_offset());
    for j in layout.n_batch()..1 << LOG_PAD {
        assert_eq!(
            t.get(layout.batch_offset() + j),
            B128::ZERO,
            "slack cell {j}"
        );
    }
    let mut rng = StdRng::seed_from_u64(0);
    let point = rand_point(&mut rng, layout.n_bit_vars());
    let transparent = mask_transparent(&layout, &point);
    assert!((layout.pad_offset()..1 << layout.log_elems).all(|i| transparent.get(i) == B128::ZERO));
    assert!(
        (layout.batch_offset() + layout.n_batch()..layout.pad_offset())
            .all(|i| transparent.get(i) == B128::ZERO)
    );
    let committed = mask_transparent_committed(&layout, &point);
    assert!(
        (0..1 << layout.log_elems).all(|i| committed.get(i) == commit_order(&transparent).get(i))
    );
    assert!((0..layout.batch_offset()).all(|i| transparent.get(i) == B128::ZERO));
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

/// The slice lemma on the real summand prover: with the challenges fixed, a change in the top slice
/// (a pad element or a batching-mask cell) leaves every round before the first slice coordinate
/// unchanged and changes each later round by `tau * prod r_j * X * W(r, X, 1, .., 1)`, so only
/// through the slice's bit multilinear `tau` at the bound low coordinates: the constant
/// coefficient never moves, the first slice round moves as `X (1 + X)` times one value, and two
/// different slice changes move every round in the ratio of their `tau`. A change in a claimed
/// extra cell is seen from the first round.
#[test]
fn the_summand_meets_the_slice_only_in_its_top_rounds_and_only_through_tau() {
    let layout = Layout::with_extra_cells(LOG_SLICE + 3, 1, 100).unwrap();
    let t = oracle(&layout, 9);
    let mut rng = StdRng::seed_from_u64(1);
    let mut claims: Vec<Claim> = SPECS
        .iter()
        .map(|&spec| {
            let term = eval_term(
                spec,
                rand_point(&mut rng, LOG_PACKING),
                rand_point(&mut rng, spec.log_len),
            );
            let value = term.evaluate(&t);
            Claim {
                terms: vec![term],
                value,
            }
        })
        .collect();
    let cell = layout.extra_offset() + 3;
    claims.push(Claim {
        terms: vec![Term::cell(cell, B128::ONE)],
        value: t.get(cell),
    });
    let mu = B128::random(&mut rng);
    let challenges = rand_point(&mut rng, layout.n_bit_vars());
    let rounds = |oracle: &FieldBuffer<P>| -> Vec<Vec<B128>> {
        let (terms, _) = weighted_terms(&claims, mu);
        let mut prover = BatchProver::new(&layout, oracle, terms);
        challenges
            .iter()
            .map(|&r| {
                let coeffs = prover.round();
                prover.bind(r);
                coeffs
            })
            .collect()
    };
    let base = rounds(&t);
    let altered = |at: usize, delta: B128| {
        let mut t2 = t.clone();
        t2.set(at, t2.get(at) + delta);
        rounds(&t2)
    };
    // The change in `tau = sum_{x in slice} eq(r_<first, x_<first) T_bits(x)` when element `at`
    // changes by `delta`: the bits of `delta` flip at the element's low coordinates.
    let d_tau = |at: usize, delta: B128| -> B128 {
        let (bits, elems) = challenges.split_at(LOG_PACKING);
        let flipped: B128 = (0..128)
            .filter(|b| u128::from(delta) >> b & 1 == 1)
            .map(|b| eq_index(bits, b))
            .sum();
        flipped * eq_index(&elems[..LOG_SLICE], at & ((1 << LOG_SLICE) - 1))
    };
    let first = LOG_PACKING + LOG_SLICE;
    let changes = [
        (layout.pad_offset() + 77, B128::new(0x1234567)),
        (layout.batch_offset() + 5, B128::new(0xfedcba9876543210)),
    ];
    let diffs: Vec<Vec<Vec<B128>>> = changes
        .iter()
        .map(|&(at, delta)| {
            let alt = altered(at, delta);
            for i in 0..first {
                assert_eq!(base[i], alt[i], "round {i} reads slice element {at}");
            }
            (0..layout.n_bit_vars())
                .map(|i| base[i].iter().zip(&alt[i]).map(|(b, a)| *b + *a).collect())
                .collect()
        })
        .collect();
    for (d, &(at, _)) in diffs.iter().zip(&changes) {
        assert!(
            (first..layout.n_bit_vars()).any(|i| d[i].iter().any(|c| *c != B128::ZERO)),
            "the top rounds do read slice element {at}"
        );
        for (i, di) in d.iter().enumerate().take(layout.n_bit_vars()).skip(first) {
            assert_eq!(di[0], B128::ZERO, "round {i}: constant coefficient");
        }
        assert_eq!(d[first][1], d[first][2], "round {first} moves as X (1 + X)");
    }
    let (tau0, tau1) = (
        d_tau(changes[0].0, changes[0].1),
        d_tau(changes[1].0, changes[1].1),
    );
    assert!(tau0 != B128::ZERO && tau1 != B128::ZERO && tau0 != tau1);
    let rounds = diffs[0].iter().zip(&diffs[1]).enumerate();
    for (i, (d0, d1)) in rounds.take(layout.n_bit_vars()).skip(first) {
        for (c, (x, y)) in d0.iter().zip(d1).enumerate().take(3) {
            assert_eq!(
                *x * tau1,
                *y * tau0,
                "round {i} coefficient {c}: the slice enters only through tau"
            );
        }
    }
    let alt = altered(cell, B128::ONE);
    assert_ne!(
        base[0], alt[0],
        "a claimed cell is read from the first round"
    );
}

/// Streaming the first element rounds in small chunks gives the rounds of the whole tables.
#[test]
fn streamed_element_rounds_match_the_whole_tables() {
    let layout = layout();
    let t = oracle(&layout, 5);
    let mut rng = StdRng::seed_from_u64(7);
    let claims: Vec<Claim> = SPECS
        .iter()
        .map(|&spec| {
            let term = eval_term(
                spec,
                rand_point(&mut rng, LOG_PACKING),
                rand_point(&mut rng, spec.log_len),
            );
            let value = term.evaluate(&t);
            Claim {
                terms: vec![term],
                value,
            }
        })
        .collect();
    // terms sharing a bit point, and cell terms, are one summand of the bit rounds
    let mut claims = claims;
    let shared = rand_point(&mut rng, LOG_PACKING);
    let mut extra: Vec<Term> = SPECS[..2]
        .iter()
        .map(|&spec| {
            Term::single(
                spec,
                BitPart::Eq(shared.clone()),
                rand_point(&mut rng, spec.log_len),
            )
        })
        .collect();
    extra.extend([7, 100, 3].map(|cell| Term::cell(cell, B128::random(&mut rng))));
    claims.push(Claim {
        terms: extra,
        value: B128::ZERO,
    });
    let mu = B128::random(&mut rng);
    let challenges = rand_point(&mut rng, layout.n_bit_vars());
    let rounds = |log_table: usize, log_chunk: usize| -> Vec<Vec<B128>> {
        let (terms, _) = weighted_terms(&claims, mu);
        let mut prover = if log_table == usize::MAX {
            BatchProver::cube(&layout, &t, terms)
        } else {
            BatchProver::new(&layout, &t, terms)
        };
        prover.log_table = log_table;
        prover.log_chunk = log_chunk;
        challenges
            .iter()
            .map(|&r| {
                let coeffs = prover.round();
                prover.bind(r);
                coeffs
            })
            .collect()
    };
    let want = rounds(usize::MAX, LOG_ELEM_CHUNK);
    assert_eq!(rounds(layout.log_elems, LOG_ELEM_CHUNK), want);
    for log_chunk in [1, 3, 7, layout.log_elems] {
        for n_stream in 1..=log_chunk {
            assert_eq!(
                rounds(layout.log_elems - n_stream, log_chunk),
                want,
                "chunk 2^{log_chunk}, {n_stream} streamed rounds"
            );
        }
    }
}
