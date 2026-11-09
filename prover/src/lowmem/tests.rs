use super::*;
use crate::build_oracle;

fn random_t(layout: &Layout, seed: u64) -> FieldBuffer<P> {
    let mut rng = StdRng::seed_from_u64(seed);
    let witness: Vec<B128> = (0..layout.witness_capacity())
        .map(|_| B128::random(&mut rng))
        .collect();
    build_oracle(layout, &witness, &mut rng).unwrap()
}

fn assert_same(what: &str, reference: &[u8], got: &[u8]) {
    let n = reference.len().min(got.len());
    if let Some(at) = (0..n).find(|&i| reference[i] != got[i]) {
        panic!(
            "{what}: first differing byte {at} of {} / {}",
            reference.len(),
            got.len()
        );
    }
    assert_eq!(
        reference.len(),
        got.len(),
        "{what}: one proof is a prefix of the other"
    );
}

fn cfg(chunk_log: usize, accumulators: usize, keep: usize, stream_rounds: usize) -> Config {
    Config {
        salted: false,
        mask: MaskKind::ParRand,
        chunk_log,
        accumulators,
        keep,
        stream_rounds,
    }
}

fn has_repeat(q: &[usize]) -> bool {
    let mut s = q.to_vec();
    s.sort_unstable();
    s.windows(2).any(|w| w[0] == w[1])
}

/// Upstream and lowmem (ParRand) emit identical bytes across chunk sizes, accumulator counts,
/// retained depths and streamed-round counts, including a seed whose queries repeat an index.
#[test]
fn paired_equality() {
    let layout = Layout::new(14, 1).unwrap();
    let t = random_t(&layout, 1);
    let cells = random_mask_cells(&layout, 2);
    // A seed with a repeated query index (asserted, not assumed).
    let seed = (0u64..)
        .find(|&s| {
            let p = lowmem_prove(&layout, &t, s, &cells, cfg(14, 1, 0, 4)).unwrap();
            has_repeat(&p.finished.unwrap().queries)
        })
        .unwrap();
    let reference = reference_prove(&layout, &t, seed, &cells).unwrap();
    verify_open(
        &layout,
        reference.proof.clone(),
        &cells,
        mask_claim(&t, &cells),
    )
    .expect("the reference proof verifies");
    for (cs, k, keep, ks) in [
        (14, 1, 0, 4),
        (13, 1, 100, 2),
        (9, 3, 6, 4),
        (5, 8, 0, 1),
        (3, 16, 9, 12),
        (0, 1024, 0, 3),
    ] {
        let p = lowmem_prove(&layout, &t, seed, &cells, cfg(cs, k, keep, ks)).unwrap();
        assert!(has_repeat(&p.finished.as_ref().unwrap().queries));
        assert_same(
            &format!("l=14 cs={cs} k={k} keep={keep} ks={ks}"),
            &reference.proof,
            &p.proof,
        );
    }
    for (l, cs, k, keep, ks) in [(15, 8, 4, 100, 4), (16, 10, 2, 0, 5), (16, 16, 1, 3, 4)] {
        let layout = Layout::new(l, 1).unwrap();
        let t = random_t(&layout, 10 + l as u64);
        let cells = random_mask_cells(&layout, 3);
        let seed = 100 + l as u64;
        let reference = reference_prove(&layout, &t, seed, &cells).unwrap();
        let p = lowmem_prove(&layout, &t, seed, &cells, cfg(cs, k, keep, ks)).unwrap();
        assert_same(&format!("l={l} cs={cs}"), &reference.proof, &p.proof);
    }
}

/// The production Stream source's proofs pass the unchanged verifier, and a wrong claim fails.
#[test]
fn stream_proofs_verify() {
    for l in [14usize, 16] {
        let layout = Layout::new(l, 1).unwrap();
        let t = random_t(&layout, 7 + l as u64);
        let cells = random_mask_cells(&layout, 5);
        let cfg = Config {
            chunk_log: l - 3,
            accumulators: 2,
            ..Config::default()
        };
        let p = lowmem_prove(&layout, &t, 0x57ea_u64 + l as u64, &cells, cfg).unwrap();
        let claim = mask_claim(&t, &cells);
        verify_open(&layout, p.proof.clone(), &cells, claim).expect("verifies");
        assert!(verify_open(&layout, p.proof, &cells, claim + B128::ONE).is_err());
    }
}
