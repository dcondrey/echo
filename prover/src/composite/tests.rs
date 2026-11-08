use super::*;

fn proof(layout: &Layout, fault: Fault) -> Vec<u8> {
    let t = toy_oracle(layout, 1, fault).unwrap();
    prove(layout, &t, &toy_statement(), StdRng::seed_from_u64(2)).unwrap()
}

#[test]
fn the_toy_round_trips_and_its_proof_is_deterministic_in_the_rng() {
    let layout = toy_layout().unwrap();
    let p = proof(&layout, Fault::None);
    assert_eq!(p, proof(&layout, Fault::None));
    verify(&layout, &toy_statement(), p).unwrap();
}

#[test]
fn a_broken_multiset_or_constraint_is_rejected() {
    let layout = toy_layout().unwrap();
    for fault in [Fault::Multiset, Fault::Constraint] {
        let err = verify(&layout, &toy_statement(), proof(&layout, fault)).unwrap_err();
        assert!(!err.to_string().is_empty(), "{fault:?}");
    }
}

#[test]
fn every_region_of_the_proof_is_bound() {
    let layout = toy_layout().unwrap();
    let p = proof(&layout, Fault::None);
    for k in 1..16 {
        let at = 32 + (p.len() - 33) * k / 16;
        let mut q = p.clone();
        q[at] ^= 1;
        assert!(
            verify(&layout, &toy_statement(), q).is_err(),
            "byte {at} of {}",
            p.len()
        );
    }
    let mut longer = p;
    longer.push(0);
    assert!(verify(&layout, &toy_statement(), longer).is_err());
}

#[test]
fn the_allocator_gives_each_instance_disjoint_cells_after_the_batching_mask() {
    let layout = toy_layout().unwrap();
    let st = toy_statement();
    let r = st.regions(&layout);
    let g = &r.multisets[0];
    let z = &r.zerochecks[0];
    assert_eq!(g.delta, layout.extra_offset());
    assert_eq!(z.r, layout.extra_offset() + Cells::count(TOY_N));
    assert_eq!(r.end, layout.extra_offset() + layout.extra_cells);
    assert!(r.end <= 1 << layout.log_elems);
    assert!(layout.extra_offset() + layout.extra_cells <= layout.batch_offset());
}

#[test]
fn a_different_statement_rejects_the_proof() {
    let layout = toy_layout().unwrap();
    let p = proof(&layout, Fault::None);
    let mut st = toy_statement();
    st.zerochecks[0].constraints.pop();
    assert!(verify(&layout, &st, p.clone()).is_err());
    let mut st = toy_statement();
    st.multisets[0].sides.swap(0, 1);
    assert!(verify(&layout, &st, p).is_err());
}

/// The committed draft vectors still verify to their recorded verdicts.
#[test]
fn committed_vectors_keep_their_verdicts() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../spec/ietf/vectors/echo-composite-toy.json"
    );
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let layout = toy_layout().unwrap();
    let st = toy_statement();
    let unhex = |s: &str| {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect::<Vec<u8>>()
    };
    assert_eq!(
        doc["statement_hex"].as_str().unwrap(),
        observe_statement(&layout, &st)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect::<String>()
    );
    let vectors = doc["vectors"].as_array().unwrap();
    let valid = unhex(vectors[0]["proof_hex"].as_str().unwrap());
    for v in vectors {
        let proof = match (v["proof_hex"].as_str(), v["flip"].as_u64()) {
            (Some(h), _) => unhex(h),
            (None, Some(at)) => {
                let mut p = valid.clone();
                p[at as usize] ^= 1;
                p
            }
            _ => panic!("vector {v}"),
        };
        let accept = verify(&layout, &st, proof).is_ok();
        assert_eq!(accept, v["verdict"] == "accept", "{}", v["name"]);
    }
}
