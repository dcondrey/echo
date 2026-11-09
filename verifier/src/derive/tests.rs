use super::*;
use serde_json::json;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The seven fixture statements of `spec/ietf/vectors/echo-description-shapes.json`.
#[test]
fn the_vectors_reproduce_their_digests() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../spec/ietf/vectors/echo-description-shapes.json"
    );
    let doc: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let vectors = doc["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), 7);
    for v in vectors {
        let sh = Shape::from_json(&v["shape"]).unwrap();
        let d = derive_with_profile(&sh, true);
        let bytes = crate::statement::description_bytes(&d.rel);
        assert_eq!(
            bytes.len() as u64,
            v["description_bytes"].as_u64().unwrap(),
            "{}",
            v["fixture"]
        );
        assert_eq!(
            hex(&d.description_digest()),
            v["description_digest"].as_str().unwrap(),
            "{}",
            v["fixture"]
        );
    }
}

#[test]
fn current_vectors_reproduce_their_digests() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../spec/ietf/vectors/echo-description-shapes-r8.json"
    );
    let doc: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    for v in doc["vectors"].as_array().unwrap() {
        let d = derive(&Shape::from_json(&v["shape"]).unwrap());
        assert_eq!(
            hex(&d.description_digest()),
            v["description_digest"].as_str().unwrap()
        );
        assert_eq!(
            crate::statement::description_bytes(&d.rel).len() as u64,
            v["description_bytes"].as_u64().unwrap()
        );
    }
}

fn base() -> Shape {
    Shape {
        e: 2,
        c: 512,
        f: 3,
        k: 9,
        n: 2,
        p0: 0,
        p1: 1,
        foc: true,
        nb: 3,
        rb: 128,
    }
}

#[test]
fn active_record_trailers_are_zero_and_legacy_is_explicit() {
    let current = derive(&base());
    let legacy = derive_with_profile(&base(), true);
    assert_ne!(current.description_digest(), legacy.description_digest());
    let di = current
        .rel
        .domains
        .iter()
        .position(|d| d.name == "rblk")
        .unwrap();
    let col = |name: &str| {
        current.col_names[di]
            .iter()
            .position(|c| c == name)
            .unwrap()
    };
    let active = col("active");
    let start = col("block.0");
    let added = &current.rel.domains[di].rels[legacy.rel.domains[di].rels.len()..];
    assert_eq!(added.len(), 48);
    for bit in 1295..=1344 {
        for enabled in [false, true] {
            let value = |form: &Form| {
                form.0.iter().fold(form.1, |acc, &(c, shift)| {
                    assert_eq!(shift, 0);
                    acc ^ (c == active && enabled || c == start + bit)
                })
            };
            let rejects = added
                .iter()
                .any(|[a, b, c]| value(a) & value(b) != value(c));
            assert_eq!(
                rejects,
                enabled && (1296..1344).contains(&bit),
                "bit {bit}, active {enabled}"
            );
        }
    }
}

#[test]
fn lookup_repetitions_use_the_same_committed_multiplicities() {
    let current = derive(&base());
    let legacy = derive_with_profile(&base(), true);
    assert_eq!(current.rel.lookups.len(), 2 * legacy.rel.lookups.len());
    let (first, second) = current.rel.lookups.split_at(legacy.rel.lookups.len());
    for (a, b) in first.iter().zip(second) {
        let mut expected = a.clone();
        expected.name.push_str(".repeat");
        assert_eq!(&expected, b);
    }
}

fn big() -> Shape {
    Shape {
        e: 100_000,
        k: 1,
        f: 169_007,
        nb: 76_194,
        n: 101,
        p0: 55_825,
        p1: 55_825,
        rb: 16_384,
        ..base()
    }
}

#[track_caller]
fn ok(sh: Shape) {
    sh.validate().unwrap_or_else(|e| panic!("{sh:?}: {e:#}"));
}

#[track_caller]
fn bad(sh: Shape, why: &str) {
    let e = sh.validate().expect_err(&format!("{sh:?} accepted"));
    assert!(format!("{e:#}").contains(why), "{e:#} lacks {why:?}");
}

#[test]
fn bounds_on_the_event_count() {
    ok(Shape { e: 99_999, ..big() });
    ok(big());
    bad(
        Shape {
            e: 100_001,
            ..big()
        },
        "E = 100001",
    );
}

#[test]
fn bounds_on_the_content_class() {
    ok(Shape { c: 64, ..base() });
    ok(Shape {
        c: 1 << 24,
        ..base()
    });
    bad(Shape { c: 32, ..base() }, "C = 32");
    bad(Shape { c: 63, ..base() }, "C = 63");
    bad(Shape { c: 65, ..base() }, "C = 65");
    bad(
        Shape {
            c: (1 << 24) - 1,
            ..base()
        },
        "power of two",
    );
    bad(
        Shape {
            c: (1 << 24) + 1,
            ..base()
        },
        "power of two",
    );
    bad(
        Shape {
            c: 1 << 25,
            ..base()
        },
        "C = ",
    );
    bad(Shape { c: 0, ..base() }, "C = 0");
}

#[test]
fn bounds_on_the_final_length() {
    let at = |f| Shape {
        f,
        p0: 0,
        p1: f,
        nb: 3,
        e: 2,
        ..base()
    };
    ok(at((1 << 20) - 1));
    ok(at(1 << 20));
    bad(at((1 << 20) + 1), "|F| = 1048577");
    // the limit derives: the description does not grow with |F|
    let d = derive(&at(1 << 20));
    assert_eq!(
        d.rel
            .domains
            .iter()
            .find(|x| x.name == "fbyte")
            .unwrap()
            .rows(),
        1 << 20
    );
}

#[test]
fn bounds_on_the_step_rows() {
    // k E + 4 <= 2^20
    let at = |k| Shape {
        e: 1,
        k,
        rb: 128,
        nb: 3,
        f: 3,
        ..base()
    };
    ok(at((1 << 20) - 5));
    ok(at((1 << 20) - 4));
    bad(at((1 << 20) - 3), "STEP rows");
    bad(at(u64::MAX), "STEP rows");
    ok(Shape { k: 10, ..big() });
    bad(Shape { k: 11, ..big() }, "STEP rows");
    bad(Shape { k: 0, ..base() }, "k = 0");
    let d = derive(&at((1 << 20) - 4));
    assert_eq!(
        d.rel
            .domains
            .iter()
            .find(|x| x.name == "step")
            .unwrap()
            .rows(),
        1 << 20
    );
}

#[test]
fn bounds_on_the_remaining_inputs() {
    bad(Shape { n: 0, ..base() }, "no checkpoint");
    ok(Shape {
        n: MAX_CKPT_ROWS - 1,
        ..base()
    });
    bad(
        Shape {
            n: MAX_CKPT_ROWS,
            ..base()
        },
        "checkpoints",
    );
    bad(Shape { p0: 4, ..base() }, "selection");
    bad(Shape { p1: 4, ..base() }, "selection");
    ok(Shape {
        p0: 3,
        p1: 3,
        ..base()
    });
    bad(Shape { nb: 0, ..base() }, "nb = 0");
    bad(Shape { nb: 4, ..base() }, "nb = 4");
    bad(
        Shape {
            f: 0,
            p0: 0,
            p1: 0,
            nb: 1,
            ..base()
        },
        "empty text",
    );
    ok(Shape {
        f: 0,
        p0: 0,
        p1: 0,
        nb: 0,
        ..base()
    });
    // nb <= 2E + 1
    bad(
        Shape {
            e: 0,
            f: 3,
            nb: 2,
            p0: 0,
            p1: 0,
            ..base()
        },
        "nb = 2",
    );
    bad(Shape { rb: 64, ..base() }, "RB = 64");
    bad(Shape { rb: 129, ..base() }, "RB = 129");
    bad(Shape { rb: 256, ..base() }, "RB = 256");
    ok(Shape {
        rb: 256,
        e: 1709,
        f: 4,
        nb: 2,
        p0: 0,
        p1: 0,
        ..base()
    });
    bad(
        Shape {
            rb: 128,
            e: 1709,
            f: 4,
            nb: 2,
            p0: 0,
            p1: 0,
            ..base()
        },
        "RB = 128",
    );
}

#[test]
fn the_shape_is_validated_before_anything_is_sized() {
    let sh = |key: &str, v: Value| {
        let mut s = json!({"E": 2, "C": 512, "final_len": 3, "step_budget": 9, "checkpoints": 2,
            "anchor": 0, "focus": 1, "focused": 1, "live_pieces": 3, "record_rows": 128});
        s[key] = v;
        Shape::from_json(&s)
    };
    assert!(sh("E", json!(2)).is_ok());
    for (k, v) in [
        ("E", json!(u64::MAX)),
        ("C", json!(u64::MAX)),
        ("final_len", json!(u64::MAX)),
        ("step_budget", json!(u64::MAX)),
        ("checkpoints", json!(u64::MAX)),
        ("record_rows", json!(1u64 << 63)),
        ("focused", json!(2)),
        ("E", json!(-1)),
        ("E", json!(2.5)),
        ("E", json!("2")),
    ] {
        assert!(sh(k, v.clone()).is_err(), "{k} = {v}");
    }
    let mut s = json!({"E": 2});
    assert!(Shape::from_json(&s).is_err());
    s = json!({"E": 2, "C": 512, "final_len": 3, "step_budget": 9, "checkpoints": 2,
        "anchor": 0, "focus": 1, "focused": 1, "live_pieces": 3, "record_rows": 128, "extra": 1});
    assert!(Shape::from_json(&s).is_err());
    assert!(Shape::from_json(&Value::Null).is_err());
}

#[test]
fn the_canonical_field_follows_the_draft() {
    // a ramp shorter than 64 rows is data
    let short: Vec<u64> = (0..63).collect();
    assert_eq!(canonical_field(&short, 8), (0, 0, 1, (1..63).collect()));
    let ramp: Vec<u64> = (0..128).map(|z| (z + 5) & 255).collect();
    assert_eq!(canonical_field(&ramp, 8), (5, 128, 0, vec![]));
    // the ramp ends where the array leaves it; from there the values are the array itself
    let mut v = ramp.clone();
    v[100] ^= 6;
    let (offset, upto, start, values) = canonical_field(&v, 8);
    assert_eq!((offset, upto, start, values.len()), (5, 100, 100, 28));
    assert_eq!((values[0], values[1]), (105 ^ 6, 106));
    // decoding inverts the encoding
    for arr in [short, ramp, v] {
        let (offset, upto, start, values) = canonical_field(&arr, 8);
        let f = Field {
            name: "x".into(),
            offset,
            upto,
            start,
            values,
        };
        let mut padded = arr.clone();
        padded.resize(128, 0);
        assert_eq!(decode_field(&f, 128, 8).unwrap(), padded);
    }
}
