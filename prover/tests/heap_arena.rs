//! `heap::Frozen` under the counting allocator: a value built in an arena (growth by realloc,
//! blocks freed inside it, overflow past the reserve to the ordinary allocator) reads back intact,
//! and dropping it unmaps the arena while ordinary blocks stay usable.

use echo_wave61_native_prover::heap::{self, Frozen};

#[global_allocator]
static A: heap::Counting = heap::Counting;

fn build(n: usize) -> Vec<String> {
    let mut v = Vec::new();
    for i in 0..n {
        let mut s = String::new();
        for _ in 0..(i % 7) {
            s.push_str(&i.to_string());
        }
        let scratch = vec![i as u8; 100];
        drop(scratch);
        v.push(s);
    }
    v
}

#[test]
fn arena_values_survive_until_dropped_and_overflow_falls_back() {
    let outside = vec![7u8; 3 << 20];
    // a reserve far below what `build` allocates: most blocks overflow to the ordinary allocator
    for reserve in [64 << 20, 1 << 14] {
        let threads: Vec<_> = (0..4)
            .map(|t| {
                std::thread::spawn(move || {
                    // SAFETY: `build` keeps nothing beyond its result.
                    let f = unsafe { Frozen::new(reserve, || build(20_000 + t)) };
                    assert_eq!(*f, build(20_000 + t));
                    drop(f);
                    // the allocator still serves this thread after the arena is gone
                    build(1000).len()
                })
            })
            .collect();
        for t in threads {
            assert_eq!(t.join().unwrap(), 1000);
        }
    }
    assert!(outside.iter().all(|&b| b == 7));
}

#[test]
fn a_panic_inside_the_build_stops_bumping() {
    let r = std::panic::catch_unwind(|| {
        // SAFETY: the closure allocates nothing it keeps.
        unsafe {
            Frozen::new(1 << 20, || -> Vec<u8> {
                #[allow(clippy::useless_vec)]
                // the heap allocation inside the arena is what the test exercises
                let _v = vec![1u8; 10];
                panic!("inside the arena")
            })
        }
    });
    assert!(r.is_err());
    // a later block on this thread is an ordinary one: it survives a second arena's drop
    let kept = build(500);
    // SAFETY: as above.
    drop(unsafe { Frozen::new(1 << 20, || build(10)) });
    assert_eq!(kept, build(500));
}
