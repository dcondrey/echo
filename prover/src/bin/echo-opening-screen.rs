//! Joint opening screen (Wave62a): the opened message values at a query set of codeword
//! positions together with the 128 ring-switch values `s_hat_v[b]`, as functions of the uniform pad.
//!
//! A query opens the aligned coset of `2^arity` layer-0 positions that the first fold reads.
//! The opened values are L-linear in the pad, `y = C p` (C is query-count x 2^12). The s_hat
//! values are GF(2)-linear, `s_b = sum_k w_k bit_b(p_k)` with `w_k = eq(z, i_k)` at the committed
//! element point z. Both are uniform jointly iff, after fixing `y` through an invertible minor
//! `C_A` (p_A = C_A^-1 (y - C_B p_B)), the GF(2) map `p_B -> s(p)` reaches all of L^128. The screen
//! checks that map's rank on 256 non-pivot pad cells: 32,768 input bits against 16,384 output bits.
//! Control: a Boolean point z makes w a unit vector, so s sees one cell and the rank collapses.
//! Cross-check: `omega_rank` is the equivalent L-rank criterion of Lemma O2 (target 128).
//! Usage: echo-opening-screen LOG_ELEMS SETS
use anyhow::{Result, ensure};
use binius_compute::GlobalAllocator;
use binius_field::{Field, Random, arithmetic_traits::InvertOrZero};
use binius_math::{
    FieldBuffer,
    ntt::{NeighborsLastSingleThread, domain_context::GaoMateerOnTheFly},
};
use echo_wave61_native_prover::{
    B128, LOG_PAD, Layout, P, SECURITY_BITS, commit_order, logical_index,
};
use rand::{RngExt, SeedableRng, rngs::StdRng};

const WORDS: usize = 128 * 128 / 64;

fn eq_index(z: &[B128], i: usize) -> B128 {
    z.iter()
        .enumerate()
        .map(|(j, &r)| if i >> j & 1 == 1 { r } else { B128::ONE + r })
        .product()
}

/// Reduced row echelon form of `m` in place; returns the pivot column of each row.
fn rref(m: &mut [Vec<B128>]) -> Vec<usize> {
    let cols = m[0].len();
    let mut pivots = Vec::new();
    let mut r = 0;
    for c in 0..cols {
        if r == m.len() {
            break;
        }
        let Some(p) = (r..m.len()).find(|&i| m[i][c] != B128::ZERO) else {
            continue;
        };
        m.swap(r, p);
        let inv = m[r][c].invert_or_zero();
        let pivot: Vec<B128> = m[r].iter().map(|&x| x * inv).collect();
        for (i, row) in m.iter_mut().enumerate() {
            if i != r && row[c] != B128::ZERO {
                let f = row[c];
                row.iter_mut().zip(&pivot).for_each(|(a, &b)| *a += f * b);
            }
        }
        m[r] = pivot;
        pivots.push(c);
        r += 1;
    }
    pivots
}

/// GF(2) rank of 16,384-bit vectors by an incremental basis keyed on the leading bit.
fn gf2_rank(vectors: impl Iterator<Item = [u64; WORDS]>) -> usize {
    let mut basis: Vec<Option<Box<[u64; WORDS]>>> = vec![None; WORDS * 64];
    let mut rank = 0;
    for mut v in vectors {
        loop {
            let Some(w) = (0..WORDS).rev().find(|&w| v[w] != 0) else {
                break;
            };
            let lead = w * 64 + 63 - v[w].leading_zeros() as usize;
            match &basis[lead] {
                Some(b) => v.iter_mut().zip(b.iter()).for_each(|(a, &x)| *a ^= x),
                None => {
                    basis[lead] = Some(Box::new(v));
                    rank += 1;
                    break;
                }
            }
        }
        if rank == WORDS * 64 {
            break;
        }
    }
    rank
}

fn add_bits(acc: &mut [u64; WORDS], b: usize, x: B128) {
    let v = u128::from(x);
    acc[b * 2] ^= v as u64;
    acc[b * 2 + 1] ^= (v >> 64) as u64;
}

/// Rank of `p_B -> s` over 256 non-pivot pad cells, given the RREF of C and the weights.
fn joint_rank(rref_c: &[Vec<B128>], pivots: &[usize], w: &[B128]) -> usize {
    let free: Vec<usize> = (0..w.len())
        .filter(|k| !pivots.contains(k))
        .take(256)
        .collect();
    let vectors = free.iter().flat_map(|&k| {
        (0..128).map(move |c| {
            let e = B128::new(1u128 << c);
            let mut s = [0u64; WORDS];
            // s_b gains w_k * bit_b(e_c): bit c only.
            add_bits(&mut s, c, w[k]);
            for (row, &a) in pivots.iter().enumerate() {
                let pa = u128::from(rref_c[row][k] * e);
                for b in (0..128).filter(|b| pa >> b & 1 == 1) {
                    add_bits(&mut s, b, w[a]);
                }
            }
            s
        })
    });
    gf2_rank(vectors)
}

/// L-rank criterion (Lemma O2): the joint map is onto iff the 128 rows Omega_b = (bit_b(w_k))_k
/// are L-independent modulo the row space of C. Reduces each Omega row by the RREF pivots of C.
fn omega_rank(rref_c: &[Vec<B128>], pivots: &[usize], w: &[B128]) -> usize {
    let mut rows: Vec<Vec<B128>> = (0..128)
        .map(|b| {
            w.iter()
                .map(|&x| {
                    if u128::from(x) >> b & 1 == 1 {
                        B128::ONE
                    } else {
                        B128::ZERO
                    }
                })
                .collect()
        })
        .collect();
    for row in rows.iter_mut() {
        for (r, &c) in pivots.iter().enumerate() {
            let f = row[c];
            if f != B128::ZERO {
                row.iter_mut()
                    .zip(&rref_c[r])
                    .for_each(|(a, &b)| *a += f * b);
            }
        }
    }
    rref(&mut rows).len()
}

fn main() -> Result<()> {
    let a: Vec<usize> = std::env::args()
        .skip(1)
        .map(|s| s.parse())
        .collect::<Result<_, _>>()?;
    ensure!(a.len() == 2, "usage: LOG_ELEMS SETS");
    let (l, sets) = (a[0], a[1]);
    let layout = Layout::new(l, 1)?;
    let compiler = layout.compiler();
    let ntt =
        NeighborsLastSingleThread::new(GaoMateerOnTheFly::generate(compiler.max_log_domain_size()));
    let q = binius_iop::fri::calculate_n_test_queries(SECURITY_BITS, 1);
    let total = 1usize << (l + 1);
    let mut rng = StdRng::seed_from_u64(62);
    // Each query opens the aligned coset of 2^arity layer-0 positions that the first fold reads.
    let arity = compiler.fri_params().fold_arities()[0];
    let position_sets: Vec<Vec<usize>> = (0..sets)
        .map(|_| {
            let mut xs: Vec<usize> = (0..q)
                .flat_map(|_| {
                    let base = rng.random_range(0..total >> arity) << arity;
                    (0..1usize << arity).map(move |j| base + j)
                })
                .collect();
            xs.sort_unstable();
            xs.dedup();
            xs
        })
        .collect();
    let n = 1usize << l;
    let mut m_index = vec![0usize; n];
    for i in 0..n {
        m_index[logical_index(l, i)] = i;
    }
    let pad: Vec<usize> = (layout.pad_offset()..n).collect();
    // cols[k][set][j]: the opened message value at position j of each set for the unit pad cell k.
    let cols: Vec<Vec<Vec<B128>>> = pad
        .iter()
        .map(|&t| {
            let mut unit = FieldBuffer::<P>::zeros(l);
            unit.set(t, B128::ONE);
            let mut v: Vec<B128> = commit_order(&unit).iter_scalars().collect();
            v.resize(2 * n, B128::ZERO);
            let cw = binius_iop_prover::fri::encode_interleaved(
                compiler.fri_params(),
                0,
                &ntt,
                FieldBuffer::<P>::from_values(&v).as_view(),
                &GlobalAllocator,
            );
            let vals: Vec<B128> = cw.iter_scalars().collect();
            position_sets
                .iter()
                .map(|xs| xs.iter().map(|&x| vals[2 * x]).collect())
                .collect()
        })
        .collect();
    for s in 0..sets {
        let opened = position_sets[s].len();
        let mut c: Vec<Vec<B128>> = (0..opened)
            .map(|j| cols.iter().map(|col| col[s][j]).collect())
            .collect();
        let pivots = rref(&mut c);
        let z: Vec<B128> = (0..l).map(|_| B128::random(&mut rng)).collect();
        let w: Vec<B128> = pad.iter().map(|&t| eq_index(&z, m_index[t])).collect();
        let zb: Vec<B128> = (0..l)
            .map(|_| {
                if rng.random_range(0..2) == 1 {
                    B128::ONE
                } else {
                    B128::ZERO
                }
            })
            .collect();
        let wb: Vec<B128> = pad.iter().map(|&t| eq_index(&zb, m_index[t])).collect();
        println!(
            "{}",
            serde_json::json!({"log_elems": l, "log_pad": LOG_PAD, "set": s, "queries": q, "arity": arity, "opened": opened,
				"rank_C": pivots.len(), "joint_rank": joint_rank(&c, &pivots, &w), "target": 128 * 128,
				"control_boolean_z_rank": joint_rank(&c, &pivots, &wb),
				"omega_rank": omega_rank(&c, &pivots, &w), "control_boolean_z_omega_rank": omega_rank(&c, &pivots, &wb)})
        );
    }
    Ok(())
}
