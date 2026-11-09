//! Lemma O4 screen (Wave62): can the view determine the contents of an unopened sibling coset
//! of the layer-0 tree? Leaves are unsalted, so a determined sibling has a predictable digest.
//!
//! Given M (the distinguisher may know the witness), every view value is affine in the ZK mask
//! omega, so the screen works with linear functionals of omega. The view functionals are:
//! - the mask codeword at every opened coset (q random aligned cosets of 2^theta positions);
//! - every round-1 FRI value (a superset of every later round and of the final message), from
//!   upstream `fold_chunk` at an information set of 2^(l - theta) round-1 positions;
//! - sigma = <omega, A> with the ring-switch transparent A_i = sum_v eq(r'', v) bit_v(eq(z, i));
//! - alpha = eq(rho, .);
//! - c0, c1, c2 of every Phase A round (product with A, both binding orders) and of the first
//!   theta Phase B rounds (product with eq(rho, .), both orders). That is a superset of what is sent.
//!
//! For each sibling coset the screen reports how many of its 2^theta functionals are new modulo
//! the view. 2^theta - 1 is the maximum (the round-1 fold value is in the view); 0 means
//! determined. Control: one sibling with 2^theta - 1 random combinations of its own functionals
//! added to the view must report 0.
//! Usage: echo-merkle-screen LOG_ELEMS SEED
use anyhow::{Result, ensure};
use binius_compute::GlobalAllocator;
use binius_field::{Field, Random, arithmetic_traits::InvertOrZero};
use binius_math::{
    FieldBuffer,
    ntt::{NeighborsLastSingleThread, domain_context::GaoMateerOnTheFly},
};
use echo_wave61_native_prover::{B128, Layout, P, SECURITY_BITS};
use rand::{RngExt, SeedableRng, rngs::StdRng};

type Row = Vec<B128>;

/// Incremental row-echelon basis over L keyed by pivot column.
struct Basis {
    rows: Vec<Row>,
    pivots: Vec<usize>,
}

impl Basis {
    fn reduce(&self, v: &mut Row) {
        for (row, &c) in self.rows.iter().zip(&self.pivots) {
            let f = v[c];
            if f != B128::ZERO {
                v.iter_mut().zip(row).for_each(|(a, &b)| *a += f * b);
            }
        }
    }
    /// Adds `v`; returns whether it was new.
    fn push(&mut self, mut v: Row) -> bool {
        self.reduce(&mut v);
        let Some(c) = v.iter().position(|&x| x != B128::ZERO) else {
            return false;
        };
        let inv = v[c].invert_or_zero();
        v.iter_mut().for_each(|x| *x *= inv);
        for row in &mut self.rows {
            let f = row[c];
            if f != B128::ZERO {
                row.iter_mut().zip(&v).for_each(|(a, &b)| *a += f * b);
            }
        }
        self.rows.push(v);
        self.pivots.push(c);
        true
    }
    /// Rank increase from adding `vs`, without keeping them.
    fn new_rank(&self, vs: &[Row]) -> usize {
        let mut tmp = Basis {
            rows: Vec::new(),
            pivots: Vec::new(),
        };
        vs.iter()
            .filter(|v| {
                let mut v = (*v).clone();
                self.reduce(&mut v);
                tmp.push(v)
            })
            .count()
    }
}

fn eq_table(point: &[B128]) -> Vec<B128> {
    let mut t = vec![B128::ONE];
    for &r in point {
        t = t
            .iter()
            .flat_map(|&x| [x * (B128::ONE + r), x * r])
            .collect();
    }
    t
}

/// c0, c1, c2 of each of `rounds` rounds of sum_x t(x) W(x), binding with `ch`; `high_first`
/// binds the top variable first. Returns functionals on t.
fn sumcheck_functionals(
    w: &[B128],
    l: usize,
    ch: &[B128],
    rounds: usize,
    high_first: bool,
) -> Vec<Row> {
    let n = 1usize << l;
    let perm = |j: usize| {
        if high_first {
            j.reverse_bits() >> (usize::BITS as usize - l)
        } else {
            j
        }
    };
    let mut wp: Vec<B128> = (0..n).map(|j| w[perm(j)]).collect();
    let mut out = Vec::new();
    for i in 0..rounds {
        let eqa = eq_table(&ch[..i]);
        let (w0, w1): (Vec<B128>, Vec<B128>) = (0..n >> (i + 1))
            .map(|x| (wp[x << 1], wp[x << 1 | 1]))
            .unzip();
        let mut f = [
            vec![B128::ZERO; n],
            vec![B128::ZERO; n],
            vec![B128::ZERO; n],
        ];
        for j in 0..n {
            let (a, b, x) = (j & ((1 << i) - 1), j >> i & 1, j >> (i + 1));
            let e = eqa[a];
            let t = perm(j);
            if b == 0 {
                f[0][t] = e * w0[x];
                f[1][t] = e * w1[x];
            } else {
                f[1][t] = e * w0[x];
            }
            f[2][t] = e * (w0[x] + w1[x]);
        }
        out.extend(f);
        let r = ch[i];
        wp = w0.iter().zip(&w1).map(|(&a, &b)| a + r * (a + b)).collect();
    }
    out
}

fn main() -> Result<()> {
    let a: Vec<u64> = std::env::args()
        .skip(1)
        .map(|s| s.parse())
        .collect::<Result<_, _>>()?;
    ensure!(a.len() == 2, "usage: LOG_ELEMS SEED");
    let (l, seed) = (a[0] as usize, a[1]);
    let mut rng = StdRng::seed_from_u64(seed);
    let layout = Layout::new(l, 1)?;
    let compiler = layout.compiler();
    let ntt =
        NeighborsLastSingleThread::new(GaoMateerOnTheFly::generate(compiler.max_log_domain_size()));
    let q = binius_iop::fri::calculate_n_test_queries(SECURITY_BITS, 1);
    let theta = compiler.fri_params().fold_arities()[0];
    let n = 1usize << l;
    let n_cosets = (2 * n) >> theta;
    let coset = 1usize << theta;

    // Opened cosets (distinct) and their unopened coset siblings.
    let mut opened: Vec<usize> = (0..q).map(|_| rng.random_range(0..n_cosets)).collect();
    opened.sort_unstable();
    opened.dedup();
    let siblings: Vec<usize> = opened
        .iter()
        .map(|&c| c ^ 1)
        .filter(|c| opened.binary_search(c).is_err())
        .collect();
    // Round-1 information set: 2^(l - theta) distinct round-1 positions.
    let info: Vec<usize> = (0..n_cosets).step_by(2).take(n >> theta).collect();
    let beta: Vec<B128> = (0..theta).map(|_| B128::random(&mut rng)).collect();
    // A chunk-index shift in the twiddles only changes the effective challenge, so the screen
    // is insensitive to it. ECHO_FOLD_PERTURB=1 instead varies the challenge per chunk, which
    // is not a fold; the self-check must then reject.
    let perturb = std::env::var("ECHO_FOLD_PERTURB").is_ok_and(|v| v == "1");
    let beta_at = |c: usize| -> Vec<B128> {
        let mut b = beta.clone();
        if perturb {
            b[0] += B128::new(c as u128 + 1);
        }
        b
    };

    // Mask-codeword functionals at opened and sibling cosets, and round-1 functionals at `info`.
    let mut e_open = vec![vec![B128::ZERO; n]; opened.len() * coset];
    let mut e_sib = vec![vec![B128::ZERO; n]; siblings.len() * coset];
    let mut r1 = vec![vec![B128::ZERO; n]; info.len()];
    let extra_pos = 1usize; // odd round-1 positions are outside `info`
    let mut r1_extra = vec![B128::ZERO; n];
    for i in 0..n {
        let mut v = vec![B128::ZERO; 2 * n];
        v[n + i] = B128::ONE;
        let cw = binius_iop_prover::fri::encode_interleaved(
            compiler.fri_params(),
            0,
            &ntt,
            FieldBuffer::<P>::from_values(&v).as_view(),
            &GlobalAllocator,
        );
        let vals: Vec<B128> = cw.iter_scalars().collect();
        let mask_at = |x: usize| vals[2 * x + 1];
        for (k, &c) in opened.iter().enumerate() {
            for j in 0..coset {
                e_open[k * coset + j][i] = mask_at(c * coset + j);
            }
        }
        for (k, &c) in siblings.iter().enumerate() {
            for j in 0..coset {
                e_sib[k * coset + j][i] = mask_at(c * coset + j);
            }
        }
        {
            let mut chunk: Vec<B128> = (0..coset).map(|j| mask_at(extra_pos * coset + j)).collect();
            r1_extra[i] = binius_iop::fri::fold::fold_chunk(
                &ntt,
                l + 1,
                extra_pos,
                &mut chunk,
                &beta_at(extra_pos),
            );
        }
        for (k, &c) in info.iter().enumerate() {
            let mut chunk: Vec<B128> = (0..coset).map(|j| mask_at(c * coset + j)).collect();
            r1[k][i] = binius_iop::fri::fold::fold_chunk(&ntt, l + 1, c, &mut chunk, &beta_at(c));
        }
    }
    // A mask message that encodes to zero at even slots and nonzero at odd slots confirms the
    // interleave convention the screen relies on.
    {
        let mut v = vec![B128::ZERO; 2 * n];
        v[n] = B128::ONE;
        let cw = binius_iop_prover::fri::encode_interleaved(
            compiler.fri_params(),
            0,
            &ntt,
            FieldBuffer::<P>::from_values(&v).as_view(),
            &GlobalAllocator,
        );
        let vals: Vec<B128> = cw.iter_scalars().collect();
        ensure!(
            vals.iter().step_by(2).all(|&x| x == B128::ZERO),
            "mask reaches even slots"
        );
    }

    // Global functionals.
    let z: Vec<B128> = (0..l).map(|_| B128::random(&mut rng)).collect();
    let rpp: Vec<B128> = (0..7).map(|_| B128::random(&mut rng)).collect();
    let rho: Vec<B128> = (0..l).map(|_| B128::random(&mut rng)).collect();
    let eqz = eq_table(&z);
    let eqr = eq_table(&rpp);
    let big_a: Row = eqz
        .iter()
        .map(|&e| {
            let bits = u128::from(e);
            (0..128)
                .filter(|v| bits >> v & 1 == 1)
                .map(|v| eqr[v])
                .sum()
        })
        .collect();
    let eq_rho = eq_table(&rho);
    let mut global: Vec<Row> = vec![big_a.clone(), eq_rho.clone()];
    for hf in [false, true] {
        global.extend(sumcheck_functionals(&big_a, l, &rho, l, hf));
        global.extend(sumcheck_functionals(&eq_rho, l, &beta, theta, hf));
    }

    // Fold self-check: the round-1 values form a codeword of dimension 2^(l - theta), so the
    // value at a round-1 position outside `info` lies in the span of the `info` values.
    let fold_check = {
        let mut r1_basis = Basis {
            rows: Vec::new(),
            pivots: Vec::new(),
        };
        r1.iter().for_each(|r| {
            r1_basis.push(r.clone());
        });
        ensure!(
            r1_basis.rows.len() == n >> theta,
            "round-1 values are not independent"
        );
        r1_basis.new_rank(std::slice::from_ref(&r1_extra))
    };
    ensure!(
        fold_check == 0,
        "fold convention mismatch: an off-set round-1 value is new"
    );
    let mut view = Basis {
        rows: Vec::new(),
        pivots: Vec::new(),
    };
    let mut rank_open = 0;
    for r in e_open {
        rank_open += view.push(r) as usize;
    }
    let mut rank_r1 = 0;
    for r in r1 {
        rank_r1 += view.push(r) as usize;
    }
    let mut rank_global = 0;
    for r in &global {
        rank_global += view.push(r.clone()) as usize;
    }
    let news: Vec<usize> = (0..siblings.len())
        .map(|k| view.new_rank(&e_sib[k * coset..(k + 1) * coset]))
        .collect();
    let view_rank = view.rows.len();
    // Control: make sibling 0 determined.
    let control = {
        let own = &e_sib[..coset];
        for _ in 0..coset - 1 {
            let mut v = vec![B128::ZERO; n];
            for r in own {
                let c = B128::random(&mut rng);
                v.iter_mut().zip(r).for_each(|(a, &b)| *a += c * b);
            }
            view.push(v);
        }
        view.new_rank(own)
    };
    let min = *news.iter().min().unwrap_or(&usize::MAX);
    let hist: std::collections::BTreeMap<usize, usize> =
        news.iter().fold(Default::default(), |mut m, &x| {
            *m.entry(x).or_default() += 1;
            m
        });
    println!(
        "{}",
        serde_json::json!({"log_elems": l, "seed": seed, "theta": theta, "queries": q,
            "opened_cosets": opened.len(), "siblings": siblings.len(),
            "rank_opened": rank_open, "rank_round1_new": rank_r1, "global_functionals": global.len(),
            "rank_global_new": rank_global, "view_rank": view_rank, "dimension": n, "fold_check_new": fold_check,
            "sibling_new_min": min, "sibling_new_max_possible": coset - 1,
            "sibling_new_hist": hist, "control_determined_new": control})
    );
    Ok(())
}
