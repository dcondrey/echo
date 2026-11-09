//! The bounded-memory channel: commitment, ring switch and the combined ZK BaseFold opening.
//!
//! `T` is never written. `pi' = (1 - gamma) pi + gamma omega` exists only per chunk, `omega` is
//! regenerated from its seed whenever a pass needs it, and the folded messages are held only once
//! they are small. See the crate-level memory table printed by `echo-lowmem-open`.

use std::time::Instant;

use anyhow::{Result, ensure};
use binius_field::{
    Field,
    arithmetic_traits::InvertOrZero,
    linear_transformation::{
        BytewiseLookupTransformationFactory, InputWrappingTransformationFactory,
        LinearTransformationFactory, OutputWrappingTransformationFactory, Transformation,
    },
};
use binius_ip::{mlecheck, sumcheck::RoundCoeffs};
use binius_ip_prover::channel::{IPProverChannel, WordIPProverChannel};
use binius_math::{
    FieldBuffer, inner_product::inner_product_packed, multilinear::eq::eq_ind_partial_eval,
    tensor_algebra::TensorAlgebra,
};
use binius_prover::ring_switch;
use binius_transcript::ProverTranscript;
use binius_utils::rayon::prelude::*;
use binius_verifier::config::B1;
use rand::{CryptoRng, SeedableRng, rngs::StdRng};

use super::{
    encode::{Chunk, Code, Input, Src, Which, Workspace, high, rev, zeroed},
    mask::{MaskKind, MaskSource},
    tree::{
        Digest, Probe, Tree, TreeBuilder, hash_leaves, hash_pairs, leaf_group_roots,
        pair_group_roots, verify_layer,
    },
};
use crate::{B128, Challenger, LOG_PACKING, Layout, P, committed_point, eq_scalars};

const TASK_LOG: usize = 13;
/// Merkle layers are retained down to subtrees of this many levels; the rest of a queried leaf's
/// branch is rebuilt from the leaves of its subtree.
const SUBTREE_LOG: usize = 9;

/// The process's current resident set in MiB (zero off macOS).
fn resident_mib() -> f64 {
    #[cfg(target_os = "macos")]
    {
        #[repr(C)]
        #[derive(Default)]
        struct BasicInfo {
            virtual_size: u64,
            resident_size: u64,
            resident_size_max: u64,
            rest: [u32; 7],
        }
        unsafe extern "C" {
            static mach_task_self_: u32;
            fn task_info(task: u32, flavor: u32, out: *mut BasicInfo, count: *mut u32) -> i32;
        }
        let mut info = BasicInfo::default();
        let mut count = (std::mem::size_of::<BasicInfo>() / 4) as u32;
        // SAFETY: MACH_TASK_BASIC_INFO (20) fills at most `count` words of the matching struct.
        let rc = unsafe { task_info(mach_task_self_, 20, &mut info, &mut count) };
        if rc == 0 {
            return info.resident_size as f64 / 1048576.0;
        }
    }
    0.0
}

#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub mask: MaskKind,
    pub salted: bool,
    /// Base-2 log of the chunk length (positions per output chunk).
    pub chunk_log: usize,
    /// Output chunks encoded per pass over the inputs (rounded down to a power of two).
    pub accumulators: usize,
    /// Retain Merkle layers down to this depth (clamped up to the chunk-root layer and the
    /// decommitted layer).
    pub keep: usize,
    /// Sumcheck rounds streamed from `T` before the folded tables fit in memory.
    pub stream_rounds: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            mask: MaskKind::Stream,
            salted: false,
            chunk_log: 17,
            accumulators: 8,
            keep: 0,
            stream_rounds: 4,
        }
    }
}

/// One phase of [`Channel`]: wall and CPU time, process peak RSS so far, and the largest live
/// heap within the phase (zero unless the binary installs [`crate::heap::Counting`]).
pub struct Phase {
    pub name: String,
    pub secs: f64,
    pub cpu_secs: f64,
    pub peak_rss_mib: f64,
    /// Resident set at the end of the phase.
    pub rss_mib: f64,
    pub heap_peak_mib: f64,
}

pub struct Finished {
    pub phases: Vec<Phase>,
    pub queries: Vec<usize>,
    pub omega_passes: usize,
}

struct FriShape {
    arities: Vec<usize>,
    n_queries: usize,
    index_bits: usize,
    n_final: usize,
}

struct Committed {
    mask: MaskSource,
    salt: Option<MaskSource>,
    tree0: Tree,
}

struct Rs {
    pad_point: Vec<B128>,
    eq_lo: Vec<B128>,
    eq_hi: Vec<B128>,
    eq_r: Vec<B128>,
}

pub struct Channel<'a> {
    tr: &'a mut ProverTranscript<Challenger>,
    layout: Layout,
    cfg: Config,
    fri: FriShape,
    rng: StdRng,
    state: Option<Committed>,
    rs: Option<Rs>,
    sparse: Option<Vec<(usize, B128)>>,
    pub phases: Vec<Phase>,
    /// Passes over the inputs that generate `omega`.
    pub omega_passes: usize,
    clock: Instant,
    cpu: f64,
    ws: Workspace,
}

impl IPProverChannel<B128> for Channel<'_> {
    fn send_one(&mut self, elem: B128) {
        crate::vector_event!("message", crate::transcript_vectors::fields(&[elem]));
        IPProverChannel::<B128>::send_one(&mut *self.tr, elem);
    }
    fn send_many(&mut self, elems: &[B128]) {
        crate::vector_event!("message", crate::transcript_vectors::fields(elems));
        IPProverChannel::<B128>::send_many(&mut *self.tr, elems);
    }
    fn observe_one(&mut self, val: B128) {
        IPProverChannel::<B128>::observe_one(&mut *self.tr, val);
    }
    fn observe_many(&mut self, vals: &[B128]) {
        IPProverChannel::<B128>::observe_many(&mut *self.tr, vals);
    }
    fn sample(&mut self) -> B128 {
        let value = IPProverChannel::<B128>::sample(&mut *self.tr);
        crate::vector_event!("sample", crate::transcript_vectors::fields(&[value]));
        value
    }
}

impl WordIPProverChannel<B128> for Channel<'_> {
    type Word = binius_core::word::Word;
    fn observe_words(&mut self, words: &[Self::Word]) {
        WordIPProverChannel::<B128>::observe_words(&mut *self.tr, words);
    }
    fn sample_bits(&mut self, bits: usize) -> Self::Word {
        WordIPProverChannel::<B128>::sample_bits(&mut *self.tr, bits)
    }
}

fn make_transform(eq_r: &[B128]) -> impl Transformation<B128, B128> {
    LinearTransformationFactory::<B128, B128>::create(
        &OutputWrappingTransformationFactory::new(InputWrappingTransformationFactory::new(
            BytewiseLookupTransformationFactory,
        )),
        eq_r,
    )
}

/// `rs_eq_ind + mu mask`, evaluated per run of positions.
struct Comb<'a, X: Transformation<B128, B128>> {
    l: usize,
    rs: &'a Rs,
    tf: X,
    mu: B128,
    /// `(position, value)` sorted by position.
    sparse: Vec<(usize, B128)>,
}

impl<X: Transformation<B128, B128>> Comb<'_, X> {
    fn fill(&self, w0: usize, out: &mut [B128]) {
        for (u, o) in out.iter_mut().enumerate() {
            let i = rev(self.l, w0 + u);
            *o = self
                .tf
                .transform(&(self.rs.eq_lo[i & 127] * self.rs.eq_hi[i >> LOG_PACKING]));
        }
        let a = self.sparse.partition_point(|e| e.0 < w0);
        let end = w0 + out.len();
        for &(w, v) in self.sparse[a..].iter().take_while(|e| e.0 < end) {
            out[w - w0] += self.mu * v;
        }
    }
}

fn weights(chals: &[B128]) -> Vec<B128> {
    let mut w = vec![B128::ONE];
    for &c in chals {
        let mut n = Vec::with_capacity(w.len() * 2);
        for &x in &w {
            n.push(x * (c + B128::ONE));
            n.push(x * c);
        }
        w = n;
    }
    w
}

/// One task's contribution to the table of the `j`-times folded `pi'` (and the combined
/// transparent), split on the next bound variable `x`. Entry `(x, y_hi)` is table index
/// `x 2^(l-j-1) + y_hi 2^c + y_lo`.
struct Acc {
    y_lo: usize,
    a: Vec<B128>,
    b: Vec<B128>,
}

struct Ctx<'a, X: Transformation<B128, B128>> {
    src: Src<'a>,
    gamma: B128,
    comb: &'a Comb<'a, X>,
    l: usize,
}

impl<X: Transformation<B128, B128>> Ctx<'_, X> {
    fn c(&self) -> usize {
        self.l - TASK_LOG
    }

    fn task(&self, t: usize, j: usize, wgt: &[B128], want_b: bool) -> Acc {
        let (l, c) = (self.l, self.c());
        let n = 1usize << TASK_LOG;
        let w0 = t << TASK_LOG;
        let mut pi = vec![B128::ZERO; n];
        let mut om = vec![B128::ZERO; n];
        self.src.read_pi(w0, &mut pi);
        self.src.read_om(w0, &mut om);
        let mut cb = if want_b {
            let mut cb = vec![B128::ZERO; n];
            self.comb.fill(w0, &mut cb);
            cb
        } else {
            Vec::new()
        };
        let ny = 1usize << (l - j - 1 - c);
        let ymask = (1usize << (l - j - 1)) - 1;
        let mut a = vec![B128::ZERO; 2 * ny];
        let mut b = if want_b {
            vec![B128::ZERO; 2 * ny]
        } else {
            Vec::new()
        };
        for u in 0..n {
            let i = rev(l, w0 + u);
            let h = i >> (l - j);
            let x = (i >> (l - j - 1)) & 1;
            let idx = x * ny + ((i & ymask) >> c);
            let v = pi[u] + self.gamma * (pi[u] + om[u]);
            if j == 0 {
                a[idx] += v;
                if want_b {
                    b[idx] += cb[u];
                }
            } else {
                a[idx] += wgt[h] * v;
                if want_b {
                    b[idx] += wgt[h] * cb[u];
                }
            }
        }
        cb.clear();
        Acc {
            y_lo: rev(c, t),
            a,
            b,
        }
    }

    /// `(sum y_1, sum y_inf)` of the product sumcheck round on the `j`-times folded tables.
    fn product_sums(&self, j: usize, wgt: &[B128]) -> (B128, B128) {
        (0..1usize << self.c())
            .into_par_iter()
            .map(|t| {
                let acc = self.task(t, j, wgt, true);
                let ny = acc.a.len() / 2;
                let (mut y1, mut yi) = (B128::ZERO, B128::ZERO);
                for y in 0..ny {
                    y1 += acc.a[ny + y] * acc.b[ny + y];
                    yi += (acc.a[y] + acc.a[ny + y]) * (acc.b[y] + acc.b[ny + y]);
                }
                (y1, yi)
            })
            .reduce(|| (B128::ZERO, B128::ZERO), |p, q| (p.0 + q.0, p.1 + q.1))
    }

    /// `sum_y hi[y] eq(y; point)` for the MLE-check round on the `j`-times folded `pi'`.
    fn mle_sum(&self, j: usize, wgt: &[B128], point: &[B128]) -> B128 {
        let c = self.c();
        let eq_lo = eq_scalars(&point[..c]);
        let eq_hi = eq_scalars(&point[c..self.l - 1 - j]);
        (0..1usize << c)
            .into_par_iter()
            .map(|t| {
                let acc = self.task(t, j, wgt, false);
                let ny = acc.a.len() / 2;
                let s: B128 = (0..ny).map(|y| acc.a[ny + y] * eq_hi[y]).sum();
                s * eq_lo[acc.y_lo]
            })
            .sum()
    }

    /// The `j`-times folded tables, dense, in commitment order, written to `a` (and `b`). Tasks
    /// run in parallel batches whose results are scattered before the next batch starts.
    fn materialize_into(&self, j: usize, wgt: &[B128], a: &mut [B128], mut b: Option<&mut [B128]>) {
        let (l, c) = (self.l, self.c());
        debug_assert_eq!(a.len(), 1 << (l - j));
        let ny = 1usize << (l - j - 1 - c);
        const BATCH: usize = 64;
        for t0 in (0..1usize << c).step_by(BATCH) {
            let accs: Vec<Acc> = (t0..(t0 + BATCH).min(1 << c))
                .into_par_iter()
                .map(|t| self.task(t, j, wgt, b.is_some()))
                .collect();
            for acc in &accs {
                for x in 0..2 {
                    for y in 0..ny {
                        let at = (x << (l - j - 1)) | (y << c) | acc.y_lo;
                        a[at] = acc.a[x * ny + y];
                        if let Some(b) = b.as_deref_mut() {
                            b[at] = acc.b[x * ny + y];
                        }
                    }
                }
            }
        }
    }

    fn materialize_a(&self, j: usize, wgt: &[B128]) -> Vec<B128> {
        let mut a = vec![B128::ZERO; 1 << (self.l - j)];
        self.materialize_into(j, wgt, &mut a, None);
        a
    }
}

/// Folds the first `len` entries of `v` by `c` into its first `len / 2`.
fn fold_slice(v: &mut [B128], c: B128) {
    let half = v.len() / 2;
    let (lo, hi) = v.split_at_mut(half);
    lo.par_chunks_mut(1 << 12)
        .zip(hi.par_chunks(1 << 12))
        .for_each(|(l, h)| {
            for (l, h) in l.iter_mut().zip(h) {
                *l += c * (*l + *h);
            }
        });
}

fn fold_dense(v: &mut Vec<B128>, c: B128) {
    fold_slice(v, c);
    let half = v.len() / 2;
    v.truncate(half);
    if v.capacity() > 4 * half {
        v.shrink_to_fit();
    }
}

/// The fold of `v` by `c`, as a new table of half the length.
fn fold_new(v: &[B128], c: B128) -> Vec<B128> {
    let half = v.len() / 2;
    let mut out = vec![B128::ZERO; half];
    out.par_chunks_mut(1 << 12).enumerate().for_each(|(i, o)| {
        for (k, o) in o.iter_mut().enumerate() {
            let (lo, hi) = (v[(i << 12) + k], v[half + (i << 12) + k]);
            *o = lo + c * (lo + hi);
        }
    });
    out
}

fn product_sums_dense(a: &[B128], b: &[B128]) -> (B128, B128) {
    let half = a.len() / 2;
    (0..half)
        .into_par_iter()
        .with_min_len(1 << 12)
        .map(|y| {
            (
                a[half + y] * b[half + y],
                (a[y] + a[half + y]) * (b[y] + b[half + y]),
            )
        })
        .reduce(|| (B128::ZERO, B128::ZERO), |p, q| (p.0 + q.0, p.1 + q.1))
}

/// A folded FRI oracle: its message (the codeword is re-encoded to open it) and its full tree.
struct DenseOracle {
    table: Vec<B128>,
    log_leaf: usize,
    tree: Tree,
}

/// Opened leaves and recomputed siblings of one big (chunked) oracle.
struct Opening {
    log_len: usize,
    vl: usize,
    /// Leaf index per query.
    idx: Vec<usize>,
    vals: Vec<Vec<B128>>,
    probe: Probe,
}

impl Opening {
    fn new(tree: &Tree, n_queries: usize, idx: Vec<usize>) -> Self {
        let log_len = tree.log_len;
        Self {
            log_len,
            vl: verify_layer(n_queries, log_len),
            vals: vec![Vec::new(); idx.len()],
            probe: Probe::new(log_len, log_len - tree.keep, tree.keep),
            idx,
        }
    }

    /// Feeds chunk `g` of `2^chunk_bits` leaves: `digests(start, n)` hashes the `n` leaves from
    /// local leaf `start`, `leaf(i)` gives the values of global leaf `i`. Only the subtrees that
    /// contain queried leaves are hashed.
    fn ingest(
        &mut self,
        g: usize,
        chunk_bits: usize,
        digests: impl Fn(usize, usize) -> Vec<Digest>,
        leaf: impl Fn(usize) -> Vec<B128>,
    ) {
        let sub = self.probe.sub_log();
        let mut subs = Vec::new();
        for (q, &i) in self.idx.iter().enumerate() {
            if i >> chunk_bits == g {
                self.vals[q] = leaf(i);
                subs.push(i >> sub);
            }
        }
        subs.sort_unstable();
        subs.dedup();
        for s in subs {
            let mine: Vec<usize> = self
                .idx
                .iter()
                .copied()
                .filter(|&i| i >> sub == s)
                .collect();
            let start = (s << sub) - (g << chunk_bits);
            self.probe
                .ingest(s, digests(start, 1 << sub), &mine, self.vl);
        }
    }
}

impl<'a> Channel<'a> {
    pub fn new(
        tr: &'a mut ProverTranscript<Challenger>,
        layout: &Layout,
        mut rng: impl CryptoRng,
        cfg: Config,
    ) -> Self {
        let compiler = layout.compiler();
        let p = compiler.fri_params();
        let fri = FriShape {
            arities: p.fold_arities().to_vec(),
            n_queries: p.n_test_queries(),
            index_bits: p.index_bits(),
            n_final: p.n_final_challenges(),
        };
        Self {
            tr,
            layout: *layout,
            cfg,
            fri,
            rng: StdRng::from_rng(&mut rng),
            state: None,
            rs: None,
            sparse: None,
            phases: Vec::new(),
            ws: Workspace::default(),
            omega_passes: 0,
            clock: Instant::now(),
            cpu: crate::rusage().0,
        }
    }

    fn lap(&mut self, name: &str) {
        let (cpu, rss) = crate::rusage();
        let heap_peak = crate::heap::take_peak();
        crate::heap::mark(&format!("lowmem {name}"));
        self.phases.push(Phase {
            name: name.to_string(),
            secs: self.clock.elapsed().as_secs_f64(),
            cpu_secs: cpu - self.cpu,
            peak_rss_mib: rss,
            rss_mib: resident_mib(),
            heap_peak_mib: heap_peak as f64 / 1048576.0,
        });
        self.clock = Instant::now();
        self.cpu = cpu;
    }

    fn cs(&self) -> usize {
        self.cfg.chunk_log.min(self.layout.log_elems)
    }

    fn k(&self) -> usize {
        self.cfg.accumulators.max(1)
    }

    /// Runs `f` on the encoded chunks `hits` (ascending), one aligned group of
    /// `accumulators` chunks (twice as many for a single vector) per pass over the inputs.
    fn for_chunks(
        &mut self,
        code: &Code,
        src: Src<'_>,
        which: Which,
        hits: &[usize],
        mut f: impl FnMut(usize, Chunk<'_>),
    ) {
        let want = match which {
            Which::Pair => self.k(),
            Which::PiPrime(_) | Which::Plain => 2 * self.k(),
        };
        let h = code.group_log(want);
        let mut groups: Vec<usize> = hits.iter().map(|g| g >> h).collect();
        groups.dedup();
        let mut ws = std::mem::take(&mut self.ws);
        for group in groups {
            self.omega_passes += 1;
            code.encode_group(&mut ws, Input::Masked(src), group, h, which);
            for a in 0..1usize << h {
                let g = (group << h) + a;
                if hits.binary_search(&g).is_ok() {
                    f(g, ws.chunk(a));
                }
            }
        }
        self.ws = ws;
    }

    /// Log2 of the chunk length used to encode a dense table.
    fn dense_cs(&self, table: &[B128]) -> usize {
        let leaf = self
            .fri
            .arities
            .iter()
            .copied()
            .max()
            .unwrap_or(0)
            .max(self.fri.n_final);
        self.cfg
            .chunk_log
            .max(leaf)
            .min(table.len().trailing_zeros() as usize)
    }

    /// Runs `f` on the chunks of the Reed-Solomon encoding of the dense message `table`
    /// (commitment order), in ascending order.
    fn dense_chunks(&mut self, table: &[B128], mut f: impl FnMut(usize, &[B128])) {
        let (d, r) = (
            table.len().trailing_zeros() as usize,
            self.layout.log_inv_rate,
        );
        let code = Code::new(d, r, self.dense_cs(table));
        let h = code.group_log(2 * self.k());
        let mut ws = std::mem::take(&mut self.ws);
        for group in 0..code.n_chunks() >> h {
            code.encode_group(&mut ws, Input::Dense(table), group, h, Which::Plain);
            for a in 0..1usize << h {
                f((group << h) + a, ws.chunk(a).pi);
            }
        }
        self.ws = ws;
    }

    /// The leaves of the dense oracle `o` at the leaf indices `idx`.
    fn dense_leaves(&mut self, o: &DenseOracle, idx: &[usize]) -> Vec<Vec<B128>> {
        let cs = self.dense_cs(&o.table);
        let leaf = 1usize << o.log_leaf;
        let mut out = vec![Vec::new(); idx.len()];
        let mut by_chunk: std::collections::HashMap<usize, Vec<usize>> = Default::default();
        for (q, &i) in idx.iter().enumerate() {
            by_chunk.entry((i << o.log_leaf) >> cs).or_default().push(q);
        }
        self.dense_chunks(&o.table, |g, ch| {
            for &q in by_chunk.get(&g).into_iter().flatten() {
                let at = (idx[q] << o.log_leaf) - (g << cs);
                out[q] = ch[at..at + leaf].to_vec();
            }
        });
        out
    }

    /// Encodes and commits `T`. Draws the mask seed from the channel generator and writes the
    /// Merkle root, as `send_oracle` does.
    pub fn commit(&mut self, t: &FieldBuffer<P>) -> Result<()> {
        let (l, r) = (self.layout.log_elems, self.layout.log_inv_rate);
        ensure!(t.log_len() == l, "oracle length does not match the layout");
        ensure!(P::LOG_WIDTH <= 12);
        let mask = MaskSource::draw(self.cfg.mask, &mut self.rng, l);
        let salt = self
            .cfg
            .salted
            .then(|| MaskSource::draw(MaskKind::Stream, &mut self.rng, l + r + 1));
        let cs = self.cs();
        let code = Code::new(l, r, cs);
        let log_len = l + r;
        let vl = verify_layer(self.fri.n_queries, log_len);
        let keep = self
            .cfg
            .keep
            .max(vl)
            .max(log_len.saturating_sub(SUBTREE_LOG));
        let mut tb = TreeBuilder::new(log_len, cs, keep);
        let k = (log_len - tb.keep()).min(cs);
        let src = Src { t, mask: &mask, l };
        let h = code.group_log(self.k());
        let mut ws = std::mem::take(&mut self.ws);
        for group in 0..code.n_chunks() >> h {
            self.omega_passes += 1;
            code.encode_group(&mut ws, Input::Masked(src), group, h, Which::Pair);
            let chunks: Vec<Chunk<'_>> = (0..1usize << h).map(|a| ws.chunk(a)).collect();
            if let Some(salt) = &salt {
                for (i, c) in chunks.iter().enumerate() {
                    tb.push(super::tree::hash_salted_pairs(
                        c.pi,
                        c.om,
                        salt,
                        ((group << h) + i) << cs,
                    ));
                }
            } else if k > 0 {
                let pairs: Vec<_> = chunks.iter().map(|c| (c.pi, c.om)).collect();
                for roots in pair_group_roots(&pairs, k) {
                    tb.push_roots(k, roots);
                }
            } else {
                for c in &chunks {
                    tb.push(hash_pairs(c.pi, c.om));
                }
            }
        }
        self.ws = ws;
        let tree0 = tb.finish();
        self.tr.message().write(&tree0.root);
        crate::vector_event!("root", crate::transcript_vectors::hex(tree0.root.as_ref()));
        self.state = Some(Committed { mask, salt, tree0 });
        self.lap("commit");
        Ok(())
    }

    /// The ring switch at the bit-level point `point` (7 bit coordinates, then the element index,
    /// logical order). Sends `s_hat_v`, samples the row-batching challenge and returns the
    /// reduced claim.
    pub fn ring_switch(&mut self, t: &FieldBuffer<P>, point: &[B128]) -> B128 {
        crate::vector_event!(
            "ring_switch_start",
            crate::transcript_vectors::fields(point)
        );
        let elems = &point[LOG_PACKING..];
        let (a, b) = elems.split_at(elems.len().min(LOG_PACKING));
        let s_hat_v = ring_switch::fold_1b_rows_for_b128_split(
            t,
            &FieldBuffer::<B128>::from_values(&eq_scalars(a)),
            &FieldBuffer::<B128>::from_values(&eq_scalars(b)),
        );
        self.send_many(s_hat_v.as_ref());
        let s_hat_u = TensorAlgebra::<B1, B128>::new(s_hat_v.as_ref().to_vec())
            .transpose()
            .elems;
        let r_dp = self.sample_many(LOG_PACKING);
        let eq_r = eq_ind_partial_eval::<B128>(&r_dp);
        let claim = inner_product_packed::<B128, B128>(
            LOG_PACKING,
            s_hat_u.into_iter(),
            eq_r.as_ref().iter().copied(),
        );
        let cp = committed_point(point);
        let suffix = &cp[LOG_PACKING..];
        let (lo, hi) = suffix.split_at(suffix.len().min(LOG_PACKING));
        self.rs = Some(Rs {
            pad_point: elems.to_vec(),
            eq_lo: eq_ind_partial_eval::<B128>(lo).as_ref().to_vec(),
            eq_hi: eq_ind_partial_eval::<B128>(hi).as_ref().to_vec(),
            eq_r: eq_r.as_ref().to_vec(),
        });
        self.lap("ring switch");
        crate::vector_event!(
            "ring_switch_end",
            crate::transcript_vectors::fields(&[claim])
        );
        claim
    }

    /// Queues the mask relation: a transparent that is nonzero only at the given logical element
    /// indices. The claim is not needed by the prover.
    pub fn queue_mask_relation(&mut self, entries: Vec<(usize, B128)>) {
        self.sparse = Some(entries);
    }

    /// Runs the combined opening and consumes the channel.
    pub fn finish(mut self, t: &FieldBuffer<P>) -> Result<Finished> {
        let st = self
            .state
            .take()
            .ok_or_else(|| anyhow::anyhow!("not committed"))?;
        let rs = self
            .rs
            .take()
            .ok_or_else(|| anyhow::anyhow!("no ring switch"))?;
        let sparse = self
            .sparse
            .take()
            .ok_or_else(|| anyhow::anyhow!("no mask relation"))?;
        let (l, r) = (self.layout.log_elems, self.layout.log_inv_rate);
        ensure!(t.log_len() == l);
        ensure!((TASK_LOG + 1..=26).contains(&l));
        let a0 = self.fri.arities[0];
        let ks = self.cfg.stream_rounds.clamp(1, 12);
        let ks_b = ks.min(a0);

        crate::vector_event!("opening_start", {"log_elems": l, "arities": self.fri.arities});
        let mu = self.sample();
        let h = high(l);
        let mut sp: Vec<(usize, B128)> = sparse.iter().map(|&(e, v)| (e ^ h, v)).collect();
        sp.sort_by_key(|e| e.0);
        let comb = Comb {
            l,
            tf: make_transform(&rs.eq_r),
            rs: &rs,
            mu,
            sparse: sp,
        };
        let src = Src {
            t,
            mask: &st.mask,
            l,
        };

        // sigma = <omega, combined>, and <pi, combined> for the masked claim.
        let n_tasks = 1usize << (l - TASK_LOG);
        let (s_pi, sigma) = (0..n_tasks)
            .into_par_iter()
            .map(|task| {
                let n = 1usize << TASK_LOG;
                let w0 = task << TASK_LOG;
                let (mut pi, mut om, mut cb) = (
                    vec![B128::ZERO; n],
                    vec![B128::ZERO; n],
                    vec![B128::ZERO; n],
                );
                src.read_pi(w0, &mut pi);
                src.read_om(w0, &mut om);
                comb.fill(w0, &mut cb);
                let mut s = (B128::ZERO, B128::ZERO);
                for u in 0..n {
                    s.0 += pi[u] * cb[u];
                    s.1 += om[u] * cb[u];
                }
                s
            })
            .reduce(|| (B128::ZERO, B128::ZERO), |p, q| (p.0 + q.0, p.1 + q.1));
        self.omega_passes += 1;
        self.send_many(&[sigma]);
        let gamma = self.sample();
        self.lap("sigma");
        let ctx = Ctx {
            src,
            gamma,
            comb: &comb,
            l,
        };

        // Phase A: sumcheck on <pi', combined>.
        let mut claim = (B128::ONE + gamma) * s_pi + gamma * sigma;
        crate::vector_event!(
            "opening_claim",
            crate::transcript_vectors::fields(&[s_pi, claim])
        );
        let mut chal_a: Vec<B128> = Vec::with_capacity(l);
        // The dense tables live in the encode arena, which is idle here.
        let size0 = 1usize << (l - ks);
        let mut arena = self.ws.take_arena();
        if arena.len() < 2 * size0 {
            arena = zeroed(2 * size0);
        }
        let mut len = 0usize; // zero until the tables are dense
        for _ in 0..l {
            let (y1, yi) = if len == 0 {
                self.omega_passes += 1;
                ctx.product_sums(chal_a.len(), &weights(&chal_a))
            } else {
                product_sums_dense(&arena[..len], &arena[size0..size0 + len])
            };
            let y0 = claim - y1;
            let coeffs = RoundCoeffs(vec![y0, y1 - y0 - yi, yi]);
            self.send_many(coeffs.clone().truncate().coeffs());
            let c = self.sample();
            claim = coeffs.evaluate(&c);
            crate::vector_event!("phase_a_claim", crate::transcript_vectors::fields(&[claim]));
            chal_a.push(c);
            if len > 0 {
                fold_slice(&mut arena[..len], c);
                fold_slice(&mut arena[size0..size0 + len], c);
                len /= 2;
            } else if chal_a.len() == ks {
                self.omega_passes += 1;
                let (a, rest) = arena.split_at_mut(size0);
                ctx.materialize_into(ks, &weights(&chal_a), a, Some(&mut rest[..size0]));
                len = size0;
            }
        }
        let alpha = arena[0];
        self.ws.put_arena(arena);
        self.send_many(&[alpha]);
        self.lap("phase A");

        // Phase B: MLE-check interleaved with the FRI commitments.
        let point: Vec<B128> = chal_a.iter().rev().copied().collect();
        let mut sched = vec![1usize];
        for a in &self.fri.arities {
            sched.push(sched.last().unwrap() + a);
        }
        let n_ar = self.fri.arities.len();
        let mut claim = alpha;
        let mut chal_b: Vec<B128> = Vec::with_capacity(l);
        let mut dense: Option<Vec<B128>> = None;
        let mut tree1: Option<Tree> = None;
        let mut small: Vec<DenseOracle> = Vec::new();
        let mut refold = false;
        let cs1 = self.cs().max(a0);
        for it in 0..=l {
            let mut coeffs = None;
            if it < l {
                let a_r = point[l - 1 - it];
                let y1 = match &dense {
                    None => {
                        self.omega_passes += 1;
                        ctx.mle_sum(it, &weights(&chal_b), &point)
                    }
                    Some(tbl) => {
                        let half = tbl.len() / 2;
                        let eq = eq_scalars(&point[..l - 1 - it]);
                        (0..half)
                            .into_par_iter()
                            .with_min_len(1 << 12)
                            .map(|y| tbl[half + y] * eq[y])
                            .sum()
                    }
                };
                let y0 = (claim - y1 * a_r) * (B128::ONE + a_r).invert_or_zero();
                let cf = RoundCoeffs(vec![y0, y1 - y0]);
                self.send_many(mlecheck::RoundProof::truncate(cf.clone()).coeffs());
                coeffs = Some(cf);
            }
            if let Some(k) = sched.iter().position(|&c| c == 1 + it) {
                if k == 0 {
                    // Enc(pi') streamed and hashed; only its retained layers are kept.
                    let code = Code::new(l, r, cs1);
                    let log_len = l + r - a0;
                    let vl = verify_layer(self.fri.n_queries, log_len);
                    let keep = self
                        .cfg
                        .keep
                        .max(vl)
                        .max(log_len.saturating_sub(SUBTREE_LOG));
                    let mut tb = TreeBuilder::new(log_len, cs1 - a0, keep);
                    let k = (log_len - tb.keep()).min(cs1 - a0);
                    let h = code.group_log(2 * self.k());
                    let mut ws = std::mem::take(&mut self.ws);
                    for group in 0..code.n_chunks() >> h {
                        self.omega_passes += 1;
                        code.encode_group(
                            &mut ws,
                            Input::Masked(src),
                            group,
                            h,
                            Which::PiPrime(gamma),
                        );
                        let chunks: Vec<&[B128]> =
                            (0..1usize << h).map(|a| ws.chunk(a).pi).collect();
                        if k > 0 {
                            for roots in leaf_group_roots(&chunks, 1 << a0, k) {
                                tb.push_roots(k, roots);
                            }
                        } else {
                            for c in &chunks {
                                tb.push(hash_leaves(c, 1 << a0));
                            }
                        }
                    }
                    self.ws = ws;
                    let tree = tb.finish();
                    self.tr.message().write(&tree.root);
                    crate::vector_event!(
                        "root",
                        crate::transcript_vectors::hex(tree.root.as_ref())
                    );
                    tree1 = Some(tree);
                    self.lap("commit pi'");
                } else {
                    let tbl = dense.as_ref().expect("folded table is dense at a commit");
                    let log_leaf = if k < n_ar {
                        self.fri.arities[k]
                    } else {
                        self.fri.n_final
                    };
                    let cs = self.dense_cs(tbl);
                    ensure!(log_leaf <= cs, "FRI leaf larger than a dense chunk");
                    let log_len = tbl.len().trailing_zeros() as usize + r - log_leaf;
                    let mut tb = TreeBuilder::new(log_len, cs - log_leaf, log_len);
                    self.dense_chunks(tbl, |_, ch| tb.push(hash_leaves(ch, 1 << log_leaf)));
                    let tree = tb.finish();
                    self.tr.message().write(&tree.root);
                    crate::vector_event!(
                        "root",
                        crate::transcript_vectors::hex(tree.root.as_ref())
                    );
                    small.push(DenseOracle {
                        table: dense.take().expect("dense table"),
                        log_leaf,
                        tree,
                    });
                    refold = true;
                }
            }
            if let Some(cf) = coeffs {
                let c = self.sample();
                claim = cf.evaluate(&c);
                crate::vector_event!("phase_b_claim", crate::transcript_vectors::fields(&[claim]));
                chal_b.push(c);
                match &mut dense {
                    None if refold => {
                        // The retained table is the oracle's message; fold a copy.
                        dense = Some(fold_new(&small.last().expect("oracle").table, c));
                        refold = false;
                    }
                    Some(tbl) => fold_dense(tbl, c),
                    None if chal_b.len() == ks_b => {
                        self.omega_passes += 1;
                        dense = Some(ctx.materialize_a(ks_b, &weights(&chal_b)));
                    }
                    None => {}
                }
            }
        }
        drop(dense);
        self.lap("phase B");

        // Queries.
        let nq = self.fri.n_queries;
        let xs: Vec<usize> = (0..nq)
            .map(|_| {
                let value =
                    WordIPProverChannel::<B128>::sample_bits(&mut *self.tr, self.fri.index_bits)
                        .as_u64() as usize;
                crate::vector_event!("query", {"bits": self.fri.index_bits, "value": value});
                value
            })
            .collect();
        if self.cfg.salted {
            if !crate::pad_guard::check(&rs.pad_point, &xs) {
                return Err(crate::pad_guard::Failure.into());
            }
            self.lap("joint pad-rank guard");
        }
        let tree1 = tree1.expect("pi' committed");
        let cs0 = self.cs();
        let mut op0 = Opening::new(&st.tree0, nq, xs.clone());
        let mut op1 = Opening::new(&tree1, nq, xs.iter().map(|x| x >> a0).collect());
        let code0 = Code::new(l, r, cs0);
        let mut hits: Vec<usize> = xs.iter().map(|x| x >> cs0).collect();
        hits.sort_unstable();
        hits.dedup();
        let both = cs0 == cs1;
        self.for_chunks(&code0, src, Which::Pair, &hits, |g, o| {
            op0.ingest(
                g,
                cs0,
                |start, n| match &st.salt {
                    Some(salt) => super::tree::hash_salted_pairs(
                        &o.pi[start..start + n],
                        &o.om[start..start + n],
                        salt,
                        (g << cs0) + start,
                    ),
                    None => hash_pairs(&o.pi[start..start + n], &o.om[start..start + n]),
                },
                |x| {
                    let u = x & ((1 << cs0) - 1);
                    let mut leaf = vec![o.pi[u], o.om[u]];
                    if let Some(salt) = &st.salt {
                        let mut pair = [B128::ZERO; 2];
                        salt.fill(2 * x, &mut pair);
                        leaf.extend(pair);
                    }
                    leaf
                },
            );
            if both {
                let pip = |u: usize| o.pi[u] + gamma * (o.pi[u] + o.om[u]);
                op1.ingest(
                    g,
                    cs0 - a0,
                    |start, n| {
                        let v: Vec<B128> = ((start << a0)..((start + n) << a0)).map(pip).collect();
                        hash_leaves(&v, 1 << a0)
                    },
                    |y| {
                        let u = (y << a0) & ((1 << cs0) - 1);
                        (u..u + (1 << a0)).map(pip).collect()
                    },
                );
            }
        });
        if !both {
            let code1 = Code::new(l, r, cs1);
            let mut hits1: Vec<usize> = xs.iter().map(|x| x >> cs1).collect();
            hits1.sort_unstable();
            hits1.dedup();
            self.for_chunks(&code1, src, Which::PiPrime(gamma), &hits1, |g, o| {
                op1.ingest(
                    g,
                    cs1 - a0,
                    |start, n| hash_leaves(&o.pi[start << a0..(start + n) << a0], 1 << a0),
                    |y| {
                        let u = (y << a0) & ((1 << cs1) - 1);
                        o.pi[u..u + (1 << a0)].to_vec()
                    },
                );
            });
        }
        self.lap("query recompute");

        // Branches, then the decommitment in upstream's order.
        let mut shift = 0usize;
        let mut dense_open: Vec<(Vec<usize>, usize)> = Vec::new();
        for (k, ar) in self.fri.arities.iter().enumerate() {
            shift += ar;
            if k >= 1 && k < n_ar {
                dense_open.push((xs.iter().map(|x| x >> shift).collect(), k - 1));
            }
        }
        let branch0: Vec<Vec<Digest>> = op0
            .idx
            .iter()
            .map(|&i| op0.probe.branch(&st.tree0, i, op0.vl))
            .collect();
        let branch1: Vec<Vec<Digest>> = op1
            .idx
            .iter()
            .map(|&i| op1.probe.branch(&tree1, i, op1.vl))
            .collect();
        let _ = (op0.log_len, op1.log_len);
        let dense_leaves: Vec<Vec<Vec<B128>>> = dense_open
            .iter()
            .map(|(idx, si)| self.dense_leaves(&small[*si], idx))
            .collect();
        let terminal = {
            let mut cw = Vec::new();
            let last = small.last().expect("terminal codeword");
            self.dense_chunks(&last.table, |_, ch| cw.extend_from_slice(ch));
            cw
        };
        let mut adv = self.tr.decommitment();
        adv.write_slice(st.tree0.layer(op0.vl));
        for (vals, br) in op0.vals.iter().zip(&branch0) {
            adv.write_scalar_iter(vals.iter().copied());
            adv.write_slice(br);
        }
        adv.write_slice(tree1.layer(op1.vl));
        for (vals, br) in op1.vals.iter().zip(&branch1) {
            adv.write_scalar_iter(vals.iter().copied());
            adv.write_slice(br);
        }
        for ((idx, si), leaves) in dense_open.iter().zip(&dense_leaves) {
            let o = &small[*si];
            let vl = verify_layer(idx.len(), o.tree.log_len);
            adv.write_slice(o.tree.layer(vl));
            for (&i, vals) in idx.iter().zip(leaves) {
                adv.write_scalar_iter(vals.iter().copied());
                let br: Vec<Digest> = (0..o.tree.log_len - vl)
                    .map(|j| o.tree.layer(o.tree.log_len - j)[(i >> j) ^ 1])
                    .collect();
                adv.write_slice(&br);
            }
        }
        adv.write_scalar_iter(terminal.iter().copied());
        self.lap("openings");
        Ok(Finished {
            phases: self.phases,
            queries: xs,
            omega_passes: self.omega_passes,
        })
    }
}
