//! Chunked Reed-Solomon encoding of the interleaved `(pi || omega)` message with upstream's
//! values, in bounded memory.
//!
//! Upstream bit-reverses the `l + 1`-bit message index, repeats the buffer `2^r` times and runs
//! the NTT layers `r .. r + l` (the batch bit is the skipped last layer). So the codeword position
//! is `o = c 2^(l+1) + w 2 + b`: `b` selects `pi` or `omega`, `c < 2^r` is the coset and the `l`
//! layers act on `w`. The input at `(w, b)` is the message cell of commitment index `rev_l(w)`;
//! for `pi` that is `T[w ^ HIGH]`, a contiguous run of logical `T` (HIGH has only bits
//! `>= LOG_PAD` set).
//!
//! Split `w = j 2^cs + u`. Layers acting on the `m = l - cs` bits of `j` are the same scalar
//! network on every `u`, so output chunk `j'` is `sum_b M_c[j'][b] in_b` followed by an ordinary
//! NTT of the remaining `cs` layers whose twiddles come from the global blocks `(g << k) | block`
//! with `g = c 2^m + j'`. The block twiddle is linear in the block bits, so it is a small table
//! `E[block]` plus a per-(chunk, layer) offset.
//!
//! Output chunks are produced in aligned groups of `2^h`. Split the `m` early layers into the
//! first `k = m - h` and the last `h`. After the first `k` layers, position `(t, a)` (top `k` bits
//! `t`) is `sum_s M_t[s] in_(s 2^h + a)` for a `2^k x 2^k` matrix independent of `a`; one pass
//! over the inputs accumulates the `2^h` vectors `Z_(t, a)` of one `t` (one multiplication per
//! input chunk), and the last `h` layers are an in-memory butterfly network on them. A group costs
//! `2^k + h/2` multiplications per output element and holds `2^h` chunks; `h = 0` is the plain
//! matrix row.

use binius_field::{Field, PackedField};
use binius_math::{
    FieldBuffer,
    ntt::{DomainContext, domain_context::GaoMateerOnTheFly},
};
use binius_utils::rayon::prelude::*;

use super::mask::MaskSource;
use crate::{B128, LOG_PAD, P};

const RUN: usize = 4096;
/// Columns per stage-1 task.
const TASK: usize = 2048;

struct SendPtr(*mut B128);

impl SendPtr {
    fn get(&self) -> *mut B128 {
        self.0
    }
}
// SAFETY: only used to hand disjoint ranges of one buffer to parallel tasks.
unsafe impl Send for SendPtr {}
unsafe impl Sync for SendPtr {}

/// `n` zero scalars without touching their pages: the first writer (a parallel task) faults
/// them in, instead of a sequential fill.
pub fn zeroed(n: usize) -> Vec<B128> {
    if n == 0 {
        return Vec::new();
    }
    let layout = std::alloc::Layout::array::<B128>(n).expect("arena size");
    // SAFETY: the all-zero bit pattern is `B128::ZERO` (a plain 128-bit integer), the block comes
    // from the global allocator with the layout `Vec` will free it with, and it is fully
    // initialised.
    unsafe {
        let p = std::alloc::alloc_zeroed(layout).cast::<B128>();
        if p.is_null() {
            std::alloc::handle_alloc_error(layout);
        }
        Vec::from_raw_parts(p, n, n)
    }
}

pub fn rev(l: usize, x: usize) -> usize {
    if l == 0 {
        0
    } else {
        x.reverse_bits() >> (usize::BITS as usize - l)
    }
}

pub fn high(l: usize) -> usize {
    ((1usize << l) - 1) & !((1usize << LOG_PAD) - 1)
}

/// Read access to the immutable `T` in encoder-input space.
#[derive(Clone, Copy)]
pub struct Src<'a> {
    pub t: &'a FieldBuffer<P>,
    pub mask: &'a MaskSource,
    pub l: usize,
}

/// What a [`Code`] encodes: the masked `T` (`pi`, and `omega` from the mask), or a dense message
/// in commitment order (a folded FRI table).
#[derive(Clone, Copy)]
pub enum Input<'a> {
    Masked(Src<'a>),
    Dense(&'a [B128]),
}

impl Input<'_> {
    fn read_pi(&self, w0: usize, out: &mut [B128]) {
        match self {
            Input::Masked(src) => src.read_pi(w0, out),
            Input::Dense(table) => {
                let d = table.len().trailing_zeros() as usize;
                for (u, o) in out.iter_mut().enumerate() {
                    *o = table[rev(d, w0 + u)];
                }
            }
        }
    }

    fn read_om(&self, w0: usize, out: &mut [B128]) {
        match self {
            Input::Masked(src) => src.read_om(w0, out),
            Input::Dense(_) => unreachable!("dense inputs have no mask"),
        }
    }
}

impl Src<'_> {
    /// `pi` at positions `w0 .. w0 + out.len()`.
    pub fn read_pi(&self, w0: usize, out: &mut [B128]) {
        let h = high(self.l);
        let packed = self.t.as_ref();
        let mut u = 0;
        while u < out.len() {
            let w = w0 + u;
            let run = (RUN - (w & (RUN - 1))).min(out.len() - u);
            let e = w ^ h;
            if P::WIDTH == 1
                && std::mem::size_of::<P>() == std::mem::size_of::<B128>()
                && std::mem::align_of::<P>() >= std::mem::align_of::<B128>()
            {
                // SAFETY: with one scalar per packed element `packed[e..e + run]` is `run`
                // consecutive scalars in the same representation (checked against the
                // iterator path by `read_pi_copy_matches_iterator`); the source cannot overlap
                // `out`, which the caller owns.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        packed[e..e + run].as_ptr().cast::<B128>(),
                        out[u..u + run].as_mut_ptr(),
                        run,
                    );
                }
                u += run;
                continue;
            }
            let first = e >> P::LOG_WIDTH;
            let last = (e + run - 1) >> P::LOG_WIDTH;
            for (o, v) in out[u..u + run]
                .iter_mut()
                .zip(P::iter_slice(&packed[first..=last]).skip(e & (P::WIDTH - 1)))
            {
                *o = v;
            }
            u += run;
        }
    }

    /// `omega` at positions `w0 .. w0 + out.len()`, generated in parallel runs.
    pub fn read_om(&self, w0: usize, out: &mut [B128]) {
        if out.len() <= RUN {
            self.mask.fill(w0, out);
        } else {
            out.par_chunks_mut(RUN)
                .enumerate()
                .for_each(|(i, c)| self.mask.fill(w0 + i * RUN, c));
        }
    }
}

pub struct Code {
    pub l: usize,
    pub r: usize,
    pub cs: usize,
    pub m: usize,
    otf: GaoMateerOnTheFly<B128>,
    etab: Vec<B128>,
}

/// Reusable buffers of [`Code::encode_group`]: one arena allocated once (and only ever grown), so
/// that peak resident memory is the workspace, not the allocator's retention of repeatedly freed
/// multi-megabyte blocks. It holds `count` chunks of `pi` and, for pairs, `count` of `omega`.
#[derive(Default)]
pub struct Workspace {
    arena: Vec<B128>,
    n: usize,
    count: usize,
    pair: bool,
}

/// One encoded chunk, borrowed from the workspace.
pub struct Chunk<'a> {
    /// `Enc(pi)` (or `Enc(pi')` for [`Which::PiPrime`]) on the chunk's positions.
    pub pi: &'a [B128],
    /// `Enc(omega)` on the chunk's positions (empty for [`Which::PiPrime`]).
    pub om: &'a [B128],
}

impl Workspace {
    pub fn take_arena(&mut self) -> Vec<B128> {
        std::mem::take(&mut self.arena)
    }

    pub fn put_arena(&mut self, arena: Vec<B128>) {
        self.arena = arena;
    }

    pub fn chunk(&self, a: usize) -> Chunk<'_> {
        let n = self.n;
        Chunk {
            pi: &self.arena[a * n..(a + 1) * n],
            om: if self.pair {
                &self.arena[(self.count + a) * n..(self.count + a + 1) * n]
            } else {
                &[]
            },
        }
    }

    fn prepare(&mut self, count: usize, n: usize, pair: bool) {
        let need = count * n * (1 + pair as usize);
        if self.arena.len() < need {
            self.arena = Vec::new();
            self.arena = zeroed(need);
        }
        (self.n, self.count, self.pair) = (n, count, pair);
    }
}

#[derive(Clone, Copy)]
pub enum Which {
    Pair,
    PiPrime(B128),
    /// A single vector with no mask (dense inputs).
    Plain,
}

impl Code {
    pub fn new(l: usize, r: usize, cs: usize) -> Self {
        assert!(cs <= l);
        let m = l - cs;
        let otf = GaoMateerOnTheFly::<B128>::generate(l + r);
        let n = 1usize << cs.max(m).saturating_sub(1);
        let mut etab = vec![B128::ZERO; n];
        let mut i = 0;
        while (1usize << i) < n {
            let beta = otf.twiddle(i + 1, 1 << i);
            for s in 0..1 << i {
                etab[(1 << i) + s] = etab[s] + beta;
            }
            i += 1;
        }
        Self {
            l,
            r,
            cs,
            m,
            otf,
            etab,
        }
    }

    pub fn n_chunks(&self) -> usize {
        1 << (self.m + self.r)
    }

    pub fn chunk_len(&self) -> usize {
        1 << self.cs
    }

    /// Row `t` of the matrix of the first `k` early layers of coset `c`: the adjoint network
    /// applied to `e_t`.
    fn row(&self, c: usize, k: usize, t: usize) -> Vec<B128> {
        let mut s = vec![B128::ZERO; 1 << k];
        s[t] = B128::ONE;
        for q in (0..k).rev() {
            let half = 1usize << (k - 1 - q);
            let off = self.otf.twiddle(self.r + q, c << q);
            for blk in 0..1usize << q {
                let tw = self.etab[blk] + off;
                let base = blk << (k - q);
                for a in base..base + half {
                    let (s0, s1) = (s[a], s[a + half]);
                    let sum = s0 + s1;
                    s[a] = sum;
                    s[a + half] = if tw == B128::ZERO { s1 } else { tw * sum + s1 };
                }
            }
        }
        s
    }

    fn butterflies(lo: &mut [B128], hi: &mut [B128], t: B128) {
        if t == B128::ZERO {
            for (u, v) in lo.iter().zip(hi.iter_mut()) {
                *v += *u;
            }
        } else {
            for (u, v) in lo.iter_mut().zip(hi.iter_mut()) {
                *u += *v * t;
                *v += *u;
            }
        }
    }

    /// The last `cs` layers on one chunk, with the twiddles of global chunk `g`.
    fn local_ntt(&self, data: &mut [B128], g: usize) {
        let (cs, r, m) = (self.cs, self.r, self.m);
        debug_assert_eq!(data.len(), 1 << cs);
        let offs: Vec<B128> = (0..cs)
            .map(|k| self.otf.twiddle(r + m + k, g << k))
            .collect();
        let s = cs.saturating_sub(12);
        for (k, &off) in offs.iter().enumerate().take(s) {
            let half = 1usize << (cs - 1 - k);
            data.par_chunks_mut(2 * half)
                .enumerate()
                .for_each(|(b, blk)| {
                    let t = self.etab[b] + off;
                    let (lo, hi) = blk.split_at_mut(half);
                    if half >= 1 << 13 {
                        lo.par_chunks_mut(1 << 12)
                            .zip(hi.par_chunks_mut(1 << 12))
                            .for_each(|(l, h)| Self::butterflies(l, h, t));
                    } else {
                        Self::butterflies(lo, hi, t);
                    }
                });
        }
        let run = |b0: usize, sub: &mut [B128]| {
            for (k, &off) in offs.iter().enumerate().skip(s) {
                let half = 1usize << (cs - 1 - k);
                for lb in 0..1usize << (k - s) {
                    let b = (b0 << (k - s)) | lb;
                    let t = self.etab[b] + off;
                    let (lo, hi) = sub[lb * 2 * half..(lb + 1) * 2 * half].split_at_mut(half);
                    Self::butterflies(lo, hi, t);
                }
            }
        };
        if s == 0 && cs < 12 {
            run(0, data);
        } else {
            data.par_chunks_mut(1 << (cs - s))
                .enumerate()
                .for_each(|(b0, sub)| run(b0, sub));
        }
    }

    /// Number of chunks per group for a requested size, at most `2^m`.
    pub fn group_log(&self, requested: usize) -> usize {
        (requested.max(1).ilog2() as usize).min(self.m)
    }

    /// Encodes the aligned group `group` of `2^h` output chunks (`g = group 2^h + a`) into `ws` in
    /// one pass over the inputs; `omega` is generated once per input chunk.
    pub fn encode_group(
        &self,
        ws: &mut Workspace,
        src: Input<'_>,
        group: usize,
        h: usize,
        which: Which,
    ) {
        let (cs, m, r) = (self.cs, self.m, self.r);
        debug_assert!(h <= m);
        let n = 1usize << cs;
        let k = m - h;
        let g0 = group << h;
        let (c, t) = (g0 >> m, (g0 & ((1 << m) - 1)) >> h);
        debug_assert!(c < 1 << r);
        let row = self.row(c, k, t);
        let pair = matches!(which, Which::Pair);
        ws.prepare(1 << h, n, pair);
        let count = 1usize << h;
        let run = n.min(TASK);
        let arena = &mut ws.arena[..count * n * (1 + pair as usize)];
        let base = SendPtr(arena.as_mut_ptr());
        // Each task owns columns `[u0, u0 + run)` of every chunk, runs stage 1 over all input
        // chunks and then stage 2 on those columns, with no synchronisation between inputs.
        (0..n / run).into_par_iter().for_each(|i| {
            let u0 = i * run;
            // SAFETY: task `i` forms slices only of `[a n + u0, a n + u0 + run)` in the `pi`
            // region and `[(count + a) n + u0, ..)` in the `omega` region for `a < count`;
            // these are disjoint across tasks and inside `arena`, which outlives the loop.
            let col = |region: usize, a: usize| unsafe {
                std::slice::from_raw_parts_mut(base.get().add((region * count + a) * n + u0), run)
            };
            let mut zp: Vec<&mut [B128]> = (0..count).map(|a| col(0, a)).collect();
            let mut zo: Vec<&mut [B128]> = if pair {
                (0..count).map(|a| col(1, a)).collect()
            } else {
                Vec::new()
            };
            for z in zp.iter_mut().chain(zo.iter_mut()) {
                z.fill(B128::ZERO);
            }
            let mut bp = [B128::ZERO; TASK];
            let mut bo = [B128::ZERO; TASK];
            let (bp, bo) = (&mut bp[..run], &mut bo[..run]);
            for b in 0..1usize << m {
                let coef = row[b >> h];
                if coef == B128::ZERO {
                    continue;
                }
                let a = b & ((1 << h) - 1);
                src.read_pi((b << cs) + u0, bp);
                if let Which::PiPrime(gamma) = which {
                    src.read_om((b << cs) + u0, bo);
                    axpy_in_place(bp, bo, gamma);
                } else if pair {
                    src.read_om((b << cs) + u0, bo);
                }
                axpy_seq(zp[a], bp, coef);
                if pair {
                    axpy_seq(zo[a], bo, coef);
                }
            }
            for q in k..m {
                let qq = q - k;
                let half = 1usize << (h - 1 - qq);
                let off = self.otf.twiddle(r + q, c << q);
                for blk in 0..1usize << qq {
                    let tw = self.etab[(t << qq) | blk] + off;
                    let base = blk << (h - qq);
                    for a in base..base + half {
                        for z in [&mut zp, &mut zo] {
                            if z.is_empty() {
                                continue;
                            }
                            let (x, y) = z.split_at_mut(a + half);
                            Self::butterflies(&mut *x[a], &mut *y[0], tw);
                        }
                    }
                }
            }
        });
        let (z_pi, z_om) = arena.split_at_mut(count * n);
        z_pi.par_chunks_mut(n)
            .enumerate()
            .for_each(|(a, v)| self.local_ntt(v, g0 + a));
        if pair {
            z_om.par_chunks_mut(n)
                .enumerate()
                .for_each(|(a, v)| self.local_ntt(v, g0 + a));
        }
    }
}

/// `acc += coef * x`.
fn axpy_seq(acc: &mut [B128], x: &[B128], coef: B128) {
    if coef == B128::ONE {
        for (a, x) in acc.iter_mut().zip(x) {
            *a += *x;
        }
    } else {
        for (a, x) in acc.iter_mut().zip(x) {
            *a += *x * coef;
        }
    }
}

/// `pi' = pi + gamma (pi + omega)` in place on `pi`.
fn axpy_in_place(pi: &mut [B128], om: &[B128], gamma: B128) {
    let f = |p: &mut [B128], o: &[B128]| {
        for (p, o) in p.iter_mut().zip(o) {
            *p += gamma * (*p + *o);
        }
    };
    if pi.len() >= 1 << 13 {
        pi.par_chunks_mut(1 << 12)
            .zip(om.par_chunks(1 << 12))
            .for_each(|(p, o)| f(p, o));
    } else {
        f(pi, om);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Layout, commit_order, lowmem::mask::MaskKind, prover_ntt};
    use binius_compute::GlobalAllocator;
    use binius_field::Random;
    use binius_iop_prover::fri::{MaskedCodeword, encode_masked};
    use rand::{SeedableRng, rngs::StdRng};

    /// The copy path of `Src::read_pi` yields what the packed-field iterator yields, at unaligned
    /// starts and across run boundaries.
    #[test]
    fn read_pi_copy_matches_iterator() {
        let l = 14;
        let mut rng = StdRng::seed_from_u64(3);
        let vals: Vec<B128> = (0..1usize << l).map(|_| B128::random(&mut rng)).collect();
        let t = FieldBuffer::<P>::from_values(&vals);
        let mask = MaskSource::draw(MaskKind::Stream, &mut rng, l);
        let src = Src {
            t: &t,
            mask: &mask,
            l,
        };
        let h = high(l);
        for (w0, len) in [(0usize, 1usize << l), (5, 9000), (4090, 20), (4096, 4096)] {
            let mut got = vec![B128::ZERO; len];
            src.read_pi(w0, &mut got);
            let want: Vec<B128> = (w0..w0 + len)
                .map(|w| {
                    let e = w ^ h;
                    P::iter_slice(&t.as_ref()[e >> P::LOG_WIDTH..=e >> P::LOG_WIDTH])
                        .nth(e & (P::WIDTH - 1))
                        .unwrap()
                })
                .collect();
            assert_eq!(got, want);
        }
    }

    /// The chunked encoder reproduces `encode_masked` for the same generator state, at every
    /// chunk size from one position to the whole vector.
    #[test]
    fn matches_encode_masked() {
        let l = 14;
        let layout = Layout::new(l, 1).unwrap();
        let mut rng = StdRng::seed_from_u64(3);
        let vals: Vec<B128> = (0..1usize << l).map(|_| B128::random(&mut rng)).collect();
        let t = FieldBuffer::<P>::from_values(&vals);
        let committed = commit_order(&t);
        let compiler = layout.compiler();
        let ntt = prover_ntt(compiler.max_log_domain_size());
        let MaskedCodeword { codeword, .. } = encode_masked(
            compiler.fri_params(),
            0,
            &ntt,
            committed.as_view(),
            StdRng::seed_from_u64(7),
            &GlobalAllocator,
        );
        let expect: Vec<B128> = codeword.iter_scalars().collect();
        let mask = MaskSource::draw(MaskKind::ParRand, &mut StdRng::seed_from_u64(7), l);
        let src = Src {
            t: &t,
            mask: &mask,
            l,
        };
        let gamma = B128::from(0x1234_5678_9abc_def0_1111u128);
        for (cs, hs) in [
            (2usize, vec![0, 3, 12]),
            (3, vec![1, 5]),
            (7, vec![0, 2, 7]),
            (12, vec![1, 2]),
            (14, vec![0]),
        ] {
            let code = Code::new(l, 1, cs);
            for h in hs {
                let h = code.group_log(1 << h);
                let (mut ws, mut ws2) = (Workspace::default(), Workspace::default());
                for group in 0..code.n_chunks() >> h {
                    code.encode_group(&mut ws, Input::Masked(src), group, h, Which::Pair);
                    code.encode_group(
                        &mut ws2,
                        Input::Masked(src),
                        group,
                        h,
                        Which::PiPrime(gamma),
                    );
                    for a in 0..1usize << h {
                        let (o, o2) = (ws.chunk(a), ws2.chunk(a));
                        let g = (group << h) + a;
                        for u in 0..code.chunk_len() {
                            let pos = g << cs | u;
                            assert_eq!(o.pi[u], expect[2 * pos], "pi cs={cs} h={h} g={g} u={u}");
                            assert_eq!(
                                o.om[u],
                                expect[2 * pos + 1],
                                "om cs={cs} h={h} g={g} u={u}"
                            );
                            let p = expect[2 * pos];
                            let q = expect[2 * pos + 1];
                            assert_eq!(o2.pi[u], p + gamma * (p + q), "pi' cs={cs} h={h}");
                        }
                    }
                }
            }
        }
    }
}
