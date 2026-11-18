# Batch, ring switch and opening: joint algebraic derivation

Source audit: 11 November 2026. This supplies the batch/opening part of the
conditional algebraic law in `privacy.md`. It applies to the salted r8 path in
`prover`, with independent uniform algebraic mask
cells and independent uniform opening-mask cells. Replacement of the deployed
generators, the initial commitment root, hash answers and Fiat–Shamir outputs
belongs to the separate hybrid arguments in `privacy.md`.

The statement here is exact for each fixed independent challenge schedule on
which the implemented pad guard succeeds, the batch multiplier `rho` is
nonzero, and the opening multiplier `psi` is nonzero. It assumes that the
preceding algebraic prefix has been generated with its real joint law. It does
not claim an exact, unconditional witness-free law on exceptional prefixes.

## 1. Source map and coordinates

Let `L=GF(2^128)`, `n=l+7`, and `P=(p,z)` be the batch point, with seven bit
coordinates `p` and `l` logical element coordinates `z`, all low first. Split
the logical oracle `T` into the lower cells `D`, the batch cells `B`, and the
4096 pad cells `R`. The top aligned slice `S` has 8192 elements: the batch
block followed by the pad. Zero filler in the batch block is fixed.

| Object | Implementation |
|---|---|
| Slice, batch and pad positions | `src/lib.rs`: `Layout::{batch_offset,pad_offset,n_batch,mask_offset}` |
| Every batch term avoids the slice | `src/batch.rs`: `check_terms`, called before `prove_claims_lowmem` samples its batching challenge |
| Bit-product summand and low-first binding | `BatchProver::{new,round,bind}`, `ElemStream::{round,materialize}` |
| Batch staircase and messages | `batch_mask`; `src/sumcheck.rs`: `Mask::{sum,round,evaluate,weights}`, `prove` |
| `beta` before the ring values | `prove_claims_lowmem`: sends `bound.mask_at_point`, then calls `channel.ring_switch` |
| Ring values, bit transpose and row challenge | `src/lowmem/prove.rs`: `Channel::ring_switch` |
| Guard's actual row matrix | `src/pad_guard.rs`: `evaluation`, `insert`, `check` |
| Commitment permutation | `src/lib.rs`: `commit_index`, `committed_coords`; `src/lowmem/encode.rs`: `Src::read_pi` |
| Combined transparent and opening | `src/lowmem/prove.rs`: `Comb::fill`, `Channel::finish` |
| Independent verifier | `verifier/src/{verify.rs,opening.rs}`: `verify_profile`, `ring_transparent`, `mask_transparent`, `fold_coset` |

An opened first-tree position is an index in `[0,2^(l+1))`, identifying one
pair `(Enc(M)[x],Enc(K)[x])`; it is not a whole first-fold coset of message
values. Here `M` is `T` in commitment order and `K` is the independent opening
mask in that order. Let `I` be the distinct first-tree indices, and set
`Y_x=Enc(M)[x]` for `x in I`. Repeated queries reuse the same `Y_x` and mask
opening. Later openings disclose complete cosets of the masked vector `U`.

The wire order is batch sumcheck, `beta`, 128 ring values `V`, seven ring row
challenges, opening combination challenge `eta`, `sigma`, `psi`, Phase A,
Phase B with its roots, query indices, and opening advice. The proof below
uses a different sampling order only to factor the law for a fixed schedule;
it serializes the result in this actual wire order.

## 2. The exact joint pad map

For logical element index `k`, put `w_k=eq(z,k)`. The values sent by
`Channel::ring_switch` are

```
V_b = sum_k w_k bit_b(T_k),                    0 <= b < 128.
```

Let `e_a` be the field's binary basis and write
`w_k=sum_a Omega[a,k] e_a`, with `Omega[a,k]` in `{0,1}`. The bit-matrix
transpose used by `TensorAlgebra::transpose` and the independent verifier is
an involution, and gives the exact identity

```
Z_a := transpose(V)_a = sum_k Omega[a,k] T_k.                (1)
```

Indeed the `a`th bit of `V_b` is
`sum_k Omega[a,k] bit_b(T_k)` over GF(2); collecting these bits over `b`
reconstructs the right side of (1). This is why transposition converts the
ring map into an L-linear map; the original map in `V` is only GF(2)-linear.

On the first 512 pad cells, `pad_guard::check` builds exactly the matrix

```
A = [ E_I ]
    [Omega],                                             (2)
```

over `L`. Row `E_x` is `evaluation(x, cantor_basis)`: the first 512 novel-basis
polynomials evaluated at encoded position `x`. The encoder's high-bit XOR
and bit reversal send those 512 logical pad cells to these first 512
coefficients. The other rows are the 128 binary-coordinate rows of

```
w_(pad+j) = prod_(b>=12) z_b
            * prod_(b<12) (z_b if bit_b(j)=1 else 1+z_b),
0 <= j < 512,
```

which is the exact `weights` expression in `check`. Positions are sorted and
deduplicated before inserting their rows. `insert` performs field row
elimination with explicit nonzero pivot tests and inverses. Guard success
therefore means (2) has row rank `|I|+128`.

This is a sufficient submatrix test, not a test of every column of the full
4096-cell pad map. Guard failure does not imply that the full map lacks rank.
Its success suffices: for every fixed `D`, every fixed `B`, and every fixed
value of the other 3584 pad cells, `(Z,Y)` is uniform on
`L^128 x L^|I|`. Each output has exactly `|L|^(512-128-|I|)` preimages in the
checked cells. Inverting the transpose proves the same joint uniform law for
`(V,Y)`. Thus `(V,Y)` is independent of `B`, and `B` remains uniformly random
after conditioning on `(V,Y)` and `D`.

The weights whose bits form `Omega` share `prod_(b>=12) z_b`; on the checked
submatrix they also share `prod_(9<=b<12)(1+z_b)`. If either factor vanished,
all Omega rows would be zero. Guard success forces these factors nonzero.
In particular `h=prod_(b>=13) z_b` is nonzero, as needed next.

## 3. Self-reading batch cells

All input terms vanish on `S`, but their multilinear extension `W` need not
vanish away from the corresponding face. Let `f=20=7+13`. The slice's bit
multilinear extension is

```
T_bits^S(x) = tau_tilde(x_<f) prod_(j>=f) x_j.
```

In a round `i<f`, the unbound high coordinates in this product force the
summation onto the slice face, where `W` is identically zero even when its low
coordinates are not Boolean. The slice contributes zero. For `i>=f`, its
contribution to the round polynomial is exactly

```
tau * prod_(f<=j<i) P_j * X * W(P_<i, X, 1,...,1),          (3)
tau = tau_tilde(P_<f).
```

This derivation uses the univariate round as a polynomial identity, not only
its Boolean endpoint values. At `i=f` it is a scalar multiple of `X(1+X)`.
This accounts for the off-cube reading of both `B` and the pad.

Let `V^D` be the ring vector contributed by lower cells. Since
`MLE(V)(p)=T_bits(P)`,

```
tau = (MLE(V)(p) + MLE(V^D)(p)) / h.                        (4)
```

Consequently, fixing `D` and `V` fixes every ordinary batch round polynomial
`s_i`: their only remaining slice dependence is (3). The simulator need not
compute (4) or know `D`; those are conditioning variables used to prove that
the resulting law is the same for every compatible `D`.

For the degree-two staircase, write its physical cells as
`c,g_(i,0),g_(i,1),g_(i,2)`, `0<=i<n`. Set

```
c' = c + g_(0,1),
a_i = g_(i,0) + g_(i+1,1)      (i<n-1),
a_(n-1) = g_(n-1,0),
b_i = g_(i,2),                 b_n = 0.
```

These `1+2n` effective coordinates, together with the `n` physical
`g_(i,1)` coordinates, are an invertible L-linear reparameterization of `B`.
The wire values are precisely

```
G     = c' + b_0,
C_i0  = s_i0 + rho*(a_i+b_(i+1)),
C_i2  = s_i2 + rho*b_i.                                   (5)
```

For `rho!=0` and fixed `D,V`, invert (5): recover each `b_i`, then each `a_i`,
then `c'`; the `n` redundant physical coordinates remain free. Hence the
`1+2n` batch messages are jointly uniform, independently of `D,V,Y`. This is
the needed affine-fiber argument despite the mask reading its own committed
cells. Applying an L-linear determinant directly to the original bit-reading
summand would not prove this result.

Starting from the public batch claim `s=sum_j mu^j claim_j`, the verifier
sets `v_0=s+rho*G`. For round `i`, it reconstructs
`C_i1=v_i+C_i2` and updates

```
v_(i+1) = C_i0 + C_i1*P_i + C_i2*P_i^2.
```

The honest final identity gives

```
beta = (v_n + W(P)*MLE(V)(p))/rho.                          (6)
```

Thus the witness-free sampler first samples `V,Y` and (5)'s sent values
uniformly and then uses (6). It writes `beta` before `V`, as the prover does.
The verifier does not derive `beta` this way: it receives `beta`, rejects
`W(P)=0`, calculates `(v_n+rho*beta)/W(P)`, and checks this against the later
`V`. Equation (6) is the simulator's derivation.

The staircase messages alone do not determine the mask polynomial or its
evaluation when the summand is unknown. They determine the effective mask
coordinates only after its round polynomials are fixed. Claims that omit
this qualification must be replaced by (5)–(6).

## 4. Opening conditional law

Let `r` be the seven ring row challenges and `lambda_a=eq(r,a)`. The ring
claim and its logical transparent are

```
S_rs = sum_a lambda_a Z_a,
Q_rs[k] = sum_a lambda_a Omega[a,k].                        (7)
```

Permute this transparent into commitment order. Let `Q_beta` be the sparse
transparent whose weights are `Mask::weights(P,2)` on the batch cells. The
code's `Comb::fill` is exactly

```
Q=Q_rs+eta*Q_beta,       S=S_rs+eta*beta=<M,Q>.              (8)
```

On guard success `Q` is always nonzero: the 128 `Omega` rows restricted to
the checked pad cells are independent; `lambda` is nonzero because its
entries sum to one; and `Q_beta` vanishes on the pad. Thus (7) is nonzero on
the pad for every `r`, and adding `eta*Q_beta` cannot cancel it. No separate
`Q=0` challenge exception is necessary on this branch.

The opening mask `K` is still uniform and independent. Hence
`sigma=<K,Q>` is uniform. Given `sigma` and nonzero `psi`,

```
U=(1+psi)M+psi*K
```

is uniform on the affine hyperplane

```
<U,Q>=(1+psi)S+psi*sigma.                                 (9)
```

For fixed `M`, this is a bijection between the `K` fiber and the displayed
`U` fiber. Its law depends on `M` only through `S`, already fixed by (6)–(8).
The simulator samples `sigma`, chooses a nonzero coordinate of `Q`, draws
every other coordinate of `U` uniformly and solves (9) for that coordinate.
It must sample one full `U`, not independently simulate each opening phase.

Every opening-mask value at an initial queried position is then forced:

```
K_open[x] = (Enc(U)[x] + (1+psi)*Y_x)/psi.                 (10)
```

Its correlation with `sigma`, the opening rounds, the later leaves, and the
terminal codeword is retained by using this same `U` throughout.

## 5. All remaining algebraic outputs as deterministic functions

Run `Channel::finish`'s algebraic computations on the sampled `U,Q` and the
fixed challenge schedule. No further access to `M` or any witness is needed.
The mapping can be written explicitly as follows.

1. **Phase A:** start with the target in (9), and the tables `U,Q`. At each
   of `l` rounds, using low and high halves in commitment-table order, compute
   `y1=sum U_hi Q_hi`, `yi=sum (U_lo+U_hi)(Q_lo+Q_hi)` and
   `y0=current+y1`. Send the two coefficients
   `(y0,y1+y0+yi)`; the omitted quadratic coefficient is `yi`. Update
   `current` by evaluating this quadratic at the sampled challenge; fold both
   tables by `lo+c*(lo+hi)`. This is `Ctx::product_sums` or
   `product_sums_dense` followed by `RoundCoeffs::truncate`. After all rounds
   send the scalar `alpha` equal to the remaining folded `U` entry. The
   verifier compares `current=alpha*Q(point)`.
2. **Phase B:** use the reverse of the Phase-A challenge vector as the MLE
   point, restart from the full `U`, and set `current=alpha`. At round `j`
   take `a_r=point[l-1-j]`, compute
   `y1=sum U_hi[y] eq(point[..l-1-j],y)` using the already folded `U` table,
   and set `y0=(current+y1*a_r)*invert_or_zero(1+a_r)`. Send the slope
   `b=y1+y0`, update `current=y0+c*b`, and fold the table by the sampled
   `c`. These are `Ctx::mle_sum`, `mlecheck::RoundProof::truncate`, and the
   fold helpers. Commit `Enc(U)` and then the appropriate partially folded
   tables at `sched=1,1+a0,1+a0+a1,...`, exactly where the implementation
   interleaves those commitments. Later trees and their paths are functions
   of these tables plus the hash state.
3. **Queries and leaves:** retain the 232 sampled indices in their actual
   order. For each initial query serialize `(Y_x,K_open[x])`, with the same
   pair on repetitions. For the first later tree serialize the whole
   `2^a0`-element coset of `Enc(U)` containing `x`. For each later tree do the
   same for the appropriate folded table and shifted index. Repeated and
   overlapping cosets use the same encoded table, not fresh values.
4. **Terminal vector:** with `theta=sum arities(l)`, serialize all
   `2^(l+1-theta)` elements of the final retained table's codeword. The final
   retained table is the one at the last commitment, before any subsequent
   MLE folds; it is not necessarily the final one-element MLE table. The
   independent verifier authenticates the two terminal halves, checks every
   terminal query entry, and folds both cosets using the remaining challenges.

At `a_r=1` in Phase B, the actual code sets `y0=0` through `invert_or_zero`.
This may make an honest proof fail a later consistency check because `y0`
need not equal the genuine low-half evaluation. The simulator uses this
literal branch. Its output still depends only on `U` and public challenges,
so it causes no additional privacy loss and must not be silently replaced
with an ideal honest-round formula. Acceptance and equality of transcript
laws are distinct claims.

The initial root and salt blocks are deliberately outside this algebraic
factorization. `privacy.md` supplies their joint generation and hash
coupling. Encoding a field as 16 bytes, as opposed to calling it a field
element, does not remove it from the observable census: the entire terminal
vector, both initial algebraic leaf fields, and every later coset above are
included.

## 6. Composition and exceptional branches

Condition first on a compatible lower assignment `D` after generating the
preceding real prefix. Do not fix its active masks before generating that
prefix. For every such `D`, the successive kernels proved above are:

```
(V,Y) uniform;
batch sent coefficients uniform conditional on (V,Y);
beta given by (6);
sigma uniform;
U uniform on (9);
all remaining algebraic outputs given by the same U and (10).
```

Each kernel is independent of `D` and of the witness after substituting the
already generated prefix. Integrating over the real conditional distribution
of `D` therefore gives exactly this witness-free sampler. It never samples a
witness-dependent lower assignment. This proves the complete joint law of
this segment, not just a collection of marginal uniformity statements.

The precise exceptions are:

- **Failed implemented guard:** return the same typed failure for that coin
  schedule. The current prover checks after sampling query indices but before
  `Opening::new` and advice serialization. Under atomic proof requests no
  algebraic prefix is released. A deficient-pad simulator must not be used;
  subsequent retry and persistent hash-state effects use the stopped
  experiment in `privacy.md`.
- **`rho=0`:** (5) is not invertible. Charge probability `1/|L|` for the batch
  instance. Its real output may depend on the witness; do not assert exact
  independence on this branch.
- **`psi=0`:** `U=M`, so (9) no longer describes a uniform fiber and (10)
  cannot be used. Charge `1/|L|`. `psi=1` is harmless: then `U=K`, and (10)
  gives `K_open=Enc(U)` exactly.
- **`W(P)=0`:** (6) remains valid without dividing by `W`. The sampler
  reproduces the real algebraic output, and the verifier's explicit fatal
  rejection is a function of public data and simulated prefix. It need not
  be excluded for this joint-law statement. A theorem conditioned on verifier
  acceptance may of course discard it separately.
- **`Q=0` or the high product in (4) vanishes:** impossible on guard success
  by (2) and (7), including when `eta=0` or any ring row challenge is Boolean.
- **Other zero/Boolean opening challenges:** run the exact deterministic
  computations above, including Phase B's zero inverse; no fresh masking
  assumption or privacy exception is introduced.

These statements do not remove the earlier lookup-zero or reveal-rank
exceptions, nor do they make their good-set probabilities witness independent.
The overall theorem must retain those explicit statistical losses before
conditioning on successful attempts.

## 7. Finite cross-check

The existing `spec/ietf/check-composition-lemmas.py::complete_view_controls`
was run locally with `uv run --no-project python` on 11 November 2026. Its two
GF(4) witnesses, each with 16,384 real tapes, match the 16,384-tape simulator
exactly for `(V,Y,batch message,beta,sigma,U,K_open)`. The deficient-rank
control has total variation distance `3/4`, and independent beta sampling
satisfies the required relation with probability only `1/4`. This validates
that finite dependency control; the implementation-mapped derivation above,
not the finite example, supplies the production joint-law argument. No build,
live benchmark, paid API or cloud resource was used.
