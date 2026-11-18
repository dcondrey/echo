# Joint algebraic transcript law for r8

11 November 2026. This is the implementation-mapped algebraic part of the
[privacy argument](privacy.md). The theorem is exact on the schedules stated
below and has an explicit statistical loss elsewhere. It does not assert
exact witness independence on witness-dependent zero-product schedules, or
replace the separate hash-programming and generator arguments.

## Experiment and theorem

Fix a valid public statement, its admitted layout, and any valid witness.
Replace the algebraic generator outputs by independent uniform elements of
`L=GF(2^128)`. Let `T` be the logical committed message and `K` the independent
opening mask in commitment order. The public shape fixes every mask address,
message count and fold arity. Fix the **external interactive coin tape**:
all field challenges and all opening indices, sampled independently of masks.
This means running the prover with prescribed coins; it does not mean
conditioning a Fiat–Shamir execution on its resulting challenges.

The algebraic view contains every transmitted field element, every derived
claim or verifier field value, the ordered opening positions, both fields at
each first-tree opening, every later opened coset and the entire terminal
vector. Public inputs are copied. Hash labels, paths and buffered hash state
belong to the separate complete-view argument. Salts, although serialized as
two field-sized words, are independent permutation outputs; their extension
is specified below. Private witness exports, execution traces and timing are
outside this experiment, as in `privacy.md`.

Call a schedule regular for this witness if:

1. Every staircase multiplier `rho` and the opening multiplier `psi` is
   nonzero.
2. Every AND/chain operand factor `p_0(1+p_0)` is nonzero, and every lookup
   child factor `z_j=prod_i x_i(1+x_i)` is nonzero. The extra lookup `w`
   coordinate and the post-child blending challenge are not factors of z.
3. Every unmasked query-side lookup product `Pi_0` is nonzero.

**Theorem.** For every regular fixed schedule on which the implemented joint
pad guard succeeds, the sampler below, given only the public statement and
that schedule, generates the complete joint algebraic law of the real prover.
The law includes zero delta masks, a zero batching weight, `psi=1`, Boolean
opening-round challenges and repeated opening positions. It is not conditioned
on verifier acceptance. The verifier outcome is the same deterministic
function of the sampled values. On guard failure an atomic attempt releases
no algebraic transcript and returns the typed rank failure instead.

For independently sampled interactive coins, the one-attempt algebraic
simulation error is at most

```
epsilon_alg <= [s + 2(A+12C) + 2 sum_(i,j) v_(i,j) + sum_i L_i + 1] / 2^128,
s = A + 12C + sum_i d_i + 1.
```

Here A is the ordinary AND-check count, C the chain count, `d_i` a lookup
execution's tree depth, `v_(i,0)=1`, `v_(i,j)=j+2` for `j>0`, and `L_i` its
query tuple capacity from `security-bounds.py::lookup_bound`. Both fingerprint
executions are counted. The lookup-coordinate term is conservative: v includes
the harmless extra w coordinate. The larger existing `privacy_ledgers()` bound
remains valid; its zero-delta, zero-W and zero-Q allowances are unnecessary for
this stronger algebraic sampler. Guard failure is not charged as negligible.
No conditioning factor or retry bound is silently included in epsilon_alg.

## Complete observable census

Prover paths in this table are relative to
`prover/src/`; verifier paths are relative to
`verifier/src/`. Details and coefficient formulas are in
the [prefix census](algebraic-census.md), [lookup derivation](lookup-joint-derivation.md)
and [batch/opening derivation](batch-joint-derivation.md).

| Observable, in physical wire order | Witness-free construction | Implementation |
|---|---|---|
| Each ordinary AND's 64 univariate values | Uniform `L^64` | `andcheck.rs::prove_with`; verifier `andcheck.rs::verify` |
| Its G and five coefficients per round, then three operands | Uniform staircase coordinates and uniform operand triple, jointly as proved below | `sumcheck.rs::prove`, `andcheck.rs::prove_with` |
| Each chain's top value | Uniform L | `keccak.rs::prove_with`; verifier `chain.rs::verify` |
| Each of its 12 layers: 128 univariate values, G, five coefficients per round, three operands | Uniform direct blocks and staircase coordinates, jointly | `keccak.rs::prove_layer`; verifier `chain.rs::verify_layer` |
| Each lookup's two roots | Draw `r in L`, including zero; return `(F_public*r,r)` | `lookup.rs::Leaves::fill`, `gkr.rs::prove_tree`; verifier `tree.rs::verify_tree` |
| Each lookup layer's G, five coefficients per round, e0,e1; final h1 | Uniform staircase coordinates; uniform pairs, with the last pair and h1 one joint triple | `gkr.rs::prove_tree`, `sumcheck.rs::prove` |
| Batch G and two coefficients in each of `l+7` rounds | Uniform `L^(1+2(l+7))`, conditional on the joint V,Y block | `batch.rs::prove_claims_lowmem` |
| beta, physically **before** V | `(v+W(P)*u)/rho`, where `u=sum_b eq(P_bits,b)*V_b` | `batch.rs::prove_claims_lowmem`; verifier `verify.rs::verify_profile` reads beta |
| V: 128 ring-switch values | Uniform jointly with distinct first-tree message openings Y | `lowmem/prove.rs::Channel::ring_switch`, `pad_guard.rs::check` |
| sigma | Uniform L, as Q is nonzero on guard success | `lowmem/prove.rs::Channel::finish` |
| Phase A: two coefficients per round, then explicit alpha | Run the actual product-sum recursion from U,Q; alpha is the final folded U value | `Channel::finish`, `Ctx::product_sums`, `product_sums_dense` |
| Phase B: one coefficient per round | Run the actual MLE-check recursion from U and the Phase-A point, including `invert_or_zero` | `Channel::finish`, `Ctx::mle_sum` |
| Ordered first-tree field pairs | `(Y_p,(Enc(U)[p]+(1+psi)*Y_p)/psi)`; repeat the same pair on repeated p | `Channel::finish`, `Opening::ingest` |
| Every later opened coset and the full terminal vector | Encode U and the actual successive folds, following the configured arities | `Channel::finish`, `dense_leaves`, `dense_chunks` |
| Omitted sumcheck coefficients, running values, deferred claims, W, ring target, combined Q,S | Execute public verifier arithmetic; never sample independently | `sumcheck.rs::verify`, `andcheck`/`chain`/`tree` claim builders, `claims.rs::batched_weight`, `opening.rs` |

The row-zero reduction sends no extra field: its challenge, coefficients and
target are public functions of the statement. Univariate interpolation at a
domain node uses the exact Lagrange unit vector; it is not an exceptional
division. All direct reveals may be sampled before staircase messages in the
proof's factorization and later serialized in the physical order above.

## 1. Prefix factorization, including reused masks

For a staircase with m variables and degree D, write its cells as
`c,g_(i,0),...,g_(i,D)`. For fixed unmasked round polynomials s,

```
G = c + sum_(d>=1) g_(0,d),
H_(i,0) = s_(i,0) + rho*(g_(i,0) + sum_(d>=1) g_(i+1,d)),
H_(i,d) = s_(i,d) + rho*g_(i,d)                 (2 <= d <= D),
```

with a zero tail for i=m-1. Fix the m degree-one cells. Recover the high
coefficients by division by rho, then recover constants in reverse i order,
and finally recover c from G. Thus every sent vector has exactly `|L|^m`
preimages among all staircase cells. The effective change of coordinates is
`c'=c+g_(0,1)` and `g'_(i,0)=g_(i,0)+g_(i+1,1)` for i<m-1, with the last
constant unchanged. These coordinates describe the polynomial, not additional
randomness for its final evaluation.

**Necessary qualification:** recovering g from the messages requires fixing
s. A verifier generally does not know s. Its running value is public, but an
individual subprotocol's `g(p)` is a deferred linear functional, not a fresh
reveal and not generally determined by the message coefficients alone.

First sample the direct prefix reveals. AND univariate values are `R_E+M_E`
and chain univariate values are `R_(D union E)+M_(D union E)`, identity maps on
64 or 128 mask cells. Each operand triple is an affine bijection on its three
operand cells, with diagonal `p_0(1+p_0)`. Each chain top value has coefficient
one on its own cell. For fixed coins their unmasked offsets involve witness
states and wiring, not the staircases; `keccak::next_claim` carries earlier
mask corrections as deferred terms rather than revealing them. These maps
remain bijective after fixing every nuisance coordinate they read.

For a lookup, the source's masked leaf `(1+delta,1)` combines to delta, so
`root_0=delta*Pi_0`, `root_1=delta*Pi_1`, and validity gives
`Pi_0=F_public*Pi_1`. On a regular schedule multiplication by Pi_1 maps uniform
delta bijectively onto **all** L. No division by a root occurs in proving.

For a nonbottom child pair, fix the other cells and use the map on `(c,d)`

```
(e0,e1) = (A,B) + z*(c,c+d).
```

At the bottom, the same c,d reappear in
`h1=z*(a+b*u+c+d*u)`. It is incorrect to assign a separate fresh mask to h1.
Fix b and group all three outputs. On the active coordinates `(c,d,a)` the
matrix is

```
      [ 1  0  0 ]
z *   [ 1  1  0 ],             determinant = z^3.
      [ 1  u  1 ]
```

Thus the bottom triple is uniform on `L^3` jointly; b remains a uniform
nuisance coordinate. This holds at u=0 and u=1 as well. Each earlier pair uses
different R cells. All direct reveal blocks, grouped this way, have constant
fiber sizes independent of the witness.

Now condition, only for the proof, on the witness, delta, and all direct-mask
cells compatible with those reveals. Every subprotocol summand is fixed and
does not read its own staircase. The preceding inverse gives a uniform
staircase message vector for each such assignment. Integrating the assignments
out proves the **joint** prefix law. Nonlinear products of masked operands in
the summands do not break this argument: they are fixed offsets at this step.
The initial claims, missing degree-one coefficients, next-layer claims and
all deferred claim targets are public functions of the sampled messages and
coins, with the exact formulas in the linked census. Their terms may read
hidden cells, but neither party reveals those cells at this stage.

## 2. Pad rank, self-reading batch and beta

Let S be the top aligned `2^13` logical elements: batch block followed by the
`2^12` pad. Let D denote **all** cells below S, B all batch-mask cells, and p
the pad. Condition on a complete D assignment compatible with the sampled
prefix. This is a proof device, not a simulator input. B and p are still
independent uniform vectors because the prefix never reads them. The public
deferred claims determine W. `batch::check_terms` makes W zero on the entire
S subcube, including its multilinear restriction.

For `P=(P_bits,P_elem)`, the real ring vector is
`V_b=sum_k eq(P_elem,k)*bit_b(T_k)`. Let `tr` transpose the 128-by-128 binary
coordinate matrix of V. It is a bijection (an involution), and

```
tr(V)_a = sum_k bit_a(eq(P_elem,k))*T_k.
```

For the first 512 pad cells, the map to `(tr(V),Y)` is therefore L-linear:
its rows are exactly Omega and C in `pad_guard::check`. C is the novel-basis
encoding row at each **distinct** queried position; Omega has entries
`bit_a(eq(P_elem,pad_offset+k))`. The rest of p may be fixed. Guard success
gives row rank `128+m`, so every `(V,Y)` has the same number of pad preimages
for every fixed D,B. Consequently `(V,Y)` is uniform and independent of B
even after D and the prefix have been fixed. This is the joint rank statement
needed here; separate ranks of C and Omega would not suffice. A failed minor
does not assert that the full 4096-column map is deficient.

Put f=20, the seven bit coordinates plus thirteen low element coordinates.
For round i the contribution of S to the batch summand is zero if i<f, and
otherwise is

```
s_i(X)-s_i^D(X) = tau * prod_(f<=j<i) P_j * X * W(P_<i,X,1,...,1),
tau = sum_(x in S) eq(P_<f,x_<f)*T_bits(x).
```

To verify this identity, expand the MLE of the slice as
`tau_tilde(x_<f)*prod_(j>=f)x_j`. In a cube sum the high factors force all
unbound high coordinates to one. Before f, W's restriction there is zero;
from f onward only the displayed term remains. At i=f it is a multiple of
`X(1+X)`. Thus neither the batch cells' binary expansion nor their appearance
inside T creates an additional dependency beyond tau.

Let `h=prod_(j>=13) P_elem[j]`. Guard success implies h is nonzero: if any
required high pad coordinate vanished, every Omega row would be zero. With
`u=sum_b eq(P_bits,b)*V_b`,

```
tau = (u - T_bits^D(P)) / h.
```

For fixed D,V,Y the entire sequence of unmasked batch round polynomials is
therefore fixed while B varies. B remains uniform by the joint pad argument,
so the staircase inverse applies. This proves that the batch's sent
coordinates are uniform **jointly with** V,Y and the prefix. It is not an
L-linearity claim about extracting bits from varying batch cells.

Compute the batch running value v from its public initial claim and sampled
coefficients. Its true final equation is

```
v = W(P)*u + rho*g_B(P),       beta = (v + W(P)*u)/rho.
```

This is how the offline sampler obtains beta. The real prover sends beta
before V; the verifier **reads** beta, rejects W(P)=0, and otherwise uses
`(v+rho*beta)/W(P)` as the ring-switch target. It does not obtain beta from
the staircase alone. Reordering sampling here is justified by the constant
fiber law just proved, and serialization retains the actual order. Even when
W(P)=0, beta is v/rho and the full algebraic law is defined; rejection is a
public deterministic event. No unknown D assignment is sampled or recovered
by the simulator. The conditional law is identical for every compatible D,
which is why D can be integrated out.

## 3. One masked vector generates the whole opening

Use the source's commitment-order permutation to call the message M.
The seven row-batching coins give `lambda=eq(r_dp,.)`. Set
`S_rs=<lambda,tr(V)>`, construct the corresponding transparent Q_rs, and
use `Mask::weights(P,2)` at the batch-cell addresses for Q_beta. For the
opening batching coin eta set

```
Q = Q_rs + eta*Q_beta,         S = S_rs + eta*beta = <M,Q>.
```

Q is nonzero on guard success for **every** eta and r_dp. On the checked pad
cells, Q_beta vanishes and Q_rs is the combination of the independent Omega
rows with coefficients lambda. The entries of lambda sum to one, so this
combination cannot be zero. Coordinate permutations do not change that fact.

With fresh uniform K, sigma=`<K,Q>` is uniform. Conditional on sigma, K is
uniform on that hyperplane. For nonzero psi the bijection

```
U=(1+psi)*M+psi*K
```

maps it onto `<U,Q>=(1+psi)*S+psi*sigma`. Sample this hyperplane by choosing a
nonzero Q coordinate, sampling all other coordinates independently, and
solving for that coordinate. This conditional law depends on M only through
the already sampled S. At a first-tree position, linearity of the actual
encoder then forces

```
K_open[p] = (Enc(U)[p]+(1+psi)*Y[p])/psi.
```

This is a joint law of sigma, **all** U coordinates and **all** first-tree
mask openings, not a claim of their independence. Every other algebraic
opening message is the deterministic implementation function of U,Q and the
fixed coins: Phase A, its explicit alpha, Phase B, later codewords, cosets,
partial folds and terminal vector. In particular, Phase B uses
`y0=(claim-a*y1)*invert_or_zero(1+a)`; at a=1 the real value is zero and the
simulator must do the same. A potential verification failure then follows
from simulated data; do not replace this branch by an ideal division or add
an unnecessary privacy exclusion. See the batch derivation for exact recurrences.

The same construction works at psi=1, when U=K. Repeated p uses one Y and
one K_open value. It also preserves overlap among later cosets by constructing
each folded oracle once. The entire terminal vector is generated, not only
the entries hit by queries. If salts are included in the algebraic projection,
extend it independently by one uniform permutation on 128-bit words, evaluated
at counters `2p,2p+1`; repeat the same words at repeated p. The source's AES
permutation replacement has its separate computational loss in `privacy.md`.

## 4. Sampler, exceptional branches and error

The executable mathematical sampler is now fully specified:

1. Compute the guard from P and ordered query positions. On failure return the
   typed rank-failure outcome with no algebraic output. Do not retry for any
   other condition in this step. On guard success, a zero rho or psi or a
   vanished direct-reveal factor returns a distinguished simulation-failure
   symbol. This defines the sampler on detectable exceptional tapes without
   inventing a real retry; their probability is charged to epsilon_alg.
2. Sample direct prefix reveals (roots on L, bottom triples grouped), then
   independent staircase coordinates. Reconstruct all public claims and W.
3. Sample V and one Y per distinct position jointly uniformly, then sample
   independent batch staircase coordinates and derive beta by the final
   equation. Serialize beta before V.
4. Derive Q,S; sample sigma and U as above. Generate every remaining algebraic
   value from U and Y with the actual prover recurrences. Apply the actual
   verifier checks to determine success or fatal failure.

Claim reconstruction in steps 2–4 uses the verifier's arithmetic formulas even
when a recorded predicate such as a zero root would make verification stop
early. Those formulas remain defined. The raw algebraic transcript can thus
be generated completely; the CLI projection suppresses it on fatal failure.

This sampler never calls the witness generator, solves a witness relation,
or conditions its sampling on witness cells. The proof's conditional D and
direct-mask assignments disappear by integration. The first three sections
prove each conditional kernel; composing the kernels proves the theorem.

| Case | Actual implementation law and treatment |
|---|---|
| delta=0 with nonzero unmasked products | Both roots zero; all later prover formulas remain defined. Included exactly by roots on L. Verifier root rejection is fatal. |
| `Pi_1=0` | Both roots zero for every delta; the witness-dependent product-zero schedule is charged by `L_i/q`. |
| `F_public=0, Pi_1!=0` | Root0 zero, root1 uniform L; also contained in `Pi_0=0`. Public factor can be detected, but no assumption on private products is needed outside the charged set. |
| rho=0 | G still has its mask law; sent round coefficients equal the unmasked coefficients s. The triangular inverse is invalid. Charge one/q per staircase. |
| Operand factor zero | Operand equals its unmasked evaluation. Charge two/q per AND or chain layer. |
| Lookup z=0 | e0=A, e1=B, h1=0 at the bottom. Charge the Boolean cube-coordinate events; post-child u=0 or 1 is harmless. |
| Guard fails, including vanished high pad factor | Typed failure before opening advice and before CLI self-verification, no proof/trace publication. Exact failure branch; no uniform V,Y assertion. |
| W(P)=0 | beta=v/rho; verifier rejects before the ring check. Exact public failure branch. |
| Q=0 | Impossible on guard success. In a general non-guarded opening, sigma=0 and U is unrestricted uniform when psi!=0; sampling uniform sigma there would be wrong. |
| psi=0 | U=M, so opening phases can expose witness information. Charge one/q; do not use the hyperplane sampler. |
| Phase-A coordinate one, zero intermediate claims, zero interpolation numerators | Execute actual field operations including `invert_or_zero`; no new privacy loss. |
| Repeated or overlapping opening positions | One stored value per position in each actual oracle, reused at every occurrence. |

The union bound uses independent interactive draws **before conditioning on
success**. Conditional on alpha, each active query tuple contributes a monic
linear polynomial in gamma. A valid lookup identity puts the zero of any
required table/public factor in the query product's zero set; hence `L_i/q`
bounds the whole witness-dependent root exception. Exponents do not create
extra zeros. Every other charged event is a specified field coin taking zero
or a Boolean value. Their union is bounded by epsilon_alg even when a guard
failure also occurs. On its complement the kernels are identical, giving a
coupling with mismatch probability at most epsilon_alg. The simulator need
not recognize a private zero product: equality is asserted off that event,
and its entire mass is charged.

Exact unconditional equality on the charged events is not proved and is not
generally true for masked lookup protocols. For example, valid one-tuple
equalities with the same empty public factor can use private tuple a or b;
at gamma=a one product is zero and the other need not be. Individual root
hiding cannot erase this observable zero-set difference. The conclusion is
statistical simulation of the complete view with the stated error, not perfect
simulation on all coins.

The CLI gives rank failure precedence: `Channel::finish` checks the guard
before returning a proof; `run` self-verifies before `publish_outputs`;
`with_rank_retries` continues only for `pad_guard::Failure`, at most 1024
attempts. Thus simultaneous zero-root and guard failure still produces a
retry, whereas a zero root after guard success is terminal. This theorem
settles the one-attempt algebraic kernel. Persistent hash state, oracle
programming, stopped-generator replacement and adaptive multi-attempt losses
remain the separate obligations stated in `privacy.md`.

## Reproducible checks and limits

`spec/ietf/check-joint-algebraic.py` checks the staircase inverse, an exhaustive
nonlinear prefix analogue, the exact reused-bottom-mask map and exceptional
branches. It reuses `check-composition-lemmas.py::complete_view_controls` for
the joint V,Y,batch,beta,sigma,full-U,mask-opening distribution and its negative
controls. `batch/tests.rs::the_summand_meets_the_slice_only_in_its_top_rounds_and_only_through_tau`
is the existing source-level slice test; `pad_guard.rs::novel_basis_rows_match_streamed_codeword`
is the existing encoder/minor correspondence test. Finite controls support
the derivation; they do not replace it or certify adaptive compiled ZK.

The retained result is `spec/ietf/vectors/joint-algebraic-r8.json`. The
validation receipt records commands and source hashes. No production protocol,
fixture, randomness algorithm, proof byte or security parameter is changed.
