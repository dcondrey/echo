# The r8 soundness bound and the meaning of 96 bits

Worker A continuation against the verified 54-file overlay in
`build/echo-soundness-96-20261109/baseline/`. The worker has not executed checks,
builds or benchmarks. This is a written conditional reduction with new finite
controls awaiting central validation, not fixed-SHA or total-system security
certification. There is no protocol or parameter change.

The substantive refinement is

```
p_A(Q) <= min(1, max(0,Q-d+1)*epsilon_vec + beta(Q)),       d = l+1,
```

in the single-output, fixed-semantic-statement experiment below. An accepted
initial opening requires at least `d` distinct, previously evaluated custom
Merkle compression keys. Those keys cannot also start SHA challenger epochs.
A capped-adversary argument therefore offsets the final verifier's extra
`epsilon_vec`; it does not charge successful trajectories after conditioning on
their success. In particular, for every `Q >= 1`,

```
p_A(Q)/Q <= epsilon_vec + beta(Q)/Q.
```

The exact rational certificate below gives a conditional component work factor
above `2^96` for all five layouts and **all** hard query budgets. This does not
give probability at most `2^-96` at budgets `2^20`, `2^32` or `2^64`.

## 1. Two different quantitative questions

Let `p_A` be acceptance without the extractor returning an exact relation
witness. A fixed-budget error requirement asks `p_A <= 2^-96` for every
adversary of the specified budget. A cost/success requirement asks
`p_A <= cost(A)*2^-96`. These differ by the cost factor. A bound of about
`Q*2^-96.28` fails the first question at large `Q` and can answer the second.
The previous arithmetic in [soundness.md](soundness.md) remains correct as a
fixed-error sufficiency calculation; unqualified wording that it cannot
certify “96 bits” conflated these questions.

For verifiable search, Micciancio–Schultz-Wu define bit security using the
infimum of `log2(T_A/p_A)` over adversaries in their introduction; they explicitly
distinguish decision problems. NIST SP 800-90C, Appendix A.1.2, likewise describes
an `s`-bit DRBG strength as allowing success roughly `2^(w-s)` for work `2^w`.
The latter is a definition/example in its own setting, not an endorsement of
this proof system. [Micciancio–Schultz-Wu, introduction, p. 1](https://eprint.iacr.org/2024/1506.pdf),
[NIST SP 800-90C, Appendix A.1.2](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-90C.pdf).

Here the precise cost is `C_A=max(1,Q_A)`, where `Q_A` is the maximum number
of distinct primitive keys queried by this adversary in an execution. A hard
running-time bound in units that charge at least one per primitive query and
one for output is at least `C_A`. Repeated queries and ordinary computation can
only increase that running time. Thus the query result implies the same lower
bound for that **worst-case** time/success ratio. It is not a measured seconds/
success estimate or a theorem for expected running time with rare unbounded
executions. At `Q=0`, bare `Q/p_A` has no useful security interpretation; the
unit output cost must be explicit. For `Q>=1`, no extra output charge is needed.

For a fixed false statement, this is a false-proof search bound. For a general
statement, use the specified knowledge-failure event with the specified
extractor; failure to know a witness is not itself a publicly testable search
predicate. Do not transfer this ratio to zero-knowledge distinguishing
advantage, infer independent trials against a fixed oracle, or assert a
complete-system work factor from one component.

## 2. Exact ideal experiment and implementation map

Use one persistent random function
`F:{0,1}^256 x {0,1}^512 -> {0,1}^256`, with arbitrary chaining-state queries.
Let `I` be the standard SHA IV in big-endian word serialization and let `T`
reverse bytes within each 32-bit word. Use the actual SHA strengthening and
actual buffered challenger, including consumed count, pending input, whole
digest bytes and refresh. Define

```
H(m) = strengthened SHA iteration of F from I
tag  = b"BINIUS SHA-256 COMPRESS"                 # 23 bytes
K    = T(H(tag))
C(a,b) = T(F(K,a||b)).
```

This is the uniform-F experiment **U**. The cached IV in the independent
verifier must be interpreted as the cached evaluation of `T(H_F(tag))` when
replacing the primitive. The upstream hasher derives this value at runtime;
`experiments/wave62-verifier/src/opening.rs` instead contains the literal words

```
16684ff5 53a717d2 1d4154c8 574f1b56 a37e524e f12dfd41 6303f932 3754018c.
```

They agree for real SHA-256. Replacing F by a random function while keeping
only the latter literal untouched does not implement experiment U. The model
map replaces both a primitive and its derived cached value; it is an explicit
idealization, not a production code change or a consequence of collision
resistance. Both soundness and the existing shared-F privacy analysis use U.

A separately defined literal-compatible model **P** can preload the single
entry `F(I,pad(tag))=T(K_literal)` and choose every other entry independently.
Then both implementations derive/use the same literal IV. This is a one-point
pinned experiment, not the fully uniform experiment. Its fixed setup entry
must be included in target accounting, and the random tag self-symmetry event
must be replaced by deterministic checks. The added control checks interface
consistency only. The quantitative theorem here uses U; neither the soundness
nor privacy theorem is automatically transferred to P, and arbitrary actual
fixture hashes are not additionally pinned.

Fix the semantic public relation/instance, canonical description and shape
before sampling F. Recompute its F-derived description digest, challenger
bootstrap and other setup bytes inside the experiment. For example,
`statement.rs::statement_bytes` hashes `description_bytes(rel)`; fixing the
actual-SHA digest while recomputing it using random F would describe a different,
usually rejecting experiment. Fixed semantic public values and F-derived
encoding bytes are different objects. This analysis conditions neither on an
entire real fixture nor on its transcript hash outputs. Public preprocessing
consists of the specified standard-IV hash operations, whose fresh keys are
covered by `V` as explained below; arbitrary
F-dependent advice or preprocessed Merkle trees are not supplied for free.

The adversary may branch, restore, retry and perform arbitrary off-protocol F
queries. All its preprocessing and retries count in `Q`; there is one output
proof and one final verification. An external service producing extra proofs
or answering free verification requests is a different experiment. Signature
authenticity and editing semantics are premises of the exact relation, not
newly proved by this hash compilation argument.

The implementation facts used for the new step are narrow:

| Source | Fact |
| --- | --- |
| `opening.rs::verify_profile`, `open_tree` | `QUERIES=232>0`; initial tree depth is `l+1`, with 64-byte salted leaves; shared layer and path advice reconstruct the complete root path. |
| `transcript.rs::Challenger` and upstream `hasher_challenger.rs` | Root messages are absorbed before dependent coins; refresh is the single primitive key `(I,pad(previous_digest))`. |
| `opening.rs::compress` and upstream `hash/src/sha256.rs` | Node key has state `K`; externally visible node output is `T(raw_output)`; cached/derived IV distinction above. |
| `verify.rs`, `statement.rs`, `main.rs`, `derive/mod.rs` | Pre-opening setup/description work is standard-IV H; all repeated wrapper hashes are conservatively included in `V`, not credited to the adversary as work. |

## 3. What the existing reduction supplies

Retain the root-completion and chronological coupling in
[soundness.md](soundness.md). Their vector premise is the full-vector
round-by-round knowledge argument, with absorbing partial-fold escape,
conditional decoder guarantee and exact relation validation. Its supplied
aggregate error is

```
epsilon_vec = (A + N + B_l + 3*l + 2)/2^128
              + sum_L D_L^2/2^256 + (3/4)^232,
N = 2^(l+1),             epsilon_max <= epsilon_vec.
```

This continuation does not establish those algebraic/proximity premises by
running their controls. Assuming that vector theorem, the supplied compilation
argument charges first escapes at started, reachable absorption endpoints:
`E*epsilon_max + epsilon_vec + beta_F`. The last term accounts for the final
fixed-proof suffix. An epoch's entire uninterrupted digest run is reserved at
its first endpoint, even if the adversary abandons it early. In particular,
`E` is not `floor(Q/30)` and a shared prefix cannot resample a favorable partial
fold. Existing partial-fold and stopped-epoch controls remain unchanged.

Use the existing conservative all-five budgets `D=30`, `r=committed_trees`,
`V=deriving_cli_primitive_call_bound`, and set

```
kappa = 2^256,
beta(Q) = 2^-128 +
  [4(Q+V)^2 + 5(Q+V) + 2r(Q+V)(Q+1) + (D-1)Q^2]/(kappa-Q).
```

This is used only for `Q<kappa`. Larger budgets use the trivial probability
cap. It deliberately overcounts repeated verification work and uses `E<=Q`
in the bad-event budget even after the refinement below. The shape ledger's
`V` counts calls for one final verification and its specified setup, including
repeated description passes. The reduction uses it to bound **fresh keys**:
`M<=Q+V`. Computing the semantic statement's description digest before A and
recomputing it at final verification uses the same keys; likewise H(tag) and
H(empty) already have their setup keys counted. These repetitions add calls
but no fresh keys, so the union of the specified setup/final keys is covered
by V. The ledger is not claimed to bound the total call count after adding an
extra preliminary full-description pass. Any additional public setup with new
keys requires an explicit increment to V. V remains an **upper** bound used
in beta, never a lower bound on adversarial cost. The extractor's graph recovery
and polynomial decoder costs are separate from adversarial cost and retain the
polynomial bounds in soundness.md.

### Reserved-coin audit at arbitrary-state queries

The following invariants explain why exposing the compression interface does
not make reserved refresh coordinates silently public. They are mathematical
conditions of the supplied coupling, not consequences of finite test success.

1. Maintain the materialized F table separately from independent latent digest
   coordinates. Reserve a maximal run before its first output. A coordinate
   becomes a table entry only when its exact key is evaluated. Ordinary queries
   continue to receive their unconditional table answer. Syntactic shadow
   cursors/registers are independent of hidden rank-guard rejection, hidden
   escape and hidden terminal predicates; none changes a visible answer or
   exposes whether a branch can eventually accept.
2. Register each first 32-byte candidate at state `I`. At reservation check old
   candidates against new anchors, and subsequently check new candidates
   against all unrevealed anchors. A hidden-anchor match is a coupling bad event;
   ordinary misses exclude at most `G` values per latent coordinate. Before the
   first bad event each such coordinate has at least `kappa-G` possible values.
   Do not condition on later success, later noncollision or a hidden guard.
3. A refresh key is `(I,pad(B))`, so a query with any other state cannot evaluate
   it. An arbitrary-state chain that only later becomes standard-IV reachable
   requires a later output to hit its earlier state target. Outside that event,
   endpoint recognition is complete at first evaluation. A longer leaf can use
   `pad(B)` as its first block: this is the **same key**, and must reveal/replay
   the reserved refresh output even though the caller did not request H(B).
   The new raw-query control exercises this alias explicitly.
4. Do not prematurely declare bad merely because an unexposed coordinate equals
   some ordinary output or another latent coordinate. Such an equality either
   matters at a subsequent candidate query, which is the anchor event, or is
   detected as a prior-output/target hit when materialized. Testing all latent
   equalities in advance and conditioning visible answers on those tests would
   invalidate the deferred-decision argument. When a designated refresh is
   revealed, a match to a *different* still-hidden anchor is still charged.

The union bound for candidate hits is `GZ/(kappa-G)`, with
`G<=Q`, `Z<=(D-1)E`. At each materialized output, the earlier target set in
soundness.md has size at most `8i+1+2R`; summation gives
`4M^2+5M+2MR`, using the same denominator for a previously reserved output.
Distinct-call output/orbit comparisons obey that chronology. The special
same-call equation `H(tag)=T(H(tag))` has probability `2^-128`; it is not charged
as an independent 256-bit collision. This event, `K=I`, and later state hits
on K exclude every standard-IV/C-key overlap used below. Other same-call
T-symmetries are not gratuitously charged as independent events.

## 4. Mandatory Merkle work and the capped adversary

**Path lemma.** Outside the existing bad events, an accepted output proof has
at least `d=l+1` distinct adversarial C keys in the table when its initial root
is frozen, and none is a reachable SHA absorption endpoint.

Fix one of the 232 first-tree openings, even if all positions repeat. Root
agreement gives the same downward path in the immutable table frozen before
the first challenge depending on that root. This follows directly by descending
the root check: if a required producer is absent, a later accepting comparison
must produce the advertised root/child value and is the already charged target
hit. The shared decommitted layer changes how verification batches this path;
it does not remove its internal levels. The path has exactly d internal nodes.

For a path node with visible digest `z`, its producer must be
`(K,left||right)` with raw output `T(z)`. If its child is another internal node
with visible digest `u`, the child's producer occurred **strictly earlier**:
the parent block already registered `u` and `T(u)` before its own output.
A later child's raw output `T(u)` would hit that earlier target. If a producer
were reused at two heights, the time-decreasing chain would contain a cycle;
the first cycle-closing output is likewise a child-target hit. This also covers
a self-cycle within the parent's current call. At the bottom, the child is an
H leaf; its distinct role changes neither the d internal keys nor the T ordering.
Thus even a tree whose subtrees are maximally shared requires d distinct keys
on one authenticated path. No claim of `2^d` distinct keys is needed.
This d-query charge is incurred once across the whole experiment, not once per
attempt; the same old C nodes may be reused freely in later attempts.

Before root freeze, trusted setup consists only of standard-IV H computations.
The final verifier's Merkle calls are later, and cannot retroactively populate
the snapshot. Outside the IV-ancestry events, H never visits K. Therefore the
d C keys must have been evaluated by the adversary, and each is disjoint from
every reachable SHA endpoint key, regardless of arbitrary-state access or
identical block bytes. This establishes a query **lower** bound, unlike V.

If `Q<d`, there is no good accepted trajectory, so `p_A(Q)<=beta(Q)`. For `Q>=d`,
construct a comparison algorithm that simulates A with the persistent table
and shadow cursors, but aborts before it starts absorption epoch number
`Q-d+1`. Its maximum number of started epochs is `Q-d`. The cap is an online
stopping rule based on first recognized endpoint queries, not a test of future
acceptance or an assumption that A has already paid its C work. The analysis
may separately stop at its first bad event, without returning an oracle signal
to A.

Couple the original and capped executions until this stop. On every good
accepted original trajectory the path lemma gives d disjoint C keys and hence
`E<=Q-d`. The cap never removes such a trajectory, even when A does its Merkle
work only after observing a promising epoch. Apply the ordinary, unconditional
first-escape union bound to the capped execution. Its at most `Q-d` started
runs cost `(Q-d)*epsilon_max`; its one output's fresh verifier suffix costs
`epsilon_vec`. Add the original experiment's bad-event probability. This proves

```
p_A(Q) <= min(1, (Q-d)*epsilon_max + epsilon_vec + beta(Q)),  Q>=d,
p_A(Q) <= min(1, beta(Q)),                                  Q<d,
```

and hence the displayed `max(0,Q-d+1)` bound. There is no illicit conditional
statement `Pr[escape | d C calls were paid] <= epsilon_max`. For example, an
adversary can attempt an epoch and pay its C calls only if that epoch escaped;
the conditional probability is then one. The cap proof avoids that selection.

At `Q=d-1`, no good proof is accepted; at `Q=d`, zero adversarial epochs plus
one final suffix are allowed; at `Q=d+1`, one adversarial epoch plus that suffix
are allowed. Since `d>=1`, `max(0,Q-d+1)<=Q` for every positive Q. This is the
reason the final-suffix term can be absorbed in a bare-query cost bound. The
coarse `(Q+1)*epsilon_vec` alone could not justify that step at small Q.

## 5. A certificate for every query budget

Expand the numerator of beta as `aQ^2+bQ+c`, where

```
a = D+3+2r
b = (8+2r)V + 5+2r
c = 4V^2 + (5+2r)V.
```

Let `H=2^97`. For every integer `1<=Q<=H`,

```
p_A(Q)/Q <= L
L = epsilon_vec + 2^-128 + (aH+b+c)/(2^256-H).
```

Indeed `Q<=H`, `1/Q<=1`, and `2^256-Q>=2^256-H`. At zero queries use
`B0=min(1,2^-128+c/2^256)` with unit output cost. For **all** `Q>H`, including
`Q>=2^256` where the collision denominator cannot be used, `p_A<=1` gives
`p_A/max(1,Q)<=1/H`. Therefore

```
U = max(B0,L,1/H)
sup_A p_A / max(1,Q_A) <= U.
```

The new checker computes U as a Fraction, compares it exactly to `2^-96`, and
retains its numerator and denominator. Sample points do not establish the
global claim; the three interval inequalities above do. The all-five ledgers
give the following display values, rounded to six decimals; worker-side
execution is intentionally deferred to main.

| Layout | d | V upper bound | Approx. `-log2(U)` |
| --- | ---: | ---: | ---: |
| w1 | 18 | 82,348 | 96.288551 |
| mixed | 20 | 88,232 | 96.288137 |
| mixed-k5 | 20 | 88,232 | 96.288137 |
| typing-100k-k5 | 24 | 135,894 | 96.279983 |
| typing-100k (k9) | 25 | 137,223 | 96.271346 |

These are lower bounds on this conditional component's cost/failure ratio
from an upper bound on failure, not measured security bits. They are close to
the vector-bound exponents because the conservative hash terms are much smaller
in this normalized metric. Choosing `H=2^96` would prove at least 96 globally,
but would not justify a global 96.27 display beyond that cutoff.

The same refined bound still gives only about 76.27–76.29, 64.27–64.29 and
32.27–32.29 bits of **fixed-budget failure upper bound** at `Q=2^20,2^32,2^64`.
The previous exact fractions for `(Q+1)*(epsilon_vec-(3/4)^232)` remain preserved:
even deleting the entire query-miss term cannot make that unchanged fixed-error
ledger certify `p_A<=2^-96` at those budgets. Increasing the opening count alone
does not repair that particular strict-error proof. Neither conclusion is an
attack, an impossibility theorem for r8, or a recommendation for new parameters.

## 6. Evidence and remaining scope

The new compiler controls trace one path in trees with maximal subtree sharing,
detect a synthetic forced self-cycle in the correct T orientation, distinguish
uniform/cached and pinned setup interfaces, and exercise a refresh primitive key
as the prefix of a longer legal leaf. They preserve the APIs imported by the
privacy controls. The knowledge controls exhaust finite adaptive allocations
between C work and epoch attempts, including the selective-payment counterexample
and `d-1,d,d+1`. Exact all-five certificates also record `Q=0,1`, those three
path boundaries, the three previously reported budgets and `H-1,H,H+1`.

Smallest central checks:

```
uv run --no-project python spec/ietf/check-compiler-map.py --out build/echo-soundness-96-20261109/compiler-map.json
uv run --no-project python spec/ietf/check-knowledge-state.py --out build/echo-soundness-96-20261109/knowledge-state.json
```

Main additionally runs its existing composition checker because it imports the
compression graph. Existing trace digests, residual/partial-fold cases, wrapper
budgets and strict-error examples must remain unchanged apart from source hashes
and newly added result fields. Finite controls do not prove the adaptive theorem.

The new mathematical step is the mandatory-path/capped-adversary reduction;
the work-factor certificate is its exact arithmetic consequence. The source
mapping and latent-coordinate invariants resolve concrete interface/freshness
issues within the uniform-F experiment. The supplied vector knowledge theorem
remains an explicit premise, including its proximity/decoder and exact-relation
claims; this continuation neither proves it anew nor converts an independent
review label into a discharged mathematical obligation. The chronological
coupling and the new cap proof are supplied written arguments to audit, not
extra independent-oracle assumptions. The underlying fixed SHA-256 abstraction,
adaptive multi-statement/service experiments, quantum queries, expected-cost
variants and composition with privacy/authenticity are not proved here.

Related FRI work makes the query factor in classical compiled soundness explicit
in its Corollary 1.2 (formal Corollary 4.3); that theorem concerns its BCS/FRI
construction and does not automatically establish this buffered custom compiler.
[Block et al., Section 1.2 and Corollary 1.2](https://eprint.iacr.org/2023/1071.pdf).
The result above therefore resolves the cost normalization of this supplied
conditional r8 argument, while leaving its stated cryptographic premises and
broader security claims visible.
