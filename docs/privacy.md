# r8 privacy: conditional complete-view argument and stopped randomness

This is a written argument for review, not a certification of the deployed
SHA-256/Keccak construction. It begins with the two-interface idealization agreed with
the soundness owner: one persistent random function
`H:{0,1}* -> {0,1}^256` and one independent persistent random function
`C:{0,1}^512 -> {0,1}^256`. Every leaf and challenger call shares H; every
internal Merkle node shares C. A table entry, including unused challenger
output bytes, is immutable across retries. This independence is an additional
assumption. It does not follow from the disjoint full-hash input lengths. A
separate direct ideal-compression argument follows below.

The stronger shared-compression model in `soundness.md` does not automatically
give the programming operation used here. In that model the first salted leaf
requires `F(IV, leaf64)` followed by `F(intermediate, SHA_pad64)`, while custom
Merkle compression uses the derived, word-reversed IV. Programming an endpoint
after publishing its placeholder requires an intermediate-state argument; the
late-target extraction bound does not cover intentional endpoint programming.
The separate direct shared-F construction below supplies a protocol-specific
programming argument, with its own events and controls. It
does not assert generic independence or indifferentiability of whole SHA calls.

## Experiment, observations and source boundary

Fix a valid public statement, derived shape and checkpoint signatures. The
adversary may choose them and auxiliary information using its prior oracle
answers, and may query H/C adaptively before and after atomic proof requests.
The simulator is given the statement and existing public oracle state, not a
witness. The observations are returned proof bytes, retry count, terminal
success/fatal/exhaustion outcome, and all adversarial oracle answers. Shared
oracle state is retained operationally. The private honest oracle-query log is
not disclosed: it contains the complete unsalted algebraic fields in each
salted-leaf input, so disclosing that log makes the proposed privacy property
false. Timing, heap marks, witness exports, `--trace-out`, private random tapes
and operating-system failures are outside this cryptographic experiment.

The production source points are:

- `experiments/wave61-native-prover/src/bin/echo-relation-native.rs`:
  `with_rank_retries` continues only on typed `pad_guard::Failure`, at most
  1024 attempts; deterministic seed mode does not retry.
- `src/lowmem/prove.rs`: `commit`, `ring_switch`, and `finish`; the rank guard
  runs after the query indices and before `Opening::new` and all first-tree
  advice. Failed guards therefore release no leaf salt, path or proof prefix.
- `src/sumcheck.rs`, `src/batch.rs`, `src/andcheck.rs`, `src/gkr.rs`,
  `src/lookup.rs`, `src/keccak.rs`: the actual affine masks, the batch slice,
  derived beta and fatal zero-root/zero-transparent verifier checks.
- `src/lowmem/mask.rs`, `src/lowmem/tree.rs`, and the locked rand/chacha20
  implementations: deterministic regeneration of cells and salt counters.

The paths in that list after the first share the native prover crate. Main's
CLI engineering changes can move output writes and line numbers; the privacy
argument depends on the stated control flow, not those line numbers. It assumes
the r8 salted profile with the ChaCha20 algebraic mask and normal healthy I/O.

## Conditional law before rejection losses

Let `q=2^128`, `N=2^(l+1)`, and reserve the complete 32-byte outputs of the
buffered challenger, not independently resampled field values. A maximal
uninterrupted squeeze run, its partially consumed last block, pending absorbed
bytes and the little-endian consumption count retain their actual meaning.
Independent uniform full outputs induce the independent uniform field and
index coins used below. Common bootstrap/public-only entries are read as they
stand; only epochs whose input includes the initial root or a fresh preceding
buffer are reserved. No input is overwritten.

**Implementation-mapped joint law (11 November 2026).** The complete derivation
is [Joint algebraic transcript law for r8](joint-algebraic.md), with an
[observable census and AND/chain proof](algebraic-census.md), an explicit
[lookup bottom-mask inverse](lookup-joint-derivation.md), and the
[batch/ring/opening factorization](batch-joint-derivation.md). These replace
the earlier separate coverage assertions. The theorem concerns prescribed
independent interactive coins; fixing a resulting Fiat–Shamir transcript is
not the same experiment.

For regular schedules on joint guard success, sample the direct prefix
blocks, then their staircase messages. Each lookup root pair is
`(F_public*r,r)` for uniform r on **all** L. The last lookup child pair and h1
form one rank-three block: after fixing b, their matrix on `(c,d,a)` is
`z*[[1,0,0],[1,1,0],[1,u,1]]`, with determinant z^3. They do not have disjoint
masks. For a fixed summand, a staircase's `1+vd` messages have exactly q^v
preimages among its `1+v(d+1)` cells. Fixing the direct-mask fibers first
makes that statement apply jointly even to nonlinear summands. The messages
alone do not determine an unknown unmasked summand or its mask evaluation.

After the prefix, condition only in the proof on all lower cells D. The
actual 512-column rank guard makes `(transpose(V),Y)` the uniform image of
one pad map, for every D and every batch-cell vector B. Hence B remains
uniform given `(V,Y)`. The top slice enters every batch round only through
`tau=(MLE(V)(P_bits)-T_bits^D(P))/prod_(j>=13) P_elem[j]`; guard success forces
the denominator nonzero. This fixes the unmasked summand while B varies,
so the batch coordinates are uniform jointly with V,Y. Derive
`beta=(final-W(P)*MLE(V)(P_bits))/rho`, and serialize it **before** V as the
real prover does. The verifier reads beta; it does not derive it from the
staircase alone. Integrating out D removes all witness access from the sampler.

Derive `Q=Q_rs+eta*Q_beta`, `S=S_rs+eta*beta`. Guard success forces Q nonzero:
Q_rs is a nonzero combination of independent Omega rows on the checked pad,
and Q_beta is zero there. Sample sigma uniformly and one full vector U on
`<U,Q>=(1+psi)S+psi*sigma`. Generate both opening phases, explicit alpha,
every later coset, all folded oracles and the **entire** terminal vector from
this same U. The first-tree mask value is
`(Enc(U)[p]+(1+psi)*Y[p])/psi`. Repeat the same values at repeated positions.
Execute the actual Phase-B `invert_or_zero` branch at Boolean challenges;
possible verifier rejection remains a function of simulated data.

Zero delta, zero W and psi=1 are included exactly. The CLI checks the guard
before self-verification and publishes only after verification: guard failure
wins over a simultaneous zero-root condition, while zero root after guard
success is fatal. Only zero rho, vanished direct-reveal factors,
witness-dependent zero unmasked lookup products and psi=0 require the
algebraic exceptional mass. The older conservative ledger below remains a
valid upper bound; it additionally charges some branches now simulated exactly.
An exact unconditional witness-free law on the private zero-product set is
not asserted. The detailed theorem proves equality of the whole regular law
and bounds the unconditioned mass where that equality is unavailable.

The source-pinned finite companion is
`spec/ietf/check-joint-algebraic.py`, with result
`spec/ietf/vectors/joint-algebraic-r8.json`. It exhausts the reused-bottom
matrix and nonlinear prefix controls, and reuses the existing GF(4) complete
V,Y,batch,beta,sigma,U,mask-opening distribution control. Finite controls are
supporting evidence; the linked constant-fiber proof supplies the joint law.

### Initial root, layers and subsequent oracle answers

Before assigning first-leaf values, reserve N independent 256-bit leaf labels
and compute one entire first tree using the existing C table. Retain its root,
all nodes and its decommitted layer. Compute every later tree honestly with H
and C from U and its folds. Naturally repeated later-leaf inputs use the same
H answer; they must not be treated as independent digest samples.

For each new first-tree position p, draw the ordered salt pair from one lazy
uniform permutation of the `2^128` block domain, using counters `2p,2p+1`.
Program H on `(Y[p],K_open[p],salt0,salt1)` to the reserved leaf label, only if
the entry is absent or already equal. Return that leaf and its path in the one
shared tree. Repetitions reuse both salt blocks and every shared path node.
Serialize the actual repeated openings, full decommitted layers, and terminal
vector. Install each reserved **complete** challenger output at the exact
buffered input. An incompatible entry is a simulation bad event, never a
license to overwrite or request an extra real retry.

This programming is justified by a coupling, not by input freshness alone.
First, fix independent interactive coins and replace hidden salted-leaf H
answers by their reserved labels. Until a salt guess or table collision, those
answers were independent uniform strings in the real experiment. The entire
C tree, all paths, and subsequent true H/C computations can then be identical.
Second, apply the fixed-schedule joint law. Its mixture over independent coins
is the real **causal** interactive law: each next full digest is independent of
its preceding messages. Finally identify each independent digest with the
answer at its fresh transcript input. This last identification fails precisely
on a repeated/prequeried input or the recorded collision/guess events.

Why the middle step matters: choosing uniform r and programming `H(r)=r`
uses a fresh input, but creates a fixed point with probability 1 instead of
`1/|range(H)|`. The companion enumerates this control. An arbitrary sampler
depending on future coins cannot be substituted for the joint law above.

### Failed guards and exceptional schedules

The guard can fail with non-negligible probability at the smallest l. It is
not part of the negligible exceptional union. On a guard-failed coin schedule
the simulator does **not** invent independent V and Y or invoke a deficient
pad map. It outputs the same typed continuation outcome, with no proof.

The hidden-failed-prefix argument is as follows. All observable information
about that attempt is its guard outcome. Each fresh epoch output is independent
of its preceding transcript; the full coin schedule is independent of the
private random tapes. Messages can depend on earlier coins and must not be
called independent of the full schedule. Outside the first-hit events below,
ordinary private H/C evaluations can be deferred: privately reading a random function does not
change the function. The simulator can install a private dummy transcript of
the correct framing and a secret initial-root label, with the sampled full
epoch answers, while retaining every earlier table entry. Real and dummy
absorption inputs can differ; each contains a hidden initial root or a hidden
preceding 256-bit challenger output. Refresh inputs retain that entire output.
No failed attempt releases a root, partial digest, salt or transcript byte.
Thus a later distinguishing query must reach one of those secret anchors,
reconstruct the hidden first root through a salt guess, or cause a recorded
digest/target collision. Those events are charged below. All other previously
evaluated private ordinary H/C calls remain ordinary lazy function evaluations
and are answered consistently when first requested externally.

The public failed-guard bit is a predicate of reserved coins, so a hidden
digest need not remain uniform **conditioned on failure**. For example, a
uniform four-valued anchor conditioned on `anchor=0` can be guessed with
probability one. The needed statement is weighted: for a fixed reached
history, fixed independent future tapes and fixed public answers before the
first hit, run the only secrecy-relevant branch, `guard failed`. The next
guess on that branch does not depend on the hidden anchor; hence
`Pr[guard failed AND anchor=guess] <= Pr[anchor=guess]`. Sum first-hit masses
before normalizing by the failure probability. The extra outcome bit therefore
does not multiply the global guess budget; it also does not justify a uniform
conditional-state claim. Future attempts use fresh tapes and, before a first
shared-oracle hit, give no further information about the previous anchor.
No private rank/escape diagnostic, intermediate prefix or simulation-conflict
reason is emitted. A charged conflict terminates the coupled comparison; it
does not trigger another real retry. The companion enumerates all 60
nonempty failure-set/guess pairs in the four-valued example.

This is a relational invariant between two private oracle states, not equality
of their hidden input logs. Entries already answered to the adversary and all
entries actually installed by the simulator persist. Resetting the whole
table after failure violates the invariant. The next proof request sees the
same oracle state, and the counts below include all prior failed attempts.
The argument uses atomic noninteractive proof requests; streaming a failed
prefix or exposing an execution trace requires another analysis.

Other exceptional schedules are charged as statistical error; they are never
converted to guard retries. A simulator-detectable exceptional event may stop
with a distinguished simulation failure. An undetectable zero lookup product
is covered by its probability. On the complement the real and simulated
terminal behavior agree. This accounts for real fatal errors as well as rare
valid proofs on schedules where an affine simulator cannot proceed.

Let A be the number of ordinary AND-checks, Ck the number of chains, `d_i` the
depth of lookup execution i (including both fingerprints),
`v_(i,0)=1`, `v_(i,j)=j+2` for `j>0`, and Kc the number of deferred claims.
Let L_i be the query-side tuple capacity returned by the existing
`security-bounds.py:lookup_bound` for execution i. With
`s=A+12*Ck+sum_i d_i+1`, a sufficient unconditioned exceptional bound is

```
e_l = [s + 2(A+12*Ck) + 2 sum_(i,j) v_(i,j)
       + sum_i L_i + number_of_lookup_executions
       + (Kc-1+l+7) + 9] / 2^128.
```

The terms cover zero rho, Boolean operand coordinates, lookup vanishing
coordinates, zero unmasked products, zero delta, zero W(P), and `psi=0` or
`Q=0`. Repeated fingerprints contribute twice to the privacy union; the
soundness squared-fingerprint term is inapplicable here. Conditional on alpha,
each active honest tuple factor is monic linear in gamma, hence has one root.
The exact honest integer multiset identity implies that a zero private table
factor or required public factor also zeros the query-side product. A union
over its at most L_i tuples therefore costs L_i/q; multiplicity exponents and
tuple width do not multiply this hiding bound. This uses a valid honest witness,
not a malicious unextracted oracle. Nonzero W follows
except at `Kc-1` batch-combination challenges because at least one deferred
transparent is nonzero (the chain top-mask coefficient is 1); a nonzero W has
total degree at most `l+7` in P. For Q, summing the ring transparent on the cube
gives `prod_(j<7)(1+r_j)`; after excluding its at most seven roots, either the
mask sum is zero and no eta cancels it, or at most one eta does. Adding psi
gives 9/q. The guard already forces the required high product nonzero, so no
separate pad-span term is charged on the successful branch. The companion
derives this ledger directly from all five normative descriptions.

### Explicit oracle-error accounting

Counts must cover the entire stopped experiment, including prior tables and
hidden honest calls. Let M bound fresh 256-bit H/C outputs and reserved digest labels in the coupled
experiments; T bound previously registered target words before any such output
(including the two words of each C prequery and eligible root/prefix words in
H prequeries); Kd bound secret failed-root/prefix anchors; and G bound adaptive
guesses of their eligible words. Let `Lh=M+T+G < 2^256`. A deliberately loose
finite-trace coupling budget is

```
b_digest = min(1, [M(M-1)/2 + M*T + Kd*G] / (2^256-Lh)).
```

For a fresh output, equality with an earlier output or registered target has
the stated union cost. For a future guess of a hidden anchor, condition on no
earlier guess hit, but do not normalize on failed-guard selection: the weighted
argument above uses at least `2^256-Lh` candidate values. Charge both
directions: an old query guessing a future value and a future query guessing
an old secret value. Public targets alone do not cover secret prefetched
outputs. Coin reuse from equal complete inputs is honored, never resampled.
The budget is an accounting envelope; a concrete quantitative claim must
instantiate M,T,Kd,G from the complete finite trace, not merely count verifier
field challenges. In the stronger shared-F model these are not enough.

Let R=`2^128`, J be the cap, and U_H bound candidate H inputs tried against
unexposed first leaves across the experiment, including relevant cross-attempt
honest calls. With `D=(R-2N)(R-2N-1)` and `U_H<D`, a conservative salt budget is

```
b_salt = min(1, J*N*U_H / (D-U_H)).
```

Given s exposed distinct blocks, a particular unopened ordered pair is uniform
over `(R-s)(R-s-1)` possibilities; `s<=2N` and earlier failed guesses remove
at most U_H possibilities. This proof retains permutation sampling. Distinct
attempts have independent permutations, so block reuse *between* attempts is
allowed. Requiring global injectivity would introduce another distributional
error. The four-block control finds collision probability 29/32 under iid
sampling versus zero for one permutation, and first-block equality probability
1/4 between independent attempts versus zero under artificial global exclusion.

## Direct shared-compression programming

The implementation-mapped construction and event proof are now in
[Causal shared-compression simulator for r8](shared-compression-simulator.md).
It replaces the earlier endpoint-lemma sketch in this section. The model is
one persistent uniform compression F, standard-IV strengthened H, and
`C(a,b)=T(F(T(H(tag)),a||b))`, with the actual tag and word-byte reversal.
Cached hash-derived constants must be replaced consistently. Fixed SHA-256
is not thereby proved programmable or indifferentiable from a random oracle.

The adapter retains one tree and lazy salt permutation per attempt, reserves
full 32-byte challenger outputs, and uses the actual mode/used/pending-byte
machine. It reuses shared SHA prefixes, including partial root blocks, and
programs only absent final compression inputs. Existing equal entries are
reused; different entries cause a simulation failure without overwrite or an
extra rank retry. Later trees are hashed from the same algebraic U at their
wire positions. Repeated leaves and old roots retain their original paths
and producer entries; valid length extension remains an ordinary F operation.

The proof couples to the real causal interactive experiment using the full
joint algebraic law, then commutes the hidden salted endpoints and installs
the buffered coins. It does not infer causality from input freshness alone.
The source's tree-before-root-before-squeeze order supplies the argument for
honest later-leaf prequeries, including reused roots. The resulting simulator
is causal for **atomic noninteractive proof requests**, not an interactive
streaming interface. The hidden failed-prefix and stopping obligations remain
as specified above; the hash adapter does not silently prove a new retry law.

For explicit accounting, P bounds all primitive calls in the compared games;
M bounds independent primitive outputs and reserved labels/digests, chosen
at least P; Rg counts registered root contexts; Z counts hidden anchors with
`Z<=M`; and `G=6P`. Let

```
X = 20M + 4Rg + G + 8
D_s = (2^128-2N)(2^128-2N-1).
```

The new event ledger separately bounds distinct output/T-orbit collisions,
earlier arbitrary-state hits and grafts, old child targets, complete buffer
candidates, full-root candidates, future hidden-anchor guesses and raw salted
first-block prequeries. Its polynomial numerator is

```
M(M-1) + 2M(P+1) + 4MP + 2MP + 4P Rg + GZ
  <= 20M^2 + 4M Rg + 8M + GZ.
```

Thus the existing conservative envelope remains sufficient:

```
b_F = min(1, 2^-128
      + (20M^2 + 4M Rg + 8M + GZ)/(2^256-X)
      + J N P/(D_s-P)).
```

Use bound 1 if a denominator is exhausted. The `2^-128` term is the single
setup reversal symmetry, not an independent-output collision. The salt term
uses ordered pairs without replacement within each attempt. A partial block
containing only eight root bytes incurs no full-root guess charge; a prior
completed endpoint must recover all root bytes through unique ancestry.
Intentional named-label installation, public state reuse and legal extensions
are allowed, and old answers persist through every outcome.

The source-pinned executable adapter and controls are
`spec/ietf/check-shared-compression-simulator.py`, with results in
`spec/ietf/vectors/shared-compression-r8.json`. It replays the retained r8
traces through compression calls; the focused Rust test compares its boundary
fixtures against the actual verifier Challenger. The field sampler remains
the mathematical algorithm in `joint-algebraic.md`. These are byte/mechanism
checks supporting the written coupling, not measurements of a negligible
probability or a production simulator for fixed SHA-256.

### Concrete one-request counter envelope

`check-composition-lemmas.py:privacy_counter_ledgers` now instantiates the
counter envelope for all five manifest shapes and `Q=2^20,2^32,2^64`. Its scope
is **one** fixed admitted statement, one native salted proof request using
`--no-controls`, at most J=1024 attempts, and at most one subsequent API
verification plus one deriving-CLI verification of the returned proof. Q is
the adversary's total raw F-query budget before, during and after this request,
including any auxiliary use of this compression primitive. This does not cover
an unbounded proof service or an unlimited number of verification requests at
the same J. Multiple proof requests need a total request/attempt budget and
the corresponding aggregate counters.

The checker reads A's `shape_budgets(manifest_vectors, [])`, so every shape uses
the conservative public-statement size bound rather than an exact length from
one historical trace. It does not reimplement the buffered grammar. Denote its
core verifier bound by c, its description-hash compression count by d, the
compression count for its statement-byte bound by s, and its API/deriving-CLI
bounds by v_a and v_c. The core c includes the transcript, H(empty), custom-IV
derivation, all repeated verifier openings, shared layers and the whole
terminal opening. Using c as an upper bound for the prover's transcript/setup
therefore deliberately overcounts its verifier Merkle reads. A second c pays
for native self-verification on **every** attempted proof, although the real
guard-failed attempts never reach that stage. The native loader's description
hash adds d and its statement-report hash adds s. The API/CLI bounds already
include their respective two/four description-hash passes. Ed25519's SHA-512
is not this SHA-256 compression primitive.

The additional private-tree count t enumerates the trees in full. A tree with
L leaves of b bytes costs
`L*ceil((b+9)/64)+(L-1)` F calls. The first tree has N leaves of 64 bytes and
therefore costs `3N-1`. Fold i has
`L_i=N/2^(a_0+...+a_i)` leaves of `16*2^a_i` bytes; the terminal has two leaves
of `16*2^lt` bytes. Consequently the symbolic full-tree totals are:

| Shape | l | All private-tree F evaluations per attempt |
|---|---:|---:|
| w1 | 17 | 893,440 |
| mixed | 19 | 3,576,063 |
| mixed-k5 | 19 | 3,576,063 |
| typing-100k-k5 | 23 | 57,053,438 |
| typing-100k | 24 | 114,086,142 |

These are complete enumerations, including unopened leaves and every internal
node, not the much smaller verifier-path counts. They upper-bound distinct
primitive entries: streaming regeneration or a repeated opening reevaluates
the same input and adds no fresh entry. Equal later nodes can reduce this count;
freshness of every node is not assumed. The generated ledger records every
tree's leaf bytes, leaf compression count and internal-node count separately.

Let D be A's full challenger-digest count and Kt its committed-tree count. Use

```
h = J*(t + 2c + d + s) + v_a + v_c
P = 2h                          # both private sides of the coupling
L = J*(N + D + 1)                # leaf labels, epoch digests, failed-root label
U_F = Q + P
M = Q + P + L
Rg = 2*Kt*(2J+2)                # generation, native check, API and CLI, both sides
G = 6*(Q+P)
Z = P+L.
```

The factor six covers one state word, two custom-child words, a full-buffer
prefix, and the two relevant completed root-position candidates per primitive
entry; a partial-root SHA block does not create a full-root guess. Fixed-shape
first-absorption and later-root framing supply those positions. Z intentionally
overcounts by treating every private output/reserved label as potentially
hidden. The actual hidden subset is what receives the guessing argument.
Likewise U_F is a numerical upper bound on eligible raw salted-block candidates:
an intended own-leaf call, a known opening or a replay is never charged as a
random salt guess merely because its evaluation lies inside that upper bound.
Q contributes once because public query/answer histories are coupled until
the first discrepancy. All private evaluations are counted twice, and all J
attempts are charged even if most stop much earlier.

The checker substitutes those integers into the displayed b_F, checks both
denominators are positive, and records exact rational digest/guess, salt and
combined b_F bounds. It separately records e_l, p_l and an exact integer lower
bound on `-log2(p_l^1024)`. For a compact reproducible rational aggregate it uses

```
B_stat = min(1, b_F + e_l/(1-p_l)),
```

which is at least the finite-cap expression because `1-p_l^J <= 1`. For every
Q scenario the ledger gives the exact numerator/denominator, a decimal log for
readability, and a certified integer k satisfying `B_stat <= 2^-k` obtained
using integer shifts, without relying on floating-point logarithms. It also
tests `B_stat <= 2^-96` directly as a rational comparison. A failed comparison
means this sufficient bound does not certify 96 statistical bits; it is not
an attack or a measured distinguishing advantage. Even a passing comparison
does not include the named seed/RNG/PRP advantages, validate the candidate
coupling, justify fixed SHA-256/Keccak, or certify total compiled security.

No numerical checker output was produced in this worker. Main must execute
the integrated checker before treating its emitted all-five-shape values as
validated evidence; the formulas and symbolic tree enumerations above are the
reviewable derivation. The existing partial-fold and historical evidence remain
unchanged.

## Stopping theorem and computational replacements

These premises precede the loss factor: a good-history complete-view coupling
with per-attempt discrepancy at most e_l, a retained shared-oracle invariant,
and fresh independent epochs outside `b_digest+b_salt`. The previous sections
give the conditional construction. The direct shared-F variant substitutes
b_F for `b_digest+b_salt`; fixed SHA-256 still needs its compression assumption.

Write p_l for `pad-guard-bound.py:bound(l)`. In the independent-epoch experiment,
conditional continuation probability is at most p_l at each reached history:
only rank failure continues, and any earlier fatal error can only reduce that
probability. Couple until the first discrepancy. The probability of reaching
attempt i without discrepancy is at most `p_l^(i-1)`. Therefore

```
distance(stopped real view, stopped simulated view)
  <= min(1, b_digest + b_salt + e_l * (1-p_l^J)/(1-p_l)).
Pr[exhaust J guard failures] <= p_l^J + b_digest + b_salt.
```

The hash terms already cover all J attempts and are not multiplied again.
Fatal errors terminate; they are included in the view. In the independent-coin
experiment the chance of a valid returned proof is at least
`1-p_l^J-e_l*(1-p_l^J)/(1-p_l)` under healthy I/O; the lower bound must be clipped
at zero. `1-p_l` alone is **not** a valid-proof success bound. If conditioning
a single-attempt view on accepted output is desired, first bound its complete
unconditioned distance and acceptance probability, then use
`distance(P|Accept,Q|Accept)<=distance(P,Q)/max(P(Accept),Q(Accept))`.
There is no justification for multiplying both that conditioning factor and
the stopped factor for the same experiment.

For a production attempt the locked `rand=0.10.3` StdRng is ChaCha12 with a
32-byte seed. The local vendored primary implementation is
`build/edit-binius-20261030/vendor/rand-0.10.3/src/rngs/std.rs`; `make_rng` uses
SysRng when the thread_rng feature is absent, and the manifest disables default
features and enables `std,std_rng,sys_rng`. If dependency feature unification
enables thread_rng in a different build, its seed-source advantage belongs in
the seed term; it cannot silently be described as a direct independent OS
seed. `SeedableRng::from_rng` fills one 32-byte child seed. The channel then
draws the opening key and salt key consecutively. The locked
`chacha20=0.10.2/src/rng.rs` buffers four 64-byte blocks but returns only the
requested bytes. Regeneration seeks the same keyed stream/counter.

Let R_T count the random T cells as in the existing five-layout knowledge
ledger. In this order replace:

| Hybrid | At most J independent instances | Logical output per instance |
|---|---|---|
| seed source | production master seed | 32 bytes |
| master ChaCha12 | T randomness and channel subkey jointly | `16*R_T+32` bytes |
| channel ChaCha12 | opening and salt subkeys jointly | 64 bytes |
| opening ChaCha20 | persistent stream-zero byte function | `16*2^l` bytes |
| AES-256 salt PRP | persistent counter permutation | `2^(l+2)` distinct blocks |

The keys in a later row are independent uniform only after the preceding
hybrid. A repeated stream seek or counter returns its earlier output; it is
not another independent sample or another distinct-input PRP query. Output
budgets count all distinct logical bytes/blocks needed during failed and
successful attempts, not just decommitted values. Internal unused buffered
bytes need not be exposed to the reduction. Single-instance bounds can be
summed over J; multi-instance games must allow the real iid-key collision law
or charge `choose(J,2)/2^256` if they enforce distinct keys.

Each distinguisher runs the **whole stopped procedure**, including retry
selection, fatal errors, later oracle queries and exhaustion. Consequently
the computational contribution is precisely the sum of the seed, master,
channel, stream and salt distinguishing advantages at these resource bounds,
added to the statistical bound above. There is no extra multiplication by
`1/(1-p_l)` or J once those are whole-experiment advantages. This is an explicit
assumption interface, not a numerical cryptanalytic estimate of ChaCha12,
ChaCha20 or AES. In particular, replacing all AES blocks by iid blocks would
add a PRP/PRF switching loss at the full salt-generation count; it is avoided.

A direct simulator stores one full initial tree and the full masked vector,
runs the public transparents and both opening phases, and computes the later
trees: polynomial work bounded conservatively by
`O(J*(N*(Kc+l)+512^3))` field operations plus O(JN) ordinary hash calls and
the buffered transcript calls; memory is O(N) plus the persistent oracle
tables. The shared-F variant additionally maintains the raw compression graph
and padded-preimage indexing: a naive materialized implementation costs
O(M^2) time and space, as in A's compiler argument. The failed branch can defer ordinary private calls, as above.
These are reduction costs, not measured production performance.

## Checkpoint-value hiding is a different experiment

Proof-level simulation takes all checkpoint values and signatures as input;
it cannot hide information already in those values. The normative
`experiments/echo-wave60c-machine.py:binding_values` absorbs one tagged secret
blind block, then 168-byte record/content blocks with a 256-bit-capacity,
1600-bit permutation, and exposes the first 32 bytes of selected states.
This is an unpadded keyed chain, not an invocation of TurboSHAKE's theorem.

Three exact limitations follow from the source and have synthetic controls in
`test-security.py`:

1. Repeated private checkpoint counts produce the same value. Schedules
   `[0,0,1]` and `[0,1,1]` for the same one-event history have distinguishable
   equality patterns. A value-hiding claim must allow that pattern. The proof
   statement already includes the values, so this does not enlarge its
   declared view; a separate schedule-hiding promise needs correction.
2. A known blind lets a two-candidate adversary recompute both histories' final
   checkpoints. Zero knowledge of the proof cannot prevent that dictionary
   test. The honest-device hiding premise is a fresh, secret, uniform blind,
   not a chosen-blind binding premise.
3. The content tag contains the blind but no session identifier. Reusing the
   blind and content repeats the content value across sessions even though
   the genesis values change. Fresh session blinds are necessary for the
   corresponding unlinkability claim.

The dedicated [checkpoint-security theorem](checkpoint-security.md) now gives
both games and their implementation map. Its hiding experiment permits s
adaptive session requests, each history chosen before its independently
sampled secret uniform blind. All sessions and both chains share one ideal
permutation and its inverse. Public metadata, including nb and RB, and the
structural repeated-count partition must agree between challenge histories.
The ideal sampler copies labels for repeated counts and samples independent
256-bit labels for distinct selected states, allowing accidental equalities.

For total honest permutation calls L and public table entries q, including
preprocessing and private continuation work actually executed, its envelope is

```
H(s,L,q) = min(1,
  (L(L+1)/2 + 2Lq + 2sq + s(s-1)/2) / 2^256).
```

This replaces the earlier single-session envelope with a shared-table
coupling: private independent full-state outputs expose only their prefixes;
their capacities and blinds remain independent of the ideal public view.
The terms charge hidden capacity zero/pair collisions, contact with either
endpoint of a public table entry, guesses of either tagged root, and blind
collisions. Every difference when coupling to real unused-state permutation
sampling is already one of those events, including inverse responses.
The left/right history distance is at most the sum of the two envelopes,
or `min(1,2H)` with common budgets. This is a classical hard-budget bound,
not a claim about fixed Keccak-p[1600,12] or an unlimited service.

The reference evaluator computes all floor(C/168) content blocks before
selecting its final g; `L<=199866s` accounts for that work on admitted
histories. Repeated checkpoint reads add no call. Its fixture builder derives
the blind from the public session and therefore does not meet the hiding
premise. No circuit constraint proves entropy or fresh sampling. The
source-pinned companion `spec/ietf/check-checkpoint-security.py` checks these
facts, independent exact-byte encodings, boundary cases and rational budgets.
The proof and finite controls do not certify the fixed public permutation;
the primitive assumption and complete-view composition remain separate.

## Canonical wording proposed to main

Replace statements equating guard success with valid-proof success with:

> The CLI continues only after a typed joint-pad-rank failure. For independent
> uniform challenge epochs its conditional continuation probability is at most
> p_l, so exhaustion of J attempts has probability at most p_l^J and the
> expected number of attempts is at most (1-p_l^J)/(1-p_l). Other errors are
> terminal. A valid-proof success bound must also subtract their probability.
> A complete-view per-attempt coupling of error delta, with retained shared
> oracle state, has stopped loss at most delta*(1-p_l^J)/(1-p_l). This application
> to the actual shared SHA-256/custom-compression construction remains
> conditional on review of its direct ideal-compression programming argument
> and on the fixed compression function's cryptographic assumption.

For checkpoint values use:

> A separate hiding claim requires an honest device's fresh secret blind and
> permits the equality pattern of repeated checkpoint states. Reusing a blind
> can link content values across sessions. Proof-level zero knowledge already
> takes those public values as input and does not establish their hiding.

## Validation and remaining review

The 11 November algebraic derivation and its validation are recorded in
[joint-algebraic.md](joint-algebraic.md) and
[joint-algebraic-validation.json](joint-algebraic-validation.json).
The exact joint map now includes bottom-mask reuse, self-reading batch cells,
ring/opening correlations and all algebraic output fields. It is an internal
written proof under the explicit ideal-mask and independent-coin experiment,
not a certification of the deployed hash or generator instantiation.

Remaining complete-view obligations are separate: audit the weighted
hidden-failed-prefix coupling with the exact buffered interface, the
one-request counter instantiation, and the direct shared-F endpoint proof,
including shared SHA prefixes, legitimate length extension, deliberate
placeholder targets and intermediate-state hits. Larger services need their
own total-request budgets and aggregate counters. Fixed SHA-256 still
requires its stated ideal-compression assumption. Checkpoint hiding needs
review of the unpadded keyed-chain game and fixed Keccak-p[1600,12].
Independent external cryptographic review remains required. No protocol,
fixture, checkpoint, proof bytes or archived performance evidence changed.
