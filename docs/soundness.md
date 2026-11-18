# Root completion and buffered-challenger compilation

This records the fixed-statement root/compression argument and the 9 November
bounded vector audit. The [11 November composition argument](soundness-composition.md)
derives the algebraic premise below and extends the compiler to adaptive
statement selection with an additional description-target loss and explicit
verification accounting. The original fixed-statement counts and certificates
remain separate. These are internally checked written conditional arguments
for independent review, not certification of fixed SHA-256, privacy or total
security. Original vectors, manifests, partial-fold controls and r8final1 are
unchanged.

## Result and assumptions

There is a useful direct route through the actual *structure* of the shared
compression construction. A single ideal compression function permits backward
recovery of padded SHA chains and immutable completion of partly known Merkle
trees. This avoids assuming that length extension behaves like an independent
whole-message random oracle. It also exposes the relevant primitive-query budget,
which differs from the number of whole SHA calls and from the number of verifier
continuations.

The conditional result has three separate premises:

1. The draft's full-vector round-by-round knowledge argument is correct, including
   partial-fold escape, terminal full checking and its polynomial emulator. Call
   its aggregate error `epsilon_vec`, and the maximum aggregate error of one
   maximal uninterrupted squeeze run `epsilon_max <= epsilon_vec`. This document
   does not re-prove all algebraic or editing premises of that argument.
2. Replace the SHA-256 compression operation by **one** ideal random function
   `F : {0,1}^256 x {0,1}^512 -> {0,1}^256`. The adversary can query any chaining
   state and block. Every compression evaluation counts, including computations
   hidden inside full SHA calls, custom Merkle compression, verifier completion,
   public setup and any auxiliary computation using this primitive. The table
   persists across branches, restarts and repeated queries. This is an ideal
   *compression* assumption, not collision resistance and not a theorem about
   the fixed SHA-256 compression algorithm.
3. Fix one admitted semantic public statement and its deterministic message grammar and
   finite proof limits. SHA input lengths are below `2^61` bytes, so strengthening
   has its ordinary injective length encoding. Public statement/description
   construction using SHA must be included in the query budget if it is part of
   the adversarial experiment, and its F-derived digest bytes must be recomputed
   in that experiment rather than fixed to actual-SHA fixture values. Multi-statement attacks require their statement
   registrations and grammars to be included; the fixed-statement counts below
   must not be silently reused.

Under these premises, the root-completion lemma and chronological epoch
simulation below give the candidate concrete bound

```
Pr[accept without an extracted exact relation witness]
  <= E * epsilon_max + epsilon_vec + beta_F

beta_F <= 2^-128
          + (4*M^2 + 5*M + 2*M*R + G*Z) / (2^256 - G),
```

capped at one, for `G < 2^256`. Definitions and the intentionally conservative
counting follow below. This is a proposed written theorem with an explicit
review obligation at the end; finite controls do not verify its adaptive
coupling. In particular, it is not an established security claim for the
production hash instantiation.

The separately useful two-interface model makes `H` and `C` independent random
functions, with one persistent table for all roles of each interface. That is
an **additional idealization**, suitable for explicitly conditional privacy
lemmas, not an inference from the byte lengths. None of the shared-compression
claims here relies on that independence. The root-extraction bad events cannot
be reused as a zero-knowledge programming bound: deliberate leaf programming
hits earlier placeholder targets by construction.

## Source map and exact primitive interfaces

The relevant implementations/callers were read in the supplied worktree:

| Source | Contract used here |
| --- | --- |
| `experiments/wave62-verifier/src/transcript.rs`, `Challenger`, `Reader` | Full buffer, consumption count, sampling mode and pending SHA input; roots/fields are messages, `read` is advice; statement is absorbed before any genuine challenge. |
| `build/upstream-binius64-ca91c46/crates/transcript/src/fiat_shamir/hasher_challenger.rs` | Sampler-to-observer appends little-endian consumed count; observer-to-sampler flushes pending bytes; refresh feeds the complete digest forward. |
| `build/upstream-binius64-ca91c46/crates/transcript/src/fiat_shamir/buffer.rs` | Message reads/writes absorb exactly their bytes. |
| `experiments/wave62-verifier/src/opening.rs`, `compress`, `open_tree`, `verify_profile` | Custom IV and little-endian output; one shared layer per tree; all repeated positions checked; terminal advice split into two leaves and checked in full. |
| `build/upstream-binius64-ca91c46/crates/hash/src/sha256.rs` | Custom IV is derived by hashing the tag and interpreting its bytes as little-endian words. |
| `build/upstream-binius64-ca91c46/crates/iop/src/merkle_tree/scheme.rs` | `min(ceil(log2(q)), depth)` layer; exact leaf-size/depth interpretation; ordered children; full-vector terminal verification. |
| `experiments/wave61-native-prover/src/lowmem/tree.rs` | First salted leaf is `(pi, omega, salt0, salt1)`; later leaves are consecutive field runs; retained layers only change storage. |
| `experiments/wave61-native-prover/src/lowmem/prove.rs`, `finish` | All query indices are sampled before the guard; guard failure returns before constructing openings; layer/path advice and terminal vector are emitted after it. |

Represent a compression state as eight big-endian words, serialized in 32
bytes. Let `T` reverse the four bytes in each word; `T(T(x)) = x`. With standard
SHA IV `I`, strengthening `pad`, and `tag = "BINIUS SHA-256 COMPRESS"`, define

```
H(m) = F(... F(F(I, pad(m)[0]), pad(m)[1]) ..., pad(m)[last])
K = T(H(tag))
C(a,b) = T(F(K, a || b)).
```

For the real compression algorithm, `K` has words
`16684ff5 53a717d2 1d4154c8 574f1b56 a37e524e f12dfd41 6303f932 3754018c`.
This is the actual custom construction on the little-endian supported profile.
The independent verifier specifies the same byte order explicitly. In the
ideal-compression experiment `K` is derived using the same operation and is
random; replacing the primitive while keeping an unrelated fixed numeric IV
would be a different experiment. In particular, the model replaces the
independent verifier's literal IV cache consistently with its derived value.
The uniform and separately pinned setup choices are made explicit in
[soundness-96.md](soundness-96.md); the uniform experiment is used here.

Transcript/tree whole-H input roles have lengths 0 (bootstrap), 23 (IV derivation: the checker
records `len(COMPRESSION_TAG)`, rather than trusting prose), 32 (refresh),
`8 mod 16` (absorption), or positive `0 mod 16` (leaves, at least 64 bytes).
This separates the complete input strings. It does not separate intermediate
compression calls. Auxiliary description hashes are not covered by that length
separation; they use the same primitive table and graph accounting. A 64-byte
leaf followed by its SHA padding and another
128 bytes is a legal 256-byte leaf whose hash shares the first leaf's
compression chain. The new control reconstructs that extended preimage without
making a whole-H call on it. Thus a compiler monitoring only calls named
`SHA256(message)` would miss relevant adversarial work.

Strengthened Merkle-Damgard is not generally indifferentiable from a random
oracle when its compression primitive is exposed; a generic substitution
theorem cannot fill this gap. The direct graph construction below is specific
to this protocol. See the original [Coron–Dodis–Malinaud–Puniya
paper](https://cs.nyu.edu/~dodis/ps/merkle.pdf). The use of state restoration
follows the setting of [Ben-Sasson–Chiesa–Spooner](https://eprint.iacr.org/2016/116.pdf),
without asserting that their compiler directly describes this buffer machine.

## Chronological bad events, including byte order

Initialize by deriving `H(tag)`, then `H(empty)`, from the shared table. Distinct
queries return fresh independent uniform 256-bit values; repeated queries
return their earlier complete output. Log input, output and chronological time.

There is a special same-call event: if `Y = H(tag)` satisfies `Y = T(Y)`, then
`K` is already a standard-IV descendant. There are `2^128` such 256-bit strings,
so this event has probability exactly `2^-128`. It is **not** an independent
collision of probability `2^-256`. Also watch `T(I)` before sampling the tag
output, so `K = I` is covered by an ordinary fixed-target hit. After setup, a
standard-IV chain can enter `K` only if a fresh output hits the already fixed
state `K`, or through the same-call event just isolated. Excluding these events
is what prevents a valid whole-H endpoint and a custom-C call from being the
same primitive query. It is not a consequence of leaf padding alone.

At each actual fresh primitive output, the reduction watches these targets,
all fixed before that output is exposed:

* `I`, `T(I)` and the already derived `K`;
* every earlier output `Y_j` and `T(Y_j)`, for **distinct earlier queries**;
* every earlier/current query's chaining-state argument;
* both 32-byte halves of every earlier/current custom-IV block, in both byte
  orders, because either child can be an H leaf or a C subtree;
* the first 32 bytes of every earlier/current standard-IV block, covering a
  refresh or absorption prefix guessed before its predecessor digest exists;
* each registered root in both byte orders, before supplying its next challenge.

Unknown backward-chain frontiers are already chaining-state arguments. Unknown
Merkle frontiers are already children or registered roots. Re-registration and
duplicates may be removed, but need not be for this bound. Each fresh output
falling into this set is bad. Output collisions, cross-interface byte equality,
cycles, a later preimage of an advertised root and a late ancestry graft all
fall into these explicitly chronological events.

With at most `M` fresh primitive outputs and `R` root registrations, the target
set at output `i` has size at most `8*i + 1 + 2*R`. This is deliberately loose:
three constants, two variants of each earlier output, one state argument per
query, four variants of custom children per query, one standard-IV prefix per
query, and two variants per root. Summing gives
`4*M^2 + 5*M + 2*M*R`. There is no `2^-256` claim for `T(Y_i)=Y_i` from the same
query. Apart from the tag case, such a self symmetry need not be excluded:
H/C endpoint equality would first require that a standard-IV chain reach `K`.

The buffered reduction additionally reserves unrevealed digest coordinates of
an uninterrupted squeeze run. A direct standard-IV query can guess one of
these hidden 32-byte anchors. Let `G` bound distinct adversarial candidate
prefixes and `Z` bound all reserved hidden anchors, including anchors of
abandoned runs. Old query prefixes are checked when an anchor is reserved;
new prefixes are checked before answering a query. A legitimate refresh from
an already revealed predecessor reveals its designated next coordinate. If
the same input also coincides with another hidden coordinate, the accidental
alias is still a counted guess/collision; it must not create a second reachable
cursor. Until a first hit,
each hidden coordinate is uniform except for at most `G` excluded guesses.
Deferred sampling therefore bounds secret hits by `G*Z/(2^256-G)` and permits
the same denominator for target hits when a reserved coordinate is exposed.
This gives `beta_F` above. The proof uses a coupling stopped at its first bad
event; it does **not** claim that outputs conditioned on the absence of bad
events are still independent uniform values.

The hidden-anchor argument is specific to soundness simulation of an unmodified
oracle, not programming a fake leaf preimage. Its review obligation includes
checking that no externally visible decision depends on a reserved coordinate
before reveal. In particular, the reduction must not abort when its private
escape flag is set or stop early when its emulator finds a witness.

## Root recovery and immutable completion

At a commitment's freeze time, index the query table by raw output. Outside the
bad events, each output has a unique producing `(state, block)` pair. Following
its state arguments backwards either reaches `I`, reaches `K`, or reaches an
unknown state. The graph cannot gain an earlier missing ancestor later without
a fresh output hitting a previously used chaining-state argument. It cannot
cycle without a target hit. Repeated identical queries share one node.

A backward chain reaching `I` supplies one unique block string. It is a valid
whole-H preimage only if the final length is byte aligned, fits the block
string and is below `2^64` bits, and re-padding exactly reproduces every byte.
The encoded length is checked against the available byte string before any
allocation. This also recognizes a hash endpoint that was merely an
intermediate state of a larger computation. A chain rooted at `K` is not an H
preimage outside the events above. A chain with an unknown ancestor stays
unusable outside a late-state hit.

For a registered `(root, depth, leaf_bytes)`, construct an immutable vector:

1. At a non-leaf digest `d`, look up the raw output `T(d)`. If its unique
   producer is `F(K, a||b)`, recurse on the ordered children at depth minus one.
   Otherwise fill that entire subtree with zero-valued leaves of the prescribed
   size and record its unknown frontier.
2. At leaf `d`, recover the unique valid H preimage. Use its bytes only when its
   length is exactly `leaf_bytes`; otherwise use a zero leaf and record the
   frontier. Distinguish an absent preimage from a known preimage of the wrong
   length. A different valid preimage cannot appear without a bad event.
3. Freeze the resulting vector and coverage map at that commitment time.
   Later oracle activity never changes this snapshot. The identity of a tree
   includes depth and leaf size; the same digest used under a different shape
   is a different completion query. Memoization must include these parameters.

The completed vector is **not required to rehash to the root**. Requiring this
would demand preimage inversion at unknown frontiers and is the wrong
extraction interface. The lemma needed by the vector argument is:

> Outside the logged bad events, every accepting authenticated opening agrees
> with the vector frozen at its commitment, at every opened coordinate.

To prove it, compare the accepted tree/path to the frozen expansion from the
root downward. At a known internal node the accepted child pair must equal the
unique pair in the log. A different pair either has a different output, fails
verification, or collides at that raw output. At an unknown internal frontier,
an accepting expansion would newly produce its previously fixed raw target,
or complete a previously unknown SHA ancestor, both charged events. Induct to
the leaf. A known leaf's accepted bytes must be its uniquely recovered preimage
of the fixed length. An unknown leaf cannot be opened outside a new target hit
or late ancestry graft. Default values at unopened coordinates therefore
cannot invalidate the agreement lemma.

This handles the cases specific to ECHO:

* **First tree:** recover all 64 bytes, including both salt fields, then project
  to the first two field elements for the full-vector algebra. The salt
  distribution is irrelevant to soundness completion. No salt entropy or PRP
  assumption is needed for this lemma against a malicious prover.
* **Shared layer:** first apply the downward comparison to the layer folded
  back to the root. Each layer entry is then a fixed subtree target. Apply the
  same comparison below it. A layer chosen after the query positions cannot
  introduce new mutable subtrees outside the same bad events.
* **Repeated positions:** every accepted occurrence reaches the same leaf
  target and unique bytes. Positions must not be deduplicated when counting
  verifier calls or checking the actual advice grammar. No independence of
  the repeated openings is assumed.
* **Later trees and cross-tree sharing:** use their prescribed coset-leaf sizes
  and depths. Identical subtrees are a DAG; sharing a queried node is harmless.
  A reused root at a different registration has its own frozen completion,
  which agrees on all openable data outside bad events.
* **Terminal opening:** both leaves are authenticated by the single terminal
  compression and are read in full. Consequently every terminal coordinate
  agrees with the already frozen terminal vector outside bad events. If a
  terminal frontier was unknown at commitment, acceptance requires a charged
  hit, even though the proof supplies its bytes only after the query block.
  The vector state may thus evaluate the full terminal algebraic check before
  it decides whether a query miss sets escape.

If a completed initial vector decodes to a valid exact relation witness, the
emulator may return it even when the arbitrary completion does not hash to the
submitted root. Knowledge extraction asks for a witness to the public relation,
not for a valid commitment opening to that witness. If no valid witness is
obtained, the doomed vector state and the agreement lemma apply.

## From primitive queries to restored verifier states

The logical challenger snapshot is `(B, used, mode, pending)`, together with
the fixed protocol cursor, public statement, reduction state and immutable
vector snapshots. Never restore just the root or the buffer. Repeated queries
and restored prefixes reuse a single persistent primitive table.

Divide the deterministic grammar into maximal uninterrupted squeeze runs. A
run always begins after absorption in this profile. If it consumes `s` bytes,
it uses `d = ceil(s/32)` digests: its absorption digest followed by `d-1`
refreshes. The complete last digest is exposed as auxiliary randomness even
when only a prefix is consumed. These unused suffix bytes are independent
auxiliary coins; the next absorption discards them as challenges but includes
their full digest in its hash input. This augmented interactive interface is
necessary because an adversary sees complete primitive outputs. Revealing
independent unused suffixes does not alter any residual polynomial or error
bound. Adjacent fingerprints and the final fold/index segment remain in their
actual uninterrupted runs.

Maintain a **syntactic shadow cursor** separately from verifier rejection and
escape flags. Reserve the complete run irrespective of a deterministic check
or rank guard that could reject using its hidden coordinates. Recognize later
syntactically valid endpoints using this shadow cursor, not a private acceptance
predicate. A branch whose real vector verifier has rejected can receive the
same auxiliary random tape without invoking another security transition; it
can never be an accepting final branch. Its endpoints may still be counted in
`E` conservatively. All fresh ordinary primitive replies and all cached replies
remain exactly the selected table values. Recognition does not cause an oracle
error, a special reply, an omitted entry or an externally visible early exit.
Only the analysis coupling stops at a bad event; a production oracle simulation
must not reveal that analysis flag. Thus the rank guard, an emulator success,
or a hidden terminal failure cannot leak future coordinates through reachability
or registration behavior.

Process each adversarial primitive query before sampling its fresh output:

1. Follow the existing backward chain from its input state, append the supplied
   block, and check whether this is a complete strengthened H input. If not,
   answer it as an ordinary primitive query. An initially unreachable chain
   cannot become a legal old endpoint later without a logged late-state hit.
2. For a legal absorption input, parse `B || u64le(used) || messages`. Require
   an existing predecessor at the right protocol cursor and consumed count;
   enforce the fixed message lengths and public statement. A coincident known
   buffer from a different prefix would require a distinct-output/orbit
   collision. A guessed predecessor is covered by the chronological prefix
   target or hidden-anchor event. Unreachable or ill-formed candidates do not
   create a verifier state.
3. On the first query for a reachable absorption endpoint, freeze any roots in
   those messages using the table **before the endpoint output is sampled**.
   Feed those completed immutable vectors and the exact scalar messages into
   the restored vector verifier. Reserve its entire next squeeze run as fresh
   independent digest coordinates, including unused tail bytes. Return only
   the first digest to the adversary. Save both the new state and the mapping
   of that absorption input to this run.
4. Materialize its reserved refresh digests only as the adversary or final
   verifier evaluates the required refreshes. A refresh hashes exactly 32
   bytes, so it is precisely the single compression query
   `F(I, pad(previous_digest))`; no hidden intermediate SHA state must be
   invented. A preexisting incompatible entry requires a prior prefix guess.
   Reveals proceed in order. A request using an unrevealed predecessor is a
   hidden-anchor guess. No primitive work is performed for abandoned unused
   suffixes; their reserved random coordinates still count toward `Z`.
5. Repeating the same absorption input replays the same entire run. Repeating
   a refresh replays the same successor. In particular, restoring after a
   promising partial fold or fingerprint cannot resample the remaining
   digest bytes. A new message after the preceding run can create a new
   absorption input and a new continuation, which is separately charged.

The grammar is important here: in this fixed profile the number and types of
messages between runs are determined by the public shape, and all rejection
branches terminate. Concatenation is parsed at that cursor, not as an
untyped list chosen by the reduction. The compression graph's unique padded
preimage prevents the same endpoint from simultaneously encoding a leaf and
an absorption message. Intermediate nodes remain shared and are never assumed
independent whole-H answers.

At each first reachable endpoint, the frozen state and messages are fixed
before the reserved coins. Thus the vector transition bound applies even if
the adversary chooses the restored prefix using its whole preceding view.
The escape flag is absorbing. The partial-fold control `c0*c1` is preserved:
if `c0=0` already repaired the discrepancy, that run has already escaped;
`c1` is not charged as another conditional unlikely repair. Neither the
two-fingerprint joint bound nor the whole-group fold bound is re-applied at
every partial digest exposure.

After the adversary outputs a proof, replay its fixed bytes through the same
table. Roots are completed at their first dependent fresh endpoint. Already
recognized runs replay their saved coins and snapshots. Any remaining fresh
suffix is one ordinary interactive continuation of that fixed proof. Summing
its stage bounds costs at most `epsilon_vec`. Acceptance without extraction
either has an earlier escaped adversarially initiated run, escapes on this
final suffix, or violates the root-agreement/coupling events. Deterministic
guard rejection and terminal rejection can only remove accepting paths.

This proves the displayed union-bound form within the stated ideal experiment,
subject to review of the complete conditional vector argument and this
chronological coupling. It supplies an algorithm and a counted schedule; it
does not substitute `Q` for the prior variable `t` by notation.

## Exact counting conventions and extractor cost

Use the following counters for a fixed public shape:

| Symbol | Definition / upper bound |
| --- | --- |
| `Q` | Number of distinct adversarial primitive input pairs `(state,block)`, including all internally computed hashes; unrelated primitive work is included. |
| `E` | First reachable absorption endpoints initiated by the adversary; `E <= Q`. This counts a started run even if its later refreshes are never queried. |
| `D` | Maximum digest count in a maximal squeeze run for the grammar. |
| `V` | Upper bound on primitive calls in one complete final verification, including two public setup hashes and auxiliary SHA work. Repeated inputs count here, making it an upper bound on fresh work. |
| `M` | All fresh primitive outputs in the real-query table; `M <= Q+V`. Lazy run reservation makes no additional F calls. |
| `r` | Number of committed trees in one full proof, `2 + len(arities(l))`. |
| `R` | Root registrations before challenges; safely `R <= r*(E+1)`. Repeated registration is allowed in this bound. |
| `G` | Distinct adversarial candidate 32-byte standard-IV prefixes; `G <= Q`. Old candidates are included when new secret anchors are reserved. |
| `Z` | Total reserved unrevealed refresh coordinates from adversarially started runs; `Z <= (D-1)*E`. |

Hence one conservative budget-only specialization is

```
Pr[accept without extraction]
 <= (Q+1)*epsilon_vec + 2^-128
    + [4*(Q+V)^2 + 5*(Q+V)
       + 2*(Q+V)*r*(Q+1) + (D-1)*Q^2] / (2^256-Q).
```

`Q` here is a **shared compression-query budget**, not the number of high-level
SHA calls. This is a model-relative expression, not a numerical security
claim. The actual number of verifier-message continuations is `E+b`, where
`b` counts newly evaluated final-verifier runs. The `+1` in the error expression
comes from summing the different stage bounds on one final proof suffix, not
from asserting `b=1`. A more precise bound uses the sum of `epsilon_stage` for
each started adversarial run, plus the final suffix's stage sum.

The companion now records exact primitive-call accounting for the three
committed traces. For a nonterminal tree with depth `d`, leaf length `L` bytes,
`lambda=min(8,d)` and `q=232`, its full verifier calls are

```
232 * ceil((L+9)/64)                leaf compression operations
+ (2^lambda - 1) + 232*(d-lambda)  custom compression operations.
```

The terminal tree costs `2*ceil((L_terminal+9)/64)+1`. A challenger H input of
`m` bytes costs `ceil((m+9)/64)` compression operations. Add one operation for
`H(empty)` and one for deriving `K`. All counts include repeated query
positions. The new ledger supplies `D` by actual runs, not by treating the
232 indices or 48 lookup fields as independent grindable rounds. A second
counter walks the exact source message grammar for **all five** manifest
layouts and checks field-challenge and proof-message byte counts against the
manifest. For the three present traces it also checks the exact epoch count,
total H calls and primitive subtotal against replay.

The all-shape maximum is `D=30` for parser-validated canonical r8 relations.
The last fold field and 232 indices consume `16+4*232=944` uninterrupted bytes,
hence 30 digests. There are always 24 lookup copies: five editing lookups,
six binding lookups and MEMORY, each repeated. Their preceding final selector
and row-zero selector yield at most 50 adjacent fields, or 25 digests. The
source limits `MAX_LB=24`, `MAX_RELS=2^20` imply at most 44 AND variables;
a preceding selector plus the sampled projection has at most 42 adjacent
fields. A chain transition has at most 27 adjacent fields. Ring switch plus
eta has eight. Other sumcheck samples are separated by messages. All these
runs are smaller than 30 digests. The companion parses the limits from the
actual source and emits every `l=14..26` arity schedule; `r<=7`. For the
broader diagnostic parser limit of 256 lookups the safe run bound is 257,
which is not the canonical ECHO bound. An in-memory API caller must supply an
admitted relation satisfying those same limits.

Separate fixed-statement protocol-core work from wrapper work. The API
`verify_profile` invokes two full description hashes: one from
`statement::statement_bytes`, one for the report in `verify.rs`. The normal
deriving CLI adds two more: the export digest in `main.rs` and the derived
digest in `derive/mod.rs`. Thus, with `B_desc=ceil((description_bytes+9)/64)`,

```
V_API = V_core + 2*B_desc
V_normal_deriving_CLI = V_core + 4*B_desc.
```

Identical description passes are counted every time, conservatively. The
canonical Python serializer supplies and checks their lengths against the
existing description digests, rather than using JSON file size. Expected
values from the existing description-vector metadata are:

| Layout | Description bytes | Compressions per description | API extra | Normal CLI extra |
| --- | ---: | ---: | ---: | ---: |
| w1 | 1014632 | 15854 | 31708 | 63416 |
| mixed | 1016019 | 15876 | 31752 | 63504 |
| mixed-k5 | 1016019 | 15876 | 31752 | 63504 |
| typing-k5 | 1037503 | 16212 | 32424 | 64848 |
| typing-k9 | 1037716 | 16215 | 32430 | 64860 |

For an arbitrary fixed public statement of `S` padded bytes, the grammar gives
an exact symbolic core count: if epoch i has `m_i` absorbed proof bytes and
`d_i` digests, its challenger cost is
`ceil((m_i + (i==0 ? S : 0) + 49)/64) + d_i - 1`.
Add all tree costs and the two setup operations. `49=32+8+9` accounts for
previous buffer, used count and minimum SHA padding. Exact `S` is taken from
each present trace. For both external traces and a safe all-layout bound, the
companion serializes fixed public-field metadata and bounds an unspecified
field by at most `domain.rows` u64 values; the parser enforces that range.
It includes all range descriptors, public lookup runs, device key, description
digest, layout and r8 padding. This yields explicit conservative core/API/CLI
`V` bounds for all five layouts without needing their external trace files.
It never substitutes proof size or JSON size for statement bytes.

The core subtotal remains separately labeled in the replay output, and the
shape ledger provides its wrapper-inclusive totals/bounds. Hashes used only
by the Python evidence checker are not protocol work. Ed25519's SHA-512 is a
different primitive and is outside this SHA-256 query budget and conditional
relation-knowledge claim.

### Consequences of the proposed bound

`check-knowledge-state.py` evaluates exact rational upper bounds at adversarial
primitive budgets `Q=2^20, 2^32, 2^64` for every layout, using the conservative
normal-CLI `V` just defined. It reports `-log2(upper_bound)` only as a compact
**sufficiency calculation**, not measured security, a lower bound on attack
success, or an attack. The dominant retained query term has
`-log2((3/4)^232) ~= 96.289`; the displayed coarse bound therefore has exponents
about 76.3, 64.3 and 32.3 at those budgets for each of the five layouts. The
new checker records the exact fractions and six-decimal display values for
central validation. None of those bounds certifies an error below `2^-96`.

This insufficiency is a property of the proof bound. It does not demonstrate
that such attacks exist or measure actual security. Merely tightening
`epsilon_max` by assigning algebraic costs to their exact epochs cannot remove
the query block's `(3/4)^232` charge. For each layout the checker also reports
`log2(epsilon_vec / (3/4)^232)`, the maximum improvement even if **all** other
vector-error terms vanished. For the current five layouts it is below about
0.02 bits, so that refinement alone cannot offset 20–64 bits of a Q multiplier.
A stronger compiler/proximity argument or different parameters might change
that conclusion, but neither is supplied here. Do not replace Q by the number
of fully completed 30-digest runs: the stopped-epoch control shows why early
abandonment invalidates that shortcut. Selecting a threat query budget and
any protocol repair is a separate reviewer/user decision; no r9 parameter
change is made or authorized by this analysis.

The reverse counterfactual also matters for a query-count decision. Remove
the query-miss term entirely while holding the existing algebraic/proximity
ledger fixed, and even omit every positive hash-compilation loss. The remaining
term of this supplied bound is

```
epsilon_rest = epsilon_vec - (3/4)^232
             = (A + N + B_l + 3*l + 2)/2^128 + sum_L D_L^2/2^256
F_Q = (Q+1)*epsilon_rest.
```

The checker now records exact rational `epsilon_rest` and `F_Q`, their displayed
negative logarithms, and the exact comparison with `2^-96` for all five layouts
at each of the three Q budgets. `F_Q` is a **floor within this proposed upper
bound**, not a lower bound on attack probability or an impossibility result
for the protocol. It isolates the limit of changing only the query-miss term.

Already the positive `N/2^128` summand gives these strict lower bounds on `F_Q`:

| Layout | At Q=2^20 | At Q=2^32 | At Q=2^64 |
| --- | --- | --- | --- |
| w1, l=17 | >2^-90 | >2^-78 | >2^-46 |
| mixed, l=19 | >2^-88 | >2^-76 | >2^-44 |
| mixed-k5, l=19 | >2^-88 | >2^-76 | >2^-44 |
| typing-k5, l=23 | >2^-84 | >2^-72 | >2^-40 |
| typing-k9, l=24 | >2^-83 | >2^-71 | >2^-39 |

Every entry exceeds `2^-96`. Consequently, increasing 232 queries alone cannot
make **this unchanged supplied bound** certify failure probability at most
`2^-96` at those budgets,
including either 100k layout: it cannot succeed even if its query-miss term
vanishes. This says nothing about a stronger proof, a different compiler loss,
or actual attacks. It is a sufficiency obstruction for the stated ledger,
without a recommendation or authorization to change protocol parameters.

This fixed-error statement differs from a 96-bit cost/success work factor.
[soundness-96.md](soundness-96.md) supplies the mandatory-Merkle-path and
capped-adversary refinement and an exact all-query-budget certificate for
that conditional component metric. It does not change the strict-error
calculation above or establish fixed-SHA/total-system security.

Maintain hash maps for primitive input/output indices and predecessor cursors.
Backward SHA paths can be stored as persistent parent links with lengths;
materializing a candidate string or leaf costs its actual byte length. A loose
bound for parsing and lookup over `M` graph nodes is `O(M^2)` time and
`O(M^2)` bytes if strings are naively materialized. A DAG must be expanded by
position when forming a vector, so repeated subtrees do not spuriously shrink
its domain. The total oracle material per full proof is `O(N)` field elements
for `N=2^(l+1)` at these arities, including the first tree's salts. Store one
immutable completion per root registration, or persistent versions.

Run the draft's emulator and exact relation validator on each initial-vector
registration; keep any valid witness privately until the adversary terminates.
With its deliberately loose `O(N^3)` field-operation / `O(N^2)`-space decoder,
one conservative extraction bound is

```
time:  O(M^2 + R*N + (E+1)*(N^3 + RelationValidate) + E*D)
space: O(M^2 + R*N + N^2 + E*D).
```

The `E*D` term stores reserved digest coordinates and saved epoch data; other
saved reduction state can conservatively be stored per registration in the
`R*N` term plus its scalar residual lists. This is polynomial in the full
oracle and adversary query sizes, not an efficient practical extractor. Return
only an exact relation witness accepted by the independent deterministic
validator. No oracle inversion or root preimage search is hidden in the cost.

## Finite controls and central validation

`check-compiler-map.py` preserves its original trace, snapshot and salted-tree
controls and adds:

* standard compression against hashlib at 55/56/57 and 63/64/65 bytes, the
  custom IV/word order, and recovery of a 64-to-256-byte leaf length extension;
  the tag byte count is reported from its bytes, and a four-symbol toy reversal
  checks same-call symmetry against an independent-collision control;
* rejection of an unreachable endpoint, detection of a synthetic late ancestry
  graft, and refusal to overwrite an existing oracle entry;
* frozen completion of 12 known and four unknown leaves; shared-layer opening
  with repeated positions; rejection of a conflicting repeat and wrong leaf
  length; detection of synthetic late leaf and fully opened terminal hits;
* layer boundaries at 231/232/233 and 255/256/257 queries, and per-trace run/
  primitive budgets including every repeated position.

The late-hit fixtures deliberately omit primitive calls that would be present
in a real honest computation, or explicitly force a synthetic response. They
are positive controls for the necessity and detection of the bad event, not
collision/preimage attacks on SHA-256. The finite completion helper's small
allocation bounds belong to the control, not the admitted ECHO parameter range.

`check-knowledge-state.py` retains the partial-fold/absorbing-escape controls
and adds exhaustive stopped-epoch cases with query budgets 0 through 5. A toy
joint event has probability `1/16`; with three digest queries, abandoning a
run after its first failed coordinate succeeds with probability `7/64`, which
exceeds `floor(3/2)/16`. Counting only completed runs would therefore be wrong.
Each started run is charged before its first coordinate, and a replay has its
original fixed successor. This is a finite check of one failure mode, not a
mechanized proof of the adaptive reduction.

Smallest meaningful central commands (write new evidence, do not overwrite
archived vectors during iteration):

```
uv run --no-project python spec/ietf/check-compiler-map.py --out build/echo-completion-20261109/compiler-map.json
uv run --no-project python spec/ietf/check-knowledge-state.py --out build/echo-completion-20261109/knowledge-state.json
```

Compare all preexisting result fields, trace challenge/call digests and
five-layout ledgers against the overlay baseline. The newly added fields and
source hashes intentionally differ. These scripts are unvalidated in this
worker deliverable; main owns execution, evidence and canonical documentation.

## Implementation-mapped vector audit, 9 November 2026

This internal audit separates the decoder, exact predicate, residual transport,
and root/Fiat-Shamir interfaces. It adds a deterministic predicate repair and
a constructive decoder argument; it does not certify the whole induction,
adaptive compilation, privacy, or a concrete primitive.

### Decoder and proximity prerequisites

Use the rate-one-half RS code on the actual distinct Cantor-domain points in
F128. Its parameters are k=N/2, d=N/2+1 and t=N/4. At every child domain n',
use k'=n'/2 and t'=floor(n'/4), including the terminal n'=2, t'=0.
The field contains all these domains for the admitted l=14..26.

[Diamond--Gruen, Theorem 2.2](https://eprint.iacr.org/2024/1351.pdf)
supplies the RS affine-line gap at this unique-decoding radius with false
witness bound n'. Theorem 3.1 transfers that bound to interleaved rows; its
condition n'>=t'+1 holds, including the terminal case. Thus the partial-fold
argument uses the interleaved theorem at each fresh challenge, not a
whole-group probability conditioned on a favorable partial fold. The initial
mask line uses the scalar theorem with length N and joint agreement of its
two endpoints. These theorem imports do not authenticate submitted vectors.

The draft now specifies the polynomial decoder rather than just naming it.
Solve for Q and monic E of degrees <k+t and t with Q(x_i)=y_i E(x_i).
There are k+2t=N unknown coefficients at the initial domain. If p is within
t errors, extend its error locator to degree t: a solution exists. For every
solution, Q-Ep has degree <k+t and at least N-t=k+t distinct roots, so it
vanishes identically. Exact division, quotient-degree and re-encoding checks
exclude spurious solutions when no nearby p exists. Decode both rows, then
check the **union** of their error supports. Convert to the novel basis and
inverse coordinate permutation only after this check. Gaussian elimination
gives the previously stated O(N^3) work/O(N^2) space bound; this is an
extractor-existence argument, not a proposed production workload.

`check-composition-lemmas.py::decoder_controls` implements this construction
over GF(16) and compares every one of the 65,536 length-four words with an
independently enumerated codebook. It accepts 15,616 and rejects 49,920;
all 256 length-two terminal words and 3,721 joint-support pairs also pass.
The joint tests cover support sizes t-1, t and t+1. They explicitly reject
substituting individual decodability for joint support. This finite evidence
does not prove the adaptive reduction.

### Exact validation postcondition and implementation map

The emulator must return a witness only after the following deterministic
checks on the decoded message. A valid generator trace is not a substitute.

| Predicate | Deterministic validation | Reduction/implementation boundary |
| --- | --- | --- |
| Public statement | Reconstruct the admitted relation and bind public fields, final text and trusted checkpoint key | `api.rs::verify_r8`, `derive::compare`, `device::verify`; generic `--any-description` is a different interface |
| Column projection | Use placement offsets, unpack the fixed bit basis, reconstruct transparent columns from public descriptors; zero-fill shifted reads at the end | `layout.rs`, `public.rs`, `claims.rs::Columns::read` |
| Boolean equations | Evaluate every A AND B = C equation on every domain row | `andcheck.rs::verify` and `wiring_claim`; masks are arbitrary decoded cells for soundness |
| Permutation chains | Evaluate all twelve specified rounds on decoded inputs; compare each successor and the final fin block | `chain.rs::verify`; virtual round values cannot be chosen independently of T |
| Row zero | XOR all listed terms and constant occurrences per equation, requiring every result zero | `verify.rs::row0_claim`; constant-only descriptions now receive the deterministic check below |
| Lookups | Sort exact bit tuples and compare integer multiplicity totals, including gated rows, twists and public runs | `lookup.rs::leaf_claim`, `public_factor`, `tree.rs::verify_tree`; do not reduce multiplicities modulo the field characteristic |
| Opening | Keep both the message evaluation and batch-mask equation through ring switch and eta; authenticate all queried links and the complete terminal vector | `opening.rs::verify_profile`, ending in `reader.finalize()` |

The executable semantic-refinement controls establish local implications under
these exact predicates; they are not an implementation of this whole emulator.
An executable production-size decoder/validator is not supplied by this audit.
Polynomial existence follows from the decoder above and literal finite
evaluation of these predicates. The remaining proof burden is that every
accepted doomed transcript violates a counted exceptional event, with each
predicate represented by the stated residuals.

The verifier source review confirms these transfer boundaries:

* `sumcheck::verify` reconstructs c1 from the current claim and received high
  coefficients in characteristic two. Each sent polynomial therefore has
  the required Boolean sum; a false claim cannot disappear without a nonzero
  discrepancy polynomial vanishing at the next challenge.
* AND-check retains both its staircase/final-product cell claim and its
  degree-two operand-wiring claim, including the three reveal corrections at
  `base+64..base+66`. Its output value alone would not bind the operands to T.
* Each chain round appends D-side consistency and final-product claims, then
  carries three reveal corrections to the next virtual layer. The bottom
  claim reads those corrections and the committed input. The top fin table
  covers 13 packed elements, hence 1,664 bit weights; the degree bound 1,663
  must not be replaced by 1,599 merely because Keccak has 1,600 state bits.
* Lookup roots satisfy their public-factor equation and nonzero root0. Each
  depth retains its mask claim before the child selector; the leaf retains
  delta and the bottom correction. Frobenius twists square gamma and alpha,
  implementing integer powers 2^twist on Boolean tuples, not multiplicity
  parity. Both fingerprints are drawn before any lookup messages in r8.
* `verify_profile` retains every returned claim, batches after all lookups,
  rejects W(P)=0 before division, and passes beta separately to the opening.
  The opening combines beta only at eta, after ring transposition. Its
  terminal loop checks both cosets against one scalar and then requires EOF.

These are source-level preservation checks, not a formal proof of all
algebraic identities or compiler games.

### Confirmed constant-only predicate omission and repair

The pre-audit producer and separate verifier guarded row-zero reduction only
with `!row0.terms.is_empty()`. Replacing w1's row-zero description by
`{"terms":[],"konst":[0]}` specifies the false equation 1=0, but both baseline
binaries accepted a newly generated salted proof in the generic diagnostic
interface. `build/echo-vector-audit-20261109/baseline.json` pins their hashes,
arguments and exit codes; the proof, mutated synthetic export and logs remain
there. This is an actual predicate-coverage failure, not a hash attack or
evidence that the strict canonical editing API accepted a false statement.
The canonical relation comparison rejects this changed description.

`export.rs::check_constant_row0` now checks constant parity separately by
equation whenever the term list is empty. Odd parity rejects deterministically;
duplicate constant occurrences cancel over GF(2). Both the separate verifier
and native placement/proving paths call it. Nonempty term lists retain their
existing random combination, including constants on equations without terms.
The repair emits no messages or challenges and changes no valid canonical
r7/r8 transcript. Regression controls cover zero, one, two and three constant
occurrences, distinct equations, and both opening formats.

### Remaining scope

The following is the scope of the **9 November bounded audit**. The subsequent
[composition argument](soundness-composition.md) supplies the remaining algebraic
identities, full residual induction and adaptive statement registration; its
model and quantitative limits are stated separately.

The decoder promise now has an explicit algorithm and proof, and the cited
proximity hypotheses are instantiated at the correct radii. The constant-only
omission is repaired. Neither result discharges the entire implementation map:
the AND extrapolation, twelve-round chain corrections, every lookup/public-run
mapping and full adaptive residual induction still need complete audit. The
root-completion and chronological shared-F proofs consume that induction as
a premise. Fixed-statement results still do not cover adaptive statement
registration, free proof advice, unlimited services, or expected-cost attacks.
The uniform-F/cached-IV interpretation in `soundness-96.md` is retained; no
pinned-IV theorem or new numerical security level is asserted.

## Concrete remaining reviewer obligations

The key remaining work is review and full instantiation, not a claim that a
generic collision term already compiles ECHO:

1. Audit the chronological coupling above as a security proof: root freeze
   before endpoint output; endpoint recognition from arbitrary chosen-state
   queries; no later promotion of unreachable ancestors without a target hit;
   hidden-anchor reservation with no visible premature dependence; complete
   table persistence; and the final suffix's weighted stage accounting.
   In particular, check the `2^256-G` conditional guessing denominator and the
   target-set cardinalities against a formal game definition. The scripts do
   not establish this global statement.
2. Review the full-vector knowledge induction, its decoder promise and exact
   relation validation independently. Root agreement transfers that argument's
   hypotheses; it cannot repair an error in its proximity or residual bounds.
3. Validate the new all-five grammar/wrapper ledgers and universal `D=30`,
   `r<=7` reasoning against the final integrated source. The symbolic `V(S)`
   formula and public-field-size bound cover other admitted fixed statements;
   deterministic rejection and short-proof paths use a prefix of these calls.
   A tighter stage ledger is optional precision, not a substitute for a missing
   query-budget argument or a way to remove the retained query-block loss.
4. Justify or explicitly assume the ideal-compression abstraction for fixed
   SHA-256. There is no supplied reduction from collision resistance, and the
   all-domain independent-H/C bridge is obstructed by length extension. A
   protocol-specific ideal-compression proof does not prove its fixed-function
   instantiation or post-quantum security.
5. Do not transfer these soundness events to the privacy simulator. Its
   deliberately programmed leaves and stopped failed attempts require their
   own shared-F simulation, intermediate-state conflicts and complete-view law.

Until those obligations are reviewed and instantiated, the strongest accurate
status is a source-mapped, quantitatively specified conditional extraction and
compiler argument with finite adversarial controls. It is not compiled ECHO
security or external cryptographic approval.

To distinguish remaining mathematics from review: the fixed-SHA instantiation
and a bound sufficient for total-system 96-bit security are **not derived** here;
collision resistance does not supply the former. The fixed-error arithmetic
above does not answer the separate component work-factor question, addressed
conditionally in soundness-96.md. Adaptive privacy is a separate mathematical
argument owned by B. The root agreement and shared-F epoch simulation above
are supplied written conditional arguments, not merely names of missing
lemmas; independent review of their global game coupling and the underlying
vector theorem is still a prerequisite to promoting them into a security
claim. There is no asserted generic independent-whole-hash bridge.
