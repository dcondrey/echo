# Causal shared-compression simulator for r8

11 November 2026. This discharges the hash-programming step of the
[joint algebraic sampler](joint-algebraic.md). It replaces the endpoint-lemma
sketch in [privacy.md](privacy.md#direct-shared-compression-programming), not
the separate generator or stopped-execution arguments. All claims here are
in the **uniform shared compression function** experiment. They are not
claims that fixed SHA-256 is a programmable random oracle.

## Interface and theorem

There is one persistent table for
`F:{0,1}^256 x {0,1}^512 -> {0,1}^256`. Define H by SHA-256's standard IV I,
64-byte blocks and strengthening, and

```
T = byte reversal within each of the eight 32-bit words
K = T(H("BINIUS SHA-256 COMPRESS"))
C(a,b) = T(F(K,a || b)).
```

Derive K from this same F, rather than retaining the implementation's cached
SHA value in an otherwise random-F experiment. Recompute hash-derived public
encodings consistently from their semantic inputs. Message lengths are below
`2^61` bytes. Padding is `80 || 00* || u64be(8*length)`, with the smallest
number of zero bytes making the padded length a multiple of 64; see
[FIPS 180-4, section 5.1.1](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf).
The custom C call has neither that padding nor standard digest byte order.

The adversary can query **any** pair (state,block), including unreachable
states, precomputed continuations, and states equal to published digests.
Such calls have ordinary random-function answers. A proof request is atomic,
as in the native noninteractive interface: no proof prefix, private query log
or internal diagnostic is exposed during its computation. Queries before and
after requests, arbitrary prior commitments, and all prior table entries are
retained. An atomic request can have internally interleaved H and C calls;
those calls use the same table. Streaming protocol messages to an interactive
adversary is a different experiment.

**Theorem (hash adapter).** Given the public statement, the existing F table,
fresh private randomness and the sampler in `joint-algebraic.md`, the algorithm
below produces the first commitment, salts, all later commitments, complete
authentication advice and actual buffered transcript in polynomial time.
Every oracle response is immutable. A programming conflict returns a separate
simulation-failure symbol; it never causes a rank retry or changes an old root.
For at most J attempted trees with at most N first leaves each, the primitive
coupling loss is at most b_F below. Add the algebraic exceptional mass for the
attempts actually reached. The algorithm is causal with respect to the
external interface: it uses no future adversary query, answer, witness or
successful-guard oracle. Private offline sampling within an atomic request is
allowed and is justified by the joint-law coupling, not by an assertion that
its messages are independent of its prechosen tape.

This theorem permits a reached history chosen from earlier answers. Its
numerical ledger has the narrower one-request scope specified in `privacy.md`;
unbounded sessions cannot use that ledger at a fixed J. Failed-attempt
suppression and stopping are stated separately below, so this adapter does
not turn a successful-branch bound into an unconditional retry theorem.
The probability bound is unconditioned over the original uniform F and all
charged preprocessing. It is not a small conditional failure guarantee for
every fixed adversarial table, such as one already containing a collision or
a full future salted-leaf prequery.

## 1. State and operations

Keep the following persistent state:

* The immutable table F, with reverse producers indexed by **raw** outputs.
  Index every primitive entry, not only completed calls of a high-level H API.
* Named reservations for first-leaf labels and full 32-byte challenger outputs.
  A reservation is one random variable, even when referenced many times.
* Each constructed tree's actual levels, root, public shape and opened-position
  cache. Paths refer to these levels; roots are never drawn independently of C.
* For each attempted first tree, its own lazy permutation of the 128-bit salt
  domain, addressed by counters `2p,2p+1`. Different attempts have independent
  permutations; there is no cross-attempt exclusion of salt words.
* The complete buffered challenger: mode, B, used, pending SHA chaining state,
  pending bytes and byte length. Snapshotting only B is insufficient.

`Read(s,b)` returns F[s,b] when present; otherwise it draws an independent
256-bit value, installs it and returns it. `Install(s,b,d)` installs d only
on an absent key, returns d for an already equal entry, and reports conflict
for a different entry. This operation never rewrites, removes or resets an
entry. Abort after partial evaluation may leave **new** entries; all old
entries still have their old values. Replaying an equal key is not another
independent sample, a collision, or an occasion to reserve another digest.
Ordinary distinct-key output collisions still receive their table answers;
the adapter marks their ancestry ambiguous. They end the good-event proof,
not the random-function interface. The simulator can retain these answers
even when its coupled comparison has already failed.

Outside the charged distinct-output/state events, reverse ancestry from any
output is unique until it reaches I or an unresolved state. Reconstruct the
entire block string, then validate strengthening and its length. This indexes
a valid H(m) even if it arose only as an intermediate state while hashing a
longer string. A raw query at an unreachable state is retained. If a later
new output connects that state to I, it has hit an earlier input-state target;
that is the late-graft event. No inference assumes queries were made forward
from I. Intentional installation of an existing reserved **label** is not a
distinct-producer collision: the label did not yet have a producer.

## 2. The implemented challenger, including partly used outputs

The native prover uses upstream
`crates/transcript/src/fiat_shamir/hasher_challenger.rs`; the independent verifier
uses `verifier/src/transcript.rs`. For r8's nonempty
field/index reads, both implement:

```
B = H(empty); used = 0; mode = sampling; hash = SHA_state_after_update(B)
Absorb(x):
    if mode == sampling:
        hash.update(u64le(used)); mode = observing
    hash.update(x)
Squeeze(n):
    if mode == observing: mode = sampling; used = 32
    repeat until n bytes returned:
        if used == 32:
            B = hash.finalize(); hash = SHA_state_after_update(B); used = 0
        return the next min(32-used, remaining) bytes of B; advance used
```

The implementation adapter compresses complete update blocks as ordinary F
calls. The native upstream observer also stages message bytes in a 64-byte
buffer and flushes its tail on switching to sampling. The independent
verifier feeds those bytes directly to SHA's block buffer. These schedules
produce the same keys and complete inputs. Moving an ordinary prefix Read
across private tree work is harmless if its key is shared (reuse the answer)
or independent; a changed ancestry requires one of the charged state/output
events. No prefix output is externally exposed inside an atomic request.
Thus the adapter's eager updates cover both implementations without assuming
their internal compression timestamps are identical. At finalize it reuses
all prior blocks, evaluates any first padding
block ordinarily, and uses Install only for the **last** compression input.
The full reserved output is installed, including bytes discarded on the next
absorption. A refresh finalizes the 32-byte message B and therefore uses
`F(I, B || 80 || 00^23 || u64be(256))`. It is not `F(B,...)` and not an
independent field sampler. H(empty) is public setup and is always read normally.

All statement/field/root messages have lengths divisible by 16. Consequently
an absorption input has length 8 modulo 16; a refresh has length 32. First
leaves have length 64, later/terminal leaves a positive multiple of 16 at
least 64. These facts distinguish **complete padded preimages**. They do not
give disjoint compression domains or prohibit shared intermediate prefixes.

Reserve outputs per actual finalize, using the public grammar's maximal
squeeze runs; map field reads to 16 bytes, query reads to four bytes and low
index bits. Buffer leftovers and every consumption count follow the machine
above. If an input is already present, the only possible output is its old
one. An incompatible reserved output is a conflict, not a new independent
coin. Public/bootstrap computations and deliberate transcript replays use
their old values from the outset. A new attempt whose later endpoint repeats
an earlier attempt is covered by the freshness argument below, not silently
assigned fresh coins.

## 3. Algorithm for one atomic attempt

1. Read the public setup and description computations through F. Reserve N
   independent first-leaf labels. Construct every internal node using Read
   at K and word reversal. Retain all levels and commit this computed root.
   If a node key already exists, use its answer. In particular, a previously
   committed root is not itself a programming location.
2. Sample a complete tape of independent **whole digests** for the buffered
   grammar. From it obtain all prescribed field and index coins. Run the
   joint algebraic sampler on this tape. On regular guard success this gives
   every algebraic message, one Y per distinct first position, one full U,
   and the exact later folded vectors. Public verifier predicates determine
   the ordinary success/fatal outcome. Exceptional schedules use the
   algebraic sampler's failure rule, never a fictitious retry.
3. Walk the physical message/squeeze schedule. Absorb statement, first root
   and scalar messages with the real machine. At each finalize install the
   corresponding full reserved digest at its last compression key. When a
   later tree is due, compute its actual H leaves and C levels from U and
   its folds, then absorb its root. Do not hash all future trees before
   replaying earlier squeezes. In `lowmem/prove.rs::finish`, a tree is built
   immediately before its root is written, followed by the next squeeze;
   scalar-message-only intervals do not compute new commitment trees.
   Identical later leaf inputs and identical C keys share answers, including
   across roots. Terminal leaves are computed in full.
4. For each distinct opened first position p, draw its two unused permutation
   outputs. Set `x=Y[p] || K_open[p] || salt[2p] || salt[2p+1]` (64 bytes),
   with K_open supplied by the joint algebraic sampler. Read `s=F(I,x)` and
   install `F(s,pad64)=label[p]`, where pad64 is the exact second block of
   strengthened SHA on a 64-byte input. Repeat positions reuse x and all
   path nodes. A prequeried first block may be reused if the second endpoint
   is free; a conflicting second endpoint is preserved and reported.
5. Serialize the actual decommitted layer, every repeated leaf/path and the
   entire terminal vector. All returned paths come from the stored trees,
   with the source's layer depth `min(8,tree_depth)` and full wire repetitions.
   Verify using the same F table and buffered machine. Only the successful
   proof is released; fatal failure suppresses it as the CLI does. No
   primitive programming diagnostics become part of the real output.

The final scalar digest may contain unused bytes. They remain fixed after
release. Later adversarial evaluation, including length extension, simply
reads existing entries or invokes Read on new keys. No ordinary query is
rejected because it starts at a known leaf/root/challenger value.

The algorithm's space is polynomial in the full committed oracle lengths
and primitive-query budget; it is deliberately not a low-memory prover.
The executable adapter is `spec/ietf/check-shared-compression-simulator.py`.
It implements the F table, streaming SHA state, buffered challenger and tree
programming. The full field sampler remains the implementation-mapped
mathematical algorithm in `joint-algebraic.md`; the finite adapter fixtures
are not represented as a new production ECHO prover.
The Oracle primitive callback is an independent uniform 32-byte draw in the
ideal experiment; the companion defaults to concrete compression for its
SHA differential fixtures. The tree's salt callback samples uniformly among
unused 128-bit blocks in the theorem; deterministic fixture salts exercise
consistency, not entropy or the permutation probability law.

## 4. Why the programming has the causal law

**Salted leaves.** In the real causal execution, draw the permutation salt
pair and evaluate s then its padded endpoint d before computing C ancestors.
If `(I,x)` was not prequeried and s misses earlier input states and I/K, the
endpoint is fresh. Its output d is uniform independently of x and s.
Exchange the order of these independent draws: choose d first, compute the
tree, and produce x,s and d's producer when the opened value is available.
The operations commute until a raw salted-block guess, an earlier state
hit, or a distinct-variable output/target collision. Installing the named d
is not charged again as an output collision or as guessing its own C child.
The real hidden mappings for unopened leaves can remain deferred until a
query hits them; their first possible raw hit is included in the salt budget.

The first block alone is a sufficient prequery event. Requiring a completed
H(x) prequery would miss an adversary that prepares only `F(I,x)`, then uses
its answer as an arbitrary input state. Charging that whole event is
conservative: the adapter can sometimes complete it consistently. Nor may it
resample a salt until programming succeeds: that would condition the salt law.

**Root-straddling prefixes.** The initial root starts at offset 8, 24, 40 or 56
modulo 64 in the first absorption. The first block may contain only eight
root bytes. Reuse that block and its old output; a matching partial block is
not a full-root guess or a programming conflict. If the **last** strengthened
endpoint is already present and no structural collision/graft occurred,
unique reverse ancestry recovers the whole message, including all 32 root
bytes at the public offset. One prior endpoint contributes one complete
candidate per registered root context. An unreachable endpoint can become
usable only through the earlier-state event. This argument covers partial
prefixes at every depth, not only a one-block fixture.

**Root-free intervals and refreshes.** After the initial absorption, each
message begins with the entire previous B. Between a fresh B and the next
finalize, scalar-only intervals have no new private leaf hashes. An already
completed candidate was fixed before B, so its initial 32 bytes are a target
for the fresh B. The same is true for the single-block refresh input. Arbitrary
prequeried-state continuations are either already anchored to I or require
a charged graft. Full-input length separation excludes an identical complete
leaf or setup input; it does not exclude an endpoint occurring *inside* a
longer leaf hash, which is handled by the same ancestry index.

**Intervals with a tree, including old roots.** New private leaf/node calls
can occur after B and before the next finalize. They are processed as one
tree batch immediately before absorbing its root r. Suppose a call in that
batch supplies an old endpoint for the impending root-bearing absorption.
Its unique padded preimage includes the current B and full r. Trace r to its
original custom-node producer. If that producer existed before B, its
reachable leaf preimages were fixed before B, outside late grafts and new
child-target hits, so this supplies an earlier B candidate. If its producer
was first created during this batch, any descendant leaf containing r was
evaluated before that producer's output was sampled. Its completed candidate
is an earlier target for this new output (with T applied). If a reused
producer acquires a new descendant during the batch, the first new descendant
hits an old node child or unresolved state, also already charged. This
finite descent uses the fixed producer graph; it does not assume r is fresh.
It also excludes a cycle by locating the first edge that acquired a new
producer for an old target. Normal repeated roots with old known leaves are
allowed and require no programming at r.

These cases exhaust ordinary private calls before a challenger finalize:
setup/description, first tree, an earlier challenger, or the current tree
batch. First-leaf endpoint installations are postponed until after query
sampling and cannot preoccupy an earlier challenger endpoint. Verifier
self-checks are after installation and only replay the same computations.
Any additional application hashes must be included chronologically and in
the budgets; this proof does not authorize hiding uncounted auxiliary calls.

**Joint-law step, not an independence shortcut.** Construct an auxiliary
real experiment with independent interactive whole-digest coins. The joint
algebraic theorem gives equality of complete transcript measures on each
regular guard-success tape, including the entire U and all query-dependent
openings. Adding independent salt permutations, label reservations and
ordinary shared-F computations preserves that equality. In the real
interactive experiment each next coin is sampled after its input messages.
The preceding cases identify it with the fresh last compression output,
except on the listed events. Bound those events in this **real causal
order**, then transfer the coupled measure to the offline sampler. Do not
condition probability bounds on the sampler's already fixed future coins or
on guard success. This also explains why a generic rule "fresh input implies
safe programming" is false: sampling r then assigning `F(I,encode(r))=r`
does not reproduce the real causal joint law.

**Legitimate length extension.** If d has a known H producer, a query starting
at state d extends that exact producer. A longer valid H input may contain
the earlier input's padding as data; its final length block is the longer
message's bit length. Keep both preimages indexed at their own endpoints.
This is neither a collision nor a fresh independent whole-H answer. The
extension can be a future leaf; ordinary hashing reuses all existing entries.

## 5. Quantified conflicts

All budgets are deterministic bounds on the complete compared execution,
including initial adversarial preprocessing, all reached attempts, setup,
ordinary private trees, self-checks and subsequent allowed verification.
Use call bounds where a smaller distinct-entry bound is inconvenient.

* P bounds primitive queries/evaluations in the two compared games (common
  adversary calls need be counted once; counting twice is safe).
* M bounds independent 256-bit draws: fresh primitive outputs plus reserved
  labels/whole digests. Choose `M>=P`; deliberately assigning a reservation
  later is not another draw. Public replays need not be fresh, but remain in P.
* Rg bounds registered root-bearing contexts; each gives one full-root offset
  in a candidate message. Include both games and failed attempts.
* Z bounds still hidden anchors eligible for future first-hit guesses;
  `Z<=M`. Revealed old outputs deliberately used as states are not guesses.
* `G=6P`, `X=20M+4Rg+G+8`, `D_s=(2^128-2N)(2^128-2N-1)`.

Require `X<2^256`, `2N<2^128` and `P<D_s`. Otherwise use the trivial bound 1.
The following union bounds all primitive first failures. Each integer in
the middle column is divided by `2^256-X`, except the first and last rows.
The same event can occur in several rows; this is a union upper bound.

| Event / conflict | Sufficient total loss | Reason / allowed equality |
|---|---:|---|
| Setup's same-draw reversal symmetry | `2^-128` | Exactly `2^128` of `2^256` outputs have each four-byte word equal to its reversal. `H(tag)=K` is not an independent-output collision. |
| Distinct independent output/label variables equal, in either byte order | `M(M-1)/(2^256-X)` | At most two targets per earlier draw; repeated references to one named variable are exempt. |
| New output reaches an earlier arbitrary input state, I or their reversed forms | `2M(P+1)/(2^256-X)` | At most 2P state targets plus I,T(I); includes unreachable-state grafts and salted intermediate endpoints already occupied. K is an orbit of the setup draw. |
| New descendant matches an old custom-node child target | `4MP/(2^256-X)` | Two children and two byte orders per earlier primitive key; covers reuse of an incompletely produced old root. |
| Fresh B matches an earlier complete/prefix candidate | `2MP/(2^256-X)` | At most one completed padded preimage and one raw first-block candidate per entry; contains **all** 32 bytes of B. |
| Fresh root matches an earlier completed root candidate, or a later first guess of a hidden root | `4P Rg/(2^256-X)` | One candidate per reachable endpoint per context, two orders and both time directions. Partial roots are not charged. |
| Future first hit on a still hidden state/buffer/label | `G Z/(2^256-X)` | A primitive entry supplies at most a state, two child words, a raw prefix word and a completed-preimage prefix word; six is an overcount. Root-offset candidates are in the previous row. |
| Raw prequery `(I,x)` of any deferred salted leaf | `J N P/(D_s-P)` | One ordered salt pair per 64-byte candidate; include relevant other-attempt honest calls. No need for completed H(x). |

Distinct raw outputs ensure at most one completed standard-IV preimage per
entry. Each such preimage, even if long, contributes just one initial-buffer
word and one word at each registered root offset. This is why candidate
counting is by **primitive entries and contexts**, not by high-level hash
calls, by paths exponential in P, or by the number of bytes shared in a
partial block. A new ancestry for an older endpoint must first trigger the
state/output row. Deliberate named-label installation is permitted once;
a second different producer for that same raw output belongs to the collision
row. Known public state reuse and legal extensions are not that event.

For the salt row, with s exposed distinct salt blocks, an unopened ordered
pair is uniform over `(2^128-s)(2^128-s-1)` possibilities. Expose at most 2N
blocks for a deliberately conservative lower bound D_s. Earlier misses remove
at most P candidate pairs. For each of at most JN leaves and P guesses, union
the first-hit mass using denominator `D_s-P`. Repeated positions are one leaf.
Ordinary evaluation of a leaf's own chosen input is not a guess against itself.

For a fresh independent draw the targets in the polynomial rows are fixed
before that draw in the real causal order; a particular comparison costs
`1/2^256` before restriction to good histories. For a future guess of a secret
anchor, use the no-hit public continuation: answer with ordinary independent
entries until its first contact with the hidden programmed graph. Fix that
public tape and the suppressed branch before charging the anchor guess.
The weighted argument below bounds the unconditioned first-hit mass. This
avoids treating a secret as uniform after guard selection or counting an
adaptive branch twice. Replacing `2^256` by the smaller `2^256-X` is a
conservative common denominator compatible with the existing ledger.
Root-offset comparisons are unioned as `P*Rg` pairs; they are not claimed
to fit into a constant number of words per raw query. In particular, X is
not a bound on the number of all root-context pairs in the whole trace.

The sum of polynomial numerators is

```
M(M-1) + 2M(P+1) + 4MP + 2MP + 4P Rg + GZ
    <= 20M^2 + 4M Rg + 8M + GZ,     since P<=M.
```

Thus the existing conservative envelope is sufficient, now with individual
event accounting:

```
b_F = min(1, 2^-128
      + (20M^2 + 4M Rg + 8M + GZ)/(2^256-X)
      + J N P/(D_s-P)).
```

This ledger also bounds an occupied final challenger endpoint even if its old
value happens to equal the reservation: the adapter reuses that value, while
the coupling may conservatively charge the prior-hit event. It never spends
a `2^-256` allowance on eight known root bytes or on an intentionally repeated
root. An algebraic inconsistency at a repeated position, changed tree shape,
or insufficient tape length is an implementation error, not a probabilistic
oracle conflict; the sampler invariants prohibit those errors.

## 6. Failed attempts and persistence boundary

Guard failure is a public outcome determined only by the independent tape;
the real implementation releases neither proof prefix nor opening advice.
For this branch the adapter can install a private dummy scalar transcript of
the correct framing with the secret first root and reserved full buffers,
using ordinary dummy later trees at their wire positions. Return the typed
rank failure and retain every installed entry. Fatal suppression similarly
returns only its ordinary terminal outcome. No saved prefix or conflict
diagnostic is released. Exact private log equality is neither promised nor
required: the real hidden leaf values contain the witness.

The remaining relational invariant is the hidden-prefix one in `privacy.md`:
before the first complete hidden-anchor/salt/state hit, the two public oracle
views agree although their private input logs can differ. Partial-prefix
queries reveal ordinary intermediate random values; distinguishing the
conditioned reserved endpoint still requires a full candidate or an arbitrary
hidden-state guess. For each fixed reached pre-hit history, fix the future
tapes and the adversary's continuation on the branch with the suppressed
outcome. The next guess g on that branch has no further anchor-dependent
input before a hit, so charge the **unconditioned** mass

```
Pr[suppressed outcome AND anchor=g] <= Pr[anchor=g].
```

Do not divide by the suppression probability. If several distinct ordinary
suppressed outcomes with different visible labels are admitted, sum over
their branches or use their total guess count; for the native guard retry
interface the nonterminal label is just the typed rank failure. Exceptional
fatal algebraic schedules are already covered by their algebraic mass;
the regular fatal predicates are functions of the sampled algebraic view.
An additional visible error taxonomy needs its own accounting.

Persistent table entries survive all outcomes. The stopping lemma therefore
composes this primitive loss once over the aggregate budgets, plus the
algebraic loss on reached attempts. With a uniform per-attempt guard bound
p and algebraic error e this is at most
`min(1,b_F+e*(1-p^J)/(1-p))`. That use retains the hidden-state and outcome
premises of `privacy.md`; buffer freshness alone is not a new proof of the
entire stopped/random-generator construction.

## 7. Reproducible checks and limits

Run the companion through uv, then the verifier's focused integration test:

```
uv run --no-project python spec/ietf/check-shared-compression-simulator.py \
  --out spec/ietf/vectors/shared-compression-r8.json
cargo +1.99.0 test --manifest-path verifier/Cargo.toml \
  --test shared_compression_challenger
```

The companion reuses the existing primitive implementation and padding,
checks shared/repeated paths and a 256-node decommitted layer in a 512-leaf
tree, prequeried raw leaves and occupied endpoints,
compatible reuse, root straddling, an old root, a late graft and a legal
256-byte extension. It differentially checks 110 buffered boundary schedules,
including empty absorption, zero squeeze, padding thresholds, partly consumed
outputs and refresh conflicts. It replays every committed r8 trace through
the compression-level machine and checks the new event sum against all 15
existing shape/query ledgers. The Rust test runs the generated boundaries
against the **actual** verifier Challenger; the production source and upstream
challenger are pinned in the result.

These checks establish mechanism and byte-level agreement, not a sampled
estimate of negligible probabilities or a machine-checked proof of the
coupling. The theorem uses the algebraic constant-fiber result, the stated
ideal primitive and the atomic interface. Computational AES/ChaCha replacement,
checkpoint hiding, fixed primitives and external review remain separate.
