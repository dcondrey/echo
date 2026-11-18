# Checkpoint security for the exact r8 unpadded chains

11 November 2026. This theorem separates adversarial chosen-blind binding
from honest fresh-blind hiding. It applies to the exact byte construction,
including repeated checkpoints and the absorbed content prefix. It is a
classical ideal-permutation argument for review, not a security proof for
fixed Keccak-p[1600,12], TurboSHAKE, the proof system, or a capture device.

## Construction and authenticated identity

Let P be a permutation of 1600 bits. Split a state into a 1344-bit rate and
a 256-bit capacity. For a 168-byte block X, set

```
A(S,X) = P(S xor (X || 0^32)),   out(S) = S[0:32].
G = Z("echo-bind-v3/genesis" || 0x00 || session || blind || u32le(L0)),
Q = Z("echo-bind-v3/content" || 0x00 || blind).
```

Z extends to exactly 168 bytes with zeros. Both tags including their NUL
are 21 bytes. In G, session occupies bytes 21..52, blind 53..84 and L0
85..88; in Q, blind occupies 21..52. All remaining bytes are zero. The
first absorption starts at the all-zero state. Subsequent calls absorb a
whole block into the preceding state. A checkpoint copies out(S) without
any extra permutation, delimiter, padding or squeeze operation. Both chains
use the **same** P and the **same** blind, with different fixed tags.

An event record has exactly 18 bytes: a nonzero observation/replacement tag
including focus, and the specified little-endian row, selection, length and
slice-address fields. Nine records occupy 162 bytes; the final six bytes
of every record block are zero. At each distinct checkpoint count and at
E, finish a partial record block with zero records. A repeated count, zero
count or full block adds no empty block. If a is the number of data blocks,
the record path consists of G followed by R_1,...,R_a. Checkpoint k selects
the state after exactly the records before its private count n_k, where
`0=n_0<=...<=n_m=E`.

Let end be the maximum of L0 and B+L over nonempty replacement insertions,
and let `b=ceil(end/168)`. The relation requires `168b<=C`. The content
value is out(S) after Q followed by content[0:168b], including **all** bytes
in that prefix. In particular, unread gaps and bytes end through 168b-1
are authenticated. When end=0, b=0 and the content value is out(P(Q)).
Bytes at and beyond 168b are outside this commitment, even when the
reference evaluator privately computes subsequent content-chain states.

The authenticated object is

```
O = (session, blind, L0, encoded records, ordered counts, content[0:168b]).
```

Its identity excludes C, unused capacity, machine continuation rows,
timestamps, the auxiliary differing-byte index, signatures, keys, and
the capture allocator's append/deduplication/zero-fill policy. Canonical
record framing is enforced; canonical content allocation is not. Changing
an unread **absorbed** byte changes O; changing a valid unabsorbed byte
need not. This is the settled replay-input projection, not uniqueness of
the entire witness or evidence of real creation history.

## Primitive and relation assumptions

1. **IP1600.** P is sampled uniformly from permutations on 1600 bits and
   all parties share one persistent table with classical forward and inverse
   access. Every distinct exposed table entry is charged, including
   preprocessing, auxiliary sessions and evaluation of submitted objects.
   There is no independent record/content oracle and no reset per session.
2. **Exact refinement.** A claimed object from a proof satisfies the exact
   Boolean equations, integer multiset identities and chain identities of
   r8. The deterministic binding refinement
   maps these premises to the construction above. The
   [knowledge argument](soundness-composition.md) has separate assumptions
   and failure probability; this theorem does not supply extraction.
3. **Fresh-secret sampling, for hiding only.** Each new capture session
   samples an independent uniform 256-bit blind after its history is chosen,
   independently of the public oracle transcript and other random tapes.
   The blind, full states, private primitive-query log and witness export
   are not released. Blinds are not chosen by the observer or derived from
   public session identifiers. Repeated publication within one session
   reuses its original blind and prefix identities.

IP1600 is an explicit idealization of the public, fixed reduced-round
Keccak permutation. It is **not** a secret-key PRP assumption: P has no
secret key, and the adversary can compute either direction. Instantiating
the ideal result requires a separate cryptanalytic assumption that the
specific games here remain hard for Keccak-p[1600,12]. No concrete bound
on that instantiation gap is established. Quantum queries are outside the
game. Collision resistance alone would not imply the hiding result.

## Theorem A: chosen-blind binding

The adversary outputs two admissible objects O and O' with the same number
of listed checkpoints. It wins if O differs from O' but the ordered h
lists and final g are identical. Both blinds, sessions, records, counts
and contents are adversarially chosen; the device may sign both objects.
No entropy, key secrecy, signature assumption or capture honesty is used.

Let T bound distinct permutation-table entries exposed by the adversary
and by evaluating **both** submissions, including their genesis blocks.
For `0<=T<2^1600`,

```
Pr[BindWin] <= B(T)
B(T) = min(1, T^2 / (2^256 * (1-T/2^1600))).
```

Repeated calls, copied checkpoints and inverse lookups of already-known
entries do not add distinct entries. Counting every call instead remains
a valid upper bound. If q bounds all other entries, then
`T<=q+4+a+a'+b+b'`. Since `a<=E<=100000` and
`b<=floor(2^24/168)=99864`, `T<=q+399732` suffices for two admitted
objects. Private evaluation beyond the selected prefix, if actually run
and included in the experiment, must also be counted; replacing b with
floor(C/168) preserves this maximum.

### Proof

Tag an entry by the direction that first created it. Subsequent queries
do not change its origin. When j entries exist, declare bad if:

* a fresh forward output has capacity zero, the capacity of an earlier
  forward-origin output, or the capacity of an earlier inverse-origin input;
* a fresh inverse input has capacity zero or the capacity of an earlier
  forward-origin output;
* a fresh forward output repeats the first 256 bits of an earlier
  forward-origin output.

A new forward call tests at most 2j+1 forbidden 256-bit values; an inverse
call tests at most j+1. Each equality cuts out at most 2^1344 full states.
The sampled state is uniform among at least 2^1600-T unused states.
Summing `(2j+1)2^1344/(2^1600-T)` for j=0,...,T-1 gives B(T).

Outside bad, every path from a zero-capacity genesis uses forward-origin
entries. At the first inverse-origin entry on such a path, its input
capacity equals zero or a reachable forward predecessor's capacity. If
the inverse entry was created later, the second event fires; if the
predecessor was created later, the first fires. This covers adversarial
inverse queries whose output prefix deliberately equals a checkpoint.

Reachable forward outputs have distinct nonzero capacities. The capacity
of each reachable non-genesis input therefore identifies its unique
predecessor. Capacity zero identifies a genesis boundary. Equal reachable
full states have the same backward path, including every block and the
number of blocks. A cycle or merge cannot attach to genesis without a
forbidden capacity equality. Outside the third event equal published
prefixes identify equal full states. Apply this to every h and g, jointly
across both domains and both objects.

Equal genesis paths fix session, blind and L0. Fixed-width records have
nonzero event tags, zero padding slots and zero trailers, so equal record
blocks decode to exactly the same records. Counting nonzero records along
each selected prefix recovers each n_k, including repetitions. Equal
content paths recover b and every byte through 168b. The two distinct
fixed tags cannot be the same genesis input. Thus equal h lists and g
imply O=O' outside bad. This also explains why this particular bound does
not need a final length/padding block; it does not invoke a padded-sponge
indifferentiability theorem.

## Theorem B: hiding with fresh secret blinds

Consider at most s sessions sharing P and its inverse. Before each fresh
blind is sampled, the observer submits two admissible histories with the
same public metadata and **structural repeated-count partition**: indices
i,j satisfy n_i=n_j in one history exactly when they do in the other.
The histories and metadata may depend on previous public observations and
oracle answers, but not on the new blind. A hidden bit selects which
history is evaluated. The observer receives the selected ordered h list
and final g, and may make adaptive permutation queries before, between and
after sessions. There is no key/state corruption interface.

Public metadata includes session, E, C, k, final text/selection, checkpoint
list length, nb and RB (and any application-disclosed values). The content
endpoint b and individual distinct private counts need not be equal if
the exposed metadata and equality partition agree. The theorem covers
checkpoint **values**; it does not hide metadata that a capture policy
chooses as a function of a history. The number and order of checkpoint
observations are also visible. For incremental publication of a fixed
history, reveal the same labels in order and permit intervening oracle
queries; do not charge a copied checkpoint as a new chain state.

The ideal sampler emits one independent uniform 256-bit label for each
distinct record prefix selected by a checkpoint and one for the final
content prefix in each session. It copies labels at repeated private
counts. It does **not** force labels of different states to differ:
accidental 256-bit equality remains possible. It uses fresh independent
labels across sessions. It knows the public metadata and the structural
equality partition, not the history, blind, individual counts or content.

Let q bound all public forward/inverse table entries, L bound all honest
permutation calls across the sessions, and s bound their independently
sampled blinds. Repeated calls may conservatively be counted again; copied
checkpoint outputs require no call. Include private continuation work if
it is actually executed. Define

```
H(s,L,q) = min(1,
  (L(L+1)/2 + 2Lq + 2sq + s(s-1)/2) / 2^256).
```

Under IP1600 and fresh-secret sampling, the statistical distance of the
joint real values/public-oracle view from the ideal sampler's view is at
most H(s,L,q). The left/right distinguishing distance is at most
`min(1,H(s,L_left,q)+H(s,L_right,q))`, hence at most `min(1,2H(s,L,q))`
with common upper bounds. Here distance means the difference of event
probabilities; the excess success probability over 1/2 in an equiprobable
bit-guessing game is half that distance. Bounds are over hard budgets,
including preprocessing; they are not expected-cost or unlimited-service
claims.

### Proof by a shared hidden-state coupling

Start with an ideal experiment maintaining an ordinary public random
permutation table, including inverse queries, independently of a private
tape of L uniform 1600-bit states and s uniform blinds. Each newly evaluated honest
chain prefix takes its output from the next private state; repeated selected
prefixes use the same state. Only its first 256 bits may be released.
Unpublished states are also sampled. This induces exactly the label
sampler above. The private capacity tape and blinds remain independent of
the entire public view: that view uses independent output-prefix bits,
metadata chosen before each new blind, and the independent public table.
Histories selected adaptively from that view do not change this fact.

Mark the following events in this ideal experiment:

| Event | Union-bound numerator, denominator 2^256 |
|---|---:|
| Any private output capacity is zero or equals an earlier private output capacity | L(L+1)/2 |
| Any private output capacity equals the capacity of either endpoint of a public table entry | 2Lq |
| Any public table input equals either tagged genesis input of any session | 2sq |
| Two session blinds coincide | s(s-1)/2 |

For the second event count both **input and output**, regardless of which
direction created the public entry. Either may be adversarially chosen
after seeing published prefixes. The hidden capacity is nevertheless an
independent 256-bit value in this ideal experiment. This accounts for
contacts in either time order and for inverse queries targeted at a
published output prefix. For a tagged-root match, the public input fixes
one candidate 256-bit blind; two tags and s sessions give the stated
conservative factor. The same blind in G and Q is counted once as a key,
not replaced by independent keys. Use a pre-sampled tape to cover adaptive
stopping with fixed maximum budgets; unused states only increase the bound.

Outside these events, all tagged roots are distinct and have capacity
zero; all later honest inputs have distinct nonzero capacities inherited
from their respective predecessors. They are fresh, different from every
public input, and distinct across both chains and all sessions. Private
outputs are distinct and different from all public outputs. The hidden
edges and public table therefore form one consistent partial bijection.

Couple this experiment to the real lazily sampled permutation. Whenever
a fresh honest output is not an already-used output, use the same sample
in both experiments. Resampling to obtain a uniform unused output is
needed only on a duplicate; every such duplicate is already in the
capacity events. For a fresh public forward answer, couple its sample
from outputs unused by the public table to outputs unused by the full
table in the same way; a difference means contact with a private output.
For inverse answers, a difference means contact with a private input:
either a nonzero private predecessor capacity or an exact tagged root.
An explicitly queried hidden edge is covered by the same events. Thus
the views remain equal until a listed event, and their total probability
is bounded by H. No independent-permutation assumption between domains
and no extra conditional 2^-1600 sampling correction is used. Comparing
the two histories to the same ideal sampler proves the triangle bound.

### Repeated checkpoints, leakage and concrete budget illustrations

Within one session, counts `[0,0,1]` and `[0,1,1]` yield different structural
equality patterns. A theorem that hides that distinction is false. Equal
values at unequal counts can still occur with birthday probability: for
d distinct exposed states, the ideal probability of any accidental equality
is at most `d(d-1)/2^257`, plus H in the real game. An ideal sampler forced
to emit distinct labels would need this extra loss. No extra loss is needed
for the independent-label sampler in Theorem B.

Only the final content value is released. Publishing intermediate content
values would expose repeated absorbed content prefixes, including intervals
without an insertion, and requires adding that equality partition to the
leakage. With a reused blind, Q is unchanged across sessions because it
contains no session identifier: identical absorbed content yields identical
g even if sessions and record genesis values differ. With a known blind,
two low-entropy candidate histories can be tested by recomputing their
checkpoints. These are exact limitations, not negligible bad events under
a malicious-blind hiding claim.

One admitted reference evaluation costs at most
`L_session=2+a+floor(C/168)<=199866`: `binding_values` computes the whole
available content chain before selecting g. Evaluating just the defined
value needs `2+a+b`; a copied checkpoint adds zero. L can therefore be
bounded by `199866s` without revealing b or a. Exact rational examples are
generated by the companion; approximately:

| Budget | Bound and interpretation |
|---|---|
| Binding T=2^64 | B(T) approximately 2^-128 |
| Binding T=2^80 | B(T) approximately 2^-96 |
| Hiding s=1, L=199866, q=2^64 | H approximately 2^-173.39; two-history distance at most 2H |
| Hiding s=2^20, L=199866s, q=2^64 | H approximately 2^-153.39; all sessions counted jointly |

These are upper bounds in the declared games, not measured attack rates,
per-success work factors or a total 96/128-bit security claim. Weak or
correlated blinds need a different entropy analysis. A generator-based
replacement would add its own joint distribution/PRG distinguishing loss;
no such loss is assumed zero. Neither the Boolean relation nor its verifier
checks blind entropy or fresh sampling. The deterministic test-fixture
blind is publicly recoverable and satisfies only the binding premises.

## Source map and executable evidence

| Obligation | Implementation and retained control |
|---|---|
| Exact permutation, absorption, tags and output bytes | `experiments/echo-wave60c-machine.py::{keccak_p1600_12,absorb,tag_block,sponge_chain,duplex_out,binding_values}`; native `src/keccak.rs::{permute,round}` and independent verifier `src/chain.rs` |
| Nonzero fixed-width records, selections, HEAD, no difference-index commitment | machine `event_record`; normative `spec/ietf/echo-relation-description.py::build_binding`, REC forms; independent verifier `src/derive/binding.rs::build_binding` |
| Canonical record partitions, duplicate counts, zero trailers | machine `pack_blocks`; normative RBLK, HCHK, FLUSH and CKPT constraints; `check-binding-refinement.py`, `test-security.py`, archived r7/r8 record-trailer controls |
| Shared blind, distinct tags, session and L0 | normative binding row-zero equations; verifier `derive/binding.rs` byte offsets and row-zero equations |
| Exact rounded content prefix, bounds and arbitrary authenticated tail | EVENT end, ENDCK, CBYTE and GCHK constraints; binding-refinement SMT checks and `vectors/content-allocation-control-r8.json` |
| Signatures bind index, final flag and values; they do not supply capture trust | native/verifier `src/device.rs`; verifier `src/verify.rs::verify_profile` checks signatures before proof verification |
| Actual blind sampling boundary | machine `witness` uses `SHA256("wave60h test blind" || public_session)` for deterministic fixtures; neither the circuit nor verifier proves freshness or secrecy |

Native paths in the table are under `prover/`;
verifier paths are under `verifier/`. The new companion
`spec/ietf/check-checkpoint-security.py` records source digests and checks
the exact-byte construction independently, framing and prefix boundaries,
equality/dictionary/reuse controls, and rational bound arithmetic. The
retained result is `spec/ietf/vectors/checkpoint-security-r8.json`.
These finite controls are evidence for the maps and counterexamples, not
experimental measurement or machine verification of cryptographic security.

## Composition and semantic limits

With an honest key holder that signs one canonical stream per fresh session
and exactly one final checkpoint, a separately extracted inconsistent opening
costs at most extraction failure + signature forgery + B(T), by a union
bound with all primitive calls counted. With an adversarial device, valid
signatures mean only authorization of their indexed messages; they do not
select a unique captured stream or establish authorship, human activity,
time, originality or trusted capture.

The checkpoint hiding and proof-simulation experiments have different
inputs: proof simulation is given the **whole public statement**, including
h, g and signatures. Its error must be added separately if a complete
history-privacy theorem is composed. A malicious signer can encode private
information in public metadata, keys or signatures. Such disclosures, raw
witness exports, trace logs and execution timing are outside value hiding.
Honest signatures under an independent fixed key, computed solely from the
specified public checkpoint messages, are postprocessing of the simulated
values and add no value-hiding loss. Their authenticity remains a separate
signature assumption.
No total-system security level follows by adding an unquantified fixed-
primitive assumption to the bounds here.

## Primary-source boundary

[FIPS 202](https://csrc.nist.gov/pubs/fips/202/final) specifies the Keccak-p
permutation family. [RFC 9861, Section 2.2](https://www.rfc-editor.org/rfc/rfc9861.html#section-2.2)
specifies TurboSHAKE's delimiter and final padding; ECHO omits those calls.
The [Sponge Functions paper, Section 2](https://keccak.team/files/SpongeFunctions.pdf)
uses a different encoded, padded construction for its sponge theorem.
These sources explain the primitive and why those mode theorems cannot be
transferred to ECHO unchanged. The two game proofs above supply the
construction-specific argument; finite controls and these references do
not establish the fixed-permutation instantiation assumption.
