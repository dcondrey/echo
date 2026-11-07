---
title: "ECHO: Zero-Knowledge Proofs of Plain-Text Editing Histories"
abbrev: "ECHO Editing-History Proofs"
docname: draft-condrey-echo-edit-proof-00
category: exp
submissiontype: IETF
ipr: trust200902
area: Security
keyword:
  - zero-knowledge proof
  - editing history
  - provenance
  - sumcheck
stand_alone: yes
pi: [toc, sortrefs, symrefs]

author:
  -
    fullname: David Condrey
    email: davidcondrey@gmail.com

normative:
  RFC3629:
  RFC8032:
  FIPS180-4:
    title: "Secure Hash Standard (SHS)"
    author:
      org: National Institute of Standards and Technology
    date: 2015-08
    seriesinfo:
      FIPS: "180-4"
    target: https://doi.org/10.6028/NIST.FIPS.180-4
  FIPS202:
    title: "SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions"
    author:
      org: National Institute of Standards and Technology
    date: 2015-08
    seriesinfo:
      FIPS: "202"
    target: https://doi.org/10.6028/NIST.FIPS.202
  TURBOSHAKE: RFC9861
  BINIUS64:
    title: "Binius64 reference implementation, commit ca91c46c24d8"
    author:
      org: Binius
    date: 2026-10-29
    target: https://github.com/binius-zk/binius64

informative:
  RFC7942:
  RFC9334:
  DP24:
    title: "Polylogarithmic Proofs for Multilinears over Binary Towers"
    author:
      - name: Benjamin E. Diamond
      - name: Jim Posen
    date: 2024
    seriesinfo:
      "IACR ePrint": "2024/504"
    target: https://eprint.iacr.org/2024/504
  D25:
    title: "Zero-Knowledge Polynomial Commitment in Binary Fields"
    author:
      - name: Benjamin E. Diamond
    date: 2025
    seriesinfo:
      "IACR ePrint": "2025/1015"
    target: https://eprint.iacr.org/2025/1015
  LIBRA:
    title: "Libra: Succinct Zero-Knowledge Proofs with Optimal Prover Computation"
    author:
      - name: Tiancheng Xie
      - name: Jiaheng Zhang
      - name: Yupeng Zhang
      - name: Charalampos Papamanthou
      - name: Dawn Song
    date: 2019
    seriesinfo:
      "IACR ePrint": "2019/317"
    target: https://eprint.iacr.org/2019/317
  GKR:
    title: "Delegating Computation: Interactive Proofs for Muggles"
    author:
      - name: Shafi Goldwasser
      - name: Yael Tauman Kalai
      - name: Guy N. Rothblum
    date: 2008
    seriesinfo:
      DOI: 10.1145/1374376.1374396
  BCS16:
    title: "Interactive Oracle Proofs"
    author:
      - name: Eli Ben-Sasson
      - name: Alessandro Chiesa
      - name: Nicholas Spooner
    date: 2016
    seriesinfo:
      "IACR ePrint": "2016/116"
    target: https://eprint.iacr.org/2016/116
  BLUM91:
    title: "Checking the Correctness of Memories"
    author:
      - name: Manuel Blum
      - name: William Evans
      - name: Peter Gemmell
      - name: Sampath Kannan
      - name: Moni Naor
    date: 1991
    seriesinfo:
      DOI: 10.1109/SFCS.1991.185352
  DUPLEX:
    title: "Duplexing the Sponge: Single-Pass Authenticated Encryption and Other Applications"
    author:
      - name: Guido Bertoni
      - name: Joan Daemen
      - name: Michaël Peeters
      - ins: G. Van Assche
        name: Gilles Van Assche
    date: 2011
    seriesinfo:
      DOI: 10.1007/978-3-642-28496-0_19
  FSKD:
    title: "Full-State Keyed Duplex with Built-In Multi-User Support"
    author:
      - name: Joan Daemen
      - name: Bart Mennink
      - ins: G. Van Assche
        name: Gilles Van Assche
    date: 2017
    seriesinfo:
      DOI: 10.1007/978-3-319-70697-9_21
  CGN20:
    title: "Taming the Many EdDSAs"
    author:
      - name: Konstantinos Chalkias
      - name: François Garillot
      - name: Valeria Nikolaenko
    date: 2020
    seriesinfo:
      DOI: 10.1007/978-3-030-64357-7_4
  ECHO-REPO:
    title: "ECHO research repository: reference machine, AIR checker and native prover"
    author:
      - name: David Condrey
    date: 2026

--- abstract

This document specifies ECHO, an experimental protocol in which a prover
convinces a verifier that a public final plain-text document, with its final
selection, results from a private editing history of a public number of
events. The history is bound to checkpoint values that a capture device
signed while the history was recorded. The proof reveals no history content
beyond the public statement. The document defines the editing semantics, a
canonical piece-table encoding of a history, the checkpoint binding, the
relation being proven, and a proof system built from masked sumcheck
arguments over GF(2^128) with a zero-knowledge BaseFold polynomial
commitment. This version fixes the relation, the proof-system components and
their arithmetization as one packed relation; the wire format is expected to
change.

--- middle

# Introduction

Writing tools increasingly record how a document came to be: a capture
device observes every edit, and later a reader asks whether the final text
was produced by that recorded process. Revealing the history answers the
question but discloses drafts, deletions and timing that authors usually
consider private. ECHO lets the holder of a history prove a narrow statement
about it without revealing it:

* a history of exactly E events, each valid under the plain-text editing
  rules of {{history}}, transforms some initial document into the public final
  text F with the public final selection; and
* that history and the content it inserted are the ones committed to by
  checkpoint values that a capture device signed during the session
  ({{binding}}, {{signatures}}).

The proof does not establish that a human typed the events, that the device
was honest, or anything about the timing of the events. {{security}} explains
these limits. Timing evidence, when needed, stays in the natively verified
signed checkpoints and is outside this relation.

## Status of This Version

This is an experimental -00. It fixes the editing semantics, the piece-table
encoding, the checkpoint binding, the checkpoint signatures and the
relation, and it specifies the proof-system components, their composition, and the packed relation protocol
({{packed}}) whose statement bytes ({{wire}}) name every committed column and
relation, including the checkpoint binding gadget ({{gadget}}), whose two
Keccak chains are proven by the layered GKR of that section. The constraint
inventory of {{inventory}} is restated over committed bit columns by a
reference checker that agrees with the relation on every tested mutant. One
part is not yet complete enough for an independent interoperable
implementation: the ring switch and the BaseFold opening of the Fiat-Shamir
transcript are specified by reference to a pinned revision of {{BINIUS64}}.
A self-contained byte-level description is planned for a later version.

The test vectors in {{vectors}} exercise the composite proof system on a small
statement. Vectors for the packed relation will follow in the next revision
of this version.

The prover of this version holds the committed oracle, its codeword and its
Merkle tree in memory, about 7.8 GiB at 100,000 events ({{status}}). A
later version is expected to stream the commitment and the opening on the
prover side; whether that leaves the wire format unchanged is not yet
established, so the wire format of this version should not be assumed
stable.

# Conventions and Definitions

{::boilerplate bcp14-tagged}

Byte strings are written in hexadecimal. `||` denotes concatenation. `u32le(x)`
and `u64le(x)` are the 4- and 8-byte little-endian encodings of an unsigned
integer. All lengths and offsets count bytes.

Capture Device:
: The software that observes editing and signs checkpoint values. In the
  terms of {{RFC9334}} it plays the role of an Attester, and its signed
  checkpoints are Evidence.

Prover:
: The party that holds the history and produces a proof.

Verifier:
: The party that checks a proof against a public statement. It
  corresponds to a Relying Party, or to a Verifier that produces an
  Attestation Result, in {{RFC9334}}.

History:
: An initial state followed by a sequence of events ({{history}}).

Statement:
: The public input of the relation ({{relation}}).

Witness:
: The private input of the relation ({{relation}}).

Content Array:
: A byte string holding the initial text followed by every inserted
  byte string, from which every document of the history is assembled
  ({{piece}}).

# Protocol Overview

~~~ ascii-art
 +----------------+  checkpoint values   +--------+
 | Capture Device |--------------------->| Signed |
 | (records the   |  h_k and g, signed   | Check- |
 |  history)      |                      | points |
 +-------+--------+                      +---+----+
         | history, content array, blind     |
         v                                   v
     +--------+   proof, statement    +----------+
     | Prover |---------------------->| Verifier |
     +--------+                       +----------+
~~~

The capture device maintains the piece-table encoding of {{piece}} while
the user edits. At checkpoints it computes the chain values of {{binding}} and
signs them. Later the prover, which may be the same software, takes the
history, content array and blind, and produces a proof for a statement naming
the final text, the final selection, the event count, the content class and
the signed checkpoint values and the device's public key. The verifier
checks the checkpoint signatures ({{signatures}}) and then the proof.

# Editing Histories {#history}

## Documents and Positions

A document is a byte string that is valid UTF-8 {{RFC3629}}. Malformed
sequences, overlong encodings and encoded surrogates are invalid. Documents
are not normalized: no Unicode normalization, newline translation, BOM
removal or trailing-newline insertion is applied. A position in a document
of length n is an integer in \[0, n\] that is a scalar boundary: either 0, n,
or the offset of a byte that is not a UTF-8 continuation byte (10xxxxxx).

## State

The state is `(D, anchor, focus, focused)`: a document D, two positions in D,
and a Boolean. Anchor and focus are kept separately, so the direction of a
selection is preserved.

## Events

Each event carries a nondecreasing timestamp in microseconds in
\[0, 2^63-1\], relative to the session start, and is one of:

replace(start, removed, inserted):
: `start` and `start + removed` MUST be positions of D, `inserted` MUST be
  valid UTF-8, and the new document is
  `D[0:start] || inserted || D[start+removed:]`. Either `removed > 0` or
  `inserted` is nonempty, and the new document MUST differ from D. The event
  also carries the post-event selection, either explicitly
  `(anchor, focus, focused)` or as "collapsed" with a `focused` flag. A
  collapsed selection is the position just after the inserted text, or at
  `start` when nothing is inserted.

observe(anchor, focus, focused):
: The document is unchanged. The selection MUST differ from the current
  selection.

Every selection position MUST be a position of the document it refers to.

## Limits

A history MUST satisfy these limits:

| Quantity | Limit |
|---|---|
| canonical records E ({{records}}) | 100,000 |
| document length at any time | 2^20 bytes |
| total inserted bytes | 2^24 bytes |
| timestamps (capture format only) | 2^63 - 1 |
{: title="History limits"}

E counts canonical records, not raw events: a raw replacement whose
selection afterwards is not the collapsed caret at the end of its
insertion contributes two records, and a capture whose initial selection
is not the canonical one contributes one more, so a capture of N raw
events has between N and 2N + 1 records. Every count in this document,
the checkpoint schedule, the step budget kE + 3 and the measured
statements, is in records. E = 0 is valid: F is then the initial text and
the final selection is the canonical initial selection. Timestamps are
outside the relation ({{records}}).

# Piece-Table Encoding {#piece}

The checkpoint binding and the relation refer to a history through a piece
table, which the capture device and the prover MUST maintain identically.

## Content Array and Content Class

The content array starts with the initial document. For each replacement
with nonempty `inserted`, the device appends `inserted` unless an identical
byte string was appended earlier, in which case it reuses the earlier
offset. Before the first event, before each event whose index is a
checkpoint count ({{binding}}) and after the last event, the array is padded
with zero bytes to a multiple of 168, the chain block length of {{binding}}.
The content class C is the smallest power of two that is at
least 64 and at least the array's length. The array is then padded with zero
bytes to length C.

The content array MUST be valid UTF-8 as a whole. Because every inserted
string and the initial document are valid UTF-8 and zero bytes are ASCII,
this holds for an honestly built array.

## Rows

A row is a tuple `(base, len, next, alive)` naming the content-array slice
`[base, base+len)`. Rows are numbered 0, 1, 2, ... in allocation order. Two
sentinels exist: HEAD, whose `next` names the first row, and TAIL. The
document is the concatenation of the slices of the live rows reached from
HEAD.

Initially, if the initial document has length L0 > 0, row 0 is
`(0, L0, TAIL, alive)` and HEAD.next is row 0. Otherwise no row exists and
HEAD.next is TAIL. The allocation counter starts at 1 if L0 > 0 and at 0
otherwise.

## Canonical Positions

A position p of the current document is encoded as `(HEAD, 0)` when p = 0,
and otherwise as `(r, k)`, where r is the row whose slice holds byte p-1 of
the document and k is p minus the document offset at which row r starts.
Thus 1 <= k <= len(r).

## Applying a Replacement

A replacement with canonical start position (r, k), removal length m and
insertion `(B, L)` (the insertion's offset and length in the content array,
with B = 0 when L = 0) is applied as follows:

1. Cut: if r is not HEAD and k < len(r), split row r. Row r becomes
   `(base, k, c, alive)`, and a new row c (the allocation counter, which
   then increments) becomes `(base+k, len-k, next_r, alive)`. Let q be the
   row after the cut point: row c after a split, otherwise next_r.
2. Delete: while m > 0, let `take = min(len(q), m)`. If take = len(q), mark
   q dead and continue with q's successor. Otherwise shrink q to
   `(base+take, len-take, next, alive)`, which MUST leave base+take at a
   scalar boundary of the content array. Subtract take from m.
3. Insert: if L > 0, allocate row n = `(B, L, q, alive)`.
4. Link: set the `next` of the cut row r (HEAD when r is HEAD) to n if
   L > 0, and otherwise to q.

When `removed = len(inserted) > 0`, the new document differs from the old
exactly when the removed bytes differ from the inserted bytes. The witness
names the first differing index j, with 0 <= j < L, and the encoding checks
one byte pair.

## Event Records {#records}

Each event has an 18-byte record. Byte 0 is the tag: bit 0 is set for an
observation, bit 1 for a replacement, bit 2 is the focused flag of the
selection after the event, and the other bits are zero. A zero record is a
padding record ({{binding}}) and never an event.

* observe: `tag || u32le(anchor_row) || u24le(anchor_k) ||
  u32le(focus_row) || u24le(focus_k) || 0x00^3`, the observed selection as
  canonical positions.
* replace: `tag || u32le(row) || u24le(k) || u24le(removed) || u32le(B) ||
  u24le(L)`, where `(row, k)` is the canonical start position. The
  selection after a replacement is the collapsed caret at the end of the
  insertion, position L of the inserted row when L > 0 and the start
  position otherwise, with the tag's focused flag.

A row is encoded as 0xFFFFFFFF for HEAD. The initial selection is fixed:
the focused collapsed caret at offset 0 of the initial document, the
canonical position (HEAD, 0). A device whose initial selection differs
records it as an observation, the first record, and a device that observes
another selection after a replacement records it as an observation, the
next record. E counts records: a capture's initial selection other than
the canonical one contributes one, and a replacement whose post-event
selection is not the collapsed caret contributes two. The records carry
every input the replay consumes, so the record chain authenticates the
history itself and not a projection of it. Timestamps are not part of the
record or of the relation: no proven output depends on them, and
{{binding}} says what a capture system that needs them does.

# Checkpoint Binding {#binding}

Let `f` be the permutation Keccak-p\[1600, 12\] {{FIPS202}} on a 200-byte
state, the permutation of TurboSHAKE128 {{TURBOSHAKE}}, with the state
bytes in the order of {{FIPS202}}. For a state S and a 168-byte block X, let
`absorb(S, X) = f(S XOR (X || 0x00^32))`. The chain over blocks
`X_0, X_1, ..., X_a` has the states `S_0 = absorb(0x00^200, X_0)` and
`S_i = absorb(S_(i-1), X_i)`; its value after a blocks, `V(X_0 .. X_a)`, is
the first 32 bytes of S_a. Let `Z(x)` be x followed by zero bytes to a
length of 168. Quoted strings are ASCII.

The capture device chooses a secret 32-byte blind and a nondecreasing list of
checkpoint counts `0 = n_0 <= n_1 <= ... <= n_m = E`. It maintains:

* the record stream: a sequence of 168-byte blocks, each holding nine event
  records in order followed by six zero bytes; at each checkpoint count n,
  that is, before record n, or at the end when n = E, the current block is
  completed with zero records;
* the genesis block `G = Z("echo-bind-v3/genesis" || 0x00 || session ||
  blind || u32le(L0))`, where session is the 32-byte session identifier;
* the content block `Q = Z("echo-bind-v3/content" || 0x00 || blind)`.

The checkpoint value for count n is `h_n = V(G, R_1 .. R_a)`, with
`R_1 .. R_a` the blocks of the record stream before record n. The final
checkpoint, at count E, also has the content value `g = V(Q, T_1 .. T_b)`,
with `T_1 .. T_b` the first b 168-byte blocks of the content array,
`b = ceil(end / 168)`, and end the largest `B + L` over all replacements,
or L0 if larger: g covers every content byte the history references. The
relation requires `168 b <= C`, which holds for an honestly built content
array ({{piece}}). No intermediate content value is published: equal
content values at two checkpoints would reveal that nothing was inserted
between them, whereas h advances at every checkpoint because the flush
absorbs a block.

Each chain is a keyed duplex {{DUPLEX}} {{FSKD}}: the blind in its first
block keys it, every call absorbs one whole block, and a value is 256 bits
of the outer state. No padding is absorbed, so a value is not a TurboSHAKE128
output of the blocks. The device keeps one state per chain: absorbing a
block is one permutation, and a checkpoint value is a copy of 32 bytes of
the state. In the proof, every permutation is one row of the binding gadget
({{gadget}}).

The device signs each checkpoint value, and the content value with the
last, as {{signatures}} specifies. The blind keeps the values from
revealing low-entropy content. Timestamps are excluded because no proven
output depends on them; selections are in the records because the replay
consumes them and the final selection is a proven output.

## Checkpoint Signatures {#signatures}

The capture device holds an Ed25519 {{RFC8032}} key pair. Its 32-byte
public key is part of the statement ({{relation}}) and of the statement
bytes ({{wire}}), so a proof is bound to the key it names. For checkpoint
k of the session's m + 1 checkpoints the device signs, with PureEdDSA
(Ed25519, no prehash, no context),

~~~
"echo-bind-v3/checkpoint" || 0x00 || session || u32le(k) || u8(final)
    || h_k [|| g]
~~~

where `final` is 1 for the last checkpoint of the session and 0 otherwise,
and the content value g is present exactly when `final` is 1. The 93-byte
message (125 bytes for the final checkpoint) is domain separated from
every other object the key may sign and bound to the session, to the
checkpoint's position, to the record-chain value and, at the end, to the
content value. The index stops a reordering and the final flag stops a
prefix: a verifier given checkpoints 0 .. m expects `final = 1` on
checkpoint m and 0 on every other, so a list the device did not sign as a
whole is rejected.

A verifier MUST check one signature per listed checkpoint, in order, under
the statement's key, by the verification of {{RFC8032}} Section 5.1.7 with
the additional checks that the scalar `S` is below the group order and
that neither the public key nor `R` is a point of small order (the strict
verification of {{CGN20}}), and MUST reject the statement if any check
fails or if the number of signatures differs from the number of
checkpoints. Signature verification is independent of E and of the proof;
its cost grows with m alone.

The signatures establish that the holder of the key saw these checkpoint
values at these positions in this session. How a relying party comes to
trust the key, by a device certificate, a manufacturer attestation or the
capture system's key hierarchy, is the Attester-to-Verifier trust of
{{RFC9334}} and is outside this document; the key in the statement is the
interface, and evidence about the key is evidence about the proof. The
profile identifier fixes the algorithm. A profile using another signature
scheme would carry its own identifier and key encoding. Timestamps are not
signed here because no proven output depends on them; a capture system
that needs timing evidence signs it in a separate object that this document
does not define.

# Statement, Witness and Relation {#relation}

The statement is:

* the profile identifier "echo-edit-plaintext-v0";
* the 32-byte session identifier;
* the event count E;
* the content class C;
* the step budget k ({{arith}});
* the final text F;
* the final selection `(anchor, focus, focused)`, as positions of F;
* the checkpoint values `h_0 .. h_m` for counts n_0 .. n_m, in order, and
  the final content value g;
* the device's Ed25519 public key ({{signatures}}).

The checkpoint signatures accompany the statement as verification inputs.
They are not part of the relation, and the proof does not depend on them.

The witness is:

* the content array of length C;
* L0;
* the blind;
* the checkpoint counts;
* for each event, either the observed selection or
  `(start position, removed, B, L, j, focused)`.

The relation holds exactly when all of the following are true:

1. The content array has length C and is valid UTF-8. L0 <= min(C, 2^20) and
   L0 is a scalar boundary of the content array.
2. Replaying the events by {{piece}}, starting from row 0 = (0, L0) when
   L0 > 0, satisfies every rule of {{history}}. The rules are: positions at
   scalar boundaries; removed ranges inside the document; insertion slices
   `[B, B+L)` inside the content array with scalar boundaries at both ends;
   no empty or no-op replacement; no no-op observation; and the length
   limits.
3. The live rows reached from HEAD spell F, and the final selection's
   positions resolve to the public final selection.
4. Recomputing the checkpoint values and the final content value from the
   witness by {{binding}} yields exactly the statement's.

The reference machine `echo-wave60c-machine.py` {{ECHO-REPO}} implements this
relation. Every history it accepts is decoded and checked against an
independent replay of the {{history}} semantics. This held on all fixtures and
mutants tested, including 100,000-event histories. Its control suite
includes, besides the witness mutations with honest public values and the
no-op controls, three observation controls: an observation whose anchor,
focus or focus flag differs from the one the device signed, with the final
text, the final selection, E and C unchanged, is rejected by the history
binding alone and is accepted once its checkpoint values are recomputed.
The same three cases are run at the proof level by
`echo-wave62-forged-observation.py`: the altered history is exported with
the honest public checkpoint values and the honest device signatures, a
fresh proof is generated, and both the native and the clean-room verifier
reject it at the checkpoint-value lookup. The public statement stays true,
since the honest witness satisfies it; the control shows that a proof built
from a witness inconsistent with the signed checkpoints is rejected. Each
case has its matched positive: the same altered history under its own
re-signed checkpoint values proves and verifies. Because the chain does not
absorb the initial selection, a second control,
`echo-wave62-initial-selection-control.py`, takes an empty history and
substitutes a different private initial selection with the public final
selection moved to match, under the same signed checkpoint: the reference
machine, the constraint checker and the bit-level relation reject it, the
only violated constraints being the initial-selection ones, and the prover
refuses the witness.

# Proof System {#proofsystem}

## Field, Oracle and Commitment

All arithmetic is in GF(2^128) defined by the GHASH polynomial
`x^128 + x^7 + x^2 + x + 1`, with elements encoded as 16 bytes in the
encoding of {{BINIUS64}}. The prover commits to a single oracle T of 2^l
field elements. Its bits are also read as a multilinear polynomial in l + 7
variables, the 7 low variables indexing bits within an element. T is
committed with the zero-knowledge BaseFold channel of {{BINIUS64}}, which
interleaves the message with an equal-length random mask (compare {{D25}}):

* exactly one zero-knowledge oracle;
* Reed-Solomon rate 1/2;
* a query count from upstream `calculate_n_test_queries(96, 1)`, which sets
  the proximity parameter to the unique decoding radius;
* binary Merkle trees over SHA-256 {{FIPS180-4}}.

Evaluation claims on T's bits are reduced to an evaluation of the packed
oracle by ring switching {{DP24}}.

An implementation MUST use a single zero-knowledge oracle. A transcript
with more than one zero-knowledge oracle needs a separate hiding analysis
that this document does not provide.

## Oracle Layout {#layout}

T is laid out in this order:

1. the witness columns, from element 0 in the placement order of
   {{packed}};
2. the mask block: the extra cells of the sub-protocols, in an aligned
   block of `2^ceil(log2(extra_cells))` elements directly below the batch
   block, so its offset is `(((2^l - 2^13) >> b) - 1) << b` for `b` that
   block's log size; the extra cells are allocated in statement order: for
   the packed relation ({{packed}}) each lookup's tree cells, then each
   constrained domain's AND-check cells, then each chain domain's cells:
   per round from the top, the 128 message masks, the three reveal masks
   and the staircase cells of a sumcheck over `11 + lb` variables at degree
   5, then the top claim's one mask cell; for the composite protocol each
   multiset instance's GKR cells, then each zerocheck's cells;
3. the batch block: the aligned 2^12 elements at offset `2^l - 2^13`,
   holding the batching sumcheck's `1 + 3 (l + 7)` mask cells from its
   first element, zero above them;
4. the pad: the top aligned 2^12 elements, filled with independent
   uniformly random elements.

Unused cells are zero. Every mask cell and pad element MUST be drawn from a
cryptographically secure random number generator, freshly for each proof.

The batch block and the pad form the top aligned slice of 2^13 elements.
No claim reads the slice: every batched term lies below it, so the batched
weight polynomial W vanishes at every point of the slice, on and off the
Boolean cube. Because the batching sumcheck binds the 7 bit coordinates and
then the element coordinates from the lowest, the slice's cells enter its
summand `T_bits * W` only in the last `l - 13` rounds: round `i >= 20`
(counting from 0 over the 7 bit rounds and the element rounds) gains
`tau * prod_(20 <= j < i) r_j * X * W(r_0, ..., r_(i-1), X, 1, ..., 1)`,
where the last factor is the weight multilinear at the bound challenges,
the round variable and ones above it (linear in X, and equal to
`(1 + X) W(r, 0, 1, ..., 1)` in round 20), for the single value
`tau = sum_{x in slice} eq(r, x_low) T_bits(x)`, the slice's bit
multilinear at the 20 bound low coordinates; `tau` is a fixed linear
function of the ring-switch values ({{zk}}). Placing the batching mask anywhere a
claim reads (for example in the mask block) would let the summand read the
mask's own cells through a GF(2)-linear map with no proof of coverage.

`l` is not a free parameter: it is the least integer above 13 for which the
witness columns end at or below the mask block's offset, the mask block
takes at most a quarter of T, and the pad covers every opened position plus
the 128 ring-switch values. Prover and verifier derive it from the statement
alone, and the `layout` bytes of {{wire}} record it.

The committed message is T in commitment order: with 2^l elements, element
i of the message is element `bitrev_l(i) XOR H` of T, where bitrev_l
reverses the l index bits and H sets index bits 12 through l - 1. An
evaluation claim on T at element-index point e becomes a claim on the
message at z, with `z[k] = e[l-1-k]` for `l-1-k < 12` and
`z[k] = 1 + e[l-1-k]` otherwise; the 7 bit coordinates are unchanged.

The order places the pad on the first 2^12 polynomials of the encoding's
novel basis. A query opens the message codeword at the 2^theta positions of
one coset of the first fold, theta being its arity, and up to 2^12 distinct
positions read those polynomials through an invertible interpolation
matrix, so the opened message values are uniform. A layout is valid only if
`q * 2^theta + 128 <= 2^12` for the query count q; the 128 accounts for the
ring-switch values that the pad also covers. At rate 1/2, q = 232 and
theta <= 4 for every supported l, so at most 3712 positions are opened. Committed in
natural order, the same pad left a kernel of one to six dependent openings in
39 of 40 sampled 232-query position sets at codeword lengths 2^15 and 2^17.

## Masked Sumcheck

Every sumcheck over v variables with round degree d is masked by a staircase
polynomial

~~~
g(x) = c * x_1 * ... * x_v + sum_{i=1}^{v} g_i(x_i) * prod_{j>i} x_j
~~~

whose 1 + v*(d+1) coefficients (c, and each `g_i` of degree d including its
constant term) are cells of T, in the spirit of {{LIBRA}}. The constant terms
are required: in characteristic 2 a mask without them sums to zero over every
subcube of dimension at least one and leaves all rounds but the last unmasked. The prover first sends
`G = sum_{x in {0,1}^v} g(x)`. The verifier then samples rho, and the sumcheck
proves `S + rho*G` for the masked summand `f + rho*g`. G MUST be sent before
rho is sampled. Each round message is the round polynomial's coefficients
`c_0, c_2, ..., c_d`, in that order. The verifier derives
`c_1 = claim + c_0 + c_2 + ... + c_d`. Variables are bound low to high. The
final claim `f(P) + rho*g(P)` becomes a claim on T plus a claim on the mask
cells.

## Claim Batching {#batching}

All claims produced by the sub-protocols are linear in T's bits: each is a
sum of rank-one terms (a bit weighting on one aligned block times an
equality polynomial on the block's element coordinates), with a public value.
The verifier samples mu and batches the claims with weights mu^i. One masked
sumcheck of degree 2 over l + 7 variables reduces the batch to a single
point P. It binds the 7 bit variables first. The prover sends
`beta = g_batch(P)`. The verifier derives `T_bits(P) = (final - rho*beta) /
W(P)` and MUST reject if W(P) = 0. `T_bits(P)` and beta are checked by one
ring switch and the single BaseFold opening.

## Masked Product GKR {#gkr}

A multiset instance asserts that the rows 1 .. 2^n - 1 of two sides, each a
list of bit-packed columns, agree as multisets. After the oracle commitment
the verifier samples gamma and alpha. Row z of side s has the leaf
`gamma + sum_i alpha^i * val_{s,i}(z)`. Leaf 0 of both sides is a mask cell
delta specific to the instance, so the roots are `delta * prod(side)`.

The two product trees are batched under a selector variable and reduced
layer by layer {{GKR}}. Each layer's values are masked by
`W_j = V_j + Z_j * S_j`, where Z_j vanishes on the Boolean cube and S_j comes
from four committed cells per layer. Each layer is a masked sumcheck of degree
5. The prover sends the two roots, and the verifier MUST reject unequal roots
and a zero root.

Each instance has its own gamma, alpha and delta. Sharing delta across
instances would reveal the ratio of their products.

## Masked Zerocheck

A zerocheck asserts that a set of row constraints `C_j` vanish on every row of
a domain of 2^n rows. A constraint reads:

* the values of committed columns;
* the next-row values of selected columns, where the last row's next value
  is defined as 0, so transition constraints carry a public not-last factor;
* public columns whose multilinear extensions the verifier evaluates itself.

The verifier samples lambda and then r_z. The prover proves
`sum_x eq(r_z, x) * sum_j lambda^j C_j(...) = 0` by a masked sumcheck of
degree `1 + 3 * max deg C_j`. In it, each committed and each next-row column is
replaced by `col + x_0 (1 + x_0)(a + b x_0)`, with two fresh mask cells. At
the final point the prover reveals the masked values. Each becomes a claim on
T: a next-row value is the sum of n rank-one terms, by the lowest set bit of
z + 1.

A row domain MUST use one zerocheck with all its constraints batched by
lambda. Two zerochecks that reveal the same column with the same mask cells
would let the verifier subtract the masks.

## Composite Protocol

A proof for a statement with multiset instances M_1..M_a and zerochecks
Z_1..Z_b runs in this order:

1. Observe the statement bytes ({{wire}}).
2. Commit T and send its root.
3. For each M_i: sample gamma, alpha; run the GKR of {{gkr}}.
4. For each Z_i: run the zerocheck.
5. Run the claim batching over all claims from steps 3 and 4.
6. Ring switch and BaseFold opening.

## Packed Relation Protocol {#packed}

The profile `echo-relation-native` proves the packed relation whose
statement {{wire}} encodes. It uses the masked sumcheck and the claim
batching above with two sub-protocols of its own, the masked AND-check and
the masked lookup tree, in place of the zerocheck and the standalone
multiset instance. The reference is `experiments/wave61-native-prover`
({{ECHO-REPO}}): `relation.rs` drives the protocol, `andcheck.rs`,
`lookup.rs`, `gkr.rs` and `batch.rs` hold the sub-protocols.

### Domains, Columns and Forms

A domain has `2^lb` word blocks of 64 rows; row `z` is bit `z mod 64` of
word `floor(z / 64)`. A column is `2^lb` 64-bit words. A read `(c, s)` of
column `c` at shift `s` is the column itself for `s = 0`; for `s = 1` its
word `b` is `(word_b >> 1) XOR (word_(b+1) << 63)` with the word after the
last taken as zero, so row `z` reads row `z + 1` and the last row reads 0.
A form is a list of reads and a constant bit `k`: its word on block `b` is
the XOR of its reads' words, XOR all ones when `k = 1`. A relation
`(A, B, C)` of three forms holds when `A AND B = C` on every row.
Constraint word `(j << lb) + b` is relation `j` on block `b`; a domain
with `n_rel` relations has `2^log_n` constraint words,
`log_n = ceil(log2(n_rel * 2^lb))`, the rest zero.

Committed columns are placed in T largest `lb` first and, within a domain,
in column order, each at the next free element: a column of `2^lb` words
occupies `2^(lb - 1)` elements, word `2e` being the low and word `2e + 1`
the high 64 bits of element `offset + e`. Public columns occupy no
elements; the verifier evaluates them from the statement. The bit
multilinear of a read at a bit-axis point `z` and a block point `p` of
`lb` coordinates, low first, is

~~~
col^(s)(z, p) = sum_b eq(p, b) sum_(i<64) L_i(z) bit_i(word_b^(s))
~~~

with `L_i` the Lagrange basis of the 64-point domain `D` below.

### Masked AND-check {#andcheck}

One AND-check proves a domain's relations; it runs for every domain with
at least one relation, in domain order. `D || E` is the 128-point image in
GF(2^128) of the 7-dimensional `Rijndael8b` subspace of {{BINIUS64}}
(`BinarySubspace::<B8>::with_dim(7).isomorphic()`), `D` its first 64
points and `E` the other 64. With `Op(X, w) = sum_i L_i(X) bit_i(Op_w)`
over the constraint words and a point `r` of `log_n` coordinates,
`R(X) = sum_w eq(r, w) (A B + C)(X, w)` vanishes on `D` for an honest
witness. The mask cells of one AND-check are, in order, `M` (64 cells),
`r_A, r_B, r_C`, and a staircase of `log_n` variables and degree 5.

1. The verifier fixes `r`: its first `min(log_n, 3)` coordinates are the
   `Rijndael8b` constants `0x02, 0x04, 0x10` embedded in GF(2^128)
   (upstream `PROVER_SMALL_FIELD_ZEROCHECK_CHALLENGES`); the remaining
   `max(log_n - 3, 0)` are sampled.
2. The prover sends the 64 values `R(x) + M_x` for `x in E` (upstream's
   `bitand` univariate skip on the extension domain, plus the mask).
3. The verifier samples `z` and sets the claim to the degree-127
   extrapolation at `z` of the 128 values that are 0 on `D` and the
   received values on `E`. It equals `R(z) + mu` with
   `mu = sum_(x in E) L128_x(z) M_x`, `L128_x` the 128-point Lagrange
   basis.
4. A masked sumcheck of degree 5 over `log_n` variables, `w_0` first,
   proves `sum_w f(w) = R(z) + mu` for
   `f(w) = eq(r, w) (A* B* + C*)(z, w) + mu * prod_i w_i` and
   `Op* = Op + w_0 (1 + w_0) r_Op`.
5. The prover sends `A*(z, p), B*(z, p), C*(z, p)` at the bound point `p`.
6. The final check is the claim
   `eq(r, p) (A* B* + C*) + (prod_i p_i) sum_x L128_x(z) M_x + rho g(p)
   = final` on the cells.
7. The verifier samples `lambda`. The wiring claim binds the revealed
   operands to the columns. With `p_lo` the low `lb` coordinates of `p`,
   `p_hi` the rest, `w_(j,o) = eq(p_hi, j) lambda^o` for relation `j` and
   operand `o` (0, 1, 2 for A, B, C), and `k_(j,o)` the form's constant
   bit:

~~~
sum_(j,o) w_(j,o) (k_(j,o) + sum_((c,s) in form) col_c^(s)(z, p_lo))
  = sum_o lambda^o Op*_o(z, p) + p_0 (1 + p_0) sum_o lambda^o r_o
~~~

   Public reads are evaluated by the verifier; committed reads and the
   three `r` cells are the claim's terms on T.

### Masked Lookup Tree

A lookup proves `prod_q F(q) = prod_t F(t)^(m_t)` for
`F(x) = gamma + sum_i alpha^i x_i` over the coordinate bits, by one masked
product tree ({{gkr}}) whose leaves are `1 + u v`:

* a query row (side 0) has `u` its gate bit, 1 without a gate, and
  `v = 1 + F(q)`;
* a table block of twist `k` (side 1) has `u = m_(t,k)`, a committed
  multiplicity bit, and `v = 1 + F(t)^(2^k)`, which is `F` under
  `(gamma, alpha)^(2^k)` because the coordinates are bits;
* a padding leaf has `u = v = 0`;
* the last leaf of each side has `u = 1 + delta`, `v = 1`, `delta` the
  lookup's first mask cell.

A block's `2^a` leaves (its domain's rows, or the first `2^rows_log`) sit
at an aligned offset of the side's `2^n` leaves, blocks placed largest
first in block order; `n >= 1` is the least with `2^n` exceeding the leaves
of either side. Public runs of side 1 stay out of the tree: the verifier
computes `F_pub`, the product of `F` over the rows `a` in
`[start, start + count)` of each run, whose coordinates are `value`, the
bits of `a` at `addr` and the bits of `a + ts_offset` at `ts`.

The tree has depth `N = n + 1` over `(s, z_1 .. z_n, c)`, bottom index
`s + 2 z + 2^(n+1) c` (`u` at `c = 0`, `v` at `c = 1`); the lowest combine
is `1 + u v`, every other a product. Its mask cells are, in order,
`delta`, the staircases `g_0 .. g_(N-1)` (`v_j` variables, degree 5) and
`R_1 .. R_N` (four cells `a, b, c, d` each, `R_j(u, w) = a + b u + c w +
d u w`), with `v_0 = 1` and `v_j = j + 2` for `j >= 1`.

1. The verifier samples `gamma`, `alpha`.
2. The prover sends the two roots. The verifier rejects unless
   `root_0 = root_1 * F_pub` and `root_0 != 0`, samples `r_0` and sets
   the claim `root_0 + r_0 (root_0 + root_1)` at the point `(r_0)`.
3. For each layer `j = 0 .. N - 1`: a masked sumcheck of degree 5 over
   `v_j` variables (the `j + 1` child coordinates `c`, then for `j >= 1`
   the mask variable `w`) on the claim, plus 1 for `j = N - 1`; the prover
   sends `e_0, e_1`; the verifier samples `r`, sets the claim
   `e_0 + r (e_0 + e_1)` and the point `c || r`. The layer claim on the
   cells is `rho g_0(bound) = final + eq(r, c) e_0 e_1` for `j = 0` and
   `Z_j(r) (prod_i (1 + c_i)) R_j(r_j, c_w) + rho g_j(bound) = final +
   (1 + c_w) eq(r, c) e_0 e_1` otherwise, `Z_j(r) = prod_(i<j) r_i (1 +
   r_i)` over the previous point.
4. The prover sends `h_1`; the verifier samples `c_w` and forms
   `h(c_w) = h_0 + c_w (h_0 + h_1)`, `h_0 = claim + h_1`. The leaf claim
   `(1 + c_w) V_N(p) + Z_N(p) R_N(p_N, c_w) = h(c_w)` is affine in the
   columns' bits, `delta` and `R_N`, `V_N` being the multilinear extension
   of the bottom layer.

### Chain Protocol {#chainproto}

A chain domain ({{gadget}}) proves one Keccak-p\[1600, 12\] permutation per
row, `out(r) = f(in(r))`, with `in(r + 1) = out(r) XOR (block(r + 1) ||
0x00^32)` on every row but the last and `out` of the last row in the fin
column. Lane bit `c = 64 (x + 5 y) + z` of a state is bit `z` of lane
`(x, y)` in the numbering of {{FIPS202}}; the `in` run has the columns
`in_0 .. in_1599` and the `block` run `block_0 .. block_1343`, in that
order. The fin column holds state bit `c` on row `c`, that is at bit `c mod
128` of element `floor(c / 128)`, and zero on every row from 1600; the
protocol reads its first 13 elements.

Round k (1 .. 12) is round `11 + k` of Keccak-f\[1600\]: over GF(2),
`out[c] = L[c] + A[c] B[c]`, where with `abar` the state after theta, rho
and pi, `L[c] = abar[c] + RC_(11+k)[c]` (the round constant on lane
(0, 0), zero elsewhere), `A[c] = 1 + abar[(x + 1, y, z)]` and
`B[c] = abar[(x + 2, y, z)]` for `c = (x, y, z)`. Each `abar[c]` is the
XOR of eleven input bits: for `c = (x, y, z)` let `x' = (x + 3 y) mod 5`,
`y' = x` and `z' = (z - rot(x', y')) mod 64`, with `rot` the rotation
offsets of rho; the bits are `(x', y', z')`, `(x' - 1, j, z')` and
`(x' + 1, j, z' - 1)` for `j = 0 .. 4`. Call this set `S(c)` and chi's
operand positions `a(c) = (x + 1, y, z)` and `b(c) = (x + 2, y, z)`.

A claim on round k's output is `sum_c kappa_c out_k[c](z, p) = v`, one
coefficient per lane bit, `z` a bit-axis point and `p` a block point of
`lb` coordinates, `out_k[c](z, p)` the bit multilinear of the virtual
column as in {{packed}}. The round's mask cells are, in order, `M` (128
cells), `r_L, r_A, r_B`, and a staircase of `11 + lb` variables and degree
5. With the stacked index `y = (c, b)`, `b` the low `lb` bits and `c` the
high 11, and the weight `w(y) = kappa_c eq(p, b)`, zero for `c >= 1600`:

1. The prover sends the 128 values `(R + M)(x)` for `x in D || E`, where
   `R(X) = sum_y w(y) (L + A B)(X, y)` and `Op(X, y) = sum_i L_i(X)
   bit_i(Op_y)` over the 64 rows of word `y`. The D-side consistency is
   the claim `sum_(x in D) L_x(z) M_x + corr = v + sum_(x in D) L_x(z)
   (R + M)(x)` on the cells, `corr` the correction terms carried by the
   claim: the top mask cell with coefficient 1 for round 12, and for every
   other round the three `r` cells of the round above with the
   coefficients of step 5.
2. The verifier samples `z'` and sets the claim to the degree-127
   extrapolation at `z'` of the 128 values; it equals `R(z') + mu` with
   `mu = sum_(x in D || E) L128_x(z') M_x`.
3. A masked sumcheck of degree 5 over the `11 + lb` variables, `b_0`
   first, proves `sum_y f(y) = R(z') + mu` for
   `f(y) = w(y) (L* + A* B*)(z', y) + mu prod_i y_i`, where
   `Op* = Op + y_0 (1 + y_0) r_Op`.
4. The prover sends `L*, A*, B*` at `(z', q)`, `q` the bound point. The
   final check is the claim `w(q) (L* + A* B*) + (prod_i q_i) sum_x
   L128_x(z') M_x + rho g(q) = final` on the cells, with
   `w(q) = eq(p, q_b) sum_c kappa_c eq(q_c, c)`.
5. The verifier samples `nu`. The next claim is on round k's input at
   `(z', q_b)` with `kappa'_d = sum_(c < 1600) eq(q_c, c) ([d in S(c)] +
   nu [d in S(a(c))] + nu^2 [d in S(b(c))])`, value `L* + nu A* + nu^2 B*
   + (sum_(c: bit c of RC) eq(q_c, c) + nu sum_(c < 1600) eq(q_c, c))
   sum_(x in D) L_x(z')`, and correction terms `(r_L, t), (r_A, t nu),
   (r_B, t nu^2)` with `t = q_0 (1 + q_0)`.

The chain is verified from the top. The verifier samples `z`, `p` (`lb`
coordinates) and `lambda`, and sets `kappa_c = lambda^c`; the prover
sends `v`, the claim's value plus the top mask cell. The top claim on T
is `sum_(c < 1600) kappa_c in_c^(1)(z, p) + sum_(c < 1344) kappa_c
block_c^(1)(z, p) + L_63(z) (prod_i p_i) sum_(c < 1664) lambda^c fin[c]
+ top cell = v`, the fin sum over the 13 elements (bits 1600 .. 1663 are
zero in an honest fin column and are covered so that nothing is left
unread). Rounds 12 down to 1 follow, each taking the claim of the one
above. The bottom claim reads the committed inputs:
`sum_c kappa_c in_c(z, p) + corr = v` with the final `(z, p, kappa, v,
corr)`. A chain thus adds 26 claims to the batch: the top claim, two per
round, and the bottom claim; the mask cells of round k start at
`(12 - k)` times the round's cell count from the chain's first cell, and
the top cell follows round 1's.

### Row-0 Claim {#row0claim}

When the description lists row-0 equations ({{gadget}}), the verifier
samples `lambda` after the chains and the prover proves them as one
claim: `sum_e lambda^e (k_e + sum_((d, c) in e) col_(d,c)(row 0)) = 0`,
where the committed bits are read at the row point whose bit-axis weights
select row 0 (`L_i = 1` for `i = 0`, else 0) and whose block point is all
zeros, and the public bits and the constants `k_e` are evaluated by the
verifier. No message is sent; the claim joins the batch after the chains'
claims.

### Batching, Ring Switch and Opening

The claims are batched in this order: for each constrained domain its
wiring claim then its AND-check claim; for each lookup its `N` layer claims
then its leaf claim. Every claim is `<T_bits, w> = v` for a weight vector
`w` over the `2^(l+7)` bit positions of T: a cell term of scale `k` weights
bit `b` of its element by `k basis(b)`, so it equals `k` times the element;
a committed read weights the bit holding row `z` of the column by
`eq(p_lo, floor(z / 64)) L_(z mod 64)(z_axis)` times its coefficient, the
shifted read one row up. The batching of {{batching}} needs `W(P)`,
the multilinear extension of `sum_i mu^i w_i` at the bound point; any
decomposition of the weight vectors into rank-one terms gives the same
value.

The ring switch is upstream's: the prover sends 128 values, the verifier
samples 7, and the result is an evaluation claim on the packed oracle at
the commitment-order point. Two relations are queued on the oracle, the
ring-switch indicator with that claim and the batching mask's staircase
weights with `beta`. The combined opening is upstream's `finish`: a
batching challenge, one masked inner product, a masking challenge, a
degree-2 sumcheck over `l` variables, the oracle's evaluation, then the
BaseFold fold commitments, final message and query openings. Its byte-level
form is that of {{BINIUS64}} at the pinned commit and is not restated.

## Arithmetization of the Relation {#arith}

The relation is encoded as a step machine over five row domains, to which
the checkpoint binding gadget ({{gadget}}) adds five more:

* STEP: kE + 3 steps, padded to a power of two, where k is the statement's
  step budget;
* EVENT: E + 2 rows;
* CONTENT: C rows;
* FINAL: 2E + 4 memory cells;
* FBYTE: one row per byte of F.

The budget k = 9 fits every history: a replacement costs at most six
non-deletion steps (CUT, split ALLOC, insert ALLOC, LINK and two SEL), each
of the 1 + 2E memory rows dies at most once, each event shrinks at most one
row, an observation costs two steps and the initial selection two, so the
trace has at most 2 + 6E + (1 + 2E) + E steps. This bound counts every
transition of every event class, including the kills and shrinks that
later events cause, and does not depend on payload sizes, which the
content array absorbs; it is an upper bound, and a history is accepted
under a budget exactly when its own trace fits. The steps beyond the
history's own are PAD steps, idle steps of the machine and not events. An
application MAY fix a smaller budget for its statements. An exhausted
budget fails closed: the relation requires the last step to be a PAD step
with the event counter at E + 1 (the `last PAD` and `last e` relations of
the STEP checker in {{ECHO-REPO}}), and a history whose trace does not fit leaves the last
step in another phase or the counter below E + 1, so no event is
truncated, no suffix dropped and no partial state accepted; the reference
machine reports "trace too short", and the application proves the history
under a larger budget. The typing-100k fixture needs 3.03 steps per event and the mixed
fixture 4.81; both are proved with k = 5, which halves the STEP domain
against k = 9 at 100,000 events (2^19 rows instead of 2^20). The
worst-case fixture w1 needs 9 steps for its edit and is proved with
k = 9.

Memory consistency uses offline memory checking {{BLUM91}} with one multiset
instance. Every timestamp is a row index of one row domain:

* row 0 is unused;
* rows 1 .. 2E + 4 hold the memory cells;
* the steps follow.

Read-only lookups into the content, event and final tables use the same
technique with 32-bit multiplicative counters in GF(2^32). The write side's
multiplication by a generator of order 2^32 - 1 is applied as a GF(2)-linear
map on the counter bits.

{{inventory}} lists every check of the relation by class:

* a per-row constraint;
* a transition between consecutive rows;
* a memory access;
* a lookup;
* a structural check fixed by the statement.

A reference checker restates every check over committed columns and
agrees with the reference machine on every mutant of the machine's control
and fuzz suites. The constraint encoding over bit columns, including widths
and the packed-bit constraint phase needed for the performance targets, is
left to a later version.

### Checkpoint Binding Gadget {#gadget}

The gadget is part of the proven relation: the reference checker enforces
the checkpoint binding at the relation level, and the packed relation
protocol proves it over the domains below with the chain protocol of this
subsection, six lookups and the row-0 claim.

The checkpoint counts are part of the witness, so the record-stream layout
is private. The gadget adds five row domains:

* RBLK: one row per permutation of the record chain. Row 0 absorbs the tag
  block into the zero state, rows 1 .. n absorb the 168-byte blocks of the
  record stream, row n + 1 is the terminal row whose output no constraint
  reads, and the remaining rows, up to a power of two, continue the chain
  with zero blocks;
* CBLK: the same for the content chain, whose blocks 1 .. b are the
  `floor(C / 168)` blocks of the content array;
* CKPT: one row per checkpoint k, holding the private count `n_k`, the row
  `a_k` of the record chain that checkpoint k reaches and the public value
  `h_k` as a field; the last row, at `n_m = E`, also holds the row `b` of
  the content chain, the running maximum `end` of `B + L` over all events
  (at least L0), `q` in 0 .. 167 with `168 b = end + q`, and the public
  content value `g`;
* RFIN and CFIN: one committed column each, holding the output state of the
  last row of RBLK and of CBLK.

An RBLK or CBLK row commits the 1,600-bit input state `in` and the
1,344-bit absorbed block `block`; its output state is virtual. Consecutive
rows of one chain satisfy `in(r + 1) = out(r) XOR (block(r + 1) || 0x00^32)`,
a linear relation on committed columns, so a claim on an output state is a
claim on the next row's input and block, and a claim on the last row's
output is a claim on the fin column. The chain value after block a is the
first 256 bits of the output of row a. The twelve rounds are proven by a
layered GKR. A claim
`sum_c kappa_c out_k[c](z, p) = V` on round k's output, with one coefficient
per lane bit c, is reduced to a claim on round k's input by one masked
sumcheck over the stacked index (c, b), the bit axis skipped univariately as
in {{andcheck}}. Theta, rho, pi and the complement in chi are GF(2)-linear in
the input bits and iota is a public constant, so round k is `out = L + A B`
bitwise with L, A and B linear in the input; the sumcheck reveals masked
evaluations of L, A and B at the bound point, and the next claim's
coefficients follow from that wiring. Every round state stays virtual, and
every revealed value is masked by a cell of T as in {{gkr}}, so a permutation
costs its committed input and block plus twelve sumchecks over the rows.

An RBLK row carries the index c of its first record and a count m in
0 .. 9. Its block holds nine 18-byte slots and six zero bytes: slot `j < m`
is record `c + j`, looked up with its slot position in a table of the EVENT
rows (lookup REC), and slot `j >= m` is zero. The next row has first record
`c + m`, and `m < 9` only when `c + m` is a checkpoint count, looked up in
CKPT (FLUSH); the last record row ends at E. The bytes of a CBLK block are
looked up in CONTENT by block index, offset and value (CBYTE), through a
block column and an offset column that the gadget adds to CONTENT.

The checkpoint values are bound by lookups between CKPT and the chain rows:
`(a_k, n_k, h_k)` against the RBLK rows, whose chain value after row `a_k`
must equal `h_k` (HCHK); the last row's `(b, g)` against the CBLK rows
(GCHK); and the last row's `end` against the running maximum carried by
the EVENT rows (ENDCK).

The row-0 equations pin what the chains start from: row 0 of each chain has
the zero input state, so its `in` is its `block` padded with zeros; the
public bytes of the two tag blocks are the session identifier, taken from
the fields of CKPT, and L0 from EVENT row 0; and the two tag blocks share
the private blind. Each is one GF(2) equation over bits of row 0 of the named
columns and a constant, and the prover proves all of them as one random
linear combination ({{wire}}).

# Proof Format {#wire}

A proof is the byte string of the Fiat-Shamir transcript of {{BINIUS64}}: a
duplex construction over SHA-256 (`HasherChallenger<Sha256>`). Prover
messages are appended in protocol order, and challenges are sampled from the
transcript state. Field elements occupy 16 bytes and Merkle roots 32 bytes.
The BaseFold opening data follows {{BINIUS64}}.

Before any message, the transcript observes the statement bytes. For the
packed relation of `echo-relation-native` (the arithmetization of
{{arith}} as bit columns, {{ECHO-REPO}} `experiments/wave61-native-prover`)
they are, with `u64le` a little-endian 64-bit integer and `u8` one byte:

~~~
layout      = "ECHO-wave61-native-step1" || u64le(l)
              || u64le(log_inv_rate) || u64le(12) || u64le(13)
              || u64le(extra_cells)
statement   = layout || description_digest || device_key || instance
description_digest = SHA-256(description)
device_key  = the 32-byte Ed25519 public key of the device

description = "ECHO-wave62-packed-relation-6" || u64le(n_domains)
              || domain_description* || u64le(n_lookups)
              || lookup_description* || row0
domain_description = u64le(len(name)) || name || u64le(n_columns)
              || column_kind* || u64le(n_fields) || field_kind*
              || u64le(n_relations) || relation* || chain
chain       = u8(0)                            ; no chain
            | u8(1) || u64le(in) || u64le(block) || u64le(fin_domain)
              ; first `in` and `block` column, fin column's domain
row0        = u64le(n_terms) || (u64le(domain) || u64le(column)
              || u64le(equation))* || u64le(n_constants)
              || u64le(equation)*  ; equations with constant 1
column_kind = u8(0)                            ; committed
            | u8(1)                            ; row range
            | u8(2) || u8(bit) || u64le(field) ; bit of a field
field_kind  = u8(0)                            ; instance data
            | u8(1) || u64le(len(name)) || name ; named constant
relation    = form(A) || form(B) || form(C)    ; A & B = C, every row
form        = u64le(n_terms) || (u64le(column) || u8(shift))*
              || u8(k)
lookup_description = u64le(len(name)) || name || u64le(n_sets)
              || (u64le(domain) || u64le(n_coords) || form*)*
              || side(queries) || side(table) || u64le(n_public_runs)
side        = u64le(n_blocks) || (u64le(set) || u64le(twist)
              || (u8(0) | u8(1) || form(gate)))*

instance    = domain_instance* || lookup_instance*
domain_instance = u64le(lb) || range* || field*
range       = u64le(lo) || u64le(hi) || u8(neg)
              ; per range column, in column order
field       = u64le(offset) || u64le(upto) || u64le(start)
              || u64le(n_values) || u8(width) || value*
              ; per non-constant field, in field order
value       = the low `width` bytes of the value, little-endian
lookup_instance = (u64le(rows_log + 1) | u64le(0))*
              ; per block of both sides, then
              || public_run*
public_run  = u64le(start) || u64le(count) || u64le(addr_col)
              || u64le(addr_w) || u64le(ts_col) || u64le(ts_w)
              || u64le(ts_offset) || u8(bit)*
~~~


A row range column is `neg XOR (lo <= z < hi)` on row `z`. A public field has
value `z + offset` on rows `z < upto`, XOR `values[z - start]` on rows
`start <= z < start + n_values`, and zero elsewhere; column `bit` of
`field` is that bit of the value. `width` is the least number of bytes that
holds every value, at least 1. The one named constant is
`UTF8-DFA-RFC3629`: 4096 rows, row `256 s + b` holding
`s | b << 4 | dfa(s, b) << 12` for the 4-bit state `s` (0 accepts, 8
rejects) and byte `b` of the UTF-8 automaton of {{RFC3629}}; its field
is `offset 0, upto 0, start 1` with the 4095 nonzero rows. A verifier
derives every public column from these descriptions and MUST reject an
export whose column words differ from its descriptor. The description is
determined by the profile and by the public sizes of the statement (E, C,
k, the length of F and the checkpoint count), because the arithmetization of
{{arith}} sizes its index fields to them; its digest therefore differs
between statements of different sizes and is not one constant per
profile. A verifier MUST NOT take the description from the prover: it
MUST derive the description for the statement's sizes, or hold the
digests of the size classes it accepts, and MUST reject any other digest.
Two identifiers are therefore in play: the profile identifier names the
family (the semantics of {{history}} and {{piece}}, the binding, the proof
system and the layout rules of this document), and the description digest
names one instance layout, a deterministic function of the profile and of
the public sizes E, the length of F, C, k and the checkpoint count. A
verifier that accepts a description it neither derived nor recognises has
checked that some relation holds, not this one.
The digests of the five fixture statements of {{status}} are listed there,
four of them distinct because the two mixed statements have the same sizes. The
session identifier, the checkpoint values and the final content value
({{relation}}) reach the statement as the CKPT domain's fields
`sess0 .. sess3`, `h0 .. h3` and `g0 .. g3`, each a list of little-endian
64-bit words of the 32-byte values: word i of checkpoint k is the value of
field `hi` at row k, the content value sits at row m alone, and a verifier
MUST reject a content value at an earlier row. The checkpoint count m + 1
is the end of CKPT's VALID column, the row range `[0, m + 1)`, and the session also as constants of the row-0 equations
({{gadget}}). A row-0 equation `e` is the XOR of the listed row-0
bits `(domain, column)` and of its constant, which is 1 when `e` is listed
among the constants; a chain's `in` and `block` runs are the 1,600 and 1,344
committed columns from the given first columns, and the fin domain has one
committed column of at least 2,048 rows and no relations.

Domains appear in the byte order of their names, and a domain's fields
likewise; columns, relations, lookups and public runs keep the export's
order. A lookup's coordinate sets are numbered in the order its blocks are
listed: for a lookup given as two sides, the blocks of side 0 then side 1;
otherwise the query blocks, then one set per table entry, whose
multiplicity-bit forms are the table blocks of twist 0, 1, 2, ... in order.

The message order of the packed relation protocol ({{packed}}) is given
below. Values are field elements of 16 bytes; a root is 32 bytes. `l` is
the oracle's log size, `log_n` a domain's constraint log, `v_j` a layer's
variable count and `N` a lookup's depth.

| Step | Prover messages | Challenges |
|---|---|---|
| statement | none (observed) | none |
| commit | root of T | none |
| per constrained domain | 64 univariate values; G; log_n rounds of 5 (c0, c2..c5); A*, B*, C* | max(log_n - 3, 0) coordinates; z; rho; log_n round challenges; lambda |
| per chain domain | 1 value (top claim); per round 12 .. 1: 128 values, G, 11 + lb rounds of 5 (c0, c2..c5), L*, A*, B* | z; lb coordinates; lambda; per round: z, rho, 11 + lb round challenges, nu |
| row 0 | none | lambda, if the description has row-0 terms |
| per lookup | 2 roots; per layer j < N: G, v_j rounds of 5, e0, e1; h1 | gamma, alpha; r0; per layer: rho, v_j round challenges, r; c_w |
| batch | G; l + 7 rounds of 2 (c0, c2); beta | mu; rho; l + 7 round challenges |
| ring switch | 128 values | 7 |
| opening | per {{BINIUS64}}: sigma, sumcheck, evaluation, fold roots, final message, queries | per {{BINIUS64}} |
{: title="Transcript message order of the packed relation protocol"}

The composite protocol of the standalone instruments sends, after the root,
per multiset two roots then per layer G, rounds and two values and the leaf
value; per zerocheck G, rounds and one masked value per committed and per
next-row column; then the batch, ring switch and opening as above.

A verifier MUST reject a proof that does not consume the transcript exactly:
trailing or missing bytes are an error.

# Verification

The verifier:

1. checks the checkpoint signatures under the statement's device key
   ({{signatures}});
2. derives the placement and the layout from the statement alone and
   recomputes the statement bytes, rejecting a description digest it does
   not recognise ({{wire}});
3. replays the transcript of {{packed}}: for each constrained domain the
   univariate extrapolation, the sumcheck rounds and the wiring claim; for
   each chain domain the top claim on the shifted `in` and `block` columns
   and the fin column, then per round the 128 sent values, the sumcheck and
   the three revealed operands, down to a claim on the committed `in`
   columns; the row-0 claim; for each lookup the public factor, the root
   conditions, every layer's rounds and the leaf claim; then the batching
   rounds and the division by `W(P)`, rejecting `W(P) = 0`;
4. checks the ring switch and the BaseFold opening; and
5. accepts only if every check passes and the transcript is fully consumed.

# Implementation Status {#status}

This section records the status of known implementations at the time of
writing, as described in {{RFC7942}}. It is to be removed before
publication as an RFC.

{{ECHO-REPO}} contains:

* the reference machine;
* the constraint-inventory checker (`echo-wave61-air.py`);
* a Rust implementation of the proof system (`experiments/wave61-native-prover`),
  which uses the unmodified {{BINIUS64}} crates at commit ca91c46c24d8;
* a clean-room verifier (`experiments/wave62-verifier`) written from this
  document, sharing no code with the prover and depending only on the
  verifier-side {{BINIUS64}} crates, an Ed25519 crate and SHA-256;
* a signer for the fixtures (`echo-wave62-device-sign.py`), which stands
  in for the capture device with a test key derived from the session.

The Rust implementation covers the oracle commitment and ring switch, claim
batching, the masked product GKR, the masked zerocheck, the composite
protocol, and the packed relation protocol of {{packed}} over the exported
relation: its twelve domains and twelve lookups, the two Keccak chains of
the checkpoint binding gadget ({{gadget}}) by the chain protocol of
{{chainproto}}, the row-0 claim, and the checkpoint signatures of
{{signatures}}. Its 56 tests include tamper, truncation, statement-binding
and signature controls, and its end-to-end binary rejects nineteen altered
witnesses, transcripts and signature lists, eight of them against the
chains and six against the signatures (a prefix, a reordering, a flipped
signature byte, another session, another key, and a flipped checkpoint
value), while accepting a re-masked proof with different revealed values.
Two kinds of control are distinguished: the altered-witness controls (a
flipped committed bit, a flipped multiplicity bit, the eight chain
alterations, and a final text with bit 0 of its middle byte flipped, its
public columns regenerated from the altered statement) re-run the prover on
the altered witness and require the prover to refuse it or the verifier to
reject the fresh proof, so they test the relation (the final-text proof is
rejected); the transcript controls (a sent univariate value, a
sent operand, a public init row against the honest proof) alter a finished
proof or its statement and test the transcript binding only.
The clean-room verifier implements this document at description tag
`ECHO-wave62-packed-relation-6`, chains, row-0 claim and signatures
included; it is a recognised-digest verifier, accepting a relation
description by its digest from a fixed list rather than deriving the
description from the profile and the statement, which is the next step; it was written with the Keccak wiring derived from {{FIPS202}}
rather than copied, and its tests check that wiring against a reference
round and the Keccak-f zero vector. It accepts the prover's proofs for the
five fixture statements below and rejects a flipped byte early in the proof, a
flipped byte in the opening, an altered checkpoint value (at the signature
step), a flipped signature byte, and a relation whose description it does
not recognise. It bounds the untrusted description before sizing anything
from it: an export of at most 2^28 bytes, at most 2^30 rows and 2^16
columns per domain, 2^20 relations per domain, 256 domains, 256 lookups
and 2^36 column cells in all, each limit tested by a unit test; the
100,000-event layouts have about 2^31 cells. The description digests it
recognises are those of the fixtures, at the step budgets they are proved
with:

~~~
w1 (E = 2, k = 9)
  c2e62f8b0b482bc5a76e5d9c8020e8c740fe8a893043e0dba6ab8c5da4ee84d2
mixed (E = 1,709, k = 9 and k = 5; both budgets give the same sizes)
  85b7d7bdc4b3fe4b4b0c0437179b16b98dd930572384adde285598d8c66a4174
typing-100k (E = 100,000, k = 9)
  967595dfb07b40367c9b929e4b901bf7c63f900f9a55495c0699776dc06e9e16
typing-100k (E = 100,000, k = 5)
  c91b8a01af6156c4b15b130f56ec8da3864b2aefbbda130601b2308ace2fcd4e
~~~

Measured on an Apple M4 (10 cores) at rate 1/2 on the relation with the
checkpoint binding gadget and the signed checkpoints, as wall-clock times
with all cores, each the minimum of three runs with the one-minute load
average below 5; peak RSS is the maximum over the single-threaded and the
all-core runs; k is the statement's step budget. The signature check runs
outside the proof and took 2.4 ms for the 101 typing checkpoints:

| E | k | l | Prove (s) | Verify (ms) | Proof (bytes) | Peak RSS (MiB) |
|---|---|---|---|---|---|---|
| 2 | 9 | 16 | 0.074 | 2.7 | 447,776 | 205 |
| 1,709 | 9 and 5 | 19 | 0.143 | 3.2 | 609,776 | 403 |
| 100,000 | 9 | 24 | 2.74 | 5.2 | 964,544 | 8,085 |
| 100,000 | 5 | 23 | 1.94 | 5.2 | 910,528 | 5,010 |
{: title="Measured prover and verifier"}

# Security Considerations {#security}

## What Is Proven

A valid proof shows that some witness satisfies {{relation}}. What
acceptance establishes about the capture device needs knowledge, not
soundness alone, since for a valid key a signature exists for every
message. The argument is stated in layers; none is a new result about the
compilers:

1. Knowledge of the interactive protocol. From a state in which either
   channel row is farther than the unique decoding radius 1/4 from the
   rate-1/2 code, or in which the unique decoding of the rows has witness
   bits that fail the relation, every later round passes with at most its
   error in the Soundness section. This is round-by-round knowledge
   soundness, the extractor being the unique decoding of both rows.
2. Compilation. The Fiat-Shamir and Merkle compilation in the random
   oracle model preserves round-by-round knowledge soundness {{BCS16}}:
   the extractor rebuilds the committed rows from the prover's hash
   queries. Against a prover making Q queries the knowledge error is at
   most Q times the largest per-round error plus the probability of
   opening an unqueried leaf or finding a SHA-256 collision.
3. Semantic refinement (assumed). A witness satisfying {{relation}}
   encodes a blind, an initial length, a content array and a canonical
   record stream whose replay yields F with the final selection and whose
   chains give the statement's checkpoint values. The reference machine,
   the constraint checker and their control suites are evidence for this,
   not a proof.
4. Chain binding (assumed). Two different tuples of blind, initial
   length, record stream, checkpoint counts and content for one session
   that give the same sequence of checkpoint values and the same content
   value are a binding break of the keyed chain of {{binding}}. The blind
   is inside this event, and the counts need not agree: a zero record is
   padding and never an event, and padding occurs only at a checkpoint
   count, so the blocks absorbed between two outputs determine the records
   between two counts, and two different tuples absorb different inputs
   with equal outputs. A generic attack costs about 2^128 work; that is a
   work estimate, not a probability.
5. Capture policy. The holder of K captures at most one record stream in a
   session and signs, for that session, only the checkpoint messages of
   that stream, at its own counts and under its own blind. The final flag
   at index m then fixes which stream's values a statement carries. The
   component that holds K is the one that normalizes raw input into
   canonical records ({{records}}), absorbs them and computes the
   checkpoint values; a session is one session identifier, opened with a
   fresh blind and initial text and ended by exactly one final checkpoint,
   after which the component signs nothing more for that identifier. A
   capture whose editor starts with a selection other than the canonical
   one records that selection as its first observation, so it is part of
   the authenticated stream and counts toward E. Whether a given component
   follows this policy is a capture-attestation matter; a valid signature
   does not show it.

Under 3 to 5, if a verifier accepts a proof and the checkpoint signatures
under K for a session, then except with probability at most the knowledge
error plus the EUF-CMA advantage against K plus the chain-binding
advantage, F with the final selection is the replay of a canonical record
stream the holder of K captured in that session. The authenticated object
is the canonical record stream of {{records}}, not the raw event sequence:
the stream carries no times, and two raw captures that normalize to the
same stream are not distinguished.

The proof does not
show that a person produced the events, that the capture device observed real
input, or anything about timing. A party that controls the capture device
can sign checkpoints for a fabricated history. The checkpoint signatures, and
the device's own attestation, carry that trust. Relying parties MUST NOT treat
a proof as evidence of human authorship on its own.

The checkpoint signatures ({{signatures}}) bind the statement's list of
checkpoint values, in order and in full, to the device key the statement
names, and the statement bytes bind the proof to that key. They do not
establish who holds the key or whether the device was honest; a relying
party that has not established trust in the key has a proof about an
unknown signer. Ed25519 is not secure against a quantum adversary. A proof
whose evidentiary value must outlive that threat needs its checkpoint
signatures countersigned or re-attested under a post-quantum scheme by a
party trusted at that time; the proof system itself uses hash functions
and binary-field arithmetic without a discrete-logarithm assumption, and
its soundness and hiding are not affected beyond generic quantum
speedups of the hash security levels.

## Soundness

The interactive argument's error is the sum of per-component terms, where
q = 2^128 is the field size:

* each masked sumcheck over v variables of degree d contributes `v*d/q`,
  plus `1/q` for the mask combination;
* claim batching contributes `(k-1)/q` for k claims;
* a zerocheck contributes `n/q` for r_z and `(m-1)/q` for m batched
  constraints;
* each GKR layer contributes `(5j+2)/q`;
* a multiset fingerprint over N leaves of arity a contributes `N*a/q`;
* ring switching and its sumcheck contribute `(kappa + 2l')/q` with
  kappa = 7, and BaseFold's folding phase `2^(l'+R)/q`, where 2^l' is the
  committed message length and R the log inverse rate ({{DP24}}, Section
  5.1, eq. 43); the query phase contributes at most 2^-96 by construction;
* the zero-knowledge oracle interleaves the message with an equal-length
  random mask, two rows of the same code of block length n = 2^(l'+R),
  and the verifier combines them on an affine line. The line costs `n/q`
  by the Reed-Solomon proximity gap for lines ({{DP24}}, Theorem 2.3) and
  the combined claim `1/q`.

The modelled 100,000-event layouts commit 2^23 elements, so n = 2^24 at
rate 1/2. The folding and mask-line terms are then each about 2^-104, the
multiset term about 2^-103, and every other term below 2^-114, for an
algebraic sum of about 2^-102. The query phase therefore dominates, the
total is about 2^-95.98, and the target is 96 bits. The algebraic terms cap
what more queries can buy at about 102 bits; a 2^24-element layout lowers
the cap by about one bit.

The query count is the smallest q with `((1 + rho)/2)^q <= 2^-96` at
rate rho, 232 at rate 1/2: a committed word at relative distance at least
`(1 - rho)/2` from the code, the unique decoding radius, fails each query
with probability at least `(1 - rho)/2`. The query bound therefore rests on
the proximity of Reed-Solomon codewords up to the unique decoding radius
and uses no list-decoding conjecture; a list-decoding analysis would
reduce the count, at the price of a conjecture this document does not
make. The algebraic terms above are per sumcheck, batching step, layer,
fingerprint and fold; their number at a given layout is fixed by the
description, and the sums quoted for the 100,000-event layouts count every
term of those layouts.

Each prover message precedes the challenge that depends on it. The
non-interactive bound against an adversary making Q hash queries is
therefore about Q times the largest per-round error {{BCS16}}.

The implemented zero-knowledge oracle differs from the construction of
{{D25}}, which pads the message with a few random coefficients on a domain
of twice the size and adds a separate blinding codeword; the mask terms
above are derived for the implemented construction, not taken from
{{D25}}. {{D25}} also does not cover ring switching, so the hiding of the
ring-switch values rests on the pad argument of the Zero Knowledge
section.

## Zero Knowledge {#zk}

Hiding rests on four mechanisms:

* every sumcheck is masked by a committed staircase polynomial;
* every revealed column value carries two fresh mask cells;
* every GKR layer is masked;
* the final opening is masked by the zero-knowledge BaseFold channel and the
  2^12-element pad.

The pad makes the revealed ring-switch values uniform. With the batching
point's high coordinates nonzero, the GF(2)-span condition fails with
probability below 2^-95.

The honest-verifier argument is a simulator that samples every revealed
value: the mask of each sumcheck maps its 1 + mD sent coefficients onto
1 + mD of its 1 + m(D + 1) cells by a triangular affine map (the X^1
coefficients are derived, never sent; the m cells `g_(i,1)` are redundant
coordinates of the mask polynomial, which has 1 + mD effective
coefficients, so the transcript determines the mask and its final value),
each AND-check's 64 univariate values are covered by its 64 M cells and its
three revealed operands by their three cells when the first challenge is
not in {0, 1}, each tree's roots by its delta cell and each layer's two
values by its two mask cells when no bound coordinate is in {0, 1}, and
the ring-switch values jointly with the opened message values by the pad.
The blocks are covered in the order: lookup roots, univariate values,
revealed operands and layer values, the sub-protocols' sumcheck rounds,
the opening (the pad covers the 128 ring-switch values and the opened
message values for any value of the batching mask, this is O2 below), and
last the batching sumcheck: its summand reads the top slice only through
`tau` ({{layout}}), which is `sum_b eq(P_low, b) s_hat_b` restricted to the
slice divided by `prod_(j >= 12) P_high[j]`, a function of values already
simulated, so the batching mask's cells cover its rounds by the triangular
map. The sent `beta = g(P)` is then derived: `beta = (final - W(P)
sum_b eq(P_low, b) s_hat_b) / rho`. Each block's map depends only on
blocks covered before it, so the joint distribution is uniform for every
challenge sequence outside a bad set (rho = 0, a bound AND-check or layer
coordinate in {0, 1}, W(P) = 0, a vanishing lookup product, a zero
high coordinate `P_high[j]` for `j >= 12`, the opening's mixing challenge
gamma = 0, and the pad-span failure) whose probability at the sizes of this
document is below 2^-105 per term, dominated by the 2^-95 pad-span term.
The non-interactive argument follows in the programmable random-oracle
model.

Three caveats apply:

* two steps of that argument are not proven: that the ring-switch values
  stay uniform jointly with the opened message values (checked by an exact
  rank screen at three oracle sizes), and that no unopened Merkle sibling
  is determined by the view (proved for all but at most three siblings,
  the rest open); exact rank screens of toy-size composites find the
  revealed values uniform for random challenges and find a leak in each of
  the deliberately broken variants, as the argument predicts;
* the Merkle leaves are unsalted, and hiding of opened leaves relies on the
  BaseFold masking;
* an implementation that reuses mask cells or randomness across
  sub-protocols or proofs loses hiding.

Each step of the argument has one of four statuses: proved in this
document or in the repository's simulator note {{ECHO-REPO}} (the staircase
lemma, the coverage of every revealed block, the composition and the
bad-challenge bound); inherited from a cited result whose hypotheses were
checked (the Fiat-Shamir lift, from {{BCS16}}; the hiding of the opened
codeword positions, from the mask row of the channel, {{D25}} as implemented
in {{BINIUS64}}); conjectured and supported by experiment (the joint
uniformity of the ring-switch values with the opened message values, O2,
and the undetermined siblings, O4, whose rank screens are exact at the
sizes run and say nothing about other sizes or query patterns); and not
yet attempted (a proof of O2 and O4 for every size, which is the stated
open problem). No experiment is treated as a lemma. The condition the
screens test is the image inclusion `A_c (w - w') in im(B_c)` for two
valid witnesses w, w' of one statement, where the revealed values are
`A_c w + B_c r` for the mask and pad cells r and the challenges c; the
planned complement is a search for a functional u with `u^T B_c = 0` that
separates two valid witnesses, which would turn a rank defect into an
explicit leak.

Implementations MUST allocate disjoint cells to each sub-protocol and MUST
draw fresh randomness for each proof.

## The Verifier's View

The verifier sees, and the simulator above takes as input, exactly:

* the statement of {{relation}} and the statement bytes of {{wire}}: the
  profile, the session identifier, E, C, k, F, the final selection, the
  checkpoint values, the device key, and the description of the instance
  layout, which is a function of the profile and the public sizes;
* the checkpoint signatures, which it verifies and the relation does not
  read;
* the proof bytes of {{wire}}, in transcript order: the oracle root; per
  sub-protocol the sent sumcheck coefficients, the AND-check's univariate
  values and revealed operands, each chain round's 128 values, each tree's
  roots and layer values, the batching and ring-switch values; the folding
  roots and folded values of the opening; and the opened cells of both
  channel rows, `q 2^theta` positions, with their authentication paths.

It sees no timestamp, selection, intermediate text, blind, checkpoint
count other than m, or event. The simulator produces the third item from
the first two; the two conjectured steps concern the opening part of the
third. The checkpoint values are keyed by the blind, so a verifier holding
candidate histories cannot test them against the values: without the
blind the values are indistinguishable from random {{FSKD}}, and the
values, the session identifier and the key link proofs only as the
Privacy Considerations state.

## Public Parameters

The statement reveals E, the content class C, the step budget k, the final
text and selection, the session identifier, the checkpoint values and the
device's public key. C reveals the
size of the content array to within a factor of two. k reveals nothing
beyond the profile when the application fixes one budget for all its
statements; an application that picks the smallest budget a history fits
reveals that class, that is, whether the history needed more than kE + 3
steps for the smaller k. The checkpoint values
are outputs of a keyed duplex whose key, the blind, is in its first block;
without the blind they reveal nothing about content {{FSKD}}. A prover who
knows the blind is bound to one history by the collision resistance of the
chain: a different stream with the same value needs an inner-state
collision or a 256-bit output collision, each about 2^128 work.
Deployments that need to hide E or C must pad at capture. The PAD steps of
the STEP domain are idle machine steps, not events: the device signs the
events it observed and nothing else, so a hidden event count needs a
profile under which the capture device records and signs padding events
up to a public capacity, with rules that keep the count out of every other
public value. This document defines no such profile; fixing E and C per
deployment is the alternative.

## Freshness and Capture Attestation

The signatures and the proof establish possession of an authenticated
history, not when its events happened. Five properties are distinct and
need distinct mechanisms, none supplied by this document: a fresh
presentation (a challenge bound to the act of presenting the proof); a
signature made after a challenge (the challenge inside the signed
material, for example a relying party's nonce chosen as the session
identifier at genesis, which dates the signing and not the editing);
existence of the history by a time (an external timestamp or anchor over
a checkpoint value); capture during an interval (a capture policy the
device enforces and attests); and evidence that predates a key compromise
(anchoring or key evolution). A nonce at genesis is stronger than one
added later, and still an old event list can be replayed under it; what
such a replay means is for the capture system's policy to say.

An attested key authenticates capture only if the attestation binds the
key's use to the capture code and to its signing policy, that the device
signs nothing but the checkpoint messages of {{signatures}} for sessions
it captured: a protected key that signs caller-supplied digests signs
fabricated histories faithfully. These are Evidence and Appraisal Policy
in the terms of {{RFC9334}}. A verifier SHOULD report proof validity,
signature validity and description recognition as separate results, and
leave the appraisal of the key to the relying party, so that one verdict
does not merge claims with different foundations.

## Implementation Pitfalls

The verifier MUST:

* reject a zero product root;
* reject a zero batching weight W(P);
* reject unconsumed transcript bytes.

Arithmetic on offsets and lengths MUST be checked against the limits of
{{history}} before use.

A statement MUST be canonical: a field that bit columns of its domain read
MUST carry no bit above the highest bit read (a byte field's values are
below 256), and a verifier MUST reject a field value that does. Otherwise
two statements with the same columns, hence the same relation, have
different bytes, and a proof of one is a proof of a statement whose text
form a reader cannot reconstruct. The verifier MUST also bound every size
of the description before allocating from it ({{status}} lists one
implementation's limits).

# Privacy Considerations

The history, intermediate documents, deletions, timestamps and selections
are witness data and are not revealed by a proof. The statement is public by
design. Because the final text is public, a proof concerns a document its
author has chosen to publish. Session identifiers link proofs and checkpoint
values from one session, and the device key in the statement links every
proof signed under it. Capture systems SHOULD NOT reuse session identifiers
across documents whose linkage the author has not chosen to reveal, and
SHOULD sign checkpoints with a per-session key certified by a longer-lived
device key that stays out of the statement when proofs of one device are
not to be linkable.

# IANA Considerations

This document has no IANA actions.

--- back

# Test Vectors {#vectors}

The file `spec/ietf/vectors/echo-composite-toy.json` in {{ECHO-REPO}} holds
vectors for the composite protocol on a toy statement over 2^8 rows. The
statement has four full-element columns A, B, C and D:

* one zerocheck with `B = A^2` on every row and `A(z+1) = B(z)` on all but
  the last row;
* one multiset instance: rows 1.. of (A, B) equal rows 1.. of (C, D).

The parameters are l = 14 (the least value above 13), rate 1/2, 370 extra
cells and 96-bit queries.

The SHA-256 of the statement bytes is

~~~
a3d0684c3f515954d296f34b083fea94727c0f8eef5cf038ff605c9ed8e56e5a
~~~

All three proofs are 197088 bytes long:

| Vector | Verdict |
|---|---|
| valid | accept |
| multiset fault | reject (unequal roots) |
| constraint fault | reject (ring-switch assertion) |
{: title="Composite toy vectors"}

The SHA-256 digests of the proofs are:

~~~
valid
  c0437c15294d93c3ba4d75678d3f9a71ffa4563e51e10b5bdc32076b4eff2353
multiset fault
  2fab325b111b1a41afd7c08e724bb2c846997b60a92c160a7b025266833e03cb
constraint fault
  f41b187fc6c804fdb7874f5b7c513984b60e2ed6b80c84857492fb2ec9936607
~~~

The file also lists the valid proof with single bytes flipped, all rejected.

# Constraint Inventory {#inventory}

| Check | Class | Domain |
|---|---|---|
| content length, trace length, final table shape, final byte count | structural | all |
| content is UTF-8 (9-state DFA) | transition and per-row | CONTENT |
| initial length range and scalar boundary; row 0 and HEAD initialization | per-row, lookup, memory | EVENT row 0 |
| time accumulates and stays within the limit | transition | EVENT |
| event kind, focus flags, nonempty replacement, first-difference range | per-row | EVENT |
| insertion slice inside C with scalar-boundary ends | per-row and lookup | EVENT |
| document and cumulative-insertion limits; removed <= document length | transition | EVENT |
| each step reads its event's fields and the two flags EVENT derives from them (L nonzero; first-difference replacement) | lookup | STEP to EVENT |
| phase sequencing and register updates | transition | STEP |
| position checks for selections and cuts | per-row and lookup | STEP |
| split, allocation, deletion, insertion and link writes | per-row and transition | STEP |
| first-difference byte and no-op replacement | per-row and lookup | STEP |
| read timestamp below the reader's row; read and write sets | per-row and memory | STEP |
| final memory reads; read set equals write set | memory | FINAL |
| rank chain, live-row eligibility, rank range, length total | lookup, per-row, transition | FINAL |
| final bytes: flags, address steps, content lookup against F | per-row, transition, lookup | FBYTE |
| final byte runs match live rows | lookup and count | FBYTE and FINAL |
| final selection resolves to the public selection | lookup | FINAL |
| record slots: slot j < m is record c + j and zero above m; m < 9 only at a checkpoint count; the last record row ends at E | lookup and transition | RBLK to EVENT and CKPT |
| chain steps: one Keccak-p\[1600, 12\] permutation per block; zero initial state, tag bytes and shared blind on row 0; last output in the fin column | layered GKR, linear chain relation and row-0 claim | RBLK, CBLK, RFIN, CFIN |
| record-chain states equal the public h list and the final content state the public g; content end `168 b = end + q` on the last CKPT row; content block bytes | lookup | CKPT to RBLK, CBLK and EVENT; CBLK to CONTENT |
{: title="Constraint inventory"}

# Acknowledgments
{:numbered="false"}

This work builds on the Binius64 implementation and on the binary-field
proof systems of Diamond and Posen.
