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

informative:
  BINIUS64:
    title: "Binius64 reference implementation, commit ca91c46c24d8"
    author:
      org: Binius
    date: 2026-10-29
    target: https://github.com/binius-zk/binius64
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
  DG25:
    title: "Proximity Gaps in Interleaved Codes"
    author:
      - name: Benjamin E. Diamond
      - name: Angus Gruen
    date: 2025
    seriesinfo:
      DOI: 10.62056/a0ljbkrz
    target: https://eprint.iacr.org/2024/1351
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
signed. The intended proof reveals no
history content beyond the public statement; the soundness and hiding
arguments remain conditional. Revision r8 fixes the known record-trailer
mismatch, repeats lookup fingerprints, enforces joint pad rank and salts
the first commitment tree. Conditional extraction and simulation arguments
use a shared ideal compression function; their concrete instantiation and
independent review remain prerequisites. The document defines the editing semantics, a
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
consider private. ECHO is intended to let the holder of a history prove a narrow statement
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
reference checker that agrees with the relation on every tested mutant. The
relation description is a function of the profile and ten declared integers
({{description}}), and the transcript, the ring switch and the
zero-knowledge BaseFold opening are specified byte for byte in {{opening}},
written from and checked against the pinned revision of {{BINIUS64}}.
Whether these sections suffice for an independent interoperable
implementation is being tested with a verifier written from this document
({{status}}).

The test vectors in {{vectors}} include complete packed-relation proofs,
public inputs, deterministic generation commands and SHA-256 digests;
{{description}} also lists description vectors for seven statements.

Earlier versions had a known specification gap: a normative reference to
{{BINIUS64}}, an implementation pinned to commit ca91c46c24d8. This version
makes that reference informative: the field and subfield encodings,
transcript, sumcheck, AND-check, lookups, ring switch, opening and wire
format are defined here. The independent transcript checker of {{vectors}}
reproduces the prover's intermediate challenges and claims, Merkle paths
and opening equations without Binius code. A separate complete verifier
also constructs ECHO's linear weights, derives the relation, checks the
rank guard and verifies signatures; it has no Binius dependency.
Revision r8 repairs the record-trailer mismatch and local lookup bound,
enforces joint pad rank and salts the first tree. Independent review of
the conditional semantic refinement, knowledge extraction, adaptive zero
knowledge and adaptive retry analysis remain adoption work ({{security}}).
Deterministic vectors establish interoperability, not those theorems.


The reference prover streams the commitment and the opening: besides T
(128 MiB at 100,000 events) it holds only bounded working buffers, and the
whole process, T included, peaks at about 242 MiB at 100,000 events with a
step budget of 5 ({{status}}). The wire format does not depend on how the
prover uses memory: from the same random tape the streamed prover emits the
same bytes as a prover that holds the whole codeword and its Merkle tree.

# Conventions and Definitions

{::boilerplate bcp14-tagged-bcp14}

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
table. The capture device and prover MUST use the same row and slice-address
encodings: the authenticated records name those rows and slices.

## Content Array and Content Class

The witness content array has declared length C, a power of two between
64 and 2^24, and MUST be valid UTF-8 as a whole. Its first L0 bytes are the
initial document. Each insertion names a slice by its offset B and length
L, with the bounds and scalar-boundary checks of {{relation}}. The content
class is a capacity, not a claim that the array was allocated minimally.
The relation places no append-order, deduplication or zero-padding
condition on this array. The content checkpoint authenticates every byte
of the absorbed prefix, including bytes no edit reads ({{binding}}).

For reproducible capture, the reference implementation uses the following
allocation convention. Start with the initial document. For each
replacement with nonempty `inserted`, append `inserted` unless an identical
byte string was appended earlier, in which case reuse the earlier offset.
Before the first event, before each event whose index is a checkpoint count
and after the last event, pad with zero bytes to a multiple of 168. Choose
the smallest power of two C at least 64 and at least the resulting length,
then zero-pad to C. Every inserted string and the initial document are
valid UTF-8 and zero bytes are ASCII, so this convention gives a valid
UTF-8 array. A capture implementation using another allocation policy must
still satisfy all relation limits and authenticate the actual slice
addresses and content. A verifier MUST NOT infer the allocation convention
from proof acceptance. Canonical row allocation, record encoding and
record-block zero padding remain requirements of the relation.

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
names a differing index j, with 0 <= j < L, and the encoding checks one
byte pair. The index need not be the first difference. It is auxiliary
advice, omitted from the event record; choosing another differing index
does not change the edit or its checkpoint values.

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
every semantic input to the replay, so the record chain authenticates the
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
  records in order followed by six zero bytes; before record n for each
  distinct checkpoint count n, and at n = E, a partially filled block is
  completed with zero records. An empty or already full block adds no
  block, and repeated counts do not absorb again;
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
between them. Record-chain values likewise repeat at repeated checkpoint
counts; a flush only absorbs a partially filled block. Equal h values can
therefore reveal that two checkpoints have the same private count.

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
prefix when the device follows a single-session capture policy: a verifier
given checkpoints 0 .. m expects `final = 1` on checkpoint m and 0 on every
other. Each indexed message must have been signed; this is not a signature
on an atomic list and does not prevent a malicious key holder from signing
conflicting sessions ({{binding-security}}).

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
* the device's Ed25519 public key ({{signatures}});
* the live row count nb of the final piece table and the row count RB of the
  record chain, the two sizes of the relation description that no other
  statement field gives ({{description-inputs}}).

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
encoding of {{opening-conv}}. The prover commits to a single oracle T of 2^l
field elements. Its bits are also read as a multilinear polynomial in l + 7
variables, the 7 low variables indexing bits within an element. T is
committed with the masked BaseFold channel of {{opening}}, which
interleaves the message with an equal-length random mask (compare {{D25}}):

* exactly one zero-knowledge oracle;
* Reed-Solomon rate 1/2;
* the query count specified in {{opening-params}}, which sets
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
`c_1 = claim + c_2 + ... + c_d`. Variables are bound low to high. The
final claim `f(P) + rho*g(P)` becomes a claim on T plus a claim on the mask
cells. The constant coefficient cancels in `s(0) + s(1)` over this field;
including it in the recovery of `c_1` is an interoperability error. In each
round the verifier MUST update `claim = sum_(i=0)^d c_i r^i` after sampling
that round's challenge r.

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
at least one relation, in domain order. Define the following field element
as an integer in the encoding of {{opening-conv}}:

~~~
a = 0x0dcb364640a222fe6b8330483c2e9849
~~~

It satisfies `a^8 + a^4 + a^3 + a + 1 = 0`. For an 8-bit integer b,
`embed(b) = sum_(i=0)^7 bit_i(b) a^i`. The ordered domain `D || E` is
`embed(0), ..., embed(127)`, with D its first 64 points and E the other
64. This fixes the particular embedding, not merely the subfield. For
any ordered domain U, `L_U,i(z) = prod_(j != i) (z + U[j]) /
(U[i] + U[j])`; thus `L_i = L_D,i` and `L128_i = L_(D||E),i`.
Values at a domain point use the corresponding unit vector, so no
inverse of zero is required. With `Op(X, w) = sum_i L_i(X) bit_i(Op_w)`
over the constraint words and a point `r` of `log_n` coordinates,
`R(X) = sum_w eq(r, w) (A B + C)(X, w)` vanishes on `D` for an honest
witness. The mask cells of one AND-check are, in order, `M` (64 cells),
`r_A, r_B, r_C`, and a staircase of `log_n` variables and degree 5.

1. The verifier fixes `r`: its first `min(log_n, 3)` coordinates are the
   constants `a, a^2, a^4`, respectively; the remaining
   `max(log_n - 3, 0)` are sampled.
2. The prover sends the 64 values `R(x) + M_x` for `x in E`, in domain order.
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

1. Use the lookup's `gamma`, `alpha` from the joint challenge block.
   Immediately after the row-0 claim and before any lookup message, the
   verifier squeezes 48 consecutive field elements: `gamma_i, alpha_i`
   for the 24 lookups in description order. There is no prover message
   between these samples. Store all pairs and consume each at its lookup;
   do not resample challenges for the `.repeat` executions.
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
wiring claim then its AND-check claim; for each chain domain its top
claim, the D-side consistency claim then the final sumcheck claim for
rounds 12 down to 1, then its bottom claim; the row-0 claim, if present;
then for each lookup its `N` layer claims and its leaf claim. Every claim is `<T_bits, w> = v` for a weight vector
`w` over the `2^(l+7)` bit positions of T: a cell term of scale `k` weights
bit `b` of its element by `k basis(b)`, so it equals `k` times the element;
a committed read weights the bit holding row `z` of the column by
`eq(p_lo, floor(z / 64)) L_(z mod 64)(z_axis)` times its coefficient, the
shifted read one row up. The batching of {{batching}} needs `W(P)`,
the multilinear extension of `sum_i mu^i w_i` at the bound point; any
decomposition of the weight vectors into rank-one terms gives the same
value.

After the batching rounds the verifier holds the point `P` of `l + 7`
elements, the value `t = T_bits(P)` and `beta` ({{batching}}). The
commitment-order point `Pc` keeps the 7 bit coordinates and sets
`Z[k] = P[7 + (l-1-k)]` for `l-1-k < 12` and `1 + P[7 + (l-1-k)]` otherwise,
for `0 <= k < l` ({{layout}}). The ring switch of {{ringswitch}} on
`(t, Pc)` ends in the claim `C_rs` and the transparent function `Q_rs` on
the committed message. Two relations are then queued on the one oracle, in
this order: the ring-switch relation, with claim `C_rs` and transparent
`Q_rs`, and the mask relation, with claim `beta` and the transparent `Q_1`
of {{opening-finish}}, which carries the staircase weights of the batching
mask on the cells of the batch block. A verifier MUST queue both and MUST
NOT accept on the ring-switch relation alone. The combined opening of
{{opening-finish}} settles both relations together: a relation-batching
challenge, one masked inner product, a masking challenge, a degree-2
sumcheck over `l` variables, the evaluation of the masked message, the
folding rounds with their commitments, the final message and the query
openings.

The text of {{opening}} defines the transcript, the hashes, the Merkle
trees, the Reed-Solomon code and its folding, the fold arities and query
count, the ring switch and the opening, with their byte layout and the
verifier's rejection rules; {{BINIUS64}} is the implementation it was
checked against.

## Arithmetization of the Relation {#arith}

The relation is encoded as a step machine over five row domains, to which
the checkpoint binding gadget ({{gadget}}) adds five more:

* STEP: `size(kE + 4)` rows, with the last row required to be PAD,
  where k is the statement's resource-class parameter;
* EVENT: E + 2 rows;
* CONTENT: C rows and the sentinel row C ({{description-rows}});
* FINAL: 2E + 4 memory cells;
* FBYTE: one row per byte of F.

The budget k = 9 fits every history: a replacement costs at most six
non-deletion steps (CUT, split ALLOC, insert ALLOC, LINK and two SEL), each
of the 1 + 2E memory rows dies at most once, each event shrinks at most one
row, an observation costs two steps and the initial selection two, so the
trace has at most 2 + 6E + (1 + 2E) + E steps. This bound counts every
transition of every event class, including the kills and shrinks that
later events cause, and does not depend on payload sizes, which the
content array absorbs; it is an upper bound. The packed relation permits
at most `size(kE + 4) - 1` non-PAD steps: it does not enforce a separate
cutoff at kE + 3 before the power-of-two padding. The reference capture
machine uses the stricter kE + 3 allocation. These bounds must not be
confused when describing which histories fit a resource class. The steps beyond the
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

Read-only lookups into the content, event and final tables are product
identities over GF(2^128) whose multiplicities are committed bit columns
({{packed}}); the width of each multiplicity is fixed by the row counts
({{description-lookups}}).

Every check of the relation is listed by class in {{inventory}}:

* a per-row constraint;
* a transition between consecutive rows;
* a memory access;
* a lookup;
* a structural check fixed by the statement.

A reference checker restates every check over committed columns and
agrees with the reference machine on every mutant of the machine's control
and fuzz suites. The constraint encoding over bit columns, including widths
and ordering, is specified by {{description}} and its normative companion
program.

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

## Relation Description {#description}

The description digest of {{wire}} commits to the structure of the packed
relation: the domains, their columns and column kinds, the relations with
their constant bits, the lookups, the two chains and the row-0 equations. This
section defines that structure as a function of the profile and of ten
declared integers, and nothing else: no history, witness, individual
checkpoint count, checkpoint value or session identifier enters it. A verifier computes the
description from the statement, hashes it as {{wire}} specifies and compares
the digest with the statement's. The reference program that carries out the
construction is `spec/ietf/echo-relation-description.py` {{ECHO-REPO}}
(SHA-256 `440d7bf294ba889e1fac05f8c8e36d2ea49a997a314ab7b5363c053e4ed80d7f`;
the same source is `experiments/echo-wave62-description.py`). It takes the ten
integers as a JSON object and prints the digest; `--vectors FILE` checks
a vector file such as `spec/ietf/vectors/echo-description-shapes.json`.

### Declared Inputs {#description-inputs}

| Symbol | Meaning | Declared by |
|---|---|---|
| E | event count, 0 .. 100,000 | statement ({{relation}}) |
| C | content class, a power of two, 64 .. 2^24 | statement |
| k | step budget, at least 1, with `rows(STEP) <= 2^20`; when E = 0, k does not change the description | statement |
| \|F\| | length of the final text F in bytes, 0 .. 2^20 | statement |
| P_a, P_f | anchor and focus positions in F, each 0 .. \|F\| | statement (final selection) |
| foc | the final selection's focused flag, 0 or 1 | statement |
| N | number of checkpoint values m + 1, 1 .. 2^20 - 1 | statement (the list `h_0 .. h_m`) |
| nb | number of live rows of the final piece table ({{piece}}): the rows with `alive` set when the replay ends; 0 iff \|F\| = 0, otherwise 1 .. min(\|F\|, 2E + 1) | this section |
| RB | number of rows of RBLK, a power of two with `size(ceil(E / 9) + 2) <= RB <= size(E + 2)` | this section |
{: title="Inputs of the relation description"}

nb is the number of runs of F that come from distinct live rows; the FBYTE
flag column ({{inventory}}) marks the first byte of each, so its sum is nb. RB is
`size(n_blocks + 2)` ({{description-rows}}), where `n_blocks` is the number
of 168-byte blocks of the record stream of {{binding}}. Both are statement
inputs in the sense of {{relation}}: the prover sends them with the statement,
as it sends the checkpoint signatures. The statement bytes of {{wire}} are
unchanged, since the digest binds them: a verifier that derives the
description for a wrong nb or RB obtains a digest different from the
statement's and rejects. The RB bounds hold because a block holds at most
nine records and every block holds at least one, so `ceil(E / 9) <= n_blocks
<= E`; a wrong RB inside them is caught by the digest.

The ten inputs travel with the export as one object `shape` with exactly the
keys `E`, `C`, `final_len`, `step_budget`, `checkpoints`, `anchor`, `focus`,
`focused`, `live_pieces` (nb) and `record_rows` (RB), each a non-negative
integer; the export's own `step_budget` MUST equal the shape's. A verifier
MUST reject a `shape` with another key or outside the bounds above, derives
the description from it, and reads the public fields against it: the final
text F is the FBYTE field `F` on rows `[0, |F|)`, the checkpoint values the
CKPT rows `[0, N)` ({{wire}}), and a value on any other row is an error.
The length of F is checked one way only: the field `F` cannot tell trailing
zero bytes of F from padding, so the zero bytes from |F| on are not checked
against the text; |F| is bound through the digest, which depends on it.


The relation is defined only when the inputs satisfy the bounds of the table
and `size(kE + 4) <= 2^20`: the clock of the memory argument has 21 bits, so
the STEP domain has at most 2^20 rows. For E = 100,000 this allows k <= 10.
A statement outside the bounds has no relation and a verifier MUST reject it.
The bounds on nb and on P_a and P_f restate what the relation enforces; a
statement that violates them has a description that no witness satisfies.

### Domains, Rows and Widths {#description-rows}

Let `size(x) = max(128, 2^ceil(log2 x))` and `bitlen(x)` the number of bits
of x. The twelve domains, in the byte order of their names, are:

| Domain | Rows | Role |
|---|---|---|
| cblk | `size(floor(C / 168) + 2)` | content chain |
| cfin | 2048 | fin block of the content chain |
| ckpt | `size(N + 1)` | checkpoints |
| content | `size(C + 1)` | content array, its sentinel row C, padding |
| dfa | 4096 | UTF-8 transition table (public) |
| event | `size(E + 2)` | init row, E records, done row |
| fbyte | `size(max(\|F\|, 1))` | one row per byte of F |
| final | `size(2E + 4)` | R = 2E + 1 cells, HEAD, TAIL, DUMMY |
| lkpub | 128 | CONTENT sentinel and TAIL view row (public) |
| rblk | RB | record chain |
| rfin | 2048 | fin block of the record chain |
| step | `size(kE + 4)` | execution followed by PAD; last row must be PAD |
{: title="Domains and row counts"}

(The STEP domain's rounded capacity is the enforced execution bound;
kE + 3 is the reference machine's unrounded allocation. The CONTENT bullet counts the array; the domain
holds C rows, the sentinel row and padding.)

Widths, in bits: positions, lengths and addresses into the content array
`WP = 25`; cells `WR = 18`; the clock `WT = 21`; the event index `WE = 17`; a
content byte with its unset marker 9; the automaton state 4. The cell, HEAD,
TAIL and DUMMY addresses are `R = 2E + 1`, `R`, `R + 1`, `R + 2` with the
cells numbered from 0. Two more widths follow the rows: `w_a = log2(RB)`
(the record chain's row index and CKPT's `a`) and `w_b = log2(rows(cblk))`
(the content chain's row index, CKPT's `b` and CONTENT's block column).
The multiplicity width of each lookup is in {{description-lookups}}.

### Construction {#description-construction}

The description is built from five gadgets on forms ({{packed}}), every one a
fixed expansion into columns and relations; columns are numbered in the order
the construction creates them in their domain.

* `commit(x)` appends a committed column; `field(x, w)` appends the columns
  `x.0 .. x.(w-1)`. `range(x, lo, hi)` appends a public column that is 1 on
  rows `lo <= z < hi`; an empty range is stored as `(0, 0)`.
  `tfield(x, w)` appends the public columns `x.0 .. x.(w-1)`, bit `i` of the
  public field `x` ({{description-instance}}). A column made by `range` has
  column kind 1, one made by `tfield` kind 2 with its bit and the index of
  its field among the domain's field names in byte order.
* `relate(A, B, C)` appends the relation `A AND B = C`. `const(v, w)` is the
  list of the w forms that are the constant bits of v, low bit first.
  `eq(g, xs, ys)` appends, for each i in order, `g AND (xs_i XOR ys_i) = 0`.
* `prod(a, b)` commits p and appends `a AND b = p`.
* `add(xs, ys, c_0)` commits, for each i, the carry `c_(i+1)` and appends
  `(xs_i XOR c_i) AND (ys_i XOR c_i) = c_(i+1) XOR c_i`; the sum bit is
  `xs_i XOR ys_i XOR c_i`. `sub(xs, ys)` is `add(xs, NOT ys, 1)`; its final
  carry is 1 iff `xs >= ys`.
* `nonzero(xs)` commits `o_i` for i >= 1 and appends
  `o_(i-1) AND xs_i = o_(i-1) XOR xs_i XOR o_i` with `o_0 = xs_0`; it
  returns the last `o`.

A form is the set of its reads and a constant bit; XOR cancels equal reads,
and a form is written with its reads sorted by (column, shift) in the
description. The next-row form `x'` reads every column of x at shift 1.

The construction runs in this order, each step appending to the domains it
names: STEP; EVENT, with its register and end columns; CONTENT; FINAL and
FBYTE; the final-selection scalars on EVENT; the lookups EVENT, CONTENT, VIEW,
FB and DFA, which create the public domains DFA and LKPUB; the checkpoint
binding gadget ({{gadget}}): RBLK, CBLK, CKPT, the record-image and block
columns it adds to EVENT and CONTENT, RFIN and CFIN, and the lookups REC,
FLUSH, HCHK, GCHK, ENDCK and CBYTE; the row-0 equations; MEMORY. The steps
are the functions `build_step`, `build_event`, `build_content`,
`build_final`, `build_scalars`, `attach`, `build_binding` and `memory_spec`
of the reference program, which also fixes the order of the gadget calls
inside each step; the program is normative for them. Everything in them that
depends on the declared inputs is in this section.


Where each input enters:

| Input | Enters |
|---|---|
| E | rows of STEP, EVENT, FINAL; R = 2E + 1 and the addresses HEAD, TAIL, DUMMY in `PAD addr`, `addr!=HEAD`, `addr-R`, `q!=TAIL`, FREE, `initial selection`, the `nh` tests of the selection and record images; `E-ne` (E), `last e` (E + 1), `ends at E` (E), `n_m = E` (E); the MEMORY coordinates (clock HEAD + 1, TAIL) and public runs: free cells (start 1, count R - 1, only when E >= 1), TAIL, DUMMY |
| C | the sentinel constant of every content slot (`pos`, `shrink`, `dbyte`, `noop`, `L0start`, `Bstart`, `BLstart`), `L0<=C`, `C-(B+L)`, `a-C`; rows of CONTENT, CBLK and `w_b` |
| k | rows of STEP, and through them the EVENT and CONTENT multiplicity widths (E also enters the CONTENT width through rows of EVENT) |
| \|F\| | `Fn-(rank+len)`, `doc = \|F\|`, `totals (last live)`, `totals (last dead)` (\|F\|); rows of FBYTE |
| P_a, P_f | `sel0.P-k`, `sel1.P-k` (the position as 25 constant bits); the relation `sel0 not HEAD` (`sel1 not HEAD`) is present iff P_a (P_f) is nonzero |
| foc | the constant bit of the relation `focused` |
| N | rows of CKPT |
| nb | `totals (last live)` and `(last dead)` (nb), `flags = live` (nb) |
| RB | rows of RBLK, `w_a`; because CKPT's columns follow `a` and `b`, the column indices of CKPT's fields and of the row-0 terms that read `sess` |
{: title="Dependence of the description on the declared inputs"}

### Lookups {#description-lookups}

A lookup lists coordinate sets, queries and table segments ({{wire}}). Each
table segment has a valid column and coordinates, and the lookup commits for it
`k` multiplicity columns `lk.m.T.s.j` in the segment's domain; every query's
coordinate list starts with the constant 1, and the segment's with its valid
column. The multiplicity width k of a lookup is: VIEW 2; FB, REC, FLUSH and
CBYTE 1; EVENT `bitlen(rows(STEP))`; CONTENT `bitlen(4 rows(STEP) +
3 rows(EVENT) + rows(FBYTE))`; DFA `bitlen(rows(CONTENT))`; HCHK, GCHK and ENDCK
`bitlen(rows(CKPT))`. The lookups, in order, are (the coordinate count includes
the leading valid column or constant). After this list, append a second
copy of each lookup in the same order with name `NAME.repeat`, reusing its
columns, forms, multiplicities and public runs. Allocate separate mask
cells and execute it with fresh challenges:

| Lookup | Table segments (domain: valid, coordinates) | Queries (domain, gate) | Width |
|---|---|---|---|
| EVENT | event: `lk.VALID`; event index, kinds, `cr ck removed B L j`, `flag has_sel foc`, `s0 .. s3`, `nzL`, `rep*fd` | STEP, every row | 254 |
| CONTENT | content: `ACTIVE`; address, byte, start. lkpub: `VALID_CSENT`; `csent` | STEP slots `pos`, `shrink`, `dbyte`, `noop`, every row; FBYTE, `ACTIVE`; EVENT slots `L0start`, `Bstart`, `BLstart`, every row | 36 |
| VIEW | final: `ACTIVE`; cell, rank, eligible. lkpub: `VALID_VTAIL`; `vtail` | FINAL, eligible; FINAL, `HEAD_ROW`; EVENT, `sel0.gate`; EVENT, `sel1.gate` | 45 |
| FB | fbyte: `ACTIVE`; index, address, flag | FINAL, eligible | 52 |
| DFA | dfa: `VALID`; state, byte, next state | CONTENT, `ACTIVE` | 17 |
| REC | event, for slot j = 0 .. 8: segment `rep`, then `obs`; each with the index `rk.ij`, j (4 bits) and the 144-bit image of the record | RBLK, slot j gated by `q_j` | 166 |
| FLUSH | ckpt: `VALID`; n | RBLK, `active XOR q_8`; the next cursor | 18 |
| HCHK | rblk: `TAG XOR active`; row index (`w_a`), next cursor, the 256 output bits | CKPT, `VALID`; `a`, n, `h` | `274 + w_a` |
| GCHK | cblk: `TAG XOR ACTIVE`; row index (`w_b`), output bits | CKPT, `LAST`; `b`, `g` | `257 + w_b` |
| ENDCK | event: `FIRST XOR REC`; index, `end` | CKPT, `LAST`; n, `end` | 43 |
| CBYTE | content: `ACTIVE`; `cb`, `ct`, byte | CBLK, `ACTIVE`, for each offset t = 0 .. 167; row index, t, block byte t | `17 + w_b` |
| MEMORY | two sides, below | | 108 |
{: title="Lookups"}

CONTENT's ungated queries are the four content slots of STEP and the three
content slots of EVENT (`L0start`, `Bstart`, `BLstart`), in that order with
FBYTE's gated query between them. A slot that a row does not use holds the
sentinel address C, so that row queries the public sentinel row of LKPUB. The
EVENT slots carry the AIR's checks that a replacement starts and ends on
scalar boundaries (`start[B]`, `start[B + L]` and the start bit of L0): the
local relations of EVENT force the slots' start bits to 1, and only the
lookup ties the slots' address, byte and start bit to the content array.

MEMORY is the offline-memory multiset `RS = WS` with coordinates (address 18
bits, value 69 bits, timestamp 21 bits); the value is `rv0 rv1 rv2` of 25, 25
and 18 bits and `rv3`. Side 0 holds the reads: STEP, every row
(`addr rv rts`); FINAL, gated by `ACTIVE` (`cell v ts`). Side 1 holds the
writes: STEP, every row (`addr wv clk`); the two initial writes of HEAD and of
row 0 as prefix blocks of 128 STEP rows gated by `FIRST`: HEAD with value
`(0, 0, 0, 1)` when L0 > 0 and `(0, 0, TAIL, 1)` otherwise, timestamp
HEAD + 1, and row 0 with value `(0, L0, TAIL, 1)` when L0 > 0 and the free
value otherwise, timestamp 1. Where the two cases of a value bit differ, the
coordinate is `ev.nzL` (L0 != 0) or its complement; the L0 bits are the
`ev.L` columns. The public runs are the rows `(a, value, a + 1)` for the free
cells a = 1 .. R - 1 (no run when E = 0), for TAIL and for DUMMY. The free
value is `(2^25 - 1, 0, 2^18 - 1, 0)`; TAIL and DUMMY carry
`(0, 0, 2^18 - 1, 1)`. In the description each run's address is the coordinate
bits `[0, 18)`, its value the next 69 bits, and its timestamp the 21 bits from
bit 87, equal to the address plus 1.

### Chains and Row-0 Equations {#description-row0}

RBLK and CBLK are the two chains. A chain lists the column of `in.0` (the 1,600
`in` columns are the first columns of the domain, the 1,344 `block` columns
follow at index 1,600) and the fin domain, RFIN for RBLK and CFIN for CBLK,
whose one committed column is `fin`.

The row-0 equations are generated in this order; each is one XOR of row-0 bits
with a constant:

1. for RBLK, then CBLK: for c = 0 .. 1343, `in.c XOR block.c = 0`; for
   c = 1344 .. 1599, `in.c = 0`;
2. for each byte b = 0 .. 167 and bit i = 0 .. 7, with `x = 8b + i`:
   * RBLK `block.x`: for b < 21, equals bit i of byte b of
     `"echo-bind-v3/genesis" || 0x00`; for 21 <= b < 53, equals
     CKPT `sess(t div 8).(8 (t mod 8) + i)` with t = b - 21; for
     53 <= b < 85, equals CBLK `block.(8 (b - 32) + i)`; for 85 <= b < 89,
     equals EVENT `L.j` with `j = 8 (b - 85) + i` when `j < 25`, else 0; for
     b >= 89, equals 0;
   * then CBLK `block.x`: for b < 21, equals bit i of byte b of
     `"echo-bind-v3/content" || 0x00`; for b >= 53, equals 0; for
     21 <= b < 53 no equation (the blind).

The equations that equal bit 1 are the `n_constants` of the description. The
row-0 terms read the columns by index, so they depend on RB and C only through
the index of CKPT's `sess0.0`, which is `565 + w_a + w_b`.

### Instance Data {#description-instance}

The instance of {{wire}} is also a function of the inputs, with the statement
data. The row ranges `[lo, hi)`, one per range column, are:

| Domain | Ranges |
|---|---|
| step | `FIRST` [0, 1); `NOT_LAST` [0, rows - 1); `LAST` [rows - 1, rows) |
| event | `FIRST` [0, 1); `REC` [1, E + 1); `DONE_ROW` [E + 1, E + 2); `REC_NEXT` [0, E); `LAST_RECORD` [E, E + 1); `lk.VALID` [0, E + 2) |
| content | `FIRST` [0, 1); `ACTIVE` [0, C); `END` [C, C + 1) |
| final | `SPECIAL` [R, rows); `ACTIVE` [0, R + 3); `HEAD_ROW` [R, R + 1); `LAST_CELL` [R + 2, R + 3); `NOT_LAST` [0, rows - 1); `FIRST` [0, 1) |
| fbyte | `ACTIVE` [0, \|F\|); `FIRST` [0, min(\|F\|, 1)); `NEXT_ACTIVE` [0, max(\|F\| - 1, 0)); `LAST_BYTE` [max(\|F\| - 1, 0), \|F\|) |
| dfa | `VALID` [0, 4096) |
| lkpub | `VALID_CSENT` [0, 1); `VALID_VTAIL` [1, 2) |
| rblk | `TAG` [0, 1) |
| cblk | `TAG` [0, 1); `ACTIVE` [1, floor(C / 168) + 1) |
| ckpt | `VALID` [0, N); `FIRST` [0, 1); `LAST` [N - 1, N) |
{: title="Row ranges"}

An empty range is `(0, 0)` with `neg = 0`; every range here has `neg = 0`.

A public field is encoded canonically. For an array v of n values below 2^w,
one per row, let `offset = v[0]`, let `upto` be the least z with
`v[z] != (z + offset) mod 2^w` (n if none), and if `upto < 64` let both be 0.
Let `r[z] = v[z] XOR ((z + offset) mod 2^w)` for `z < upto` and `v[z]`
otherwise, `start` the first z with `r[z] != 0` (0 if none) and `values` the
run `r[start] .. r[last nonzero]` (empty if none). The width w is the number
of bit columns of the field. The fields and their arrays are:

| Domain | Field (w) | Array |
|---|---|---|
| step | `clk` (21) | `(2E + 5 + z) mod 2^21` |
| event | `lk.idx` (17); `rk.i0 .. rk.i8` (17) | z; `(z - 1 - j) mod 2^17` |
| content | `lk.addr` (25) | z |
| final | `cell` (18) | z for z < R + 3, else 0 |
| fbyte | `idx` (25); `F` (8) | z; byte z of F, 0 beyond \|F\| |
| dfa | `dfa` (16) | the named constant `UTF8-DFA-RFC3629` |
| lkpub | `csent` (35); `vtail` (44) | row 0: `C + 1023 * 2^25`; row 1: `(R + 1) + \|F\| 2^18 + 2^43` |
| rblk | `rk.idx` (`w_a`) | z |
| cblk | `ck.idx` (`w_b`) | z |
| ckpt | `h0 .. h3`, `g0 .. g3`, `sess0 .. sess3` (64) | word i of `h_k` at row k; of `g` at row N - 1 only; of the session at row 0 only (little-endian 64-bit words) |
{: title="Public fields"}

A field is 0 at the rows its array does not list. The `cell` field is a list
for R + 3 < 64, that is E <= 29, and a ramp otherwise; F is a ramp only when it
begins with at least 64 bytes each one more than the last, modulo 256.

### Test Vectors

`spec/ietf/vectors/echo-description-shapes.json` lists the declared inputs and
the description digest of seven fixture statements, among them those whose
digests {{status}} lists. The reference program regenerates each digest with
`--vectors` on that file.

# Proof Format {#wire}

The Fiat-Shamir transcript ({{opening-transcript}}), using a SHA-256
hash-based challenger, is serialized as the proof byte string. Prover
messages are appended in protocol order, and challenges are sampled from the
transcript state. Field elements occupy 16 bytes and Merkle roots 32 bytes.
The transcript, the ring switch and the opening data are defined in
{{opening}}.

Before any message, the transcript observes the statement bytes. For the
packed relation of `echo-relation-native` (the arithmetization of
{{arith}} as bit columns, {{ECHO-REPO}} `experiments/wave61-native-prover`)
they are, with `u64le` a little-endian 64-bit integer and `u8` one byte:

~~~
layout      = "ECHO-wave61-native-step1" || u64le(l)
              || u64le(log_inv_rate) || u64le(12) || u64le(13)
              || u64le(extra_cells)
base        = layout || description_digest || device_key || instance
statement   = base || zero_bytes(p) || "ECHO-r8-salted-opening-1"
p           = (-len(base) - 24) mod 16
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
determined by the profile and by ten declared integers (E, C, k, the length
of F, the two final positions, the focused flag, the checkpoint count, the
live row count nb and the record chain row count RB), by the rules of
{{description}}; its digest therefore differs between statements of
different shapes and is not one constant per profile. A verifier MUST NOT
take the description from the prover: it MUST derive the description for
the statement's declared inputs, or hold the digests of the shapes it
accepts, and MUST reject any other digest.
Two identifiers are therefore in play: the profile identifier names the
family (the semantics of {{history}} and {{piece}}, the binding, the proof
system and the layout rules of this document), and the description digest
names one instance layout, a deterministic function of the profile and of
the ten declared inputs of {{description-inputs}}. A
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
is the end of CKPT's VALID column, the row range `[0, m + 1)`. The row-0
equations ({{gadget}}) read the session from row 0 of the `sess` columns;
their constants do not depend on it. A row-0 equation `e` is the XOR of the listed row-0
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
| joint lookup challenge block | none | 48 consecutive field elements, paired in lookup order |
| per lookup | 2 roots; per layer j < N: G, v_j rounds of 5, e0, e1; h1 | stored gamma, alpha; r0; per layer: rho, v_j round challenges, r; c_w |
| batch | G; l + 7 rounds of 2 (c0, c2); beta | mu; rho; l + 7 round challenges |
| ring switch | 128 values | 7 |
| opening | sigma; `l` rounds of 2 (a0, a1); v; `l` rounds of 1 (b) with the fold roots after the rounds of {{opening-params}}; then the advice of {{opening-merkle}}: for the committed tree and each fold tree a layer, then per query a leaf and its path; the terminal vector | eta; psi; `l` round challenges; `l` round challenges; 232 query indices of `l + 1` bits |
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
2. derives the relation description from the statement's declared inputs
   ({{description}}), rejecting inputs outside their bounds, and the
   placement and the layout from the statement alone, and recomputes the
   statement bytes ({{wire}});
3. replays the transcript of {{packed}}: for each constrained domain the
   univariate extrapolation, the sumcheck rounds and the wiring claim; for
   each chain domain the top claim on the shifted `in` and `block` columns
   and the fin column, then per round the 128 sent values, the sumcheck and
   the three revealed operands, down to a claim on the committed `in`
   columns; the row-0 claim; the single joint lookup-challenge block; for
   each lookup the public factor, the root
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
* a verifier (`experiments/wave62-verifier`) written from this document,
  with separate transcript, ring-switch, Merkle and FRI implementations.
  Its portable field kernel adapts the pinned upstream GHASH arithmetic,
  crediting RustCrypto and BearSSL; a separate bit-serial oracle checks it.
  It depends on no Binius crate;
  its external libraries are anyhow, Ed25519, SHA-256 and JSON, with optional
  wasm-bindgen for the browser binding. The prover
  also calls this verifier's opening code for its salted-format self-check;
  its protocol-level proof generation remains separately implemented;
* a signer for the fixtures (`echo-wave62-device-sign.py`), which stands
  in for the capture device with a test key derived from the session.

The Rust implementation covers the oracle commitment and ring switch, claim
batching, the masked product GKR, the masked zerocheck, the composite
protocol, and the packed relation protocol of {{packed}} over the exported
relation: its twelve domains and twenty-four lookups, the two Keccak chains of
the checkpoint binding gadget ({{gadget}}) by the chain protocol of
{{chainproto}}, the row-0 claim, and the checkpoint signatures of
{{signatures}}. Its 77 tests include tamper, truncation, statement-binding
and signature controls, and the archived control suite rejects nineteen altered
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
included. It derives the relation description from the export's declared
inputs by the rules of {{description}}, written from that section and its
companion program by a worker that did not read the exporter or the
prover, and accepts a proof only if the derived description and the
derived public columns equal the export's; it holds no list of digests. It
was initially written with the Keccak wiring derived from {{FIPS202}} rather than
copied, and its tests check that wiring against a reference round and the
Keccak-f zero vector. The earlier r7 verifier derived the descriptions of the five fixture
statements below and of seven statements withheld from its author (worst-case
histories of 5, 64 and 300 events, prefixes of 37 and 400 events of the
mixed fixture, and two histories at checkpoint-schedule boundaries), and
accepted the prover's proofs for all twelve. Current r8 has five whole-proof
vectors and seven description vectors. Its verifier rejects a flipped byte
early in the proof, a flipped byte in the opening, an altered checkpoint
value (at the signature step), a flipped signature byte, and an export
whose declared inputs differ in one value from those its relation was
built for. It bounds the untrusted export before sizing anything from it:
the declared inputs by the bounds of {{description-inputs}}, and an export
of at most 2^28 bytes, at most 2^30 rows and 2^16 columns per domain, 2^20
relations per domain, 256 domains, 256 lookups and 2^36 column cells in
all, each limit tested by a unit test; the 100,000-event layouts have about
2^31 cells. The following timings describe archived r7, not r8. Deriving the description takes 2.9 to 3.5 ms at 100,000 events
(median 3.0 ms), outside the verification time below. Adding this separately
measured derivation cost to the native proof and signature checks gives
about 11.1 ms; this is an arithmetic projection, not a measured integrated
deriving verifier. The second verifier's proof and signature check itself
takes about 110 ms at typing k = 5, excluding derivation, comparison,
parsing and process start. Caching a shape alone does not bring that
implementation below 10 ms. The current r8 fixture statements' description
digests are:

~~~
w1 (E = 2, k = 9)
  ea61c7322e4dba471424eefa6eb90b80b2ef1eb1bcb20c6992c4dbdc27f68c84
mixed (E = 1,709, k = 9 and k = 5; both budgets give the same sizes)
  8108397a805c6de804b5982f3211a5e1969e0f70e6e7e06614f57fa40cb995d5
typing-100k (E = 100,000, k = 9)
  06f254c90fd9c9e4437bbd5353e312d547d35a37daaaa4aeef64474ea623d566
typing-100k (E = 100,000, k = 5)
  b4a7043b90fb2846fcdc40ab2cbe2f9793f7667764a6b8b08fc0bb00912d89aa
~~~

Archived r7 measurements on an Apple M4 (10 cores) at rate 1/2 on the relation with the
checkpoint binding gadget and the signed checkpoints, as wall-clock times
with all cores, each the median of five runs in one window (our other jobs
paused, load below 3, and two proofs by a fixed reference binary within
its quiet-machine time before and after the runs); peak RSS is that of the whole process, the
maximum over the five all-core and three single-threaded runs; k is the
statement's step budget. The signature check runs outside the proof and
took 2.54 ms for the 101 typing checkpoints:

| E | k | l | Prove (s) | Verify (ms) | Proof (bytes) | Peak RSS (MiB) |
|---|---|---|---|---|---|---|
| 2 | 9 | 16 | 0.063 | 2.7 | 447,776 | 48 |
| 1,709 | 9 and 5 | 19 | 0.145 and 0.141 | 3.3 | 609,776 | 81 |
| 100,000 | 9 | 24 | 4.52 | 5.7 | 964,544 | 395 |
| 100,000 | 5 | 23 | 2.47 | 5.6 | 910,528 | 242 |
{: title="Archived r7 prover and verifier (final7)"}

Current r8 measurements use the separate `r8final1` window, with the same
sample counts and calibration thresholds. Opening calibration was
1.98/2.01 seconds; closing calibration was 1.95/1.94 seconds. Every measured
prover run uses fresh randomness, ChaCha20 for the algebraic mask and
independently keyed AES salts. No run retried the rank guard. The
independent verifier accepts all 25 honest runs and rejects all seven
corruption controls. Deriving verification below includes description
derivation and comparison, signatures, the rank guard and every proof
check; it excludes JSON parsing and process startup. These are measured
sums within each verifier run, not sums of separate experiments.

| E | k | l | Prove (s) | Deriving verify (ms) | Proof (bytes) | Peak RSS (MiB) |
|---|---|---|---|---|---|---|
| 2 | 9 | 17 | 0.139 | 118.6 | 594,336 | 61 |
| 1,709 | 9 | 19 | 0.281 | 126.8 | 757,456 | 91 |
| 1,709 | 5 | 19 | 0.282 | 126.8 | 757,456 | 87 |
| 100,000 | 9 | 24 | 10.19 | 287.6 | 1,216,144 | 402 |
| 100,000 | 5 | 23 | 4.85 | 272.9 | 1,160,240 | 255 |
{: title="Current r8 prover and independent verifier (r8final1)"}

The r8 typing profile at k = 5 meets the 256 MiB memory target, but misses
the 3-second prove, 10-millisecond verify and 1-MiB proof targets. At k = 9
it misses all four. The security repairs are protocol changes and their
cost must not be hidden by quoting r7 measurements. Raw samples, binary
hashes and the copied harness are under
`research/checkpoints/echo-progress-20261030/wave62-bits/bind-measure/r8final1-*`.
The table is generated by `research/paper/make-figures.py`, which also
writes the paper's number macros.

# Security Considerations {#security}

## Threat Model and Claim

The prover and the capture device MAY collude. The adversary may choose the
device key, blind, initial document, events, checkpoint counts and every
witness cell, sign arbitrary checkpoint messages, and make adaptive
Fiat-Shamir queries. No device-side validation is a security assumption of
the editing relation. The verifier chooses the accepted profile and limits,
derives the description, checks the signatures, and applies every proof
check. A prover that bypasses an honest witness generator is in scope.

The intended cryptographic claim is knowledge of a witness satisfying
{{relation}} for the accepted public statement. Its semantic consequence
is a valid canonical editing history leading to F and its final selection,
with the specified checkpoint values. It does not imply capture of real
input, human authorship, truthful timestamps, or honesty of the signer.
A compromised device can fabricate a valid history and sign its values;
acceptance of that history is expected. A malformed history must still
fail the relation, even when every signature is valid.

This version does not establish that intended claim at a 96-bit security
level. Revision r8 repairs the reproduced record-trailer mismatch and the
local lookup multiplicity bound. Deterministic semantic refinement and
chosen-blind binding are conditional arguments requiring independent review.
The shared-compression arguments below are conditional on their explicit ideal
model and the full-vector premises; fixed SHA-256 and Keccak are not proved
ideal. A fixed-budget failure probability and a work-per-success security level
are different quantities; the component bounds below do not certify total
96-bit security. The arguments separate
proved elementary steps, conditional reductions and unproved obligations.
The experimental status is substantive; these are blockers to a security
claim, not editorial qualifications.

## Interactive Soundness {#soundness}

Let q = 2^128. For a nonzero polynomial of total degree d evaluated at
independent uniform field challenges, the zero probability is at most d/q.
This follows by induction on the number of variables from the fact that a
nonzero univariate polynomial has at most its degree many roots. The
polynomial must be fixed before its challenges are sampled. Applied to
committed oracle values, this gives the following local reductions:

* A degree-d sumcheck with v variables carries a false sum to a true final
  evaluation with probability at most vd/q. In each round, two distinct
  degree-d polynomials agree at a uniform challenge with probability at
  most d/q; union over the rounds. A staircase mask is fixed by the
  commitment, and its evaluation is checked in the final oracle relation.
  Combining the mask claim costs at most another 1/q. Omitting that final
  relation would invalidate this reasoning.
* Batching k unequal scalar claims with weights `1, mu, ..., mu^(k-1)`
  hides a nonzero residual with probability at most (k-1)/q. Row-0
  equations and operand wiring use the same polynomial argument, with
  their actual highest exponent. W(P) = 0 is rejected, not divided by.
* An AND-check's three fixed coordinates do not supply random soundness
  bits. At each bit position in D, their eight equality weights form a
  GF(2) basis of GF(256): the products of `1, a`, `1, a^2` and `1, a^4`
  span `1, a, ..., a^7`. They therefore combine eight Boolean residuals
  injectively. The remaining coordinates contribute at most
  `max(log_n - 3, 0)/q`; the degree-127 univariate reduction contributes
  at most 127/q, followed by the sumcheck and operand-batching terms.
  This argument uses bit-valued constraints; it would not justify these
  fixed coordinates for arbitrary GF(256)-valued residuals.
* Each chain round and lookup-tree layer also requires its univariate,
  sumcheck, wiring and masking terms. These must be counted at their
  actual dimensions. Passing a transcript vector establishes agreement
  with the equations, not their composition with a committed oracle.

### Lookup Multiplicities {#multiplicity-security}

A table row with k multiplicity bits represents an integer from 0 through
2^k - 1. These are adversarial witness bits. The honest generator's check
that they equal the actual query counts is not an additional verifier
constraint. For lookup L, let `Nq` be the number of possible query rows,
`Nt = sum_segments rows_segment (2^k_segment - 1)` plus public table rows,
and a the coordinate width. A conservative bivariate degree bound is

~~~
D_L = max(1, a - 1) * max(Nq, Nt)
epsilon_lookup <= sum_L D_L / 2^128.
~~~

Indeed, `F_x(alpha, gamma) = gamma + sum_i alpha^i x_i` has total degree
at most max(1, a-1). Products on each side have total degree at most this
times their total multiplicity. Distinct bit tuples give distinct monic
linear factors in gamma over the polynomial ring in alpha. Unique
factorization makes their product difference nonzero for unequal integer
multisets. The root bound then applies to the two independent challenges.
The shared nonzero delta cancels; rejecting a zero root is essential.
This is a conservative bound, since it includes inactive rows as potential
table rows and does not exploit further structure.

Revision r8 appends a second execution of each lookup, in the same order,
with `.repeat` appended to its name. It reuses the identical committed
multiplicity columns and tuple forms; its challenges and mask cells are
distinct. All 48 fingerprint challenges are drawn in one verifier block
before any lookup proof message. Sequential repetitions would allow an
adversary to grind the two challenge blocks separately; their product
bound would not be a round-by-round bound. For a fixed false multiset
equality, the joint block must make both fingerprints vanish. Conditional on fixed committed columns and correct sub-protocol
reductions, independent uniform challenges give failure at most
`(D_L/q)^2` for lookup L. The union bound is `sum_L D_L^2/q^2` over the
twelve distinct equalities, not over twenty-four independent statements.

The reproducible ledger `spec/ietf/vectors/echo-soundness-ledger-r8.json`,
made by `spec/ietf/security-bounds.py` from the public descriptions, gives:

| Layout | Negative log2 of lookup union bound |
|---|---|
| w1 | 201.53 |
| mixed, either budget | 187.90 |
| typing-100k, k = 5 | 164.88 |
| typing-100k, k = 9 | 162.88 |
{: title="Repeated lookup bounds, before other components"}

The archived r7 ledger used one fingerprint and gave only 81.94 bits at
k = 5 and 80.94 at k = 9. It had omitted adversarial integer multiplicity
exponents in its original estimate. A small-field control in
`spec/ietf/test-security.py` demonstrates why counting table leaves alone
is insufficient: X and X^16 agree at sixteen points of GF(256).
The repeated fingerprints repair that local bound; they do not establish
knowledge extraction or the Fiat-Shamir theorem below.

### Conditional Interactive Opening {#opening-security}

The argument below concerns {{opening}} with immutable vector oracles
and fresh independent uniform interactive challenges. It permits adaptive
prover messages and uses the actual variable arities, terminal opening
and 232 queries with replacement. It does not replace those oracles by
Merkle roots, establish round-by-round knowledge for the surrounding
relation, or compile the transcript with Fiat-Shamir.

Put N = 2^(l+1), append the terminal arity lt to the configured fold
arities, and call the resulting list `a_0,...,a_(J-1)`.
Put `n_0=N`, `n_(j+1)=n_j/2^a_j`, so `n_J=2`, and
`B_l=sum_j a_j n_(j+1)`. The conditional opening error is at most

~~~
epsilon_open <= (N + B_l + 3l + 2)/q + (3/4)^232.
~~~

Here error means accepting when the first pair has no joint decoding
within N/4 errors, or when either of the two queued linear relations
is false on its decoded message. This is an interactive vector-oracle
statement, not a total 96-bit claim. Since `a <= 2^a-1` for positive
integer a, telescoping gives `B_l <= N-2`. The exact numerators B_l are
4,484,114 at l=23 and 8,948,754 at l=24; the terminal contributions are
18 in both cases. The executable ledger covers every admitted l.

**The mask-line term in the vector-oracle model.** Let N = 2^(l+1),
and let C be the length-N Reed-Solomon code of dimension N/2. Its
minimum distance is N/2 + 1, so t = N/4 is within its unique decoding
radius. For the two fixed committed rows U and V, define joint distance
as the minimum number of positions where either row differs from a
pair of codewords. The Reed-Solomon affine-line proximity gap of
{{DG25}}, Theorem 2.2, implies:
if this joint distance exceeds t, then for uniform psi the probability
that `(1+psi)U+psi V` is within distance t of C is at most N/q.
This applies conditional on any pre-psi interactive prefix: U and V
were fixed at the first commitment, and sigma precedes psi.

When joint distance is at most t, both decodings are unique and the
decoding of every affine combination is their corresponding combination.
Individual decoding alone is insufficient: the union of the rows'
error locations can exceed t. The finite control in
`check-composition-lemmas.py` uses the four-point, dimension-two code
over GF(16). Rows `(1,0,0,0)` and `(0,1,0,0)` each decode to zero at
radius one, but have joint distance two. Exactly four of the sixteen
mask challenges give a word within radius one, attaining N/q. This is
a local illustration, not an attack on r8 or an extraction theorem.

For a jointly close pair, also exclude cancellation at any position
where either row differs from its decoding. The difference after
mixing is a nonzero degree-one polynomial in psi at each such position;
the union bound is at most `(N/4)/q`. Define the mask bad event by cases:
nearby output for a jointly far pair, or any such cancellation for a
jointly close pair. Its probability is at most N/q, rather than the sum
of the two case bounds. Outside this event, a jointly close pair's
error support survives the mix exactly.

**One variable-arity boundary.** Let f have length n, let a be the next
arity, and put `n'=n/2^a`, `t'=floor(n'/4)`. Count an erroneous coset
once if any of its 2^a entries differs from a codeword. Say f is close
at this boundary if some codeword differs in at most t' cosets.
Such a codeword is its unique ordinary decoding: the number of erroneous
entries is at most `2^a t' <= floor(n/4)`. Ordinary proximity alone does
not imply this stronger property.

The coset fold is a multilinear polynomial in a challenges. Evaluating
it at all Boolean challenge vectors is an invertible linear transform
of the coset entries. For one step its two values are `u'=x+t(x+y)`
and `v=x+y`, and the determinant is one; iteration preserves
invertibility. Applying these transforms across cosets takes the
length-n code onto 2^a interleaved copies of the length-n' code, by
the codeword folding identities in {{opening-rs}}. Every list of child
codewords lifts: interleave their message coefficients in the inverse
order. Therefore coset distance is exactly the interleaved distance
after this transform. The tensor proximity gap of {{DG25}} at radius
t' bounds a far f's fold becoming ordinarily close by `a n'/q`.

For a close f, every erroneous coset has a nonzero difference
polynomial of total degree at most a. A union bound over its at most
t' erroneous cosets bounds any cancellation by `a t'/q <= a n'/q`.
Define this boundary's bad event by these two cases. Outside it, a
far word folds to a word farther than t' from every child codeword;
a close word's folded error set is exactly its erroneous-coset set.
The source oracle is fixed before the first challenge in its group.
Intervening scalar messages do not change that oracle. Thus the bound
holds conditional on the preceding interactive prefix, even though the
next oracle may be chosen adaptively after the whole group.

Summing these case bounds over the actual arities, including lt, gives
B_l/q. For the terminal boundary, n'=2 and t'=0. Closeness then means
the terminal vector is itself a codeword. If it is not, outside the bad
event its two folds are unequal and the full terminal check rejects.
If it is, that check forces its decoded final scalar to equal the
Phase-B running claim. The terminal vector is fixed before the first
of its lt challenges; reading it in full later does not change that
order in the vector-oracle model.

**State inside a fold group.** The preceding group bound also has a
local per-challenge interpretation. After h of a fold group's challenges,
retain the `2^(a-h)` remaining coefficient rows on the fixed length-n'
domain. Their interleaved distance is measured at the same radius t'.
If they are far, the next challenge combines two halves of that matrix;
the affine-line gap for interleaved codes {{DG25}} bounds transition to
close by n'/q. If they are close, track their unique decoded rows and
their erroneous columns. At each such column, cancellation of all
remaining coefficients is possible for at most one next challenge,
giving at most t'/q. This explains the sum a n'/q without assuming
that a whole-group error bound holds after arbitrary partial challenges.
For example the nonzero terminal discrepancy `c_0 c_1` vanishes for
every c_1 after c_0=0; the exceptional transition occurred at the first
challenge. The finite control records this case. This state handles one
fold group; it is not a knowledge state for all deferred ECHO claims.

**Consistency and queries.** For each nonterminal source, call a link
consistent if it is close at its boundary, its successor has an ordinary
decoding, and that decoding is the fold of the source decoding.
For the initial pair use joint closeness and the affine mix instead.
An accepting terminal check supplies the final consistent endpoint
outside the bad events. If there is an inconsistent link, choose the
last one. Its successor has a decoding because all later links are
consistent. At that successor domain, the raw fold differs from the
successor decoding in more than n'/4 positions: for a far source this
is the proximity gap; for a close source with the wrong decoded
successor it follows from code distance `n'/2+1` minus at most
floor(n'/4) errors. The same argument at the initial pair uses n'=N.

A query whose projected index hits one of these discrepancies must
reject. To see this, carry the discrepancy against the decoded
successor forward. The verifier either rejects its comparison with the
next raw oracle entry, or that entry itself differs from its decoding.
Its coset is then erroneous; absence of cancellation makes its folded
value differ from the fold of that decoding, which is the next
decoding by consistency. This induction ends at the fully checked
terminal vector. It also covers the initial comparison between the
mixed first-tree entry and the first fold oracle.

Every projected index is uniform on its domain. Conditional on the
whole pre-query transcript, independent queries with replacement miss
this fixed set with probability at most `(3/4)^232`. Duplicate indices
are allowed in this calculation; replacing 232 by a realized distinct
count would describe a different conditioning. If every link is
consistent instead, the final scalar is exactly the multilinear
evaluation at the Phase-B challenges of the decoded mixed message.

**Scalar reductions.** The two queued relations are fixed before eta.
If either is false on the decoded message, their combined claim is
false except with probability at most 1/q. The adversarial sigma is
fixed before psi; a false combined claim mixes with it to a true claim
with probability at most 1/q. Phase A has l degree-two rounds, so a
false mixed inner product reaches a true final evaluation with
probability at most 2l/q. Otherwise passing `sum=v Q(r)` forces v to
be a false evaluation of the decoded mixed message, including when
Q(r)=0: in that case a false final product simply rejects. Phase B has
l degree-one rounds, contributing at most l/q before its final claim
must agree with the decoded message's folded scalar. These events can
be defined against the fixed decoded message without conditioning on
eventual oracle consistency. Their union supplies `(3l+2)/q` and
completes the displayed conditional opening bound.

An emulator with full access to both initially submitted vectors can
uniquely decode them, check that their joint error support is at most
N/4, and recover the message coefficients in the specified order, or
output failure. Unique Reed-Solomon decoding is polynomial time in N.
The argument bounds acceptance with emulator failure or a false queued
relation. It does not provide that access from a Merkle root, nor a
round-by-round state-restoration extractor for the full ECHO relation on
its own; the conditional vector-interface state is given in
{{vector-knowledge}}.

The finite companion checks the fold against direct novel-basis
encoding, far-coset and terminal cases over GF(16), and every nonzero
two-entry error in one coset. A positive cancellation control vanishes
at one challenge; ignoring the no-cancellation event would therefore
invalidate the propagation argument. Exact schedule numerators and
source hashes are in `vectors/composition-lemmas-r8.json`. These checks
support the written argument, which still requires independent review.

### Knowledge State for the Relation Reductions {#relation-knowledge}

This subsection supplies a conditional state invariant for the relation
prefix, through the two queued opening relations. Its reference object
is the unique joint decoding of the two initial immutable vectors,
when that decoding exists within N/4 positions. Undo the commitment-order
permutation to obtain T; every packed coordinate of T has a unique bit
decomposition. All virtual chain states and lookup layers below are
computed from this T, including its adversarial mask cells. They are not
new witnesses chosen after a challenge. If joint decoding fails, retain
that failure until the opening argument addresses it.

At a prefix keep three lists: unprocessed exact relation obligations,
the active reduction's residual equations, and the ordered deferred
claims `<T_bits,w_i> = v_i`. A state is valid if every retained equation
is true on T. This residual validity is distinct from the absorbing
knowledge labels in {{vector-knowledge}}. In particular, validity is a conjunction, not the sum of
residuals. A deferred false claim remains false through unrelated
rounds. Processing an obligation replaces it atomically by its active
and deferred equations; it does not delete it on receipt of a prover
message. A verifier rejection is an absorbing invalid state. Before the
initial vectors, no decoded witness is available. A knowledge extractor
can leave that initial state without error when the newly decoded T
already satisfies the whole exact relation.

The following rules specify the relation-prefix transitions. Bounds
condition on any preceding interactive prefix and use fresh uniform
coins. A block of verifier samples without an intervening prover message
may be treated as one transition. No statement here gives independent
coins to the implemented hash challenger.

* **Masked sumcheck.** For a true summand f and committed staircase g,
  retain the difference between the running claim and the actual remaining
  sum of `f+rho*g`. Before rho, also retain the claimed G. The input-sum
  and G residuals form the pair (a,b); if either is false this pair is
  nonzero, and at most one rho makes `a+rho*b` zero.
  Each round replaces the residual by evaluation of a nonzero degree-d
  discrepancy, losing at most d/q. At the last round, operand values are
  provisional: retain their individual differences from the canonical
  operands until their wiring challenge, and append the final equation
  on the mask cells. If the old residual was false and the appended
  equation is true, at least one operand difference is nonzero. This
  implication needs no division by a weight or by rho.
* **AND-check.** Initially retain all Boolean row residuals of the domain.
  The three fixed coordinates combine each eight residual bits
  injectively as above; the other coordinates can annihilate all remaining
  residuals with probability at most `max(v-3,0)/q`, where v is log_n.
  On the 64-point D domain a surviving residual makes the degree-127
  extrapolation differ from the canonical `R+mu`, regardless of the
  prover's E-side messages. Sampling z costs at most 127/q. Apply the
  masked-sumcheck rule with d=5 and v variables. After the three operands
  arrive, keep both the final mask equation and their wiring residual.
  The latter has degree two in lambda; its cost is at most 2/q. Both
  resulting claims stay in the deferred list.
* **Chains.** Define the twelve virtual states by actually applying the
  specified Boolean Keccak rounds to the committed inputs, with zero
  extension in the stacked lane index. The top target is the committed
  shifted input plus block, with the fin block on the last row. A false
  top identity has a nonzero projection polynomial: degree at most 1663
  in lambda (including fin bits 1600 through 1663), 63 in z, and one in
  each of lb block coordinates. Its block cost is `(1726+lb)/q`.
  The sent top value splits that identity into a deferred claim on T and
  an active claim on the canonical round-12 output plus the top mask.
  In each downward round, append the D-side consistency equation with
  its correction cells. If it is true while the incoming claim is false,
  the sent 128-point polynomial differs from the canonical R+M; z' costs
  at most 127/q. The masked sumcheck costs `(1+5(11+lb))/q`.
  Append its final equation and reduce the three operand differences
  with nu, costing at most 2/q. Carry the three correction terms into the
  next round's active claim. At round 1 the bottom claim reads T
  directly. The top, 24 intermediate and bottom claims are all retained;
  dropping a correction because a virtual state is not committed would
  break this invariant.
* **Row zero.** If there are no column terms, check the parity of the
  constants separately for each equation and reject any nonzero parity
  deterministically; an empty term list does not make `1 = 0` vacuous.
  Otherwise retain each row-0 Boolean equation until lambda is sampled.
  Replace them by the single deferred power-weighted equation. If e is
  the largest equation index, the nonzero residual polynomial costs e/q.
* **Repeated lookups.** Initially keep each of the twelve integer multiset
  equalities once. At the joint 48-field block, replace it by the two
  fingerprint obligations on the same tuples and integer multiplicities.
  Both would have to become true to erase a false equality, costing at
  most `D_L^2/q^2`. Do not charge this squared bound again at a partial
  prefix: after the first fingerprint happens to vanish, the other
  still has its single-run error. An expected zero product root is an
  additional invalid obligation, since the verifier requires a nonzero
  root. In particular delta=0 cannot erase a false equality: it makes
  both expected roots zero, so any accepted root messages disagree with
  them. The root selector costs 1/q. Define canonical masked layers from
  T and these fingerprints. Layer j costs `(1+5v_j)/q` for its masked
  sumcheck and 1/q to reduce the two child differences, while retaining
  its final mask equation. The last h_1 message splits the bottom claim
  into two affine coefficients; c_w costs 1/q and leaves the deferred
  leaf equation on T. Each depth-d execution thus costs
  `(2+2d+5 sum_j v_j)/q`, in addition to the joint fingerprints.
* **Deferred batching.** For K claims, keep all K residuals until mu.
  A false vector gives a nonzero power polynomial of degree at most K-1.
  After this transition use the actual summand `T_bits*W` and the actual
  batch staircase, even though both read T. No independence of these
  polynomials is needed for soundness: they are fixed at commitment.
  The masked sumcheck costs `(1+2(l+7))/q`. Reject W(P)=0. The beta
  message replaces its final equation by the conjunction
  `T_bits(P)=t` and `g_batch(P)=beta`; it cannot make both true from a
  false final equation. Keep the latter relation throughout ring switch.
* **Ring switch.** Compare the sent 128-vector V to the vector evaluated
  on T at the fixed element point. If t is false and the deterministic
  bit-point check accepts, their difference is nonzero. Bit-matrix
  transposition is an invertible GF(2)-linear map, so its difference
  remains nonzero. Its multilinear extension has total degree at most
  seven; the seven sampled coordinates lose at most 7/q. The resulting
  relation on the decoded message and the separately retained beta
  relation are exactly the two inputs to {{opening-security}}.

These rules preserve at least one false obligation at every deterministic
message transition. At a challenge transition, only the specified nonzero
residual polynomial can remove the last false obligation. Other unprocessed
or deferred false equations persist. This proves the prefix invariant by
induction, rather than assuming that every later round tests the original
invalidity. It also permits arbitrary adaptive prover messages.

Let A be the sum of the displayed degree numerators, excluding the joint
fingerprints and the opening. The normative-description ledger is:

| Layout | Deferred claims K | A |
|---|---|---|
| w1 | 387 | 27656 |
| mixed, either budget | 451 | 32805 |
| typing-100k, k = 5 | 579 | 46368 |
| typing-100k, k = 9 | 581 | 46612 |
{: title="Conditional relation-prefix reduction ledger"}

Consequently, in the immutable-vector model, acceptance with no decoded
valid relation witness is bounded by
`A/q + sum_L D_L^2/q^2 + epsilon_open`. This is a conditional interactive
argument, not a compiled numerical security claim. A full-vector emulator
decodes the two rows, checks their joint support, undoes the index
permutation, and validates the exact relation before returning its witness.
One deliberately loose polynomial implementation solves two length-N
Reed-Solomon decoding systems by Gaussian elimination in O(N^3) field
operations and O(N^2) space, checks re-encoding, evaluates the Boolean
and chain equations, and sorts lookup tuples with integer count totals.
For each length-N row, set k=N/2 and t=N/4. Solve the monic
Berlekamp-Welch equations `Q(x_i)=y_i E(x_i)` with `deg Q<k+t`
and monic `deg E=t`. Reject an inconsistent system, nonexact division,
a quotient of degree at least k, or re-encoding distance greater than t.
If a nearby polynomial p exists, every solution satisfies Q=Ep:
the polynomial Q-Ep has degree less than k+t and at least N-t=k+t
distinct roots. A solution exists by extending the true error locator
to a monic degree-t polynomial. Thus arbitrary free-variable choices
in the linear solve are safe only with the division and distance checks.
After decoding both rows, check their union of error positions against t;
two individually decodable rows need not pass this joint test. Convert
the accepted polynomial to the specified novel basis and invert the
message-coordinate permutation before projecting its committed columns.
The tiny decoder control compares all 65,536 four-symbol GF(16) inputs
against an independently enumerated codebook; it does not implement a
useful-size extractor.

Integer multiplicities need not be expanded into repeated rows. This
cost is polynomial in the full oracle size, not a practical extraction
benchmark and not a way to obtain those vectors from Merkle roots.

`check-knowledge-state.py` generates all five ledgers from the normative
description and checks finite masked residuals, operand transfers,
transposition, deferred cancellation and joint-versus-partial repetition.
The controls support the written implications; they do not mechanically
prove this induction. Independent review is required.

### Full-Vector Round-by-Round State {#vector-knowledge}

The preceding invariants give a conditional round-by-round knowledge
state in the immutable-vector model as follows. This construction also
specifies how to join the relation prefix to the opening; it does not
replace a root by a vector.

Start in a doomed state. On receipt of the initial vectors, run the
full-vector emulator. If it obtains a valid exact relation witness,
enter an absorbing extracted state and retain that witness. Otherwise
keep the doomed state and the initial joint-decoding result, if any.
Maintain the relation residual lists above, the scalar opening claims,
the submitted immutable oracles, and the remaining coefficient rows
and error supports inside the current fold group. Additionally keep an
initially unset escape flag. Once it is set the state is permanently
not doomed, even if the verifier later rejects. This convention is
allowed: only complete transcripts that remain doomed must reject.

Set escape on any of these transitions:

* a relation-prefix residual exceptional event counted above;
* either scalar-combination exceptional event at eta or psi, or a
  degree-two/degree-one scalar sumcheck discrepancy vanishing at its
  challenge, defined against the fixed decoded mixed message;
* the mask-line bad event of {{opening-security}}: a jointly far pair
  becoming close, or cancellation in a jointly close pair;
* at a partial fold challenge, far remaining coefficient rows becoming
  close at radius floor(n'/4), or cancellation of an erroneous column
  when those rows were close;
* the final query block missing the discrepancy set of the last
  inconsistent link, when the fixed terminal vector passes its full
  algebraic check and such a link exists.

The scalar events are unnecessary when the initial pair has no joint
decoding; the mask-line and folding argument then suffices. New oracle
submissions add immutable vectors to the state without setting escape.
They may change which link will eventually be last inconsistent, but
cannot change any already fixed source or already tested coefficient
row. The terminal vector is likewise fixed at its submission, before
its remaining challenges, and is later checked in full. At the query
block the state can already evaluate that full terminal check, since it
has vector access. If it fails, leave escape unset: eventual verification
rejects irrespective of the queries. Otherwise choose the last
inconsistent link from the entire pre-query transcript. Outside prior
escape events its discrepancy set occupies
more than a quarter of the successor domain, and the propagation proof
in {{opening-security}} makes a hit reject.

Each escape probability is bounded conditional on every doomed prefix.
For a fold group, each step costs at most n'/q, not the whole-group
bound reapplied after each prefix. Once a discrepancy such as `c_0*c_1`
has collapsed at c_0=0, escape is already set; the second challenge is
not charged as a new unlikely repair. The query block costs at most
`(3/4)^232`, conditional on its preceding challenges. If it shares a
maximal verifier-message block with the last fold challenge, first
charge that challenge's exceptional event and then the conditional
query cost. The same grouping rule applies to adjacent relation,
ring-switch and opening challenges with no intervening prover message.

Let `epsilon_vec=A/q+sum_L D_L^2/q^2+epsilon_open`. A conservative
bound for the escape probability of any maximal verifier-message block
is epsilon_vec, by summing its elementary transition bounds and then
upper bounding by the full ledger. This is deliberately looser than
the maximum of an exact block ledger. At initial submission a transition
to the extracted state is accompanied by the polynomial-time emulator's
valid witness. At every later transition out of doom without extraction,
the escape bound applies. Finally, a complete doomed transcript rejects:
if all links are consistent, the false scalar claim cannot pass the
terminal check; otherwise a query hit rejects, and a miss would have
set escape. Deterministic verifier failures also reject. These are the
initial, transition/extraction and terminal properties of round-by-round
knowledge used by the compiler literature, for this ideal vector
interface. The state is allowed to inspect complete submitted vectors.

Under state restoration at that interface, retain the state with each
saved prefix and use independent coins for every new continuation.
Over at most t verifier-message continuations, the chance of an accepting
transcript without an extracted witness is at most `t*epsilon_vec`.
Apply the emulator to every initial-vector submission and validate its
output; a loose extractor cost is t times its polynomial cost above.
The first transition escaping doom on any accepting branch supplies
the union-bound argument, even for adaptively selected restored prefixes.
This conditional written argument requires independent review. The
finite controls check its local algebra and the partial-collapse case,
not the global state-restoration theorem.

### Extraction and Compilation Scope

The vector-interface state alone gives neither committed vectors from roots
nor fresh verifier continuations from primitive queries. The protocol-specific
reduction below supplies those interfaces in one shared ideal-compression
model, conditional on the full-vector argument. {{BCS16}} does not by itself
justify a tight numerical Fiat-Shamir claim for this construction. The full
written reduction, chronological counters and reviewer obligations are in
`research/echo-r8-completion/soundness.md`; finite controls supplement its
argument and do not machine-check it.

### Buffered Challenger and Compiler Interface {#compiler-map}

The implemented challenger is not an oracle call on the complete transcript
for each field challenge. Its exact logical snapshot is `(B,u,mode,A)`:
the 32-byte buffer B, consumption count u, sampling/observing mode, and
the pending SHA-256 input A. Initially `B=H(empty)`, `u=0`, and `A=B`.
On the first absorption after sampling, append `u64le(u)` to A; append
all subsequent message bytes without a separator. The next squeeze
replaces B by H(A), resets A to B, and starts at byte zero. Exhausting
the buffer with no absorption refreshes it by H(B). Thus two field
challenges may share a hash output; eight indices may share one. Restoring
only the root, or only B, does not restore this machine. An implementation
snapshot of an incremental hash must also contain its pending bytes and
length, not just its compression state.

Use a maximal run of squeezes between absorptions as a verifier-message
block in a proposed compiler mapping. The fixed statement and grammar
determine how those bytes are parsed; index truncation is exactly uniform
on a power-of-two domain. In the three committed r8 traces, the 48 lookup
fields are one uninterrupted run segment consuming 24 refresh outputs,
starting and ending at u=32. Their epoch also contains preceding verifier
samples. The 232 indices form another uninterrupted segment. Neither
the two fingerprints nor the individual query positions are independently
grindable prover-message rounds in this schedule. A reduction exposing a
whole digest must account for all its bytes, even when the verifier has
consumed only the first half. It cannot restore a state and treat already
revealed leftover bytes as new randomness.

In a proposed ideal-H analysis, fresh, distinct hash inputs have independent
uniform outputs. Repeated inputs reproduce their entire previous output.
The reduction would maintain one persistent query table and a graph of
refresh/absorption dependencies rooted at H(empty), validate reachability
and the public grammar, and associate new verifier-message blocks with
that graph. Reaching a previously queried input is a replay, not a fresh
interactive continuation. Coincident buffers, adversarial prequeries,
cross-role output collisions and unreachable claimed prefixes need their
own bad-event accounting. The byte replay does not prove that reduction
or its query-budget loss.

The hash interfaces required by this mapping are distinct:

| Interface | Actual input/output | Required treatment |
|---|---|---|
| bootstrap | H(empty), 32 bytes | public fixed starting node |
| refresh | H(B), 32-byte input | same H table as absorption |
| absorption | H(B, count, messages), length 8 mod 16 | buffered transcript graph |
| leaf | H(field encodings), positive multiple of 16, at least 64 bytes | programmable salted leaves; binding of every tree |
| inner node | custom C on two digests | specified IV and little-endian output; separate extraction analysis |
{: title="Compiler interfaces for the r8 byte construction"}

Transcript and leaf H inputs have disjoint lengths, but their outputs
are not tagged. The full SHA-256 digest and C are also built from the
same concrete compression primitive. Treating H and C as independent
random oracles would therefore be an additional idealization, not a
consequence of the input-length observation or a claim about SHA-256.
Collision resistance of C gives a binding reduction for conflicting
authenticated paths; it does not provide the compiler access to all
leaves of an adversarial root. For every first, later and terminal tree,
the compiler must specify how oracle vectors are recovered or completed
from the adversary's query history, and how unqueried preimages are charged.
Shared decommitted layers, repeated positions and the fully opened
terminal vector must follow the same rule. Substituting a generic Merkle
collision term for this extraction step is not justified here.

`check-compiler-map.py` independently records these H inputs while replaying
every challenge in the three committed r8 traces against the existing
challenger. It checks nine restoration boundaries and controls where
omitting u or the pending input changes the next output. There are 3558
hash calls for w1 and 4690 for each mixed trace, excluding H(empty);
the ledger hashes the length-framed call sequence and records leaf sizes.
These replay checks support the interface; the conditional reduction is
separate from their finite evidence.

### Conditional Shared-Compression Reduction {#shared-compression}

Replace the SHA-256 compression operation by one persistent ideal function
`F: {0,1}^256 x {0,1}^512 -> {0,1}^256`, accessible at arbitrary chaining
states. Let I be the standard IV and T reverse bytes within every 32-bit
word. H is strengthened SHA iteration from I, with inputs below 2^61 bytes;
`K=T(H("BINIUS SHA-256 COMPRESS"))` and `C(a,b)=T(F(K,a||b))`.
This models the actual shared structure. It is neither independent H/C
oracles nor a consequence of collision resistance of fixed SHA-256.

This ideal experiment also replaces derived cached constants: the separate
verifier's literal Merkle IV represents K recomputed using F, matching the
upstream hasher's runtime derivation. Keeping the literal unchanged while
randomizing only F would be a different experiment. Fix semantic public inputs
and the canonical description before F, then recompute their F-derived digest
bytes inside the experiment. Do not condition F on actual fixture hashes.
The single-output experiment charges all adversarial preprocessing and retries
to Q; it supplies no free precomputed Merkle trees or honest-proof oracle.
The supplementary argument names a one-point-pinned alternative for the literal
IV, but does not transfer either security theorem to that alternative.

Index the chronological primitive-query graph by raw outputs. Outside output
collisions, earlier-target hits and late ancestry grafts, each reachable
digest has a unique producer. Follow state edges backwards to I and check
the complete strengthening, including endpoints computed only as intermediate
states of a longer hash. At a registered Merkle root, expand its custom-C
producers down to the prescribed leaf depth and size. Decode known H leaves
and zero-complete unknown frontiers, freezing the vector before its first
dependent challenge. The completion need not rehash to the root. What is
required, and follows by induction down every accepted path, is agreement
with every accepted opened coordinate. A newly opened unknown frontier would
hit an earlier fixed target or graft a missing ancestor. Shared layers,
repeated positions and both fully opened terminal leaves obey the same rule.

Restore the full challenger snapshot and protocol cursor at a first reachable
absorption endpoint, before drawing its output. Reserve every complete digest
in its uninterrupted squeeze run, exposing refresh outputs only in order.
Replays reuse the whole run, including unused bytes. Maintain a syntactic
shadow cursor regardless of private rejection, escape or extractor success;
none may change observable oracle replies or reveal future reserved coins.
The absorbing partial-fold escape flag remains part of the vector argument.
For a fixed final proof, sum the remaining fresh suffix's stage errors once.

Let Q bound distinct adversarial primitive queries, V all final verification
compression calls, E first reachable adversarial absorption endpoints, r
committed trees, and D the maximum run length in digests. Set
`M=Q+V`, `R=r*(E+1)`, `G=Q`, `Z=(D-1)*E`, with E<=Q. A conservative candidate
bound, capped at one, is

~~~
Pr[accept without extraction] <= E*epsilon_max + epsilon_vec + beta_F
beta_F = 2^-128 + (4*M^2 + 5*M + 2*M*R + G*Z)/(2^256-G).
~~~

Here epsilon_max is the largest run's vector error and epsilon_vec the full
vector sum. The special 2^-128 term is the same-call event H(tag)=T(H(tag));
it must not be counted as an independent 256-bit collision. Other terms count
distinct-output/byte-order collisions, earlier states and Merkle children,
registered roots and guesses of hidden refresh anchors. Require G<2^256.
The coupling stops at the first such event for analysis, without exposing its
private stopping flag. All primitive work counts, including setup and
description hashing. The canonical grammar gives D=30 and r<=7. The API
and normal deriving CLI add respectively two and four description-hash
passes to the protocol core; repeated passes are conservatively counted.

A direct extractor stores immutable completions and runs the vector decoder
and exact relation validator, returning only a valid witness. A conservative
cost is `O(M^2+R*N+(E+1)*(N^3+RelationValidate)+E*D)` time and
`O(M^2+R*N+N^2+E*D)` space, for N=2^(l+1). This is a polynomial reduction,
not a practical witness-recovery algorithm.

The exact rational ledger evaluates the coarser `(Q+1)*epsilon_vec+beta_F`
at Q=2^20, 2^32 and 2^64 for all five layouts. Its upper-bound exponents
are about 76.3, 64.3 and 32.3, respectively. These are sufficiency calculations,
not attacks or measured security. Even eliminating all other vector errors
improves the retained `(3/4)^232` term by less than 0.02 bits. This supplied
bound does not give failure probability at most 2^-96 at those query budgets.
Increasing the 232 query samples alone cannot make
the unchanged supplied ledger meet that fixed-error threshold: even deleting its query-miss
term leaves the multiplied algebraic/proximity remainder above 2^-96 for
every layout at those budgets. This is a limitation of the bound, not an
attack or a lower bound on actual security. In particular, a factor Q in a
success bound is not by itself a loss of log2(Q) bits of work per successful
attack. A fixed-error target must specify its query budget separately from
a work-per-success target. No migration is implied by this calculation.

The initial Merkle path gives a useful refinement. Put d=l+1. Outside the
charged bad events, one accepted first-tree opening requires d distinct custom
compression keys already present at the initial root freeze. Along that path,
producer times strictly decrease: a later child producer or a cycle would hit
an earlier child target. Shared subtrees and repeated query positions do not
remove the d levels. Trusted preprocessing is standard-IV H work and cannot
produce a custom-IV key outside the IV-ancestry bad event. These d adversarial
keys are therefore disjoint from the reachable absorption endpoint keys.

For Q<d, acceptance requires a bad event. Otherwise compare the adversary with
one that stops before starting epoch Q-d+1. No good accepted trajectory is lost,
because it has at most Q-d endpoint keys. The unconditional first-escape bound
for this capped execution, including its final verifier suffix, gives

~~~
p_A(Q) <= min(1, max(0,Q-d+1)*epsilon_vec + beta(Q)),
~~~

where beta(Q) is the conservative beta_F above with E=Q. The d-query charge
is incurred once across the experiment, not per attempt. This argument does
not condition escape probability on eventually paying for a Merkle path;
such conditioning would be unsound for selective payment after a good challenge.

Use the explicit work normalization W=max(1,Q); the unit at Q=0 charges output.
For Q>=1 the refined bound gives `p_A(Q)/Q <= epsilon_vec+beta(Q)/Q`.
The exact rational certificate in `check-knowledge-state.py` covers Q=0,
1<=Q<=2^97, and Q>2^97 separately. Its global upper bounds on p_A/W have
negative logarithms 96.288551, 96.288137, 96.288137, 96.279983 and 96.271346
for w1, mixed, mixed-k5, typing-k5 and typing-k9, respectively. The large-Q
case uses probability at most one, including budgets where the collision
denominator is inapplicable. V remains a fresh-key upper bound for setup and
verification; it is never credited as a lower bound on adversarial work.
Preliminary setup hashes revisit keys already covered by that budget; additional
new setup keys require an explicit increment.

This is a conditional knowledge-component work/failure bound for a hard query
budget, not total-system certification, an expected-running-time theorem, or
a zero-knowledge distinguishing bound. The complete path/cap proof and the
all-budget inequalities are in `research/echo-r8-completion/soundness-96.md`.

Independent review must assess the vector theorem, root agreement and the
chronological coupling, especially hidden-anchor conditioning and shadow
cursor causality. The conditional ideal-F argument supplies no theorem that
fixed SHA-256 satisfies that model.

### Implementation-Mapped Adaptive Composition {#adaptive-soundness}

The internal argument in
`research/echo-r8-completion/soundness-composition.md` derives the vector
premise through the actual verifier reductions. It supplies the AND
extrapolation identity and fixed-coordinate injection, the twelve virtual
chain rounds with all correction cells, integer lookup fingerprints and
masked-layer identities, public runs, shifted coefficient reads, self-reading
batch masks, ring transposition and the partial-fold/terminal induction.
The exact validator checks the decoded columns, rather than an honest
generator trace. The non-elementary algebraic import is the RS/interleaved
affine-line proximity theorem of {{DG25}}, instantiated at unique-decoding
radius. No ECHO-specific full-vector lemma remains an unnamed assumption
of this supplied argument; its implementation map and induction still
require independent review.

The same argument extends the shared-F model to adaptive statement
selection. Before answering a candidate initial absorption endpoint, recover
its strengthened input from the compression graph. The description digest
has a fixed position after the layout header; register it as a target before
revealing the endpoint output. If its description preimage is already
known, parse the length-delimited description and instance, check canonical
admission and freeze roots before reserving the next squeeze run. If it is
unknown, a later accepted verification must produce that digest or complete
its previously unknown ancestry, both charged target hits. This registration
is internal to the reduction and does not change the wire or API. It prevents
late statement selection from treating already observed coins as fresh.

For this larger experiment count all materialized compression keys, including
setup, preprocessing and every verification request, by M. Let E count started
reachable runs, J candidate initial-statement endpoints, R root registrations,
G standard-IV candidate prefixes and Z reserved hidden coordinates. Safe
bounds are `E<=M`, `J<=M`, `R<=7E`, `G<=M` and `Z<=29E`. For M<2^256,

~~~
beta_adapt <= 2^-128
  + (4M^2 + 5M + 2MR + MJ + GZ)/(2^256-G).
~~~

The additional MJ term accounts for description targets. For a deterministic
cap E_bar and a per-run vector-error envelope epsilon_bar covering every
admitted profile in the experiment, the probability that any accepted request
lacks an extracted exact witness is at most
`min(1,E_bar*epsilon_bar+beta_adapt)`. More precisely the vector contribution
is the expectation of the sum of predictable per-run charges; an adaptively
observed charge sum is not itself an unconditional probability bound.
For M>=2^256 use the trivial probability cap. This statement allows arbitrary
classical branching and prefix restoration with one persistent primitive
table, but supplies no uncharged proof oracle or F-dependent advice.

Every profile's vector error uses its actual constraint dimensions, claim
count, lookup degree capacities and fold schedule from
{{relation-knowledge}} and {{opening-security}}. The five-layout
fixed-statement work-factor certificates above remain unchanged; they do not
give a 96-bit claim for arbitrary adaptive profiles or a service. The broader
bound counts verifier work as an upper bound on fresh primitive exposure,
not as a lower bound on adversarial cost. Operational request/query caps,
adaptive privacy and a total-system numerical ledger remain separate work.

`check-soundness-composition.py` checks finite algebraic identities, actual
trace statement boundaries, late-description targets and a positive
counterexample to choosing predicates after observing their challenges.
These are supporting controls for the written argument, not an automated
proof of its adaptive coupling.

No quantum-random-oracle proof is supplied. The absence of discrete
logarithms in the proof system does not establish post-quantum soundness
or zero knowledge; Ed25519 additionally fails against a quantum adversary.

## Checkpoint Binding under an Adversarial Device {#binding-security}

Semantic refinement has two separate parts. The deterministic arguments
below start from exact Boolean equations and exact integer lookup
identities. The editing implication establishes the replay semantics;
the binding implication additionally assumes exact permutation-chain
identities and identifies its authenticated inputs. Neither assumes an
honest witness generator or an honest capture device. Both arguments
require independent review, and neither obtains these premises from
cryptographic proof acceptance.

### Deterministic Editing Refinement {#editing-refinement}

**Premises and conclusion.** Fix an admitted shape and Boolean columns
satisfying the pointwise equations of the normative description, with
every lookup holding as an exact integer multiset equality. Decode the
C content bytes, L0 from EVENT row 0, and records 1 through E from EVENT.
Then those records execute the piece-table operations of {{piece}} from
the focused initial caret (HEAD, 0). They satisfy the semantic rules of
{{relation}}, apart from its separately proved checkpoint-value condition,
and finish at the public text and selection. The execution fits the
rounded STEP domain. This is a deterministic implication about an
unreduced relation, not a knowledge-soundness theorem.

**Integer and lookup interpretation.** Every field is an unsigned integer
of its declared width. The ripple equations uniquely determine each
carry and sum bit; subtraction's final carry tests unsigned order, and
`nonzero` is the Boolean OR of its inputs. An enabled lookup query has
leading coordinate 1. Exact multiset equality and nonnegative integer
multiplicities force it to match a valid table tuple. EVENT has exactly
one valid tuple for each index 0 through E + 1, so every STEP row at
index e reads the same event fields. CONTENT has one tuple at each
address below C and the distinct public sentinel `(C, 511, 1)`; 511 is
neither an ordinary byte nor the differing-byte unset value 256.
VIEW identifies each active memory cell by its public address; its
additional eligible TAIL tuple has rank |F|. FB identifies each active
FBYTE row by its public byte index. These are membership consequences,
not assumptions about the generator's multiplicity choices.

**Memory chronology.** Put R = 2E + 1. MEMORY supplies exactly one
initial write to each address 0 through R + 2, timestamp address + 1,
and exactly one final read at each such address. The initial ordinary
cells are FREE, except row 0 is `(0,L0,TAIL,1)` when L0 > 0. HEAD has
`(0,0,0,1)` in that case and `(0,0,TAIL,1)` otherwise. TAIL and DUMMY
have `(0,0,NONE,1)`. The two private initial writes occur only at STEP
row 0; EVENT membership determines their L0 and nonzero bit.

STEP row z reads and writes the same address, with write timestamp
`R + 4 + z` and read timestamp strictly below it. All timestamps are
distinct on the write side: initial times are at most R + 3, and
`R + 4 + rows(STEP) - 1 <= 1,248,580 < 2^21`. Thus no clock wraps.
View each write tuple as a vertex, and each STEP read as an edge from
its matching earlier write to the write of that STEP. Exact MEMORY
equality consumes each write once, either by such an edge or a final
read. A STEP vertex has one predecessor, edges preserve the address,
and timestamps strictly increase. There are no cycles or branches;
every component must begin at an initial write and end at a final read.
There is one of each per permitted address, so all operations at that
address form a single chronological path. Consequently every STEP read
is the latest value and timestamp at its address, every FINAL read is
the final value, and no access can invent an uninitialized address.
No separate upper bound on a FINAL timestamp is needed.

**Execution order.** The phase bits are exclusive and exhaustive.
The first row is SA at e = 0, with `fresh=0`, `left=cmp=0`, `db=256`,
and allocation counter 1 iff L0 is nonzero. EVENT row 0 fixes both
positions to (HEAD, 0) and the focused flag to 1. SA preserves the
addressed cell and advances to SF, which also preserves its cell.
SF and LINK are the only phases that increment e. If the resulting
index is at most E, the next row is fresh: an observation starts SA,
a replacement starts CUT, and `left=removed`, `cmp=0`, `db=256`.
Otherwise the next phase is PAD. Other phases preserve e; PAD accesses
only DUMMY, preserves its value and remains PAD. EVENT membership bounds
e by E + 1, and E + 2 < 2^17, so event arithmetic cannot wrap. The last
row is PAD with e = E + 1. Induction therefore visits the initial
selection and exactly the E records in order, completing each before
starting the next. There is no early PAD, skipped record or partial
last replacement in a satisfying trace.

**Stable live-list invariant.** At each completed event, HEAD reaches
TAIL through distinct live ordinary cells. These, and only these, are
the live ordinary cells. Each has positive length, an in-pool slice,
and scalar boundaries at both ends. Their concatenation is the current
document. Allocation has used exactly the ordinary addresses below the
counter; all addresses at or above it are FREE. Allocated dead cells
are never reused. The recorded selection is canonical in this document.
Initially the invariant holds by the initial memory values and the
checks on L0. The counter begins at 0 or 1 and increases only in SAL
and IAL, each at most once per replacement. It is at most 1 + 2E = R,
below 2^18; allocations additionally require `addr=counter<R` and a
FREE read. Thus allocation order is canonical and cannot wrap or
overwrite a previously allocated cell.

The invariant is asserted at completed events, not at every intermediate
row. A split temporarily points to its pending SAL allocation, and
deletion temporarily leaves dead cells on the old links until LINK.
During replacement, maintain instead a retained prefix ending at the
cut cell, the remaining suffix starting at q, the pending removal
length `left`, and any pending suffix or insertion allocation. Their
memory effects are forced as follows:

* SA, SF and CUT require a live addressed cell. At HEAD they require
  offset 0. At an ordinary cell they require `1 <= k <= len`, a natural
  base and length, and a scalar-start bit at base + k unless k = len.
  TAIL and DUMMY have length 0 and cannot meet the non-HEAD position
  test. Dead or FREE cells fail the live test. By the stable invariant,
  a successful position is therefore the unique canonical encoding of
  a scalar boundary in the current document.
* CUT at an interior position writes the retained prefix, points it at
  the allocation counter, and forces SAL next. SAL writes exactly the
  saved suffix `(base+k,len-k,old_next,1)` to that fresh cell. Otherwise
  CUT preserves the cell and sets q to its successor. Both cases split
  the concatenation at the authenticated start position.
* If `left>0`, DEL must read q, a live ordinary cell distinct from
  TAIL, and take `min(left,len)`. A full deletion preserves its other
  fields, clears alive, and advances q to its successor. A partial
  deletion increases base by take, decreases len by take, preserves q,
  and checks the new base's scalar boundary. In either case left
  decreases by take. Positive live lengths give progress. Deleting
  past the suffix would require reading TAIL and is impossible. Thus
  completion consumes exactly the requested range, whose end is a
  scalar boundary; intermediate wholly removed pieces already have
  boundary endpoints.
* Once nothing remains to delete, a nonempty insertion forces IAL,
  which allocates `(B,L,q,1)`; an empty insertion goes directly to LINK.
  EVENT checks B + L <= C and both slice boundaries for L > 0. LINK
  preserves the cut cell's base, length and alive flag and replaces
  only its successor, with the inserted cell or q as appropriate.
  It forces both selection ends to `(inserted_cell,L)` when L > 0,
  and to the canonical cut position otherwise, and equates their
  focused flag with the replacement flag. These are exactly the
  collapsed post-replacement selection and the flag encoded in REC.

These transitions restore the stable invariant and give precisely
`D[0:start] || content[B:B+L] || D[start+removed:]`. All slice arithmetic
is ordinary integer arithmetic: inherited endpoints are at most
C <= 2^24, document lengths and removal progress at most 2^20, and
the gated carry checks exclude overflow. An observation traverses only
SA and SF, so it preserves the document and validates its two positions.

**UTF-8, limits and no-ops.** CONTENT starts and ends its DFA in state 0.
Exact DFA membership fixes every transition. The public table implements
the scalar-byte ranges of {{RFC3629}}: state 1 needs one unrestricted
continuation, state 3 two, state 6 three; states 2, 4, 5 and 7 enforce
the exceptional second-byte ranges after E0, ED, F0 and F4. Reject state
8 is absorbing and no accepting run reaches states 9 through 15.
Thus the complete content array is valid UTF-8. Its start bit is exactly
the non-continuation-byte predicate, with the public sentinel supplying
the endpoint at C. The initial boundary, insertion boundaries, cuts
and shrinks above preserve valid UTF-8 under concatenation.

EVENT initializes `doc=L0`, `ins=0`, and checks L0 <= min(C, 2^20).
For every replacement it checks removal <= preceding doc and updates
`doc'=doc-removed+L`, `ins'=ins+L`, without overflow, with limits 2^20
and 2^24 respectively. Observations preserve both. The live-list
induction identifies doc with the actual document length at each
event, so these are semantic bounds, not free bookkeeping fields.
The final text is identified by FINAL and FBYTE below, independently
of the done row's `doc=|F|` equation.

EVENT excludes empty replacements. Unequal removed and inserted lengths
already change the document length. When they are equal and positive,
EVENT sets fd and requires `0 <= j < L`. DEL's cmp starts at 0 and
increases by take; its consecutive intervals partition `[0,removed)`.
Exactly one interval contains j. In that interval the CONTENT lookup
reads the deleted byte at `base+j-cmp` and stores it in db; other
intervals preserve db. The address is strictly inside that live slice,
so it cannot use the sentinel. IAL and LINK require db to be set and
different from `content[B+j]`. This proves a differing byte at j, without
requiring the first difference. For observations, EVENT requires a
change in the canonical endpoints or focused flag from the preceding
record. The document is unchanged and canonical positions are unique,
so this is exactly a semantic selection change. No no-op is admitted.

**Final text and selection.** Chronological memory fixes every active
FINAL cell. Eligible means a live ordinary cell. HEAD's VIEW query
gives its successor rank 0. Each eligible cell has positive len,
`rank+len <= |F|` without overflow, and a VIEW query requiring its
successor at rank + len. The eligible TAIL tuple has rank |F|.
Following the stable live list therefore fixes each rank to its byte
offset and makes its total length |F|, including the empty-list case.
The nonoverflowing length accumulator and live-cell counter also fix
the sum to |F| and the live count to nb.

Each live cell queries FB for a flagged byte at its rank and base.
These ranks are distinct. FBYTE requires its total number of flags
to be nb, so these nb required boundaries exhaust all flags; none can
reset an address inside a piece. Between flags, addresses increase by
one, remain below C, and CONTENT membership equates the corresponding
public byte of F with the addressed content byte. Thus every piece
spells exactly its in-pool slice and their concatenation is F.
For |F| = 0, positive eligible lengths and the zero total exclude any
live ordinary piece and there are no active FBYTE rows.

The last event's selection is canonical by the execution invariant,
including the initial selection when E = 0. At a non-HEAD endpoint
(r,k), the scalar constraints require nonnegative `P-k` and VIEW
membership at cell r with that rank; hence public P = rank(r) + k.
At HEAD the canonical offset is 0, and the `not HEAD` constraint
excludes HEAD for any nonzero public P. Conversely, a non-HEAD endpoint
has k >= 1 and cannot resolve to P = 0. The last focused flag equals
the public flag. This proves both public positions, their direction,
and the Boolean, completing the editing implication.

**Executable evidence and limits.** `check-editing-refinement.py` applies
the existing Boolean-to-SMT translator to the normative description.
Its local implications check chronology, event arithmetic, phase and
memory updates, lookup coordinates, differing-byte progress and the
final constraints at full field widths. Endpoint tests include C-1,
C and C+1 for all 19 content classes, and limit-1, limit and limit+1
for document length and inserted total. A finite exact-multiset memory
model has a positive counterexample when strict chronology is removed:
two writes can consume each other while the final read consumes the
initial value. The checks require satisfiable premises, and the DFA
table is compared with a separate strict UTF-8 codec. Results and
source hashes are in `vectors/editing-refinement-r8.json`. These are
local and finite checks supporting the induction above; the whole
induction is not machine-checked. Extraction and external review remain
separate obligations.

The resource-class distinction is reproducible without changing any
witness word: `check-step-budget.py` changes the synthetic w1 export's
k from 9 to 1. Its nine non-PAD steps exceed kE + 3 = 5, but fit the
128-row STEP domain, and both r8 implementations accept. Its description
and deterministic proof bytes equal the original w1 vector. This is
valid editing under the rounded capacity, not a dropped suffix or an
invalid edit. Evidence is `vectors/step-budget-control-r8.json`; no
protocol, fixture, signature or calibrated performance result changes.

### Deterministic Binding Refinement {#binding-refinement}

**Premises.** Fix any admitted public shape. Suppose the Boolean columns
satisfy the normative description's pointwise equations and row-0
equations, its lookup identities hold as exact integer multiset
equalities, and each declared chain satisfies its exact permutation
identities. These premises concern the unreduced relation; obtaining them
from an accepted proof requires the missing extraction and soundness
arguments. Decode L0 from EVENT row 0, the E records from EVENT rows
1 through E using the record forms in REC, and the C bytes from CONTENT.

**Conclusion.** The public h values and final g are exactly those computed
by {{binding}} on these decoded inputs and the decoded checkpoint counts.
The records use the specified tags and integer encodings, the record
blocks have canonical flush padding and zero trailers, and the content
prefix ends at `168 ceil(end/168)`. This conclusion authenticates the
decoded inputs; {{editing-refinement}} separately establishes their editing
semantics under the exact-relation premises. The content-array allocation convention of {{piece}} is outside
the proved relation.

**Lookup interface.** Each query carries a leading 1; a table tuple's
leading bit is its validity bit. Multiplicities are nonnegative integers.
An exact multiset equality therefore forces every enabled query to equal
a valid table tuple. An invalid tuple cannot cancel a query, and an
inactive query contributes nothing. Only this membership consequence is
needed below. Fingerprint collisions are excluded by the premises, not
by an assumption about the witness generator's multiplicities.

**Record interval induction.** On RBLK row 0, TAG pins m and c to zero.
The positive-count constraint then forces active to zero. The tag cursor
equations give c on row 1 equal to zero. On every later row, the active
prefix equation says that an active successor requires an active current
row. The last physical row cannot be active: its shifted cursor is zero
by the specified zero-fill convention, whereas its checked, nonoverflowing
sum c+m would be positive. Thus the active rows are exactly 1 through t
for some t, followed by an inactive row. Each active row has an integer
count from 1 through 9; its successor cursor is the ordinary integer c+m,
not a sum modulo 2^17. The last active row ends at E. Hence, if t is
positive, its intervals partition [0,E) in order with strictly increasing
endpoints. If t is zero, HCHK and the last checkpoint count E force E=0,
since the tag row is the only valid HCHK row and its endpoint is zero.
Conversely E=0 excludes a positive t by the same strict increase.

**Slot contents.** The Boolean selector network gives
`q_j = active AND (j < m)` for each j from 0 through 8. For an occupied
slot, REC matches `(c,j,record)` against EVENT row z with key
`((z-1-j) mod 2^17,j)`. The EVENT domain has at most 2^17 rows. Since
`0 <= c+j < E <= 100000`, the unique matching physical row is
`z = c+j+1`, within the real-record interval; padding, init and done rows
cannot substitute for it. Those real rows have exactly one of obs and
rep set. REC's row-number forms map HEAD to 0xFFFFFFFF and otherwise
zero-extend the row number. The gated high-bit constraints justify the
24-bit fields; the insertion offset is zero when L is zero. The record
tag uses obs, rep and foc, with its other bits zero. Thus REC binds the
specified 18-byte encoding, including observation selections. Every
unoccupied slot is zero by its gated equations, and r8 separately pins
all 48 trailer bits to zero.

**Checkpoint boundaries and canonical flushing.** CKPT pins its first
count to zero and its last to E, and its unsigned subtraction constraints
make the counts nondecreasing. HCHK has only the tag and active RBLK rows
as valid table rows. Their row indices are unique and their endpoint
counts are strictly increasing from zero. Each checkpoint therefore
selects exactly the row ending at its count; no checkpoint may fall inside
a block. Duplicate counts select the same row. In the other direction,
every block with fewer than nine records enables FLUSH and must end at a
checkpoint count. Together these two directions uniquely determine the
framing: take nine records or stop at the next distinct checkpoint count,
whichever comes first. A zero count or an already full block adds no
empty block. This proves the stated padding rule; FLUSH membership alone
would not suffice.

**Content coverage.** EVENT pins end on row 0 to L0. On each subsequent
record it keeps end unless the record is a replacement with nonzero L
and a greater B+L, in which case it takes B+L. The insertion bounds and
carry equations make that sum an ordinary integer no greater than C.
Induction gives the maximum referenced endpoint. ENDCK, whose valid rows
are exactly 0 through E and whose index has no wrap on that interval,
ties the last checkpoint's end to EVENT row E.

CONTENT pins its block address and byte offset on row 0 to (1,0). Its
next-row equations increment the offset until 167, then set it to zero
and increment the block address. Induction on the physical byte index i
therefore gives `(floor(i/168)+1, i mod 168)` for every i<C. The largest
block address is `ceil(C/168)`, which fits in the declared block-index
width; the 8-bit offset never overflows. These pairs are unique. CBYTE
therefore fixes every byte of each of the first floor(C/168) CBLK data
blocks to the corresponding CONTENT byte.

The last CKPT row checks `168b = end+q` and `q <= 167`. All operands are
unsigned. The block-index width is at most 17, so even `b << 7` fits in
25 bits before the checked additions; no high bit is silently discarded.
The explicit carry checks make the equation an integer equality. Hence
`end <= 168b < end+168`, so b is uniquely `ceil(end/168)`, including
b=0 when end=0. GCHK membership restricts b to the tag row or one of the
floor(C/168) data rows. Consequently `168b <= C`; a referenced endpoint
in an incomplete final capacity block cannot be silently rounded beyond C.

**Chain induction.** The row-0 equations pin both permutation inputs to
their blocks with zero capacity lanes. They pin the genesis tags, session
and L0, zero all other fixed bytes, and equate the two copies of the
32-byte blind. For each subsequent row the chain identity says that its
input is the preceding permutation output XOR its block in the rate
coordinates. Induction gives exactly the two absorptions in {{binding}}.
HCHK and GCHK read the first 256 bits of the selected outputs. The selected
record row always has a physical successor; every selected content row
does too because its domain reserves a terminal row. Thus these output
forms refer to the next input XOR the next block, never to a zero-filled
nonexistent output. Arbitrary continuation blocks cancel in those forms
and do not change the selected prefix. Capacity after 168b and chain
continuation rows remain outside the authenticated object's identity.

The executable companion `spec/ietf/check-binding-refinement.py` translates
the normative Boolean equations into Boolean satisfiability queries,
requiring satisfiable premises and unsatisfiable negated local claims.
It checks the full-width cursor, slot, endpoint, content-address, ceiling,
record-encoding and genesis lemmas, across every admitted content class
where the widths vary, plus event-count boundaries. It also detects the
archived r7 trailer freedom. These local checks support the induction
above; they do not mechanically verify the whole theorem, exact multiset
extraction, chain extraction, or the editing invariant.

The archived r7 relation omitted the 48 zero constraints on active RBLK
bytes 162 through 167. Its accepted noncanonical witness is recorded in
`spec/ietf/vectors/record-trailer-control.json`. Revision r8 adds
`active * block[i] = 0` for every bit `1296 <= i < 1344`. A copy of the same
control now fails the native constraint check before proving; see
`record-trailer-control-r8.json`. The recognized description digests change
accordingly. The original histories, checkpoint roots and r7 proofs remain
archived and require an explicit local legacy-profile selection; the
verifier MUST NOT select that profile from untrusted input.
The deterministic editing and binding implications require independent
review. Extracting their premises from a proof still needs a complete argument.
In particular, the capture allocator's zero-padding policy is not an
enforced witness constraint: `check-content-allocation.py` changes byte 3
after a three-byte initial document in an empty history from zero to ASCII
`x`, recomputes and re-signs g, and obtains acceptance from both r8
implementations under the independently derived description. The record
checkpoints, final text and selection are unchanged; using the original g
rejects. The history is valid and the changed content is authenticated.
This is expected acceptance under the witness-pool definition in {{piece}}:
append order, deduplication, zero padding and minimal capacity are capture
conventions. Earlier text failed to distinguish that convention from the
proved relation. The clarification changes no r8 constraints or reference
capture output. The control is not a checkpoint collision or a claim that
the public statement is false.
The result is recorded in `vectors/content-allocation-control-r8.json`.

### Chosen-Blind Binding in the Ideal-Permutation Model {#checkpoint-binding-theorem}

Define the authenticated object to contain the session, blind, L0,
canonical records, ordered checkpoint counts and the absorbed content
prefix of length 168b, including unread gaps and the rounded tail after end.
Unused capacity bytes, machine continuation rows, timestamps, allocator
policy and differing-byte advice are outside its identity. An adversary chooses both objects,
including both blinds, and wins if they are distinct admissible objects
with identical ordered h values and final g. No secret-key assumption or
device honesty is used in this game.

Replace f by a uniformly random permutation on 1600 bits, accessible in
both directions through classical queries. Both chains and all sessions
share one persistent table. Count Q distinct permutation-table entries revealed by
the adversary, including preprocessing, and by evaluation of both submitted objects. Write
`cap(S)` for the last 256 bits and `out(S)` for the first 256 bits. A
fresh forward call samples its output uniformly from unused states; a
fresh inverse call samples its input uniformly from unused states.
Repeated calls reveal no new entry. Mark these bad events:

* a fresh forward output has capacity zero, a capacity equal to an
  earlier forward-origin output, or a capacity equal to an earlier
  inverse-origin input;
* a fresh inverse input has capacity zero or a capacity equal to an
  earlier forward-origin output;
* a fresh forward output has the same out value as an earlier
  forward-origin output.

Here an entry's origin is the direction of the call that first revealed
it; later calls in either direction do not change its origin. After j
entries, a fresh forward call tests at most `2j + 1` forbidden 256-bit
values across its capacity and output prefix, and a fresh inverse call
at most `j + 1`. Each forbidden value covers at most 2^1344 states.
Consequently, for `Q < 2^1600`,

~~~
Pr[bad] <= min(1, Q^2 2^1344 / (2^1600 - Q))
        = min(1, Q^2 / (2^256 (1 - Q/2^1600))).
~~~

Outside bad, every state reachable from a zero-state genesis uses only
forward-origin entries. For the first inverse-origin entry on such a
path, its input capacity would be zero or the capacity of a reachable
forward-origin predecessor. If the inverse entry was revealed last, the
second bad event occurs; if that predecessor was revealed last, the
first occurs. This also covers inverse queries selected to have equal
published prefixes: their entries cannot become reachable outside bad.

Reachable forward outputs have distinct nonzero capacities. Thus an
input with nonzero capacity identifies at most one reachable predecessor;
capacity zero identifies the genesis boundary. Two equal reachable full
states therefore have the same backward path to genesis, including every
absorbed block. A reachable cycle cannot attach to genesis without
repeating a nonzero output capacity or reaching capacity zero. Outside
the third bad event, equal published out values identify equal full
states, so this backward uniqueness applies to each h and to g.

The fixed-length genesis encoding then fixes session, blind and L0.
Equal record block paths fix every canonical record: valid event tags
are nonzero, zero slots occur only after the last record of a block, and
r8 constrains the six-byte trailer. Counting the nonzero records along
each selected prefix fixes each checkpoint count, including repetitions.
The content path fixes its block count and all absorbed content bytes.
Distinct admissible authenticated objects therefore cannot win outside
bad. This proves the displayed bound in the ideal-permutation game even
when the device chooses both blinds and every signature.

For q other entries, the two submitted objects add at most
`4+a+a'+b+b'` entries, including their four tagged roots. Here a and a'
count record blocks, and b and b' count absorbed content blocks. Since
`a<=E<=100000` and `b<=floor(2^24/168)=99864`, `Q<=q+399732`
suffices for admitted objects. Repeated checkpoints add no calls. Charge
any actually evaluated private continuation too; replacing b by floor(C/168)
preserves this maximum. At Q=2^80 the bound is approximately 2^-96;
this is a fixed-budget failure bound, not a total-system security level.
The dedicated theorem, source map and finite controls are in
`research/echo-r8-completion/checkpoint-security.md` and
`spec/ietf/check-checkpoint-security.py`.

This is not a black-box reduction from the public, fixed
Keccak-p\[1600,12\] algorithm to a secret-key PRP assumption. Its
instantiation relies on the ideal-permutation heuristic for that
permutation and needs cryptanalytic review. TurboSHAKE's analysis does
not automatically establish this unpadded mode. The binding result also
does not supply the separate semantic-refinement or knowledge-extraction
arguments needed to obtain an authenticated object from an accepted proof.

With an adversarial device, valid signatures establish only authorization
of the individual indexed checkpoint messages by that key. They do not
establish a unique captured session. An optional honest-capture theorem
would additionally assume a trusted key holder signs one canonical stream
per fresh session and exactly one final checkpoint. Conditional on that
policy, the missing extraction proof, the conditional refinements and binding game, a
union bound adds extraction failure, signature forgery against the honest
key and binding failure. That optional theorem does not apply when the
device itself is adversarial.

## Zero-Knowledge Composition {#zk}

The intended property is simulation of the proof given the full public
statement, declared shape and checkpoint signatures. It concerns two valid
witnesses for that same public input, not concealment of information a
malicious device deliberately places in public inputs. A malicious device
may choose a known blind or encode history in its key or checkpoint values;
no proof-level zero-knowledge property prevents that disclosure.

For prescribed independent interactive coins, the complete joint algebraic
law has the following factorization. This is not conditioning a Fiat-Shamir
execution on its resulting challenges. A v-variable degree-d staircase has
1+v(d+1) cells but only 1+vd effective coefficients. For a fixed unmasked
summand and nonzero rho, each sent vector has exactly q^v preimages. The
messages identify the mask polynomial only after fixing that summand; its
final evaluation is not another independent random value.

1. Sample the direct prefix blocks, then their staircase messages. Ordinary
   AND-checks have 64 additive univariate masks and three operand masks;
   each chain has a separate top mask and twelve layers with 128 univariate
   masks, three operand masks and independent staircases. Fixing the direct
   mask fibers makes each summand fixed even when it depends nonlinearly
   on those masks. Deferred chain corrections are not extra reveals.
   Sample each lookup root pair as `(F_public*r,r)` with r uniform on all L,
   including zero. Nonbottom child pairs use the invertible map
   `(A,B)+z*(c,c+d)`. The bottom pair and h1 reuse c,d: fixing b, their joint
   matrix on `(c,d,a)` is `z*[[1,0,0],[1,1,0],[1,u,1]]`, determinant z^3.
   Thus all three are jointly uniform when z is nonzero, even at u=0 or 1.
2. Only after sampling the prefix, condition in the proof on every lower
   cell D outside the top slice. The enforced joint pad rank below makes
   `(transpose(V),Y)` uniform for every fixed D and every batch-cell vector
   B. Hence B stays uniform after conditioning on V,Y. There is one Y per
   distinct first-tree position; repeated positions reuse it.
3. Given D,V, the slice is read only through
   `tau=(MLE(V)(P_bits)-T_bits^D(P))/prod_(j>=13) P_elem[j]`.
   The guard forces the denominator nonzero. All unmasked batch rounds are
   then fixed while B varies, so their staircase coordinates are uniform
   jointly with V,Y. Derive
   `beta=(final-W(P)*MLE(V)(P_bits))/rho`. The prover sends beta before V;
   the verifier reads beta and checks the equation, rather than deriving it
   from the staircase alone. Integrate out D: the simulator never needs it.
4. Derive Q and S from V, beta and the opening coins. Guard success implies
   Q is nonzero: on the checked pad its ring component is a nonzero
   combination of independent Omega rows, while its beta component vanishes.
   Sample sigma uniformly and, for psi nonzero, one full vector U on
   `<U,Q>=(1+psi)S+psi*sigma`. Generate both opening phases, the explicit
   Phase-A evaluation, every later coset and the entire terminal vector
   from this same U. The first-tree mask opening is
   `(Enc(U)[p]+(1+psi)*Y[p])/psi`. Preserve repeated and overlapping positions.
   Use the real Phase-B `invert_or_zero` operation at Boolean challenges;
   a resulting verification failure is a function of simulated data.
5. Extend this algebraic law to Merkle information and the buffered
   Fiat-Shamir transcript using the separate shared-oracle argument below.

The implementation-mapped derivation and full observable census are in
`research/echo-r8-completion/joint-algebraic.md`; its finite companion is
`spec/ietf/check-joint-algebraic.py`. The proof is equality of the whole
joint law on regular schedules and statistical simulation overall. Zero
rho, vanished operand/layer factors, zero unmasked lookup products and psi=0
are charged before conditioning, by at most
`[s+2(A+12C)+2 sum_(i,j) v_(i,j)+sum_i L_i+1]/q`, where
`s=A+12C+sum_i d_i+1`, C counts chains and L_i is query tuple capacity
per lookup execution. The older larger ledger remains conservative.
The private zero-product set can depend on the witness; perfect equality
on that exceptional set is not asserted. Guard failure is an exact typed
no-output branch, not a negligible event. Zero delta and zero W are exactly
simulatable verifier rejections; psi=1 and Boolean opening challenges need
no additional privacy loss. The CLI's guard occurs before self-verification,
so guard failure takes precedence over a simultaneous zero-root failure.

### Enforced Joint Pad Rank {#pad-guard}

Revision r8 checks a sufficient condition for O2 on every proof. This is
an exact field-rank check, not a rank estimate or a sampled screen. Let e
be the l element-index coordinates of the final batch point P. After the
232 opening positions have been sampled, deduplicate them to a list of
m distinct positions. Only these m first-tree leaves disclose unmasked
message values. Later cosets disclose the masked message and its folds;
expanding those cosets into additional unmasked disclosures is unnecessary
for the simulator in step 4 above.

Use the first 512 cells of the existing 4096-cell pad; do not change the
pad size or reuse any mask cells. For `0 <= k < 512`, its logical T index
is `j_k = (2^l - 4096) + k`. In the novel-basis coefficient order of
{{opening-rs}}, these are coefficients k. For query position p, let
`x_p = sum_b p_b beta_b` and set `C[p,k] = X_k(x_p)`. Set
`w_k = eq(e,j_k)` and `Omega[b,k] = bit_b(w_k)` for `0 <= b < 128`.
The bit is the polynomial-basis coordinate, embedded as 0 or 1 in L.

Both prover and verifier MUST reject unless the `(m + 128) x 512` matrix
formed by stacking C above Omega has rank `m + 128` over L. Ordinary
Gaussian elimination suffices. The existing pad cells beyond these 512
may be fixed arbitrarily when applying this test. The prover MUST discard
all proof bytes on failure; a retry uses fresh randomness for the whole
proof. The guard changes no field message and uses no prover-supplied rank
or matrix. It is bound by the r8 statement tag. Boolean-point controls
fail; coefficient rows are also checked against the streamed encoder.

Here is the algebraic argument. A pad vector p contributes `C p` to the
opened message values and contributes
`s_b(p) = sum_k w_k bit_b(p_k)` to ring-switch value b. The joint map is
GF(2)-linear. Every GF(2)-functional on its output has the form
`sum_i Tr(a_i (Cp)_i) + sum_b Tr(d_b s_b(p))`, where Tr is the absolute
trace L to GF(2). For a fixed k, the second term is an arbitrary
GF(2)-linear function of w_k, with values in the trace-dual coordinates
of p_k. Thus a functional vanishing for every p is equivalent to an
L-linear dependence among the C rows and the 128 rows `bit_b(w_k)`.
More explicitly, using the trace-dual basis theta_b, its coefficient of
p_k is `sum_i a_i C[i,k] + sum_b theta_b Tr(d_b w_k)`; the second summand
ranges over every GF(2)-linear map L to L, hence every L-linear
combination of Omega's rows. Full row rank forces all coefficients to
zero. Therefore the joint map is onto and its output on uniform p is
uniform, for any fixed values of the other cells.

This discharges the joint linear-algebra condition for accepted r8
transcripts. The following completeness bound assumes independent uniform
interactive challenges; it is not an adaptive Fiat-Shamir simulation theorem.
Write q = 2^128 and N = 2^(l+1). Up to an invertible change of basis, the
512 weights span the subset products of the first nine coordinates of e,
times `beta = product_{b=9..11}(1+e_b) product_{b=12..l-1} e_b`.
The probability beta vanishes is at most `(l-9)/q`.

For a d-dimensional binary subspace V of L and uniform a, failure of
`dim(V+aV)=2d` has probability at most
`[1+(2^d-1)^2]/q`: apart from a=0, failure requires a=v/w for nonzero
v,w in V. Starting with V=span(1), six doublings therefore give dimension
64 except with probability
`A = sum_{d in {1,2,4,8,16,32}} [1+(2^d-1)^2]/q`.
For dimension 64 and nonzero a, the expected number of nonzero elements
of V intersect aV, averaged over all a, is `(2^64-1)^2/q < 1`.
Markov's inequality bounds intersection dimension at least 33 by
`1/(2^33-1)`; adding 1/q covers a=0. Thus the seventh coordinate gives
dimension at least 96 except for these events. For dimension d >= 96,
V+aV is proper only if some nonzero lambda in the trace-orthogonal
complement of V has lambda*a in that complement. A union bound is at
most `(2^(128-d)-1) 2^(128-d)/q <= 2^-64`. The eighth coordinate
therefore spans L except with probability
`epsilon = A + 1/q + 1/(2^33-1) + 2^-64 < 2^-32`.
The ninth coordinate cannot reduce this span. Consequently Omega has
row rank 128 except with probability `epsilon+(l-9)/q`.

Condition on this full rank and j previously accepted distinct query
rows. The stacked matrix has a kernel of dimension `512-128-j`, a
space of polynomials of degree below 512 in the novel basis. Such a
space has at most 128+j common roots: dividing by the product of its
common linear factors proves this dimension bound. The j previous
positions are already roots, so at most 128 new positions can fail.
Repeated positions add no row. Each next uniform query therefore fails
with probability at most 128/N, yielding the guard-failure bound
`p_l <= epsilon + (l-9)/q + 232*128/N`.

At the smallest supported l=14 this is below 10/11; the expected number
of fresh attempts is below 11. With 1024 independent attempts the
probability of exhaustion is below 2^-145. These are deliberately loose
analytic bounds, not measured retry rates. The exact rational values
for every supported l are generated by `pad-guard-bound.py` and recorded
in `vectors/pad-guard-bound-r8.json`. The reference CLI permits at most
1024 attempts, includes discarded-attempt time in prove_s, and reports
its retry count. Deterministic test mode returns the guard error without
retrying. Neither these bounds nor the legacy rank screens construct an
adaptive Fiat-Shamir simulator. The conditional loss bound below does
not fill that gap.

### Complete-View Simulation Interface {#simulation-interface}

A complete simulator must take the public statement and the adversary's
existing oracle-query state, not merely a list of field challenges. Its
observable output includes the proof's roots, messages, decommitted layers,
leaf salts, paths and terminal vector, the retry count or abort, and
answers to subsequent oracle queries. Honest private random tapes are
not part of that view. The simulator must nevertheless preserve a
consistent internal oracle table across attempts; resetting the table
after a discarded proof changes later answers.

There is a concrete candidate for a successful attempt, conditional on
the fixed-challenge algebraic law above, its nondegeneracy conditions,
and fresh programmable hash inputs. It makes the remaining gap more
specific than an instruction to "program the commitment":

1. Sample a full coin schedule, including unused bytes of every 32-byte
   challenger output. Reserve the exact buffered epochs of
   {{compiler-map}}. Sampling a schedule privately in advance is allowed
   for a noninteractive simulator; consistency with the existing oracle
   table is a separate requirement, not implied by that sampling.
2. Choose an independent placeholder digest for every first-tree leaf
   and compute the whole tree with C. This fixes its root, every path and
   its decommitted layer before any algebraic reveal. Do not choose
   independent sibling paths for different queries. A path may overlap
   another, and a repeated position must return the same leaf and salt.
3. Sample the subprotocol message blocks using their conditional affine
   laws, including each chain's top mask, 128-value univariate blocks,
   operand masks and staircases. Compute the ordered deferred claims
   from those messages and the public description. They determine W.
   With the reserved batch point and distinct query positions, sample
   the joint ring-switch vector V and message openings Y supplied by
   the rank lemma. Sample the batch staircase messages and derive
   `beta=(final-W(P)*MLE(V)(P_bits))/rho`. Do not sample beta separately.
4. Derive the transposed ring-switch claim and Q from the reserved ring
   and relation-batching coins. Sample sigma uniformly. For psi nonzero
   and Q nonzero, sample a uniform vector H on
   `<H,Q>=(1+psi)S+psi*sigma`: select one nonzero coordinate of Q, draw
   the other coordinates uniformly, and solve for that coordinate.
   Run both opening phases and construct every later tree honestly from
   H and its folds. At first-tree position p, use the already sampled
   Y_p and set the mask opening to
   `(Enc(H)[p]+(1+psi)*Y_p)/psi`. This fixes both algebraic leaf fields.
5. Keep a lazy injective table for salt-block counters. At the first
   exposure of position p, assign unused uniform 128-bit outputs to
   counters 2p and 2p+1; reuse them on repetition. Program the hash of
   this four-field leaf to its reserved digest. If that input already
   has a different answer, report a simulation conflict without
   overwriting it. Unexposed salt assignments remain deferred. This is
   the ideal-permutation distribution, not independent block sampling.
6. Serialize the messages and the advice from the shared trees. Replay
   the buffered challenger and install each reserved complete digest
   at its actual hash input. Check existing entries, including refresh
   inputs and unused output bytes; an incompatible entry is a conflict.
   Preserve all entries if this attempt is discarded. Only the proof
   of a successful attempt is returned.

The successful-attempt schedule is only one part of the conditional
complete-view argument below. The real implementation retries only a typed
rank failure. Other exceptional schedules contribute discrepancy or a fatal
outcome, never an invented retry. Salt guessing alone does not justify
transcript programming or the hidden failed-attempt state.

The local programmable-tree control in `check-compiler-map.py` fixes an
eight-leaf tree with the actual C, then opens positions 3,1,3,6,1. All
paths share that tree and repeated positions reuse both salt blocks.
An incompatible prequery is rejected without changing the table, whose
entry survives a simulated discard. This demonstrates the consistency
mechanism with deterministic ideal-oracle fixtures; it does not test the
probability law or instantiate the complete ECHO simulator.

### Conditional Adaptive Complete View {#adaptive-view}

The written argument in `research/echo-r8-completion/privacy.md` fixes one
valid public statement and includes proof bytes, retry count, terminal outcome
and all adversarial primitive queries before and after atomic proof requests.
Private honest query logs, timing, witness exports, diagnostic traces and
operating-system failures are outside this cryptographic view. Revealing the
honest query log would disclose the algebraic leaves themselves.

On a good fixed coin schedule, leave the active lower affine masks random
while generating the prefix. Only then condition on a compatible lower-cell
assignment. For every such assignment and batch-cell vector B, joint rank
makes (V,Y) uniform and independent of B; Y contains distinct positions and
repeats reuse it. Integrate the lower assignment out. Derive beta from the
batch's last message, retaining its W(P)*MLE(V) summand, and sample the full
masked vector on the hyperplane determined by the ring claim, beta and sigma.
Both opening phases and all later trees are deterministic from these sampled
values and coins. This factorization supplies a joint law, rather than a
collection of marginal hiding assertions.

In the shared F model of {{shared-compression}}, a salted 64-byte leaf x
uses `s=F(I,x)` followed by `F(s,pad64)`. Reserve its leaf label d before
building the first custom-C tree, then install the latter endpoint as d when
its salt pair is exposed. The real and simulated sampling orders commute
until a raw salt-block prequery or state-target hit. Deliberate assignment to
the earlier placeholder is allowed; an incompatible existing endpoint is
never overwritten. Repeated leaves and shared paths reuse every value.

Materialize subsequent hashes chronologically, programming each fresh final
challenger endpoint to its reserved complete digest while reusing public and
partial SHA prefixes. A root can straddle blocks with only eight secret bytes
in the first affected block: prequerying that partial block is allowed.
Unique backward ancestry of a completed endpoint exposes the entire root or
preceding buffer candidate; only that complete guess is charged. Late grafts
hit an earlier input state. Reused later-tree roots follow their old producer
DAG rather than being assumed fresh. Legal length extension and all raw F
queries remain in the same table.

Rank failure occurs before any opening advice is released. A failed attempt
can retain a hidden dummy transcript with the sampled epoch outputs; a later
distinguishing query must first hit its secret root/buffer, guess a salt or
cause a state-target event. The failure bit need not preserve uniform
conditional entropy. For each fixed reached history and pre-hit public view,
use the unconditioned inequality
`Pr[failure AND anchor=guess] <= Pr[anchor=guess]`, summing first-hit masses
before conditioning. Future attempts use fresh tapes, and the oracle table
persists. Private programming diagnostics cannot trigger an extra real retry.

Let e_l be the exceptional affine mass derived from the description: zero
rho/operand/layer factors, unmasked lookup products and delta, W(P), psi or Q.
For an honest exact multiset, each query tuple is monic linear in gamma after
alpha is fixed, so zero-product loss is bounded by query tuple capacity/q.
Joint rank failure is accounted for separately by p_l, not included in e_l.
With J<=1024, the proposed stopped statistical bound is

~~~
min(1, b_F + e_l*(1-p_l^J)/(1-p_l)).
~~~

For a conservative explicit shared-table envelope, let M count fresh raw
outputs and independently reserved labels, Rg root registrations, G eligible
anchor guesses, Z hidden anchors and U_F raw salt-block candidates across
the entire stopped comparison. Set `X=20*M+4*Rg+G+8`, and require positive
denominators. For N first-tree leaves,

~~~
b_F = min(1, 2^-128
      + (20*M^2 + 4*M*Rg + 8*M + G*Z)/(2^256-X)
      + J*N*U_F/((2^128-2*N)*(2^128-2*N-1)-U_F)).
~~~

Intentional assignments and replays are not independent collisions. These
counters include private trees and all retries, not merely verifier field
challenges. The composition ledger instantiates conservative bounds for all
five layouts and explicit adversarial primitive budgets. It states its finite
request scope; unlimited sessions require new total counters. Polynomial
simulation stores the whole masked vector and first tree plus the persistent
query graph; a naive graph index costs O(M^2) time and space.

This is a conditional protocol-specific programming argument, requiring
independent review of the affine factorization, chronological endpoint
coupling and failure selection. It supplies neither a generic independent-H/C
substitution nor a certificate for fixed SHA-256.

### Conditioning and Randomness Hybrids

There is an elementary bound available once a simulator exists. Let P
and Q be real and simulated distributions of a complete single-attempt
view, at statistical distance delta, and let G be the same measurable
guard-success predicate on both views. Write a = P(G), b = Q(G), with
a,b > 0. Then

~~~
distance(P conditioned on G, Q conditioned on G)
    <= delta / max(a,b).
~~~

For example, take a <= b. The common probability mass of the two
conditioned distributions is at least
`sum_(v in G) min(P(v),Q(v)) / b`. Subtracting from 1 gives at most
`sum_(v in G) max(Q(v)-P(v),0) / b <= delta/b`. The other ordering is
symmetric. Thus, under the independent-coin guard model and an
unconditioned complete-view simulator of error delta < 1-p_l, the
conditioned error is at most `delta/(1-p_l)`, less than 11 delta for
every supported l. The simulator's success probability is at least
`1-p_l-delta`. These are conditional statements, not a construction of
that simulator or a bound on its unconditioned delta.

Conditioning cannot simply be omitted. Distributions `(1,0,7)/8` and
`(0,1,7)/8` are distance 1/8 apart, but conditioning both on their first
two outcomes gives distance 1. The executable companion exhausts
three-atom distributions with denominator eight and all nonempty
success sets, and records the exact guard loss factors for l = 14
through 26 in `vectors/composition-lemmas-r8.json`.

For the implemented 1024-attempt cap, a sequential hybrid over complete
attempts has loss at most 1024 delta if each conditional attempt view
has error at most delta for every previously reached history. It must
include the retry count, abort outcome and random-oracle state left by
discarded attempts. If the real attempt succeeds with conditional
probability at least a at every such history, couple attempts until the
first discrepancy and stop on common success. The probability of
reaching attempt i without common success or discrepancy is at most
`(1-a)^(i-1)`. Union over the first discrepancies therefore gives

~~~
distance(full stopped views) <= delta * [1-(1-a)^1024]/a.
~~~

The real abort probability is at most `(1-a)^1024`; the simulated one
differs by at most the displayed distance. This proof does not assume
independent attempts, but does require both conditional hypotheses on
their complete states. The elementary example above attains the
geometric bound when each failed attempt repeats: the two views have
disjoint success labels and a common abort. The companion checks this
including the success attempt number and abort, for caps 1, 2, 3 and 8.

Fresh randomness
alone does not make separate Fiat-Shamir attempts independent in a
shared oracle. The independent-coin p_l bound therefore cannot be
silently substituted for that missing conditional bound.

The implementation also needs more than an opening-mask hybrid.
`echo-relation-native` seeds a new StdRng for each production attempt;
`load_for_proof` draws oracle mask and pad cells from it, and the opening
channel seeds a second StdRng from that stream. The channel draws the
ChaCha20 key and AES salt key consecutively. A complete computational
hybrid must first replace both generators' joint outputs, including
subkeys, by independent uniform randomness, then replace the complete
ChaCha20 mask stream by uniform cells and the AES salt generator by an
ideal permutation. Each replacement incurs its own distinguishing
advantage at the actual output and attempt counts. Calling the derived
keys independent is justified in that hybrid, not as an information-
theoretic property of the real generator outputs.

The locked rand 0.10.3 implementation uses ChaCha12 for StdRng and a
32-byte seed; `from_rng` fills that seed from its parent. Thus the two
StdRng replacements are separate from the ChaCha20 opening-stream
replacement. Let R_T be the number of random cells in T: the extra
subprotocol cells, `1+3(l+7)` batch cells and 4096 pad cells. One production
attempt requests `16 R_T+32` bytes from the master stream, 64 bytes from
the channel stream, `16*2^l` bytes from the opening stream and `2^(l+2)`
distinct AES salt-block outputs. Regeneration of an already used stream
range or AES counter must return its old value and adds no independent
random sample. The per-layout counts accompany the reduction ledger.
These are logical requested outputs; implementation buffering may produce
additional unused block bytes internally.

For a cap J=1024, let `Adv_master(J,b_T)`, `Adv_channel(J,64)`,
`Adv_stream(J,16*2^l)` and `Adv_salt(J,2^(l+2))` denote multi-instance
distinguishing advantages at those output limits, with fresh seeds per
attempt in the preceding hybrid. The computational replacements cost
their sum, plus any nonideal system-seed assumption. They are not
multiplied by the statistical guard loss a second time: each
distinguishing experiment already runs the entire stopped procedure,
including selection and abort. Single-instance advantages may instead
be summed over at most J instances. For the actual typed-retry policy,
the independent-epoch conditional continuation probability is at most p_l.
After the shared-table coupling above, the stopped exceptional term is
`e_l*(1-p_l^J)/(1-p_l)`. Exhaustion by J rank failures is at most p_l^J
plus the shared-table loss; other fatal outcomes must be accounted for
separately. Termination probability is not valid-proof success probability.
These named advantages and output budgets are
a hybrid accounting interface, not numerical cryptanalytic estimates.

In the ideal-permutation salt hybrid, outputs at different counters
are sampled without replacement. A salt simulator must retain that
joint law when salts are exposed adaptively and at repeated query
positions. Replacing all AES blocks by independent uniform blocks
instead incurs a birthday switching term for all 2N generated blocks;
the small salt-guessing term below does not justify discarding that
term. No such replacement is needed for the without-replacement
guessing argument. Their application to fixed SHA-256 remains conditional
on the shared-compression argument and its explicit assumptions.

### Salted Commitment Hiding

Revision r8 removes O4's dependence on entropy of unopened algebraic
leaves by salting the first tree. Model the leaf hash as a random oracle
and each unrevealed 256-bit salt as uniform independently of the algebraic
view. For N leaves and H adversarial hash queries, a union bound gives
`N H / 2^256` for guessing any unopened leaf's salt. Conditioned on no such
query, that leaf digest is a fresh random value; internal siblings are
computed from these digests by the specified compression function. This
is a hiding argument in the random-oracle model, not a consequence of
collision resistance. Subsequent trees contain the simulated masked
message and its folds, so they need no additional secret salt.

The implementation regenerates salts with a fresh independent AES-256 key:
`salt[p] = AES_key(u128le(2p)) || AES_key(u128le(2p+1))`. Under an ideal
permutation, given s revealed blocks, an unrevealed ordered pair is
uniform among `(2^128-s)(2^128-s-1)` pairs; a pair containing a revealed
block is impossible. The analogous union bound uses that denominator.
Replacing the ideal permutation by AES adds its PRP distinguishing
advantage. This argument concerns salt guessing only; it does not prove
the adaptive Fiat-Shamir simulator or the O2 algebraic condition.

Bad events include rho = 0, a vanishing operand/layer factor, a zero
lookup product or delta mask, a zero required high coordinate, psi = 0, a vanishing Q,
and failure of the joint pad condition or a successful salt guess. Each local
polynomial event can be bounded by its degree/q; the isolated pad-span
estimate below 2^-95 is separate from the exact rank guard. No total
statistical-distance claim for fixed primitives or certified compiled
zero-knowledge theorem follows from these local terms. The conditional
complete-view bound above must include all its shared-table and generator
terms. {{D25}} supplies
background, but its different masking construction does not prove this
composition or hiding of ring-switch values.

The r8 implementation uses ChaCha20 with a fresh independent 256-bit key
for the opening mask K. Cell w is the little-endian 128-bit integer from
bytes `16w .. 16w+15` of stream zero. This uses the stream-generator
pseudorandomness assumption directly. The archived AES-CTR algebraic mask
has a generic PRP/PRF switching loss of order `2^(2l)/2^128`; being below
the birthday limit is insufficient for a 96-bit statistical claim at
l = 24. AES remains suitable for the separate salt argument above, which
uses permutation sampling without replacement directly. Public seed-1
parrand vectors are reproducibility fixtures and provide no privacy.

Implementations MUST allocate disjoint mask cells and draw fresh
cryptographic randomness for each proof. The fixed-seed vectors test byte
agreement only and provide no privacy. Reusing a seed, pad, mask row or
subprotocol mask across private proofs can expose witness information.

## The Verifier's View

The verifier sees, and the simulator above takes as input, exactly:

* the statement of {{relation}} and the statement bytes of {{wire}}: the
  profile, the session identifier, E, C, k, F, the final selection, the
  checkpoint values, the device key, and the description of the instance
  layout, which is a function of the profile and the declared inputs of
  {{description-inputs}};
* the checkpoint signatures, which it verifies and the relation does not
  read;
* the proof bytes of {{wire}}, in transcript order: the oracle root; per
  sub-protocol the sent sumcheck coefficients, the AND-check's univariate
  values and revealed operands, each chain round's 128 values, each tree's
  roots and layer values, the batching and ring-switch values; the folding
  roots and folded values of the opening; and the opened cells of both
  channel rows, `q 2^theta` positions, with their authentication paths.

No private timestamp, intermediate selection or text, blind, private
checkpoint count, or event is an explicit proof field. The proposed
simulator produces the third item from the first two subject to the
obligations in {{zk}}. Checkpoint-value hiding additionally requires a
fresh secret blind and the separate ideal-permutation argument below; it is
not provided by proof-level zero knowledge. Repeated checkpoint values and the
declared shape disclose information even under an honest capture policy.

### Separate Checkpoint-Value Hiding {#checkpoint-hiding-theorem}

**Theorem.** For at most s sessions, choose each history before sampling
its fresh independent secret uniform 256-bit blind. Histories may depend on
previous public observations. Both chains and all sessions share one ideal
1600-bit permutation with classical forward/inverse access. Let q bound
all public table entries, including preprocessing, and L all honest calls,
including any privately computed continuation. An ideal sampler given the
public metadata and the structural equality partition of repeated private
counts emits independent uniform 256-bit labels for distinct selected states,
copying a label at repeated counts. Accidental equal labels are allowed.
The distance of the real checkpoint-values/public-oracle view from this
sampler's view is at most

~~~
H(s,L,q) = min(1,
  (L(L+1)/2 + 2Lq + 2sq + s(s-1)/2) / 2^256).
~~~

Two adaptively selected history families with the same public metadata
(including nb and RB) and structural equality partitions have distinguishing
distance at most the sum of their envelopes, at most `min(1,2H)` with common
budgets. Metadata, private logs/states, witness exports, timing and arbitrary
signer disclosures are outside value hiding. Proof simulation is separate.

**Argument.** In an ideal experiment sample independent hidden 1600-bit
outputs, expose only their 256-bit prefixes, and maintain an independent
public permutation table. Capacities and blinds are independent of this
public view even for adaptive queries. The four numerator terms charge:
hidden capacity zero/pair collisions; hidden capacity matching either
endpoint of a public entry; a public input matching either tagged blind
input; and collisions between session blinds. Outside these events, hidden
paths and the public table form one consistent partial bijection. Couple
independent hidden outputs and public answers to the real permutation's
unused-state samples; every resampling difference is already a listed
collision/contact, including inverse responses. This proves the envelope
without assuming separate permutations or keys for the two domains.

The complete coupling and source map are in
`research/echo-r8-completion/checkpoint-security.md`; its companion
`spec/ietf/check-checkpoint-security.py` checks exact-byte boundaries and
rational budgets. The reference evaluator computes the entire available
content chain before selecting g, so `L<=199866s` suffices across admitted
sessions. Repeated counts add no call. For s=1, L=199866 and q=2^64,
H is approximately 2^-173.39. This conditional bound needs independent
review and an exact-mode assumption about fixed Keccak-p[1600,12]; it is
not a secret-key PRP reduction or a theorem inherited from TurboSHAKE.

Repeated checkpoint counts can reveal different equality patterns. A known
blind permits candidate-history dictionary tests. The content tag contains
no session identifier, so reusing a blind and content repeats its value across
sessions. The security controls reproduce all three limitations with synthetic
histories. None is repaired by proof-level zero knowledge, which already
takes the public values as input.
The reference fixture builder derives its blind from the public session;
it does not satisfy the hiding premise. The relation and verifier enforce
the blind's common value and width, not its entropy or fresh sampling.

## Public Parameters

The statement reveals E, the content class C, the step budget k, the final
text and selection, the session identifier, the checkpoint values and the
device's public key, and, through the description ({{description-inputs}}),
the checkpoint count, the live row count nb of the final piece table and the
row count RB of the record chain. nb is the number of live rows the
replay leaves; RB follows the private checkpoint schedule through the number
of record blocks and is determined by E and the checkpoint count except near
a power of two. Neither can be hidden without a change to the relation:
nb fixes the constants of the `totals` and `flags = live` relations, and RB
could reveal only E if RBLK were padded to the top of its range, which the
relation of this document does not do. C reveals the
size of the content array to within a factor of two. k reveals nothing
beyond the profile when the application fixes one budget for all its
statements; an application that picks the smallest budget a history fits
reveals that rounded capacity class. A capture implementation selecting
k using its stricter kE + 3 allocation can reveal that finer convention
as well; the verifier does not enforce it. The checkpoint values
are outputs of a duplex with the blind in its first block. Hiding those
values requires a fresh secret blind and the separate conditional argument
above; the keyed-duplex background in {{FSKD}} does not by itself
provide it. Chosen-blind binding is analyzed separately in
{{binding-security}} under the ideal-permutation model. Neither property
follows merely from proof-level zero knowledge or from the absence of an
explicit blind in the public statement.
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

The relation MUST check every rule of {{history}} itself, the scalar
boundaries of each insertion slice included, although an honest device
signs only valid records. The record chain binds a record, not its
validity: a relation that leaves a rule to the device accepts a malformed
record from a faulty or compromised device. An exporter of this
relation that omitted the three EVENT content slots of the CONTENT lookup
accepted a signed replacement whose B fell on a UTF-8 continuation byte.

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
are witness data. Hiding them is the intended property; the complete
concrete compiled zero-knowledge claim remains conditional as described in {{zk}}. The statement is public by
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

# Commitment and Opening Reference {#opening}

This appendix defines, from the field encoding up to the verifier's
rejection rules, the transcript, the commitment, the ring switch and the
combined zero-knowledge BaseFold opening that {{packed}} and {{wire}} use.
It was written from {{BINIUS64}} and is checked by the independent
transcript vectors in {{vectors}}. This appendix defines the cryptographic
opening; the relation description also requires {{description}}. It describes the one configuration of {{proofsystem}}:
a single zero-knowledge oracle of 2^l elements, log inverse rate R = 1, and
SHA-256. Verifier rules decide acceptance. Prover rules state what an honest
prover sends to satisfy these verification rules. No count
in the proof is read from the proof: every length is a function of
`(l, R)`.

## Conventions {#opening-conv}

* A field element is 16 bytes: the little-endian encoding of a 128-bit
  integer whose bit i is the coefficient of x^i. Addition is XOR.
  Multiplication is polynomial multiplication reduced modulo
  `x^128 + x^7 + x^2 + x + 1` in this bit order. An implementation MUST NOT
  use the bit-reflected GHASH multiplication of AES-GCM without converting.
  Every 128-bit string is a valid element. Known answers, as integers:
  `(1 << 127) * 2 = 0x87`, `3 * 3 = 5`, and
  `(1 << 127) * (1 << 122) = (7 << 121) + 0x87`.
* The field is a vector space over GF(2) with basis `x^b`, `b < 128`; the
  bit `b` of an element is its coordinate on `x^b`.
* In characteristic 2, `1 + a = 1 - a` and subtraction is addition.
* For a point `u` of `n` field elements and `0 <= i < 2^n`,
  `eq_idx(u, i) = prod_k (u[k] if bit k of i is 1, else 1 + u[k])`. The
  multilinear extension of a vector `v` of length `2^n` is
  `MLE(v)(u) = sum_i v[i] eq_idx(u, i)`: index bit `k` is variable `k`, and
  variable 0 is the lowest. `rev_n` reverses the `n` low bits of an
  integer.
* `u64le` and `u32le` are little-endian integers.
* `l` is the oracle's log size, `R` the log inverse rate (1 for this
  profile), `n = l + R`, and `q` the query count.

## Transcript {#opening-transcript}

The proof is one byte string, read from front to back. A read is either a
message read, whose bytes the challenger absorbs in the order read, or an
advice read, whose bytes it does not absorb. Field elements sent by the
prover and Merkle roots are messages. Layer digests, leaf values, sibling
digests and the terminal vector ({{opening-merkle}}) are advice. The
statement bytes of {{wire}} are absorbed without being read from the proof.

The challenger holds a SHA-256 instance H, a mode (sampling or observing),
a 32-byte buffer and a count `used` of consumed buffer bytes. Initially H
has absorbed the 32 bytes of SHA-256 of the empty string, the mode is
sampling, the buffer holds that same digest and `used = 0`.

* `Absorb(x)`: if the mode is sampling, H absorbs `u64le(used)` and the
  mode becomes observing. Then H absorbs `x`.
* `Squeeze(m)`: if the mode is observing, the mode becomes sampling and
  `used = 32`. Then, until `m` bytes are produced: if `used = 32`, the
  buffer becomes the digest of H, H is reset and absorbs that digest, and
  `used = 0`; take `min(32 - used, remaining)` bytes from the buffer at
  `used`, and advance `used` by that number.

A field challenge is `Squeeze(16)` read as a field element. A sampled
index of `b <= 32` bits is `Squeeze(4)` read as a `u32le` and reduced to its
low `b` bits. Neither is rejected or reduced further. Consecutive squeezes
read consecutive bytes of one stream, so a squeeze may start inside a
digest left partly unused by the previous one.

Known answers: `Squeeze(8) = e3b0c44298fc1c14`; then `Squeeze(24) =
9afbf4c8996fb92427ae41e4649b934ca495991b7852b855`; then `Absorb(4855)`
(absorbing `u64le(32)` first) and `Squeeze(16) =
2e37d271232570e6118ef9dc0bd22b1a`.

## Hashes and Merkle Trees {#opening-merkle}

A leaf of `L` field elements hashes to the SHA-256 {{FIPS180-4}} digest of
their 16-byte encodings concatenated, with no length or domain prefix.

An inner node is `C(a, b)` for 32-byte children `a` and `b`: one SHA-256
compression function application, without padding or length block, to the
64-byte block `a || b`, starting from the state of eight 32-bit words
`16684ff5 53a717d2 1d4154c8 574f1b56 a37e524e f12dfd41 6303f932 3754018c`
(the little-endian words of SHA-256 of the 23 ASCII bytes
`BINIUS SHA-256 COMPRESS`). The output is the eight resulting words, each
written as four little-endian bytes. This is not the digest byte order of
SHA-256. Known answer: `C(32 zero bytes, bytes 0 to 31) =
4731c4e3a3190d19dace68db5752af1b4ecf26305e75e85db86217662bbeff74`.

A tree of depth `d` has `2^d` leaves; leaf `i` is the child `i mod 2` of
node `floor(i / 2)` one level up, the left child for even `i`, and the root
is the node above all levels. A commitment is its root. The depth and the
number of elements per leaf of every tree are not sent; the parameters of
{{opening-params}} fix them.

A tree of depth `d` is opened at the `q` sampled positions, in sampling
order, in this advice layout:

1. a decommitted layer of `2^lam` digests, `lam = min(ceil(log2 q), d)`
   (8 for `q = 232` and `d >= 8`), the nodes `lam` levels below the root;
   the verifier MUST fold them pairwise with `C` and reject unless the
   result is the root;
2. for each position in order: the `L` elements of the leaf, then
   `d - lam` sibling digests from the leaf level upward.

A path is checked by `h = H_leaf(elements)`, then for each sibling `s`:
`h = C(h, s)` if the running index is even and `C(s, h)` if odd, and the
running index is halved; finally `h` MUST equal digest number `i` of the
decommitted layer, `i` being the halved index. A position that occurs
several times is opened and checked every time, with its own leaf and
path; positions are not merged and the layer size depends on `q`, not on
the number of distinct positions.

The terminal vector is opened in full: the `2^(lt + R)` elements are read
as advice, cut into `2^R` leaves of `2^lt` elements, and the tree of depth
`R` over them MUST have the terminal root.

The r8 statement padding in {{wire}} also separates full SHA-256 input
lengths. Each challenger refresh hashes 32 bytes. Each challenger hash
following absorption has a 32-byte previous buffer, an 8-byte consumption
count and a multiple of 16 bytes of statement or field/root messages:
its length is 8 modulo 16. Every leaf hash has a positive multiple of 16
bytes, at least 64 in r8. Thus these full SHA-256 calls never have an
identical input across the transcript and leaf roles. This does not turn
SHA-256 into a proven random oracle. The custom compression used for
internal nodes still requires its stated binding assumption and a
compiler analysis that covers that primitive.

## Reed-Solomon Code and Folding {#opening-rs}

The domain is the Gao-Mateer chain: `beta_127 = 2^121` (as an integer),
`beta_(i-1) = beta_i^2 + beta_i`, which gives `beta_0 = 1`. Then
`beta_1 = 295ac0b1f4731af9676aac9fa4b20b09`,
`beta_2 = 8b49849339334e30987a355cbf0c842b` and
`beta_3 = f210539fd8dd2772cbc26e38bdbd6c62` (hex). Let `W_b(x)` be the
product of `(x + s)` over the span of `beta_0 .. beta_(b-1)`, and
`X_j(x) = prod over the set bits b of j of W_b(x)` (the novel basis; no
normalisation is needed because `W_b(beta_b) = 1`).

The code of dimension `2^k` and rate `2^-R` encodes a vector `m` of `2^k`
elements into `2^(k+R)` elements: with `B[rev_k(i)] = m[i]`,
`C[p] = sum_(j < 2^k) B[j] X_j(sum_b p_b beta_b)`, `p_b` the bits of `p`.
A reference computation: repeat `B` `2^R` times to length `2^n`
(`n = k + R`), then for `layer` from `R` to `n - 1`, for `block` from 0 to
`2^layer - 1`, with `t = sum over the set bits c of block of beta_(1+c)`,
`start = block 2^(n-layer)`, `half = 2^(n-layer-1)` and every `i` in
`[start, start + half)`, replace `(u, v) = (D[i], D[i + half])` by
`u' = u + t v`, `v' = v + u'`. The result `D` is `C`.

The committed codeword of the oracle is the interleaved codeword of the
message `M` and the mask `K` (each of `2^l` elements, `k = l`): leaf `p`
holds `(C_M[p], C_K[p], salt[p,0], salt[p,1])`, in that order,
`2^(l+R)` leaves of four elements. The last two elements encode a fresh
32-byte salt; they are hashed and decommitted with the leaf but do not
participate in any field equation or FRI fold. Salts use randomness
independent of all algebraic masks and are fresh for every proof.
The ZK oracle is the vector `M || K` encoded with the batch lowest.

Folding a coset. A coset has `2^w` entries at the consecutive positions
`chunk 2^w + o`, `o < 2^w`, of a codeword, and `w` challenges
`c_0 .. c_(w-1)`. For each challenge in turn, with `w` reduced by one
after each: for `o < 2^(w-1)`, `t = sum over the set bits c of o of beta_(1+c) + sum
over the set bits e of chunk of beta_(1+(w-1)+e)`, `u = D[2o]`,
`v = D[2o+1] + u`, `u' = u + t v`, `D[o] = u' + c_i (v + u')`. The twiddle `t` does not depend on the length of the codeword. The fold is
`D[0]` after the last challenge. It is the result of FRI folding a coset
{{DP24}} and is multilinear in the challenges.

Facts used below: folding every position of the codeword of a message `F` of `2^k`
elements by `c_0` gives the codeword of the message `(1 + c_0) F[i] +
c_0 F[i + 2^(k-1)]`, `i < 2^(k-1)`, so the first challenge binds the
highest message variable; after `k` folds the codeword is constant with the
value `MLE(F)(x)`, `x[k-1-i] = c_i`; and the position-wise combination
`(1 + g) C_M[p] + g C_K[p]` is the codeword of `(1 + g) M + g K`.

## Parameters {#opening-params}

Query count. `q` is the least integer with `((1 + 2^-R) / 2)^q <= 2^-96`:
232, 142, 116 and 106 for `R` = 1 to 4. This profile uses `R = 1`, `q = 232`.

Index bits. A query index has `n = l + R` bits.

Fold arities. The first fold oracle is the codeword of the masked message
({{opening-finish}}), of dimension `2^l` and `2^n` positions. It and the
oracles after it are folded by arities `theta_0 .. theta_(K-1)`, and the
terminal codeword has log dimension `lt = l - sum theta`. The arities are a
function of `l` alone (with `R = 1`, `q = 232`) and a verifier MUST use
these:

| l | arities | lt | commit rounds |
|---|---|---|---|
| 14, 15 | 3, 3 | 8, 9 | 1, 4, 7 |
| 16, 17 | 4, 3 | 9, 10 | 1, 5, 8 |
| 18, 19 | 4, 3, 3 | 8, 9 | 1, 5, 8, 11 |
| 20, 21 | 4, 4, 3 | 9, 10 | 1, 5, 9, 12 |
| 22, 23 | 4, 4, 3, 3 | 8, 9 | 1, 5, 9, 12, 15 |
| 24, 25 | 4, 4, 4, 3 | 9, 10 | 1, 5, 9, 13, 16 |
| 26 | 4, 4, 4, 3, 3 | 8 | 1, 5, 9, 13, 16, 19 |
{: title="Fold arities for R = 1 and q = 232"}

The commit rounds are `1, 1 + theta_0, ..., 1 + sum theta`: the first `K`
are the fold roots and the last the terminal root. The table is derived by
minimising the proof size over the arity sequences of a code of log
dimension `l` as follows, and an implementation for another `R` or `q`
MUST derive the arities this way. For a codeword of `2^g` positions and an
arity `a`, one reduction costs
`16 q 2^a + 32 ((g - a - lam) q + 2^lam)` bytes,
`lam = min(ceil(log2 q), g - a)`. Let `best(0) = 16 * 2^R` with no arities, and for `i >= 1` let
`best(i)` be the minimum over `1 <= a <= i` of `cost(i + R, a) + best(i -
a)` if that is strictly below the terminal cost `16 * 2^(i+R)`, with ties
going to the larger `a`, and the terminal cost with no arity otherwise. The
arities are the chain of minimising `a` from `i = l`. For `l` in the table
this equals the true minimum.

Trees. For `k < K`, oracle `k` is the codeword of the message folded by
`c_0 .. c_(Theta_k - 1)`, `Theta_k = theta_0 + ... + theta_(k-1)`, with
`2^(n - Theta_k)` positions in `2^(n - Theta_k - theta_k)` leaves of
`2^theta_k` consecutive elements: depth `n - Theta_k - theta_k`. The
committed oracle (the root sent first) has depth `n` and four elements per
leaf, including its two salt elements. The terminal codeword has `2^(lt + R)` entries in `2^R` leaves of
`2^lt` elements.

Values at `l = 23` (the 100,000-event layout with `k = 5`): `n = 24`,
`q = 232`, arities 4, 4, 3, 3, `lt = 9`, 23 phase-B rounds, 24 fold
challenges including the masking one, commit rounds 1, 5, 9, 12, 15, so
the four fold roots follow phase-B rounds 0, 4, 8 and 11, and the terminal
root follows round 14; the nine final challenges are `c_14 .. c_22`. Tree
depths are 24, 20, 16, 13, 10 with 4, 16, 16, 8, 8 elements per leaf, each
with a decommitted layer of 256 digests, and the terminal tree has depth 1
with two leaves of 512 elements.

## Ring Switch {#ringswitch}

Inputs: the evaluation point `Pc` of `7 + l` elements in commitment order
({{layout}}) and the claimed value `t` of the bit multilinear there. Let
`Z = Pc[7 .. 7 + l - 1]` and `bit_b(a)` the bit `b` of the element `a`.

Prover: with `M` the committed message, send the 128 values
`V[b] = sum_(i < 2^l) eq_idx(Z, i) bit_b(M[i])`.

Verifier:

1. Read `V` (128 messages). Reject unless `MLE(V)(Pc[0 .. 6]) = t`.
2. Compute `V' = TR(V)`, where `TR` is the transpose of the 128 by 128
   matrix over GF(2) whose row `j` holds the bits of the element `j`:
   bit `b` of `TR(E)[i]` is bit `i` of `E[b]`.
3. Squeeze seven field challenges `r_0 .. r_6`; `C_rs = MLE(V')(r)`.
4. The transparent is the function `Q_rs` on `x` of `l` elements: start
   with the 128-vector `E = (1, 0, ..., 0)`; for `k = 0 .. l - 1` replace
   `E` by `E + Vs(E, Z[k]) + Hs(E, x[k])`, with `Vs(E, s)` the vector of
   `s E[j]` and `Hs(E, s) = TR(Vs(TR(E), s))`; then
   `Q_rs(x) = sum_(i < 128) eq_idx(r, i) TR(E)[i]`.

The relation is `sum_i M[i] Q_rs(bits(i)) = C_rs`; its transparent vector
is `Q_rs` on the Boolean cube. The final check of {{opening-finish}} uses
`Q_rs` at the point `x` reached there.

## Combined Opening {#opening-finish}

### Relations

The opening proves a list of relations `sum_i M[i] Q_m[i] = S_m` on the one
oracle. The packed relation protocol queues two, in this order:

1. the ring-switch relation, `Q_0 = Q_rs`, `S_0 = C_rs`;
2. the mask relation, `S_1 = beta` and `Q_1` the multilinear extension (in
   commitment order) of the vector holding `w_j` at the message index of
   element `batch_offset + j` of T, zero elsewhere, `0 <= j < 1 + 3 (l + 7)`,
   where for the batching point `P` of `l + 7` elements
   `w_0 = prod_j P[j]` and
   `w_(1 + 3k + d) = P[k]^d prod_(j > k) P[j]`, `d = 0, 1, 2`. At a point
   `x` of `l` elements it evaluates to
   `(sum_j w_j eq_idx(y[0 .. 11], j)) eq_idx(y[12 .. l-1], 2^(l-12) - 2)`
   with `y[j] = x[l-1-j]` for `j < 12` and `1 + x[l-1-j]` otherwise.

### Symbols

The challenge `eta` batches the relations, `psi` is the masking challenge,
`u_j` and `c_j` (`0 <= j < l`) are the challenges of the two sumchecks,
`sigma` the mask inner product and `v` the evaluation of the masked
message. They are unrelated to the symbols of the sub-protocols.

### Prover

1. Sample the mask `K`: `2^l` independent uniform elements, fresh for every
   proof, from a cryptographically secure generator. The committed
   codeword and the first root are those of {{opening-rs}}.
2. After the relations are queued: squeeze `eta`. The transparent vector
   is `Q = Q_0 + eta Q_1`, the claim `S = S_0 + eta S_1`. Send
   `sigma = sum_i K[i] Q[i]`.
3. Squeeze `psi`. The masked message is `M_psi = (1 + psi) M + psi K`
   elementwise; the claim is `S_psi = (1 + psi) S + psi sigma`.
4. Phase A, for `j = 0 .. l - 1`: with `M_psi` and `Q` already folded at
   `u_0 .. u_(j-1)` on their top variables, write `m_b` and `q_b` for the
   entries whose top bit is `b`, and send `a_0 = sum m_0 q_0` and
   `a_1 = sum (m_0 q_1 + m_1 q_0)`, the sums over the remaining index.
   Squeeze `u_j` and fold both vectors, `x -> (1 + u_j) x_0 + u_j x_1`.
5. Let `r` have `r[l-1-j] = u_j`. Send `v = M_psi(r) = MLE(M_psi)(r)`.
   There are no outer batching challenges: with one oracle none is sampled.
6. Phase B, for `j = 0 .. l - 1`: let `F_j` be `M_psi` folded at
   `c_0 .. c_(j-1)` on its top variable (`F_0 = M_psi`), of `2^(l-j)`
   entries, and `g_b = MLE(F_j restricted to top bit b)(r[0 .. l-j-2])`.
   Send `b_j = g_0 + g_1`. If `j + 1` is a commit round, send the root of
   the next oracle of {{opening-params}}: the codeword of `F_j`, in leaves
   of `2^theta` entries for a fold oracle and `2^lt` for the terminal one.
   Then squeeze `c_j`. (The oracle committed at round `1 + Theta_k` is the
   codeword of `M_psi` folded by `c_0 .. c_(Theta_k - 1)`, which equals the
   FRI fold of the first oracle by the same challenges.)
7. After the last round: squeeze the `q` query indices, then write the
   advice of {{opening-merkle}} for the committed oracle, each fold oracle
   in order, and the terminal vector.

### Verifier

From {{opening-params}} take `K`, `theta_k`, `Theta_k`, `lt` and the
commit rounds for `l`. The verifier:

1. Has read the first root as a message and holds the relations. Squeeze
   `eta`; form `S = S_0 + eta S_1` and the transparent
   `Q(x) = Q_0(x) + eta Q_1(x)`.
2. Read `sigma` (message). Squeeze `psi`. Set
   `sum = (1 + psi) S + psi sigma`.
3. For `j = 0 .. l - 1`: read `a_0` and `a_1` (messages); set
   `a_2 = sum + a_1`; squeeze `u_j`; set
   `sum = a_0 + a_1 u_j + a_2 u_j^2`.
4. Set `r[l-1-j] = u_j`. Read `v` (message). Reject unless `sum = v Q(r)`.
5. Set `sum = v`. For `j = 0 .. l - 1`: read `b_j` (message); if `j + 1` is a
   commit round, read a root (message) and keep it; squeeze `c_j`; set
   `a_0 = sum + u_j b_j` and `sum = a_0 + b_j c_j`. (A commit round of
   `l + 1` would put its root after the loop; no `l` of the table has one.)
   The fold challenges are `ch_0 = psi`, `ch_(1+j) = c_j`.
6. Squeeze `q` indices `i_0 .. i_(q-1)` of `n` bits each, before reading any
   advice.
7. Open the committed tree (depth `n`, 4 elements per leaf) at the `i_s`.
   For each `s`, authenticate all four elements of `(x, y, salt0, salt1)`
   and set `claim_s = (1 + psi) x + psi y`.
8. For `k = 0 .. K - 1`: `p_s = i_s >> Theta_k` (the position in oracle `k`);
   open tree `k` (depth `n - Theta_k - theta_k`, `2^theta_k` per leaf) at
   the coset index `p_s >> theta_k`; reject unless the coset entry at offset
   `p_s mod 2^theta_k` equals `claim_s`; set `claim_s` to the fold of the
   coset ({{opening-rs}}) with chunk `p_s >> theta_k` and challenges
   `c_(Theta_k) .. c_(Theta_k + theta_k - 1)`.
9. Read the terminal vector and check it against the terminal root
   ({{opening-merkle}}). With `Theta = sum theta`, reject unless
   `claim_s` equals the vector entry `i_s >> Theta` for every `s`.
10. Fold each of the `2^R` cosets of `2^lt` entries of the terminal vector,
    with chunk = the coset number and challenges `c_Theta .. c_(l-1)`. Reject unless all folds are equal; call the
    common value `final`.
11. Reject unless `sum = final`, with `sum` from step 5.
12. The proof MUST then be fully consumed.

### Sumcheck Conventions

Three round conventions share one transcript and are not interchangeable.

| Protocol | Sent per round | Derived | Variable order |
|---|---|---|---|
| masked sumcheck of the sub-protocols | `c_0, c_2 .. c_d` | `c_1 = claim + c_2 + ..` | low to high |
| opening, phase A | `a_0, a_1` | `a_2 = sum + a_1` | top variable first |
| opening, phase B | `b` | `a_0 = sum + u b`, `u` the matching phase-A challenge | top variable first |
{: title="Round messages"}

### Order of the Opening

After the batching rounds and `beta`, the proof carries, in this order,
where M is a message and A is advice:

| Item | Kind | Count |
|---|---|---|
| ring-switch values `V` | M | 128 elements |
| `sigma` | M | 1 element |
| phase A rounds | M | `l` times 2 elements |
| `v` | M | 1 element |
| phase B: `b_j`, then the root if `j + 1` is a commit round | M | `l` elements and `K + 1` roots |
| decommitted layer, then `q` leaves with paths, for the committed tree and each fold tree | A | per {{opening-merkle}} |
| terminal vector | A | `2^(lt + R)` elements |
{: title="Opening byte order"}

Challenges in order: seven ring-switch challenges, `eta`, `psi`, `u_0 ..
u_(l-1)`, `c_0 .. c_(l-1)`, then the `q` indices. The first root precedes
every challenge of the packed relation protocol.

### Rejection

A verifier MUST reject on: a short read of any message or advice; the
ring-switch check of step 1 of {{ringswitch}}; a decommitted layer that
does not fold to its root; a path that does not end at its layer digest; a
coset entry that differs from the claim; a terminal vector that does not
fold to its root; a terminal claim mismatch; cosets of the terminal vector
that fold to different values; the check `sum = v Q(r)`; the final check
`sum = final`; failure of the exact joint pad-rank guard ({{pad-guard}});
and bytes left in the proof.

### Sizes

For `l = 23` the opening, from the first root to the last advice byte and
including the root, takes 570,928 bytes in r8:

| Part | Bytes |
|---|---|
| six roots (committed, four fold, terminal) | 192 |
| `sigma`, phase A, `v`, phase B messages (71 elements) | 1,136 |
| committed tree: layer 8,192; 232 times (64 + 16 * 32) | 141,824 |
| fold tree 0: layer 8,192; 232 times (256 + 12 * 32) | 156,672 |
| fold tree 1: layer 8,192; 232 times (256 + 8 * 32) | 126,976 |
| fold tree 2: layer 8,192; 232 times (128 + 5 * 32) | 75,008 |
| fold tree 3: layer 8,192; 232 times (128 + 2 * 32) | 52,736 |
| terminal vector (1,024 elements) | 16,384 |
{: title="Opening bytes at l = 23"}

The sizes follow for any `l`: roots `32 (K + 2)`; messages `16 (3 l + 2)`;
per tree `32 * 2^lam + q (16 L + 32 (d - lam))`; terminal `16 * 2^(lt+R)`.
The ring switch adds 2,048 bytes. In the archived unsalted toy vector
(which is not an r8 packed proof) (`l = 14`, arities 3,
3, `lt = 8`; {{vectors}}) the ring-switch values end at byte 7,616
of the 197,088-byte proof, `sigma` starts there, and the terminal vector
ends at the last byte, so the opening after the ring switch takes 189,472
bytes.

# Test Vectors {#vectors}

## Complete Packed-Relation Proofs

`spec/ietf/vectors/packed-r8/manifest.json` in {{ECHO-REPO}} records the
inputs, proof sizes, proof SHA-256 digests, statement and description
digests, and generator commands for five r8 proofs. Commands use
`--no-controls --seed 1 --mask parrand --salted-opening`. Fixed randomness
and synthetic device keys MUST NOT be used for private histories.

| Vector | Events | Step budget | Proof bytes | Distribution |
|---|---|---|---|---|
| w1 | 2 | 9 | 594,336 | full proof and public input |
| mixed | 1,709 | 9 | 757,456 | full proof and public input |
| mixed-k5 | 1,709 | 5 | 757,456 | full proof and public input |
| typing-100k-k5 | 100,000 | 5 | 1,160,240 | digest and regeneration command |
| typing-100k | 100,000 | 9 | 1,216,144 | digest and regeneration command |
{: title="Complete r8 packed-relation vectors"}

All five MUST verify against their derived descriptions, exact rank guard
and signatures. The mixed proofs are byte-identical. The shared synthetic
history is `spec/ietf/vectors/packed/mixed.history.json`; w1 uses the
exporter's `--worst=1` generator; the typing history uses
`echo-wave59-typing-fixture.py` with 100000 events and seed 59. The manifest
fixes their digests. `spec/ietf/vectors/regenerate-packed.py --profile r8`
regenerates the proofs and fails on any changed digest. The non-ignored
`packed_vectors` integration test accepts every committed small vector.

The original r7 proofs, public inputs, traces, digests and commands remain
in `spec/ietf/vectors/packed/`. They byte-match the original p3-ref files
and require `--legacy-r7` at the verifier. Their checkpoint values and
signatures also occur unchanged in r8. Proof and description digests
change in r8 because of the trailer constraints, repeated lookups, salted
leaves and padded statement domain. A legacy proof is not a current-profile
conformance vector.

## Intermediate Transcript Vectors

For the three committed proofs, `*.trace.json` in the same directory
records actual prover messages, field challenges, unmasked input and final
sumcheck claims, the ring-switch claim, and both opening phases' claims.
The manifest fixes the trace digests for all five layouts. The prover's
`transcript-vectors` feature and `--trace-out FILE` enable this diagnostic;
it is off in normal builds. `regenerate-packed.py --profile r8 --trace` regenerates and
checks it without changing a proof byte.

`spec/ietf/check-transcript.py` uses only the Python standard library. It
implements the field and subfield from {{opening-conv}} and {{andcheck}},
the challenger, interpolation and sumchecks, tensor transpose and ring
switch, the opening's transparents, SHA-256 compression and Merkle paths,
FRI folds and terminal checks. It checks the message schedule against the
public domain and lookup sizes, matches every message byte, reproduces all
recorded field challenges and scalar round claims, derives the query
indices, and consumes the entire proof. The checks cover:

| Vector | Sumchecks | Field challenges | FRI queries |
|---|---|---|---|
| w1 | 328 | 3,592 | 232 |
| mixed, mixed-k5 | 392 | 4,731 | 232 |
| typing-100k-k5 | 520 | 7,674 | 232 |
| typing-100k | 522 | 7,729 | 232 |
{: title="Independent transcript and opening checks"}

These are conformance checks, not a second complete ECHO verifier. The
checker takes the subprotocols' final linear claim values from the trace;
it does not independently build their weight vectors, derive the relation,
check device signatures or enforce the joint rank guard. The independent
Rust verifier and its integration tests cover those paths; its dependencies
are listed in {{status}}. The trace checker also
has controls for incorrect challenges and claims, altered Merkle advice,
and truncated or extended proofs. Interoperability evidence does not
resolve the security obligations in {{security}}.

## Composite Toy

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
| event kind, focus flags, nonempty replacement, differing-byte index range | per-row | EVENT |
| insertion slice inside C with scalar-boundary ends | per-row and lookup | EVENT |
| document and cumulative-insertion limits; removed <= document length | transition | EVENT |
| each step reads its event's fields and the two flags EVENT derives from them (L nonzero; equal nonzero removed and inserted lengths) | lookup | STEP to EVENT |
| phase sequencing and register updates | transition | STEP |
| position checks for selections and cuts | per-row and lookup | STEP |
| split, allocation, deletion, insertion and link writes | per-row and transition | STEP |
| differing byte and no-op replacement | per-row and lookup | STEP |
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
