# Implementation-mapped algebraic and adaptive soundness

This argument completes the internal algebraic and adaptive composition step
for the admitted r8 relation. It is a mathematical argument mapped to the
implementation, with finite controls, not a machine-checked proof or external
review. Its cryptographic premise is the **uniform shared-compression experiment
U** in [soundness-96.md](soundness-96.md#2-exact-ideal-experiment-and-implementation-map).
It does not establish privacy, a fixed-SHA theorem, a service security level,
or production readiness. The fixed-statement certificates remain separate;
their numerical values are not certificates for the larger adaptive experiment.

## 1. Relation, interface and theorem

Let q=2^128 and kappa=2^256. An admitted instance S is one accepted by the
shape, public-field, canonical-description and layout checks used by
`api::verify_r8`, with the r8 salted opening and a caller-selected device key.
The same conclusion applies to the deriving CLI with its documented trust
policy. It does not apply to an arbitrary unchecked `Relation` passed directly
to `verify_profile`, or to `--any-description` as an editing-history assertion.

Define R_S(T) by literal evaluation, not by running the honest prover:

1. Unpack T in the specified 128-bit basis and placement. Reconstruct every
   transparent column from S. Shifted reads are zero at the end of the column.
2. Evaluate every Boolean A AND B = C equation on every row and every row-zero
   equation, including constant parity. Padding constraint words have three
   zero operands.
3. Apply all twelve Boolean Keccak rounds to every chain input. Require the
   successor identity and the last output in the first 1600 fin bits; require
   fin bits 1600..1663 to be zero. Bits beyond the 13 read fin elements are
   irrelevant auxiliary storage, not an additional extraction obligation.
4. Compare each original lookup's exact integer multisets of bit tuples.
   A block with gate b and twist t contributes b*2^t copies of its tuple;
   public runs contribute one copy per enumerated row. Include prefixes,
   constants and shifted forms exactly as serialized. The second execution
   repeats this same obligation, not a second independently chosen witness.

All masks and unused cells are arbitrary components of T for soundness. No
honest mask distribution, salt secrecy, PRG, PRP or prover retry law is assumed.
The decoder returns the columns only after validating R_S. Exact lookup totals
can be accumulated in binary integers without expanding multiplicities.

The deterministic editing and binding refinements in the draft then project
this witness to a history with the stated final text/selection and checkpoint
values. Their premises are exactly items 1–4. Preserve their scope: the STEP
capacity is the rounded domain; allocation/deduplication/content zero-padding
are not certified capture conventions; only the absorbed content prefix is
bound. The algebraic theorem proves existence/knowledge of this witness, not
unique history, human authorship, honest capture, or signature unforgeability.
Signature verification is an additional deterministic acceptance gate. An
authenticity reduction and chosen-blind collision security are separate claims.

For each S let l be the placed message dimension, N=2^(l+1), and let a_j
include the configured arities and terminal arity. Put

```
B_l = sum_j a_j * N / 2^(a_0+...+a_j)
A(S) = sum_AND [max(v-3,0)+127+1+5v+2]
     + sum_chain [1663+63+lb + 12*(127+1+5*(11+lb)+2)]
     + row0_degree
     + sum_lookup_copies [2+2d+5*sum_(j<d) v_j]
     + (K-1)+1+2*(l+7)+7
epsilon(S) = min(1, (A(S)+N+B_l+3l+2)/q
                   + sum_original_L D_L^2/q^2 + (3/4)^232).
```

Here d is lookup depth, v_0=1 and v_j=j+2 otherwise, K is the actual number
of deferred claims, and row0_degree is the highest equation index when there
are column terms (zero otherwise). D_L bounds the degree of the two exact
fingerprint products: `max(1,width-1)` times the larger total exponent capacity,
including public rows. Equivalently sum `rows*2^twist` over the blocks on each
side; this also handles a prefix. Each quantity is derived from S, rather than
selected from five fixture names. Degenerate constant-only false equations
reject deterministically. The parameters cover every admitted l=14..26.

**Vector theorem.** With immutable vectors and independent interactive coins,
there is a polynomial-time, full-vector emulator and an absorbing escape state
such that an accepting transcript either has an extracted R_S witness or has
escaped. Every maximal uninterrupted verifier run has conditional escape
probability at most epsilon(S). S and all messages preceding that run may be
chosen from the entire earlier view. Sections 2–5 prove this statement.

**Adaptive compiled theorem.** Consider a classical adversary with one
persistent F table, arbitrary-state F queries, arbitrary interleaving/restoration
of prefixes, adaptive selection of admitted statements, and at most B completed
verification requests. There is no uncharged proof oracle or F-dependent
advice. F-dependent preprocessing, including honest auxiliary computations if
provided, is charged. Let M bound all distinct materialized F keys, including
setup, registration hashes and all verification requests. Let E bound all
started syntactically reachable squeeze runs in those calls, J the candidate
initial-statement endpoints, and R the tree registrations. Safe bounds are

```
M <= Q + P + sum_(i=1)^B V_i,    E <= M,    J <= M,
R <= 7E,    G <= M,    Z <= 29E.
```

Q counts adversarial queries; P counts additional setup/preprocessing work;
V_i bounds each whole verification, including all wrapper description hashes.
Repeated keys may be counted again in these upper bounds. Define, for M<kappa,

```
beta_adapt = min(1, 2^-128
               + (4M^2+5M+2MR+MJ+GZ)/(kappa-G)).
```

For deterministic caps E_bar and epsilon_bar on all reachable admitted runs,

```
Pr[any accepted request lacks an extracted R_S witness]
    <= min(1, E_bar*epsilon_bar + beta_adapt).
```

Use the trivial cap if M>=kappa. More precisely, the algebraic term is the
expectation of the sum of the predictable epsilon(S) charges at first run
registrations. An adaptively observed sum is not itself an unconditional
probability bound. The uniform envelope may be over a declared profile family
or all parser/layout-admitted canonical profiles. The formula remains valid
when that envelope is too large to certify a useful security level.

This theorem deliberately charges final-verifier runs too. The sharper
one-fixed-statement, one-output mandatory-path/capped-adversary theorem and its
all-budget certificates in soundness-96.md are unchanged. Neither that 96-bit
component work factor nor its five values is asserted for arbitrary adaptive
profile choice or for free verification/proving services.

## 2. Exact algebraic reductions

Write e(x,b) for equality weights on the Boolean cube and U for the
64-point Lagrange interpolation in the word's bit index and multilinear
interpolation in its constraint/block index. Every operation below uses the
same decoded T, including cells addressed as masks by another operation.

### Masked sumcheck and deferred claims

At a prefix retain a conjunction of unprocessed R_S predicates, active scalar
equations, and ordered claims `<T_bits,w_i>=v_i`. Never replace conjunction by
the sum of residuals before the scheduled batching coin. A deterministic
message must either reject or transfer an old false equation to at least one
of these retained equations.

For an actual summand f and committed staircase g, the claimed sum and mask
sum have residuals a and b. Sampling rho replaces them with a+rho*b. A nonzero
pair vanishes for at most one rho. In a round, `sumcheck::verify` reconstructs
c1=current+sum_(i>=2)c_i; hence the sent polynomial's Boolean sum is current.
If current is false, its difference from the actual partial-sum polynomial is
nonzero, of degree at most d. A fresh challenge loses at most d/q. At the end
retain the mask-cell equation **and** every provisional operand difference.
If the mask-cell equation becomes true while the actual final equation was
false, some operand difference must be nonzero. This is an identity even at
rho=0 or at a zero equality weight; no division is used.

The staircase is the literal polynomial
`c*prod x + sum_i g_i(x_i)*prod_(j>i)x_j`. Its degree in each variable is at
most d. `mask_weights` evaluates precisely its coefficient vector, including
constant coefficients. These facts justify 1+dv, rather than an assumption
that masks are independent of the witness.

### AND-check extrapolation and wiring

For each fixed bit i in D, the word residuals A_i B_i+C_i are bits. The
2^h weights e((a,a^2,a^4)[0:h],b), h=min(v,3), are linearly independent
over GF(2). Changing from products of `(1+a^(2^j)),a^(2^j)` to products of
`1,a^(2^j)` is an invertible triangular Boolean change of basis; the latter
are distinct powers a^0..a^(2^h-1). The embedding has degree eight. Thus fixed
coordinates cannot annihilate a nonzero block of Boolean residuals. The
remaining projection is a nonzero multilinear polynomial in v-h coordinates;
its loss is at most (v-h)/q, even when v<3 or residual words are padded.

After a surviving projection choose a bit i with R(i)!=0. The verifier's
sent polynomial P has P(i)=0 on D. The canonical mask polynomial M_E is zero
on D and has the committed 64 M cells on E. R has degree at most 126 and M_E
at most 127, so P-(R+M_E) is a nonzero degree-at-most-127 polynomial. This
holds for **every** E-side message, fixed before z. Its root loss is 127/q.

On the Boolean word cube each reveal correction
`w_0(1+w_0)r_o` vanishes, and `sum_w prod_i w_i=1`. Thus the actual sum of
`eq(r,w)(A*B*+C*)+M_E(z)prod w` is R(z)+M_E(z). Its largest per-variable
degree is five: in coordinate zero, 1+2+2; elsewhere at most three. The
staircase does not raise five. The final equation produced by `andcheck::verify`
contains exactly M at base..base+63 and g at base+67 onward. The three missing
cells are present in `wiring_claim`, weighted by p_0(1+p_0).

For canonical operands O_o, the wiring residual is
`sum_(o=0)^2 lambda^o (sent_o-O_o)`. This follows by distributing each form
through Lagrange and multilinear interpolation; constants sum over D to one,
the padded relation slots contribute zero, and public reads move to the
right-hand side. The same identity holds for zero-filled shifted reads.
A nonzero operand residual vector therefore costs at most 2/q. Both resulting
claims remain deferred. This proves the AND term in A(S).

### Twelve-round chain, including corrections

Let U_0 be the committed input and U_k the actual Boolean round k applied to
U_(k-1) on each row. Set virtual lane indices >=1600 to zero. The chain's top
residual is the coefficient table of

```
sum_(c<1600) lambda^c ([U_12,c]+[in_c shifted]+[block_c shifted])
+ L_63(z)*prod p * sum_(c<1664) lambda^c fin_c,
```

with block terms only for c<1344. Lagrange polynomials, Boolean equality
polynomials and distinct powers of lambda are independent bases. Thus a false
successor/fin identity makes this polynomial nonzero, with degrees at most
63, lb and 1663 respectively. This supplies (1726+lb)/q. The top mask cancels
between the top deferred equation and the active equation, regardless of v.

At round k write L=abar+iota, A=1+abar_a, B=abar_b for c<1600 and zero for
other stacked indices. The inverse pi map `(x',y')=((x+3y) mod 5,x)`, inverse
rho rotation, and theta's eleven inputs are exactly `Wiring::support`; chi
selects `(x+1,y)` and `(x+2,y)`. `round_constant(11+k)` runs the last twelve
rounds. This is a literal Boolean circuit, with no cryptographic assumption
on its permutation needed to prove that it was evaluated.

Maintain the active equation
`sum_c kappa_c U_k,c+corr=v`. If it is false and the deferred D-side
equation is true, the sent 128-vector differs from canonical R+M on D:
on each D point, the product L+AB is the actual Boolean output, and Lagrange
interpolation of these outputs recovers the incoming left side. Consequently
the nonzero degree-at-most-127 difference survives a fresh z' except at
127/q. The degree-five sumcheck follows exactly the AND argument with
weight `sum_c kappa_c eq(q_c,c)*eq(p,q_b)`.

If the deferred final equation is true despite a false running sum, at least
one L*,A*,B* differs from its canonical corrected operand. The nu polynomial
of these three differences has degree two. Distribute its linear input reads:
the coefficient of input d is
`sum_(c<1600) eq(q_c,c)([d in S(c)]+nu[d in S(a(c))]+nu^2[d in S(b(c))])`.
The constants are iota and the A constant on **active** lanes; the sum of D
Lagrange weights is one. The reveal corrections are exactly
`(r_L,t),(r_A,t*nu),(r_B,t*nu^2)`, t=q_0(1+q_0). These are `LayerClaim.corr`,
retained even when an intermediate U_k is virtual. `verify_round` appends its
D and final claims before replacing the active claim. After round 1,
`chain::verify` reads U_0 from T and includes the corrections in its bottom
claim. Hence all 26 claims, and every false residual, are accounted for.

### Lookup fingerprints, layers and public runs

For a fixed T all tuple coordinates and gates are bits. Frobenius gives
`F_x(alpha,gamma)^(2^t)=gamma^(2^t)+sum_i (alpha^(2^t))^i x_i`.
The combine `1+b*(1+F_x^(2^t))` equals 1 for b=0 and F_x^(2^t) for b=1.
It therefore implements integer exponents, not field-characteristic parity.
The distinct monic factors `gamma+sum_i alpha^i x_i` are distinct irreducibles
in GF(q)[alpha,gamma]. Unique factorization makes unequal integer multisets
a nonzero product difference with degree at most D_L. Two independent pairs
annihilate it with probability at most D_L^2/q^2. All 48 fields occur in one
run; this charge is made once, before either execution's messages, never
conditionally again after a favorable first pair.

Aligned block placement partitions each side's leaf domain. The extra last
leaf contributes delta because `(u,v)=(1+delta,1)`; padding contributes 1.
Thus the two expected roots are delta times their private products. If both
expected roots are nonzero, root acceptance gives the fingerprint equation
after cancelling delta. If an expected root is zero, acceptance still requires
nonzero root0 and the public-factor equation, so at least one submitted root
is incorrect unless both expected roots already satisfy those conditions.
In particular delta=0 cannot repair a false equality. The selector r0 reduces
two root residuals at cost 1/q.

Let V_j be the multilinear of the true layer, with the bottom V_d consisting
of u,v. Define

```
Z_j(x)=prod_(i<j) x_i(1+x_i),
S_j(u)=R_j(u,0)+R_j(u,1),
W_0=V_0,     W_j(x,u)=V_j(x,u)+Z_j(x)S_j(u).
```

For j>=1, summing the following over Boolean (c,w) yields W_j(p), plus 1
at the lowest combine:

```
(1+w) eq(p,c) W_(j+1)(c,0) W_(j+1)(c,1)
+ eq(0,c) Z_j(p[0:j]) R_j(p_j,w).
```

Indeed the child masks vanish at Boolean c, `sum_c eq(0,c)=1`, and summing
over w selects the product and adds S_j. At j=0 omit w and the R term.
The child W has degree at most two in each c coordinate; with equality the
product has degree at most five. These are the exact `tree::verify_tree`
mask terms and v_j dimensions. Every sumcheck retains its mask claim before
the next child selector; the selector loses at most 1/q on a nonzero child
residual vector.

At the bottom, define the canonical affine polynomial
`H(w)=(1+w)V_d(p)+Z_d(p[0:d])R_d(p_d,w)`.
Its Boolean sum is W_d(p). The sent h1 and h0=claim+h1 also sum to claim.
If claim is false, their affine interpolation differs from H, so c_w costs
1/q. `leaf_claim` evaluates this final equation literally: side selector,
aligned prefix selector, low six row weights, remaining block weights,
twisted tuples, last delta leaf and four R_d cells. `public_factor` XORs
the encoded address/timestamp bits into the base tuple, even if they overlap
base bits, and multiplies over the full run. The normative runs use that
same tuple definition. This proves `2+2d+5 sum v_j` for each copy.

### Row zero, batching and ring switch

`check_constant_row0` rejects odd constant parity per equation when there
are no terms. Otherwise the polynomial in lambda has the actual highest
equation index, including constant-only equations among equations with terms.
Its coefficients are the exact Boolean residuals. There is no omitted 1=0.

At batching all K residuals are fixed. The power polynomial in mu has degree
K-1. The true summand is T_bits*W, where W is the multilinear extension of
the actual combined coefficient array. `batched_weight` computes this array:
cell terms use the 128 basis weights; fin tables separate element and bit
weights; aligned reads separate low/high word halves. For a shifted read the
in-word contribution maps j to j-1, and `carry_weight` enumerates the unique
carry location in block+1. There is no term for overflow at the final block.
This partition proves the expression for every read, including prefixes
(which the parser forbids from containing shifted reads).

T_bits and W are multilinear, so degree two suffices. The batch staircase
may read T cells already involved in other claims: all are fixed before mu
and rho. After the sumcheck, the beta message and division by nonzero W(P)
replace its final equation by the conjunction `T_bits(P)=t` and `g(P)=beta`.
Both cannot be true if that equation was false. W(P)=0 rejects.

Ring switching first checks the claimed bit evaluation against 128 submitted
values. If t is wrong, their vector differs from the true 128-vector.
Transposing its 128-by-128 bit matrix is an invertible GF(2) map; its nonzero
image is a nonzero seven-variable multilinear. The next seven coordinates
therefore lose at most 7/q. `opening::verify_profile` queues that message
relation and the independent beta relation; neither is discarded. Together
these steps prove every relation-prefix term in A(S).

## 3. Opening and the full-vector emulator

The code is ordinary rate-one-half RS, written in a novel polynomial basis
and permuted message coordinates. Novel basis element X_j is monic of degree
j, so basis conversion is invertible; the distinct Cantor domain and the
bit-reversal/high-bit flips are invertible too. At length n the dimension is
n/2, distance n/2+1 and radius floor(n/4), including n=2, radius zero.

The only non-elementary algebraic import is the RS affine-line proximity gap
and its interleaved extension: [Diamond–Gruen, Theorems 2.2 and 3.1](https://eprint.iacr.org/2024/1351.pdf).
Their hypotheses here are unique-decoding radius, false-witness bound n,
and n>=floor(n/4)+1. They give n/q for one fresh affine combination, on
joint erroneous columns, not separately on each row's distance.

Decode the two initial rows by monic Berlekamp–Welch and check the union of
their error supports. The construction and uniqueness proof are in
[the decoder audit](soundness.md#decoder-and-proximity-prerequisites).
If decoding succeeds, undo the coordinate map and evaluate R_S(T) literally.
Return T only if it passes. This is O(N^3) field work/O(N^2) space plus
polynomial relation evaluation and integer multiset sorting. It is an
extractor-existence bound, not a practical decoder implementation.

For completeness, the opening induction retains the following information.
The initial pair is either jointly far or jointly close with its unique
decoded pair. A far pair becomes close after the mask line at cost at most
N/q; for a close pair the same bound covers cancellation of any erroneous
position. At an arity-a boundary of child length n', invert the coset transform
to obtain 2^a coefficient rows. For one step the two Boolean fold values are
`x+t(x+y)` and `x+y`; their map from (x,y) has determinant one. Iteration and
the novel-basis recurrence identify the full code with interleaved child
codes. Distance in erroneous cosets is consequently their column distance.

After h challenges retain all remaining coefficient rows at radius
floor(n'/4). A far matrix becomes close at the next challenge at cost n'/q
by the interleaved theorem. A close matrix loses an erroneous column only
at a root of its nonzero affine vector difference, at cost at most
floor(n'/4)/q. These are disjoint cases of the current state. Mark an escape
immediately at that step and keep it absorbing. This proves a*n'/q for the
whole group without assuming it remains a conditional bound after a partial
collapse. Adaptive scalar messages never change the submitted source vector.

The scalar reductions retain both queued equations at eta, the adversarial
mask inner product at psi, l degree-two rounds, and l degree-one rounds.
Their total is (3l+2)/q. If the initial pair is far, these scalar residuals
are unnecessary: proximity already supplies the failure route. For a close
pair they are defined against its fixed decoding, without conditioning on
later oracle consistency. A zero transparent evaluation either rejects a
false final product or leaves a true product; it does not justify division.

Outside these exceptions, a fully checked terminal vector is a codeword and
its scalar is the running scalar. If every link is consistent, the scalar
and relation residuals cannot all be true for an invalid T. Otherwise choose
the last inconsistent link. Its raw folded value differs from the decoded
successor on more than one quarter of that successor domain (proximity gap,
or code distance minus the allowed errors). A hit propagates through each
subsequent consistent link, unless its comparison rejects: no erroneous
coset cancels. It reaches the fully checked terminal word and rejects there.
The 232 independent projected indices with replacement miss this fixed set
with probability at most (3/4)^232. Duplicate queries need no special loss.
Evaluate the full terminal predicate before choosing this miss event; when
the terminal predicate is false eventual verification rejects outright.

## 4. Absorbing state and why adaptation is allowed

The state has labels `doomed`, `extracted(witness)`, `escaped`, and `rejected`.
At initial-vector submission run the emulator. A valid R_S witness enters
the absorbing extracted label. Otherwise keep doom, the decoding result if
present, every unprocessed predicate, active residual, deferred claim, fixed
oracle and partial-fold matrix. A false exact relation starts with a false
predicate; a nondecodable pair starts with the proximity obligation.

Sections 2–3 prove by induction that a deterministic message either rejects
or leaves a false obligation, while a fresh challenge can erase the last
one only in its specified exceptional event. Declare escape on that event
even if another false obligation persists, or the prover later abandons the
branch. Such overcounting is safe. A complete accepting doomed transcript is
impossible. Sample all coins of a maximal run together for this argument;
exposing them in successive digest-sized pieces never resamples a coordinate.
The joint fingerprint event is a run event, while the fold events use the
per-coordinate absorbing construction. Their union is at most epsilon(S).

For adaptive selection, let F_t be the visible history before a fresh run is
reserved, including the chosen statement, source vectors, predecessor cursor
and messages. The run's fresh coins are independent of F_t. The conditional
first-escape charge is bounded by the known epsilon(S_t); summing its
expectation over at most E_bar registrations proves E_bar*epsilon_bar. No
independence between statements, witnesses, escapes or attempts is used.
Selecting a promising prefix, restoring it, or paying later Merkle work only
on success cannot increase its number of fresh registrations.

Hidden escape/rejection/decoder outcomes are analysis state only. They do not
alter the primitive replies, disclose a valid-witness flag, or suppress future
syntactically valid registrations. This is essential when a reserved run
contains a still-hidden terminal/rank-guard decision.

## 5. Adaptive statements in the actual buffered compiler

Use the root-completion and chronological graph of
[soundness.md](soundness.md#root-recovery-and-immutable-completion), with the
following explicit extension. The statement need not be fixed before F is
sampled, supplied in advance by the adversary, or registered voluntarily.
Registration here is an internal reduction operation, not a new API step.

Before answering each fresh key, recover its complete strengthened H input
from the earlier graph plus the current input block, when possible. An
unreachable ancestor cannot become reachable later without a charged state
hit. For a candidate initial absorption input, recognize

```
H(empty) || u64le(0) || layout-tag || five u64le layout fields
         || description_digest || device_key || instance || padding || r8-tag
         || first proof messages.
```

The location of description_digest is fixed, before any variable instance
field. Add that 32-byte digest to the target set **before answering this
endpoint**, whether or not its description preimage is currently available.
Count this operation in J. It is in addition to the old first-block prefix,
root and node targets; the old fixed-statement beta alone did not count it.

If the description has a known valid strengthened preimage, parse that
preimage and the instance bytes. Description counts, names, forms, tags and
indices are length-delimited. The description determines each instance field
and public-run width/count; each nonconstant field carries its explicit value
count and byte width. Require the exact layout, minimal width, zero alignment
padding and r8 suffix. The end of S is therefore unique before reading the
root/proof messages. Recover the normalized relation, not unsigned JSON field
names or signature bytes absent from this encoding. Field names ignored by
the serializer do not affect its algebra; different shape declarations with
the same normalized relation have the same R_S and message grammar.

Only activate admitted canonical relations. Recognition is a deterministic
finite computation independent of the pending output. It can reconstruct the
relation from the preimage/instance and compare it to the normative generator.
An existence implementation may enumerate the ten bounded shape parameters
and compare full serialized relations/instances, using a representative k=1
when E=0 (k then does not affect the relation). All remaining parameters are
polynomially bounded in admitted domain size and statement length. This is a
loose polynomial recognition algorithm, not an efficient production parser.
Resource sizes are checked before expanding any arrays; malformed or
noncanonical candidates receive ordinary F replies without an active cursor.

If no description preimage exists, leave this candidate inactive. A later
accepted verification must compute exactly that description digest. A new
producer hits the registered target; a previously unreachable producer gaining
ancestry hits an old chaining-state target; a second preimage hits an old
output. All are charged bad events. Thus, outside bad events, a finally
accepted statement was recognizable at its first dependent endpoint. Late
API registration cannot select fresh predicates against already seen coins.
This is the missing premise in a naive union over adaptively announced
statements: conditioning on announcement would bias the coins.

With a known normalized S, parse all remaining messages at the deterministic
cursor. Freeze roots from the table before revealing the endpoint output.
Root completion is immutable; every authenticated accepted opening agrees
with it, including shared layers, repeat indices and the full terminal word.
Unknown frontiers cannot acquire an accepting preimage without a target hit.
There is no requirement that a zero-completed unopenable subtree rehash to
its root; the extractor needs a relation witness, not that commitment opening.

Reserve the whole next run, at most D=30 digests, including unused digest
tails. Restore `(buffer,used,mode,pending,S,cursor,residuals,vectors)` and the
persistent table. A cached absorption or refresh reuses the entire reserved
run. A raw arbitrary-state query matching `(I,pad(previous_digest))` reveals
the reserved successor even when embedded as the prefix of a longer hash.
Syntactic shadow cursors never depend on the hidden escape or guard outcome.
Run this procedure on all materialized calls, including public setup and
verification calls, not just adversarially named SHA calls. Reported verifier
accept/reject bits are then functions of already materialized transcript data.

The old chronological target bound is `4M^2+5M+2MR`. The extra descriptor
targets add at most MJ. Candidate standard-IV prefixes and reserved anchors
cost GZ/(kappa-G). Lazy reservation does not add primitive calls. The special
same-call equation H(tag)=T(H(tag)) still costs 2^-128, separately. Until the
first bad event hidden coordinates exclude at most G guesses; ordinary
answers keep their unconditioned table law. Summing these charges gives
beta_adapt. Together with Section 4 and root agreement this proves the
adaptive compiled theorem. The proof is specific to the buffered construction;
it does not treat strengthened SHA as an independent whole-message oracle.

## 6. Implementation map and validation boundary

| Obligation | Implementation |
|---|---|
| Admitted relation and trusted key | `api.rs::verify_r8`, `derive/mod.rs::{Shape,bind_statement,compare}`, `export.rs::parse`, `layout.rs::place` |
| Injective relation/instance encoding | `statement.rs::{description_bytes,statement_bytes}`, `opening.rs::bind_statement` |
| Bit basis, zero-fill, public values, alignment | `field.rs`, `public.rs`, `layout.rs`, `claims.rs::{Columns::read,batched_weight,carry_weight}` |
| AND masks, extrapolation, operand correction | `andcheck.rs::{verify,wiring_claim}`, `sumcheck.rs::verify` |
| Virtual Keccak and all 26 deferred equations | `chain.rs::{Wiring,verify_round,verify}` |
| Integer fingerprints, public runs and masked layers | `lookup.rs::{placement,public_factor,leaf_claim}`, `tree.rs::{TreeCells,verify_tree}` |
| Constant-only parity, claim order, paired challenge block, beta | `export.rs::check_constant_row0`, `verify.rs::{row0_claim,verify_profile}` |
| Ring switch, both opening relations, folds, full terminal, EOF | `opening.rs::verify_profile`, `transcript.rs::Reader` |
| Shared primitive and buffered restoration | `opening.rs::compress`, `transcript.rs::Challenger`; pinned upstream hasher and native `lowmem/{tree,prove}.rs` |

Paths in this table are relative to `verifier/src` unless
stated otherwise. The source pins and executable controls are recorded by
`spec/ietf/check-soundness-composition.py`. The controls test algebraic
identities, recover actual trace framing, exercise late-description targets
and adaptive selection, and preserve the earlier ledgers. They do not prove
the unbounded induction, its cryptographic idealization or source correctness
for all possible inputs. Those are the supplied written argument and its
remaining independent-review obligation.

The full-vector theorem is now derived rather than left as an unnamed
ECHO-specific premise. The ideal-F abstraction remains an explicit primitive
model; the cached IV is rederived inside that model. The literal-pinned model
P, quantum access, uncharged proof advice, expected-cost attacks and adaptive
privacy are not consequences. Operational caps for a deployed service and an
all-profile numerical security claim still require their own budget ledger.
