# Echo as a disclosable C2PA assertion (proposed integration)

18 November 2026. Written after Christian Paquin's ToIP ZKP task force talk and his
[c2pa-signer-privacy](https://github.com/christianpaquin/c2pa-signer-privacy) repository
(read at its 17 November state: `README.md`, `zk-proofs/ARCHITECTURE-DECISIONS.md`,
`zk-proofs/CLAIM-PRIVACY.md`). This is a proposal, not C2PA, TSP or VC conformance, and no part
of it is implemented. The talk was taken from the user's notes, not slides.

## Fit

His pipeline is sign, anonymize, verify under the verifier's policy. His claim-privacy proposal
(option D) keeps the original claim private, proves it referenced a chosen set of assertions, and
lets the creator disclose whole assertions by label. Echo's statement is one more assertion in
that set:

| Stage | Echo contribution |
|---|---|
| Sign | The capture layer signs the manifest. An assertion with a label such as `org.echo.edit-proof` (name not registered) holds the final chain commitments (checkpoint values, content binding). Its hash is in `created_assertions`. |
| Anonymize | The creator may disclose it, with the Echo proof attached, only to verifiers whose policy requires it. Otherwise it stays one of the undisclosed assertions. The proof is checked against the signed commitments and needs no signature of its own, so it can be produced after signing. |
| Verify | Policy names the predicate: a private authenticated history replays to the hard-bound final text and selection. |

Echo and his proof state different things (process versus signer). Neither replaces the other.

## What Echo adds and what it does not

- Adds: a proof that signed private editing records and content replay to the exact final bytes
  and selection, with the drafts kept private. Transparent (no setup party), hash-based.
- Does not add: human authorship, truthful capture, key authorization, revocation, a C2PA hard
  binding (r8 binds final text and selection, not a manifest hash; that link is design work).
- Size and cost are far from his: proofs are hundreds of KB, verification about 260 ms at 100k
  events (diagnostic, uncalibrated), so Echo travels as its own assertion, never as an in-place
  signature replacement.

## Open design obligations

Proposed resolutions for obligations 1 to 5 are in [c2pa-binding-design.md](c2pa-binding-design.md); they are
design only and not implemented.


1. **Blinded public statement.** r8 publishes session, key, checkpoint values, E, C, step budget,
   checkpoint-list size, live-piece count, record-chain rows, final text and selection. Disclosed
   to one verifier these link the asset across verifiers. Decide which move inside a proof,
   which are blinded per disclosure, and which stay (E and C are shape parameters).
2. **Asset binding.** Bind the final-text commitment to the C2PA hard-binding hash.
3. **Signature stack.** Checkpoint signatures are Ed25519, verified outside the proof with a
   caller-selected key. His stack is ECDSA/X.509 under a trust list. Options: let the C2PA claim
   signature (proven by his circuit) authenticate the chain commitments, replacing the checkpoint
   signatures; or prove the checkpoint signatures separately. Hypothesis, unverified against his
   construction.
4. **Timestamps.** r8 has no temporal predicate and leaves timestamps unbound; a retained TSA
   receipt must supply any anchor and must be covered by the signature he proves.
5. **Digital source type.** Keep any source-type information in a separate assertion with no
   product name, as his P2 proposes for the actions assertion. Echo's assertion carries none.

## His six C2PA questions, from Echo's side

1. **Visible claim the signer did not sign, plus a proof it referenced the disclosed
   assertions.** Echo needs this: without it the Echo assertion cannot be disclosed without the
   original claim, which names the generator.
2. **Register an algorithm, or define how a proof stands in for a claim signature.** Either works
   for Echo provided the assertion's hash remains verifiable under the visible claim.
3. **Trust-list history (when each certificate was added and removed, verifiably).** Needed for
   Echo's device-key policy as well; today it is one caller-selected key.
4. **Signed identity metadata outside the hard binding.** Echo's assertion should live outside
   any identity-bearing metadata.
5. **Timestamp linkability, day-level time.** Echo has no timing predicate, so day-level is
   sufficient from Echo's side.
6. **Digital source type as a separate assertion.** Yes; Echo's assertion should not depend on
   the actions assertion.

## Evidence limits

Soundness and privacy arguments are conditional written arguments with no independent review.
The privacy envelope for a single request at Q=2^64 is about 103.9 to 112.0 bits before
computational advantages. Current timings are diagnostic (`calibrated=false`). The product value
is unknown (`value-assessment.md`); this meeting produced zero confirmed relying parties.
