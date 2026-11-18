# Echo: value and alternatives decision

11 November 2026. **Recommend research-only for now. Product value, the publishable research contribution and the justification for a custom backend are each unknown.** The assessment is complete; V00 is **not passed**. Demand and matched measurements were not collected.

Echo has a precise candidate purpose: independently check that authenticated private editing records and content replay to the exact published text and final selection. The plausible beneficiary is a relying party that accepts a recorder's capture commitments, requires drafts to remain private, and rejects trusting a later semantic evaluator's conclusion. That beneficiary is hypothetical until validated.

The full comparison is [prior-art-and-utility.md](prior-art-and-utility.md). [comparison-contract.json](comparison-contract.json) fixes the exact current-r8 predicate, trust models, selected maintained-backend interface, workloads, cost boundaries and success rules. [value-decision.json](value-decision.json) records the decision without converting missing evidence into a pass. The [claim card](comparison/claim-card.md) and [validation packet](comparison/relying-party-validation-packet.md) are prepared and **unsent**.

## What the proof adds

The specific trust obligation Echo can remove, conditional on qualification, is **trust that an evaluator correctly interprets the signed private history and links it to the final document**. It does not remove trust in faithful capture/normalization, authorized key selection, blind/key custody or the correctness of the statement and independent verifier. The capture device already uses a piece table to produce canonical addresses, so the semantic/capture boundary overlaps in implementation.

Under the same accepted trust model, a signed final attestation is a serious alternative. If the relying party already accepts this recorder to replay correctly and sign the final conclusion, it can keep drafts private and attest the same predicate. No necessary extra current-r8 decision property has been established. If the relying party accepts only faithful commitments but rejects semantic evaluation, the signature authenticates an unsupported conclusion, whereas a qualified proof independently checks it. This is a conditional trust reduction, not demonstrated customer demand.

Signed/blinded commitments authenticate values but do not prove that a claimed final text follows from them. Optimized identical replay does check semantics, but discloses the history to the evaluator. Neither should be described as privacy-equivalent to an independent private proof. If the actual decision only needs a receipt or signed conclusion, use that simpler accepted guarantee.

## What r8 actually covers

The candidate predicate is valid UTF-8 canonical piece-table replay, both keyed Keccak chains, exact final bytes/selection, declared bounds and final closure, with Ed25519 checkpoint verification outside the proof. The strict verifier requires a caller-selected key and derives the supported relation. The public statement leaks E, C, step budget, checkpoint-list size, live-piece count, record-chain row count, session/key, checkpoint values, final text and selection. Private checkpoint event counts are distinct from the signed checkpoint ordinals.

This differs from [the older SDK contract](../../sdk/editing-proof-contract.md) and [application design](../../spec/editing-history.md): r8 does not prove their SHA-256 context/history/document commitments or nondecreasing timestamp predicate. R8 normalization can turn N application events into up to 2N+1 records, while its cap is 100000 records. Those application requirements stay open; this comparison does not silently substitute r8 for them.

Redaction-only transformation, protected-clause preservation, paste/import restrictions, deadlines and behavioral features are proposed extensions requiring new relations and qualification. A previously retained external receipt can supply a temporal anchor under its own policy; no such service is implemented by the base r8 relation. A freely constructed valid history is not evidence that it happened physically.

**Human authorship is contradicted as an implication of proof validity.** The relation allows imported text, paste and synthetic/transcribed histories. The [native example record](comparison/semantic-validation.json) accepts automated paste and imported zero-event text without a human-origin label. Behavioral predicates, if later proved, would establish those predicates rather than the external fact of human authorship. The author's earlier [ZK-PoP publication](https://arxiv.org/abs/2603.00179v3) is related work, not independent validation or demand.

## Alternatives and the research question

Private authenticated editing is established prior art: [PhotoProof](https://cs-people.bu.edu/tromer/papers/photoproof-oakland16.pdf), [ZK-IMG](https://arxiv.org/html/2211.04775v2) and [VIMz](https://www.petsymposium.org/popets/2025/popets-2025-0065.pdf) already separate source trust from transformation checking. [Brevis Vera's implementation](https://github.com/brevis-network/brevis-vera/tree/ca3971ce08fe1d539ab4a2d78693a756ec12f7f8) is also relevant, with authenticated-branch and asset-binding qualifications recorded in the comparison. Image timings do not measure this text relation. “First ZK provenance” is contradicted; no exact existing text implementation was established by this bounded search.

The narrower research candidate is direct masking of a packed binary-field stack, including constants and joint ring-switch/opening leakage, compared with the pinned Binius64 OTP/IronSpartan wrapper and [VEIL](https://eprint.iacr.org/2026/683). Its security, distinction from existing techniques and resource benefit require further evidence. VEIL's published prime-field experiment does not establish a restriction to prime characteristic. Its formal artifact has explicit trusted definitions and partial-view theorems; no formalization was built or audited here. The live VEIL/Blueprint PDFs were inaccessible; the source index distinguishes retained older Blueprint text from the paper's November citation.

The selected maintained general-purpose candidate is **local RISC Zero v3.1.0, succinct receipt**, pinned at `22c5fb90522cb4d9427d4af6c05e747d20be2b7f`. Its program/journal verification interface can express the exact replay in principle. The guest, independent conformance evidence and complete matched costs do not exist in this comparison. The [3.1.0 security-fix release](https://github.com/risc0/risc0/releases/tag/v3.1.0) also prevents treating earlier receipts or old benchmark results as a qualified substitute. Selecting this comparator does not establish that it meets the local memory/latency targets.

## Economics remain an explicit gate

Preserve CPU seconds over complete process trees:

`C_E(n)=S_E+P_E+nV`, `C_R(n)=S_R+P_R+nR`, `Delta=S_E+P_E-S_R-P_R`.

Both **`C_E(10)<C_R(10)` and `V<=0.8R`** remain required. At V=0.8R the extra producer/setup CPU must be strictly below 2R. Even V=0 cannot amortize nonnegative Delta>=10R at n=10. If R<=V and Delta>=0 there is no compute win at any positive reader count.

Charge all required setup, capture, signing, normalization, witness construction, hashes, proving/recursion/decider, failed attempts, independently verified durable export and fresh-reader parsing/file binding/signatures. Common work cancels only if demonstrated identical. Storage, bytes, latency and maintenance are separate axes. Privacy does not waive CPU targets. The older 256 MiB producer/64 MiB reader, 100 ms reader, ordinary 30 s/hard 120 s finalization and other application limits are retained; provisional r8 ceilings do not replace them.

There is no admitted optimized complete-r8 replay baseline, privacy-equivalent guest, exclusive matched cohort or matched composed security budget here. Consequently n=10 advantage, the 20% reader-CPU target and custom-backend advantage are all **unknown**. Archived r7/minimal-receipt results and external published figures are not used as measurements of these inequalities.

## Decision tests and consequences

| Test | Present evidence | Decision condition |
|---|---|---|
| Exact decision/trust reduction | Claim card and three explicit trust models prepared; no relying-party acceptance. | A relying party rejects a named semantic trust obligation and needs the exact current predicate. Acceptance of the full attester instead favors adaptation. |
| Discriminating examples | 14 tiny native checks pass, including valid automation and fixed-commitment substitution rejection. | Extend to independent exact guest/replay/proof conformance; native agreement does not qualify cryptography. |
| Matched economics | Specification frozen; no campaign or qualifying measurements. | Both retained CPU tests plus supported resource/security/privacy gates pass on the same workloads/host. Otherwise record failure/unknown. |
| External need | Zero contacts, zero confirmations, zero pilots. | Two independent intended relying parties confirm the exact private decision and reject the sufficient simpler alternative; at least one agrees to a pilot with acceptance criteria. This is an initial signal, not market proof. |
| Custom ownership | No matched advantage or necessary custom-only property; maintenance burden unbudgeted. | Demonstrate a mandatory constraint the maintained arm fails, or a predeclared material complete-cost benefit worth an accepted maintenance/review budget. Otherwise adapt. |

The **product verdict is unknown** because need and economics are missing. The **research verdict is unknown** because a candidate question is not a validated security/novelty result. The **custom-backend verdict is unknown** because necessity and benefit have not been reproduced. No finding of absence is inferred from the missing evidence.

Recommend **research-only** as the present investment posture. Conditional next outcomes are **adapt** if a signed conclusion or maintained backend satisfies accepted requirements better; **continue-custom** only after the separate product, security and ownership tests pass; **stop/redesign** for a promise requiring human origin, truthful physical capture, or an unimplemented restrictive policy. These are decision rules, not authorization for new work or outreach. Writing this report passes none of the unresolved V00 gates.
