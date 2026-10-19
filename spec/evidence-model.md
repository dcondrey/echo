# Proposed evidence model

Status: non-normative requirements and open definitions. These objects must
describe the same ordered event/state history; none currently proves human
authorship, cognition or AI absence. The editing-history application target and
adversarial example are in docs/security-model.md.

| Proposed object | Candidate observations/features | Definitions required before implementation |
|---|---|---|
| Timing metric object | Inter-event/keystroke intervals and contextual latency: pause locations attached to edit/state/syntax anchors | Clock source, units, monotonicity, ordering, pause definition, syntax model/version, offsets and trust basis. Claimed timestamps do not establish real elapsed time or why a pause occurred. |
| Mutation vector object | Insert/delete/replace/move coordinates, selection changes, jump distances, structural backtracking and revision/forward-edit ratios | Exact offset units and pre/post-state references; IME, paste, undo/redo and block-move semantics; denominator and zero cases; deterministic structural anchors. These measure a declared trajectory, not cognition. |
| Linguistic checkpoint object | Token variety, sentence-length statistics, explicitly defined entropy measures and optional embeddings | Exact tokenizer, feature formula, checkpoint schedule, model/weight digest, numeric precision and computation-verification method. An embedding is not a collision-resistant content commitment. |

Contextual interruption is included in the timing object, so the proposal
retains timing plus all three requested additional dimensions without dropping
syntax-linked pause information. "Cognitive churn", "semantic density" and
"organic growth" remain feature names requiring operational definitions.

Bind every object to the profile, session/context, event indices, exact
document-state commitments and final covered text. Preserve the full edit
relation rather than substituting metrics for content binding. A Merkle or
hash history should remain valid for any correctly represented permitted edit;
a paste/feature jump may trigger a separately defined policy or statistical
flag, not an invented hash-chain failure.

Require valid synthetic/transcription histories in the adversarial evaluation.
Nonlinear human editing and linear AI transcription are not mathematical
categories; either source can generate either pattern. A SNARG can prove
computation of pinned features. Private feature computation additionally needs
the selected proof's privacy property, leakage analysis and complete cost,
including any tokenizer, parser or embedding-model inference.
