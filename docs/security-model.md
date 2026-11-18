# Security model

The attester can generate arbitrary documents, events, timing values and proof attempts, and
controls its application and exported files. A signing key authenticates its holder's assertion;
it does not make the assertion true. Independent verification must reject false statements about
the specified computation under an explicit, composed security bound.

## Obligations

- **Statement:** a profile fixes public program identity, parameters, input/output bindings and
  context. Acceptance enforces initialization, every transition, memory consistency, boundaries and
  final outputs against that same statement, and every deferred evaluation reaches a binding
  commitment or public value.
- **Editing histories:** from a declared initial document D0, ordered canonical replacement events
  give D(i+1) = Apply(D(i), event(i)) and h(i+1) = H(h(i), Encode(profile, session, context, i,
  event(i))). Public output is (profile, session, context, event count, H(D_final), h_final). The
  profile fixes text/offset semantics, encodings, hashes, limits and final acceptance; imported
  initial content must be declared.
- **Verifier:** bind the exact presented text, profile, context and complete proof; bound parsing,
  allocation and work; reject unknown algorithms, malformed encodings and incomplete proofs. No
  fallback may upgrade a hash-only, signed-only or sampled certificate into a proof result.
  Freshness, single-use redemption, physical time and capture-origin authentication each need
  separate mechanisms.

## What a verified history does not show

An attacker can write an essay with an AI, construct valid edits including deletions and
revisions, assign plausible pauses, compute every feature and prove that sequence. The relation can
be entirely correct. Timing and linguistic metrics are statistical signals; they do not prove that
a human produced the inputs. Stronger claims need explicit extra observations or trust assumptions.

## Privacy

Succinctness does not imply zero knowledge. Hiding words needs a proof property and disclosure
analysis; timing, features and commitments can still leak. Raw keystrokes, text, biometrics and
keys stay local unless the user exports them. Resource-hardness or elapsed-time claims need their
own argument beyond proof of the relation.
