# ECHO mission and decisions

Full historical decision log: `git log -p -- docs/mission.md` (earlier revisions record every
wave, measurement and reversal).

## Objective

Verify an execution without replaying every step, and bind successive computations into a
verifiable history. ECHO continues the PoSME research toward a general cryptographic primitive
with a useful, reproducible advantage over relevant alternatives at comparable security. The
attester is the adversary.

Current scope: **private editing histories.** Beating replay has to mean proving a private
editing history; useful unrelated computations do not qualify. The gates are total cost against
honest optimized replay, reader cost, privacy, composed security and resources. Private imported
initial text and every inserted string still need validity, even when the final text is public.

## Settled decisions

- WritersProof is the first application host. It stays a separate repository, and ECHO builds no
  editor of its own.
- The general primitive research stays active. Unchanged M1 is a comparison baseline; a changed
  hash or execution defines a new relation and profile with no transferred hardness, soundness
  or performance claim.
- A primitive replaces an existing one only if it is defensibly superior in a specified, fairly
  compared regime with the security tradeoffs stated.
- Timing, edit-coordinate and linguistic features are proposed evidence. A proof of their
  computation is not a proof of human authorship or cognition.
- The defensible claim is verification of a declared editing history bound to the exact final
  text, conditional on a qualifying proof profile. No "verified human journey" badge is justified.
- Backend, hashes, event canonicalization, limits and wire encoding for a supported SDK profile
  are not selected.

## Status

- **r8 private editing-history proof** ([`prover/`](../prover),
  [`verifier/`](../verifier)): zero-knowledge proof that a
  signed, private history replays to an exact published text and selection. Verifier is
  independent (native and WASM). Soundness and privacy are conditional written arguments with no
  independent review. A 96-bit soundness certificate holds under stated ideal-primitive and
  shared-compression assumptions ([soundness-96](arguments/soundness-96.md)).
- **Cost** at 100k events (uncalibrated diagnostic): about 4.9 s to prove, 260 ms to verify,
  251 MiB peak (smaller layout); about 9 s and 400 MiB (larger). Not every original target is met.
- **Earlier routes** (M128/M256 frontends, direct UTF-8 proofs, masking, ECHO-v2) produced complete
  proofs and rejection controls but did not establish a replay crossover at product scale.
  The raw experiment and checkpoint records are not part of this repository.
- **Product value and demand are unknown**
  ([value assessment](value-assessment.md)).
- **C2PA:** a proposed disclosable-assertion mapping exists
  ([c2pa-integration](c2pa-integration.md)); the public
  statement still needs blinding. Nothing here is C2PA, TSP or VC conformant.

## Open work

Blinded public statement; binding to a C2PA hard-binding hash; signature stack (Ed25519
checkpoints versus ECDSA/X.509); timestamps; independent cryptographic review; calibrated
prover memory and speed measurements; Linux/Chrome qualification on current source.
