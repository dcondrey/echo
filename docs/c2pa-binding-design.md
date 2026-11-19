# Carrying the ECHO proof in a C2PA manifest: design resolutions

Status: design proposal written against `spec/draft-condrey-echo-edit-proof.md` (statement, checkpoint
signatures, verification, privacy considerations) and Christian Paquin's c2pa-signer-privacy pipeline.
Nothing here is implemented or tested, and no part is C2PA, TSP or VC conformant. It resolves the design
questions listed in [c2pa-integration.md](c2pa-integration.md); the implementation work it implies is
listed at the end.

## Resolution summary

| Question | Resolution |
|:---------|:-----------|
| Which public-statement fields link disclosures? | Only the device key (with its signatures) links an author across assets. Session id, checkpoint values and the final text identify one asset, which the C2PA hard binding already identifies. Shape parameters leak coarse size. |
| Signature stack (Ed25519 vs ECDSA/X.509) | Offer two profiles. **A**: device-attested, linkable (r8 as is). **B**: the C2PA claim signature authenticates the statement and the Ed25519 checkpoint signatures are dropped. |
| Asset binding | The final text is public, so no in-proof hashing is needed. The verifier derives the text from the hard-bound asset and compares it with the statement. The transcript is bound to the asset through the existing 32-byte key field. |
| Timestamps | The C2PA timestamp over the claim gives "this history existed by T". Edit timing stays unproven. |
| Source type | Not carried by the ECHO assertion. |

## Which statement fields link

Fields of the r8 statement and what each lets two verifiers correlate:

| Field | Same asset, two verifiers | Different assets, same author |
|:------|:--------------------------|:------------------------------|
| Final text F, final selection | Links, and so does the hard-binding hash | Not linking |
| Session id | Links | Not linking if fresh random per document (the draft already says SHOULD) |
| Checkpoint values h_0..h_m, content value g | Links | Not linking (per-session secret blind) |
| **Device Ed25519 key and signatures** | Links | **Links every asset from that device** |
| E, C, k, live rows nb, record rows RB, m | Links | Coarse fingerprint only: event count and content size classes |

Consequences:

1. Disclosing one asset to two verifiers is already linkable through F and the hard-binding hash. Blinding
   session id or checkpoint values per disclosure buys nothing and is not proposed.
2. The device key is the one field that defeats signer privacy, because it names the capture device in every
   proof. It must leave the statement. The draft's own privacy section points the same way, but a
   per-session key certified by a device key leaks the certificate unless the certificate is proven inside
   a circuit. Profile B avoids that.
3. Shape parameters cannot be padded today: the relation rejects empty and no-op replacements (rule 2), so
   hiding E needs a relation change. Residual leakage is stated, not solved.

## Profile B: claim-authenticated statement

The draft states that the checkpoint signatures "are not part of the relation, and the proof does not
depend on them". Authenticity of the statement values therefore comes from outside the proof, and C2PA
can supply it:

1. The capture tool computes the statement values h_0..h_m, g, session, E, C, k, nb, RB.
2. It places them in one assertion (unregistered label, for example `org.echo.edit-proof`) whose hash is in
   `created_assertions` of the claim. The C2PA claim signature, which Christian's circuit proves under the
   trust list, therefore authenticates the values.
3. The creator can disclose the assertion and the proof only to verifiers whose policy asks for it. The
   proof is verified against the values in the disclosed assertion and needs no signature of its own.
4. The device key field is not used for a key. See the next section.

Trade-off, to be stated to any relying party: in profile A a device key signs checkpoints while editing,
so forging a history later needs that key. In profile B whoever holds the C2PA signing key at export time
can assert any statement values. Profile B therefore inherits the trust placed in the claim generator and
adds no device attestation. A deployment that needs both keeps profile A and accepts the linkability.

## Asset binding

F is a public statement field, so binding to the asset needs no circuit change:

- The assertion declares a projection `proj` from asset bytes to text. For plain UTF-8 text the projection
  is the identity. Other containers need a declared, deterministic projection (for example a named
  extraction of the visible text); none is specified yet.
- A verifier validates the hard binding by the normal C2PA procedure, computes `proj(asset)` and requires it
  to equal F byte for byte, then verifies the proof against the statement containing F.
- To stop a proof being reused with another C2PA manifest for the same text, set the 32-byte
  `device_key` field of the statement bytes to `SHA-256("ECHO-c2pa-bind-v0" || hard_binding_hash || label)`.
  The draft's wire format places that field in the statement the Fiat-Shamir transcript observes
  before any message, so the proof is cryptographically tied to this asset and manifest.

## Timestamps and source type

- A C2PA timestamp over the claim signature covers the assertion hash, which covers h_m. It shows the
  history commitment existed by that time, at the resolution Christian proposes (day-level). It says
  nothing about when individual edits happened, and the relation has no temporal predicate.
- The ECHO assertion carries no digital source type. If one is needed it belongs in a separate assertion
  with no product name, as in his P2 proposal.

## Work this implies (none done)

1. **Draft:** a profile identifier for profile B, with the `device_key` field defined as the binding digest
   above and the signature step (verification step 1) removed for that profile.
2. **Verifier and prover:** a mode that skips checkpoint signature checks and accepts the binding digest
   in the key position (`verifier/src/api.rs`, `verifier/src/device.rs`, `prover/src/device.rs`), with
   a mutation test that a proof for one binding digest is rejected under another.
3. **Assertion schema:** a CBOR or JSON layout for the assertion fields and a projection registry.
4. **Review:** the changed statement bytes alter the Fiat-Shamir input, so the soundness and privacy
   arguments need a short amendment, and independent review of it.
