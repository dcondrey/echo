<!-- repo-header:start -->
### ECHO

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-white.svg"><img align="left" width="96" src="docs/assets/logo.svg" alt="ECHO logo"></picture>

**Execution and Composition History Object**

Research into verifiable computation and composable execution histories.

<br clear="left">

<p>
  <a href="docs/mission.md"><img src="https://img.shields.io/badge/status-research%20prototype-6a4c93?style=flat-square&labelColor=20232a" alt="Research prototype"></a>
  <a href="#reproducing"><img src="https://img.shields.io/badge/reproducing-verifier%20tests-d89b36?style=flat-square&labelColor=20232a" alt="Reproducing"></a>
  <a href="https://github.com/sponsors/dcondrey"><img src="https://img.shields.io/badge/GitHub%20Sponsors-Sponsor-EA4AAA?style=flat-square&labelColor=20232a" alt="GitHub Sponsors"></a>
</p>

<p align="center">
  <a href="#what-this-is">What this is</a> &middot;
  <a href="#status">Status</a> &middot;
  <a href="#reading-order">Reading order</a> &middot;
  <a href="#reproducing">Reproducing</a>
</p>
<!-- repo-header:end -->

---

## What this is

ECHO proves that a document's final text came from a signed, private editing history, without
revealing the drafts. A verifier checks the proof against the published text and final selection.
Plain replay of the edit log would reveal the whole history, and trusted-party schemes do not meet
the privacy requirement. The proof is hash-based with no trusted setup, built on Binius64.

Research prototype. Product value and demand are unknown. Nothing here is C2PA, TSP or VC conformant,
and a proof of a declared history does not establish human authorship.

| Component | Description | Documentation |
|:----------|:------------|:--------------|
| [`prover/`](prover) | Native prover over the Binius64 BaseFold ZK channel | [Soundness](docs/arguments/soundness-96.md) |
| [`verifier/`](verifier) | Independent verifier, native and WASM; imports no Binius crate | [Privacy](docs/arguments/privacy.md) |
| [`spec/`](spec) | Internet-Draft for the relation and proof format, test vectors, evidence model | [Draft](spec/draft-condrey-echo-edit-proof.md) |
| [`paper/`](paper) | LaTeX source of the paper draft | [`paper/build.sh`](paper/build.sh) |
| [`docs/`](docs) | Mission, security model, C2PA mapping, soundness and privacy arguments | [Mission](docs/mission.md) |

## Status

- **Soundness and privacy** are conditional written arguments with no independent cryptographic review.
  A 96-bit soundness certificate holds under stated ideal-primitive and shared-compression assumptions.
- **Cost, 100k events, uncalibrated diagnostic:** about 4.9 s to prove, 260 ms to verify and 251 MiB peak
  for the smaller layout; about 9 s and 400 MiB for the larger. The original stretch targets (3 s, 10 ms,
  1 MiB proof, 256 MiB) are not all met.
- **Not claimed:** human authorship, truthful capture, key authorization, revocation.
- **C2PA:** a proposed way to carry the proof as a disclosable assertion next to Christian Paquin's
  [signer-privacy work](https://github.com/christianpaquin/c2pa-signer-privacy) is in
  [docs/c2pa-integration.md](docs/c2pa-integration.md), with proposed resolutions of its open design questions (linkability, signature stack, asset binding, timestamps) in [docs/c2pa-binding-design.md](docs/c2pa-binding-design.md). Design only; not implemented.

## Reading order

1. [docs/mission.md](docs/mission.md): objective, decisions, open work.
2. [docs/c2pa-integration.md](docs/c2pa-integration.md) and [docs/c2pa-binding-design.md](docs/c2pa-binding-design.md): how this relates to C2PA signer privacy, and what we propose.
3. [docs/security-model.md](docs/security-model.md): the attacker model and what a verified history does not show.
4. [docs/value-assessment.md](docs/value-assessment.md): prior art and whether this is worth building.
5. [spec/draft-condrey-echo-edit-proof.md](spec/draft-condrey-echo-edit-proof.md): the relation and proof format.
6. [docs/arguments/](docs/arguments): soundness, privacy and composition arguments.

## Reproducing

Rust 1.99 is required by the crate manifests.

```sh
cargo +1.99.0 test --release --locked --manifest-path verifier/Cargo.toml   # committed vectors
tools/setup-upstream.sh                                                      # pinned Binius64 into build/
cargo +1.99.0 test --release --locked --manifest-path prover/Cargo.toml     # about 19 minutes
```

The raw experiment records and hash-pinned evidence checks behind these results are not in this
repository; they are available on request.

## License

All rights reserved. Shared for review only; no license is granted.
