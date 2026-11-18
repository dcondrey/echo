<!-- repo-header:start -->
### ECHO

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-white.svg"><img align="left" width="96" src="docs/assets/logo.svg" alt="ECHO logo"></picture>

**Execution and Composition History Object**

Research into verifiable computation and composable execution histories.

<br clear="left">

<p>
  <a href="docs/mission.md"><img src="https://img.shields.io/badge/status-research%20prototype-6a4c93?style=flat-square&labelColor=20232a" alt="Research prototype"></a>
  <a href="experiments/README.md"><img src="https://img.shields.io/badge/evidence-bounded%20controls-6a4c93?style=flat-square&labelColor=20232a" alt="Bounded research controls"></a>
  <a href="research/reproducibility.md"><img src="https://img.shields.io/badge/reproducibility-local%20dependencies-d89b36?style=flat-square&labelColor=20232a" alt="Local reproducibility dependencies"></a>
  <a href="https://github.com/sponsors/dcondrey"><img src="https://img.shields.io/badge/GitHub%20Sponsors-Sponsor-EA4AAA?style=flat-square&labelColor=20232a" alt="GitHub Sponsors"></a>
</p>

<p align="center">
  <a href="#overview">Overview</a> &middot;
  <a href="#current-results">Current results</a> &middot;
  <a href="#local-verification">Verification</a> &middot;
  <a href="#repository-layout">Repository layout</a> &middot;
  <a href="docs/README.md">Documentation</a>
</p>
<!-- repo-header:end -->

---

## Overview

ECHO investigates how to verify an execution without replaying every step,
and how to bind successive computations into a verifiable history. It
continues the PoSME research toward a general cryptographic primitive with a
useful, reproducible advantage at comparable security.

**Working today:** bounded research provers, independent public verifiers,
adversarial controls and pinned evidence. **Still under development:** the
general construction, complete security argument and useful-size advantage.

[WritersProof](integrations/writersproof/README.md) is the first planned
application, using document-editing histories through a future local SDK.
It remains a separate repository. The SDK, editing-history proof profile,
`.echo` format, reader extension and native badge are currently design
contracts. A proof of a declared history would not establish human authorship.

## Private editing-history proof (r8)

The most developed result is a zero-knowledge proof that a signed, private
editing history replays to an exact published text and final selection,
without revealing the drafts. It is a conditional research candidate, not a
product. [`experiments/wave61-native-prover`](experiments/wave61-native-prover)
proves, and [`experiments/wave62-verifier`](experiments/wave62-verifier) is an
independent verifier (native, and WASM for browsers). The relation and proof
format are in the [Internet-Draft](spec/ietf/draft-condrey-echo-edit-proof.md),
with committed [test vectors](spec/ietf/vectors/packed-r8/README.md).

- **Status:** soundness and privacy are conditional written arguments with no
  independent cryptographic review. A 96-bit soundness certificate holds only
  under the stated ideal-primitive and shared-compression assumptions
  ([soundness-96](research/echo-r8-completion/soundness-96.md)).
- **Cost, 100k events, uncalibrated diagnostic:** about 4.9 s to prove, 260 ms
  to verify and 251 MiB peak memory for the smaller layout; about 9 s and 400 MiB
  for the larger. The original stretch targets (3 s, 10 ms, 1 MiB proof, 256 MiB)
  are not all met.
- **Not claimed:** human authorship, truthful capture, key authorization,
  revocation, or any C2PA/TSP/VC conformance. Product value and demand are
  unknown ([value assessment](research/echo-r8-completion/value-assessment.md)).
- **C2PA:** a proposed way to carry the proof as a disclosable assertion next to
  Christian Paquin's [signer-privacy work](https://github.com/christianpaquin/c2pa-signer-privacy)
  is in [c2pa-assertion-mapping.md](research/echo-r8-completion/c2pa-assertion-mapping.md).
  It is a proposal; the public statement still needs blinding.

Check the committed vectors (Rust 1.99 required by the crate manifests):

```sh
cargo +1.99.0 test --release --locked \
  --manifest-path experiments/wave62-verifier/Cargo.toml
```

## Current results

The [complete M256 diagnostic](experiments/echo-m256-profile-control-corrected.json)
passes native/dense controls, a 740,504-byte proof, a separately built verifier
and rejection controls. It remains research evidence under unresolved security
assumptions; no replay-superiority result or supported SDK follows.

The [M128 factor-streaming diagnostic](experiments/echo-factor-stream-control.json)
passes dense scalar/transcript comparisons and the identical complete proof
with the original verifier. Eight regeneration passes replace the dense factor
arrays; larger profile resources, composed security and replay crossover remain open.

The [Rust reverse-frame generator](experiments/echo-reverse-frame-admission.json)
passes 18,382,848 word comparisons and produces the identical complete M128
proof accepted by the original independent verifier. Whole-prover scaling,
composed security and replay crossover remain open.

The complete **M128 research frontend** passes native public-input checks,
shared polynomial-commitment verification and malformed-input controls.
Its fixed-entry comparison on Apple M4 records:

| Measurement | Retained result | Scope |
|:------------|---------------:|:------|
| ECHO verification | **7.969417 ms** | Median of three fresh processes, complete fixed-entry checks |
| Native replay | **2.860959 ms** | Same cohort and workload; faster in every cycle |
| Canonical proof | **728,440 bytes** | Same retained proof used for verification |
| Proof production | **4.863897792 s** | One earlier admission, not a paired timing cohort |

Verification clocks include process startup. These are bounded observations,
not a demonstrated replay crossover, useful-size result or stronger security
claim. See the [exact outcome](research/checkpoints/echo-global128-fixed-entry-outcome.json)
and [experiment index](experiments/INDEX.md) for context and retained failures.

The reverse-frame Python control also passes finite all-owner/all-slot
checks. Its transition-count reduction is not a measured producer speedup;
the [Rust integration draft](experiments/echo-reverse-frame-prover.rs) remains
**unfrozen and uncompiled**, without proof admission.

Research has resumed under the [ordered task plan](docs/task-plan.md).
Selected source builds pass on the Mac and independently restored Ubuntu WSL2;
see [reproducibility](research/reproducibility.md). Prepared carry/Sklansky runs remain
unexecuted; [the mission](docs/mission.md) owns current decisions and
continuation boundaries.

## Local verification

The repository layout check works from a fresh checkout:

```sh
sh tools/check-layout.sh
```

To enable the same check before local commits:

```sh
git config --local core.hooksPath .githooks
```

With the existing PoSME Python environment, check the aggregate's evidence
registration against the committed outcome copies:

```sh
cd /Volumes/A/posme-draft
uv run --locked --offline --no-sync python /Volumes/A/echo/tools/check-aggregate-registration.py
```

This validates registration behavior; it does not run a proof or benchmark.
Full aggregate validation additionally needs ignored raw evidence and pinned
external sources/binaries. Follow the
[reconstruction and validation instructions](research/reproducibility.md#reconstruct-before-validating)
before running it. A fresh clone alone cannot reproduce the full validation.

## Repository layout

| Location | Owns | Entry point |
|:---------|:-----|:------------|
| `experiments/` | Research implementations, frozen preparations and derived results | [Experiment index](experiments/INDEX.md) |
| `research/` | Source provenance, reproducibility limits and retained checkpoint records | [Research guide](research/README.md) |
| `docs/` | Canonical decisions, security requirements and visual assets | [Documentation guide](docs/README.md) |
| `sdk/` | Planned local proof APIs and application adapters | [SDK contract](sdk/README.md) |
| `integrations/writersproof/` | Contract with the external reference application | [Integration boundary](integrations/writersproof/README.md) |
| `apps/` | Planned reader extension and native badge | [Extension](apps/browser-extension/README.md) · [Badge](apps/native-badge/README.md) |
| `spec/` | Proposed evidence model and future interoperable specification | [Specification scope](spec/README.md) |
| `tools/` | Layout and read-only evidence-registration checks | [Verification](#local-verification) |
| `build/`, `local/` | Ignored raw research artifacts and private/local material | [Retention policy](research/reproducibility.md#what-is-retained) |

Frozen paths are part of the evidence identity and stay in place. The
[checkpoint index](research/checkpoints/README.md) separates passing controls,
failed attempts and audit inventories; the
[asset guide](docs/assets/README.md) identifies the logo variants and social banner.

## Documentation

* [Mission and decisions](docs/mission.md) — objective, settled choices and current research boundary.
* [Security model](docs/security-model.md) — malicious-attester model and limits of a verified history.
* [Experiment index](experiments/INDEX.md) — current controls and routes into the full historical register.
* [Reproducibility](research/reproducibility.md) — exact dependencies, restoration steps and unresolved gaps.
* [Evidence model](spec/evidence-model.md) — proposed application semantics; no frozen wire profile.
