<!-- repo-header:start -->
<h3 align="center">ECHO</h3>

<p align="center"><strong>Execution and Composition History Object</strong></p>

<p align="center">
  <a href="docs/mission.md"><img src="https://img.shields.io/badge/status-research%20prototype-6a4c93?style=flat-square&labelColor=20232a" alt="Research prototype"></a>
  <a href="experiments/README.md"><img src="https://img.shields.io/badge/evidence-bounded%20controls-6a4c93?style=flat-square&labelColor=20232a" alt="Bounded research controls"></a>
  <a href="research/reproducibility.md"><img src="https://img.shields.io/badge/reproducibility-local%20dependencies-d89b36?style=flat-square&labelColor=20232a" alt="Local reproducibility dependencies"></a>
  <a href="https://github.com/sponsors/dcondrey"><img src="https://img.shields.io/badge/GitHub%20Sponsors-Sponsor-EA4AAA?style=flat-square&labelColor=20232a" alt="GitHub Sponsors"></a>
</p>
<!-- repo-header:end -->

---

## Overview

ECHO continues the PoSME research toward a general cryptographic primitive
with a useful, reproducible advantage over relevant alternatives at comparable
security. Complete bounded research provers and independent public verifiers
work today. A production construction, composed security claim and useful-size
advantage remain open.

[WritersProof](integrations/writersproof/README.md) is the first application
testbed for a future local SDK, using document-editing histories. It remains
in its own repository. ECHO has no production SDK, editing-history proof
profile, finalized `.echo` format, reader extension or native verification
badge. A valid declared history would not establish human authorship.

Start with [the mission and decisions](docs/mission.md),
[security model](docs/security-model.md) and
[proposed evidence model](spec/evidence-model.md).

## Research status

The [experiment register](experiments/README.md) retains source, contracts,
negative results and failed attempts. Its
[aggregate ledger](experiments/m1-gkr-sha-schedule.json) distinguishes measured
controls, source-derived costs and conditional models.

* **Complete tiny execution proofs:** the global M128 research frontend
  passes native public-input checks, shared PCS verification and malformed-input
  controls. Its canonical proof is **728,440 bytes**; the single admitted
  producer took **4.863897792 s**.
* **Replay remains faster:** the fixed-entry three-cycle Apple M4 comparison
  records **7.969417 ms** median complete verification versus **2.860959 ms**
  native replay, including process startup. ECHO loses every cycle. This is
  not a useful-size crossover or a whole-system advantage.
* **Reverse-frame control:** finite Python checks cover every owner and slot
  of the bounded global frame. The transition-count reduction is not a
  measured producer speedup. `echo-reverse-frame-prover.rs` remains an
  **unfrozen, uncompiled draft** with no proof admission.

Research execution is paused for the repository checkpoint. Prepared
carry/Sklansky experiments remain unexecuted. The mission records the exact
boundaries and unresolved security, scaling and reproducibility obligations.

## Repository layout

| Location | Responsibility and current state |
|:---------|:---------------------------------|
| [experiments/](experiments/README.md) | Working research prototypes, frozen controls, measured records and explicitly labeled drafts |
| [research/](research/README.md) | Source provenance, retained checkpoint evidence and reconstruction limits |
| [docs/](docs/mission.md) | Canonical mission, decisions and security requirements |
| [sdk/](sdk/README.md) | Planned general proof APIs and application adapters; no implementation |
| [integrations/writersproof/](integrations/writersproof/README.md) | Contract for the existing external application; no ECHO adapter yet |
| [apps/browser-extension/](apps/browser-extension/README.md) | Planned reader-side verification |
| [apps/native-badge/](apps/native-badge/README.md) | Planned presentation of independently verified results |
| [spec/](spec/README.md) | Proposed evidence model and future IETF source; no frozen wire profile |
| tools/ | Repository layout and read-only registration checks |
| build/ | Ignored local raw evidence, generated sources, proofs, binaries and logs |
| local/ | Reserved ignored private material |

## Local verification

From this repository:

```sh
sh tools/check-layout.sh
```

The local pre-commit hook runs that layout check. Enable it in another checkout
with `git config --local core.hooksPath .githooks`.

The research aggregate requires the retained local evidence and pinned external
dependencies described in [reproducibility](research/reproducibility.md).
From the existing PoSME Python environment:

```sh
cd /Volumes/A/posme-draft
uv run --locked --offline --no-sync python /Volumes/A/echo/experiments/m1-gkr-sha-schedule.py
```

This reads existing research evidence and refreshes the derived aggregate JSON;
it does not rerun proof, scalar or timing workers. A fresh clone alone cannot
reproduce this validation. Preserve original digests and obtain exact missing
artifacts before using it; a rebuilt binary or new measurement cannot replace
historical evidence.
