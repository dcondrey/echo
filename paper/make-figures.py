#!/usr/bin/env python3
"""Generate the paper's data files and number macros from repository measurements.

Inputs (all committed under research/checkpoints/echo-progress-20261030/):
  wave62-bits/clean-room/native-w1.json, native-mixed.json       one honest run each
  wave62-bits/clean-room/native-typing-100k-eqfree-{1,2,3}.json  three honest runs
  wave62-bits/clean-room/clean-room-*.json                       clean-room verifier verdicts
  wave61-native-zk/ringswitch-pad-screen.json                    pad-span rank screen

Outputs: research/paper/fig/*.dat (pgfplots tables) and research/paper/fig/numbers.tex (macros).
Every number printed in the paper's tables comes from here.
"""
import json
import logging
import os

log = logging.getLogger("make-figures")
logging.basicConfig(level=logging.INFO, format="%(message)s")

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CR = os.path.join(ROOT, "research/checkpoints/echo-progress-20261030/wave62-bits/clean-room")
PAD = os.path.join(ROOT, "research/checkpoints/echo-progress-20261030/wave61-native-zk/ringswitch-pad-screen.json")
OUT = os.path.join(ROOT, "research/paper/fig")
os.makedirs(OUT, exist_ok=True)

FIXTURES = [
    ("w1", "worst, E=1", ["native-w1.json"], None),
    ("mixed", "mixed, E=1000", ["native-mixed.json"], None),
    ("typing", "typing, E=100000", [f"native-typing-100k-eqfree-{i}.json" for i in (1, 2, 3)],
     "native-typing-100k-eqfree-min.txt"),
]
PROVE_GROUPS = ["setup", "commit", "and-check", "lookups", "batch", "opening"]
# RSS in MiB from /usr/bin/time -l on the honest runs (master-state, 6 Nov): w1 83, mixed 221,
# typing-100k from the eqfree min file (max_rss_mib).
RSS_FIXED = {"w1": 83, "mixed": 221}
# LaTeX macro names cannot contain digits.
MACRO_KEY = {"w1": "wOne", "mixed": "mixed", "typing": "typing"}


def prove_group(name):
    if name in ("place", "oracle", "ntt and channel"):
        return "setup"
    if name == "commit":
        return "commit"
    if name == "and-check" or name.endswith(": and-check"):
        return "and-check"
    if name == "lookups" or name.endswith((": tree", ": bottom", ": layers", ": leaf")):
        return "lookups"
    if name == "batch (total)":
        return "batch"
    if name == "opening":
        return "opening"
    return None


def verify_group(name):
    if name.startswith("setup"):
        return "statement"
    if name == "and-check":
        return "and-check"
    if name.endswith(" tree"):
        return "trees"
    if name.endswith(" public"):
        return "public"
    if name == "batch (total)":
        return "batch"
    if name == "opening":
        return "opening"
    return None


VERIFY_GROUPS = ["statement", "and-check", "trees", "public", "batch", "opening"]


def load(path):
    with open(path) as f:
        return json.load(f)


def group_sums(phases, grouper, groups):
    out = {g: 0.0 for g in groups}
    for entry in phases:
        name, value = entry[0], entry[1]
        g = grouper(name)
        if g is not None:
            out[g] += value
    return out


macros = {}
rows = []
for key, label, files, minfile in FIXTURES:
    runs = [load(os.path.join(CR, f)) for f in files]
    prove = min(r["prove_s"] for r in runs)
    verify_ms = min(r["verify_s"] for r in runs) * 1000
    proof = runs[0]["proof_bytes"]
    assert all(r["proof_bytes"] == proof for r in runs)
    log_elems = runs[0]["log_elems"]
    per_run = [group_sums(r["prove_phases"], prove_group, PROVE_GROUPS) for r in runs]
    groups = {g: min(p[g] for p in per_run) for g in PROVE_GROUPS}
    vruns = [group_sums(r["verify_phases_ms"], verify_group, VERIFY_GROUPS) for r in runs]
    vgroups = {g: min(p[g] for p in vruns) for g in VERIFY_GROUPS}
    if minfile:
        with open(os.path.join(CR, minfile)) as f:
            first = [l for l in f if l.startswith("max_rss_mib")][0]
        rss = max(json.loads(first.split("max_rss_mib")[1]))
        prove_all = [r["prove_s"] for r in runs]
    else:
        rss = RSS_FIXED[key]
        prove_all = [prove]
    rows.append((key, label, prove, verify_ms, proof, rss, log_elems, groups, vgroups))
    key = MACRO_KEY[key]
    macros[f"{key}Prove"] = f"{prove:.2f}" if prove >= 1 else f"{prove:.3f}"
    macros[f"{key}ProveMax"] = f"{max(prove_all):.2f}"
    macros[f"{key}Verify"] = f"{verify_ms:.1f}"
    macros[f"{key}Proof"] = f"{proof:,}"
    macros[f"{key}ProofKiB"] = f"{proof / 1024:.0f}"
    macros[f"{key}Rss"] = f"{rss:,}"
    macros[f"{key}LogElems"] = str(log_elems)
    for g in PROVE_GROUPS:
        macros[f"{key}{g.replace('-', '').capitalize()}"] = f"{groups[g]:.2f}"
    for g in VERIFY_GROUPS:
        macros[f"{key}V{g.replace('-', '').capitalize()}"] = f"{vgroups[g]:.2f}"

with open(os.path.join(OUT, "prove-phases.dat"), "w") as f:
    f.write("fixture label " + " ".join(PROVE_GROUPS) + " total\n")
    for key, label, prove, _, _, _, _, groups, _ in rows:
        f.write(key + " {" + label + "} " + " ".join(f"{groups[g]:.4f}" for g in PROVE_GROUPS)
                + f" {prove:.4f}\n")

with open(os.path.join(OUT, "verify-phases.dat"), "w") as f:
    f.write("fixture label " + " ".join(VERIFY_GROUPS) + " total\n")
    for key, label, _, verify_ms, _, _, _, _, vgroups in rows:
        f.write(key + " {" + label + "} " + " ".join(f"{vgroups[g]:.4f}" for g in VERIFY_GROUPS)
                + f" {verify_ms:.4f}\n")

# Clean-room verdicts.
verdicts = {}
for name in ["w1", "mixed", "native-typing-100k-eqfree", "w1-flip", "w1-flip-late", "w1-altered-public",
             "mixed-flip", "mixed-flip-late"]:
    p = os.path.join(CR, f"clean-room-{name}.json")
    if os.path.exists(p):
        v = load(p)
        verdicts[name] = v
        tag = "cr" + name.replace("-", "").replace("nativetyping100keqfree", "typing").replace("w1", "wOne")
        macros[tag + "Ms"] = f"{v['verify_ms']:.0f}"
        if v["accepted"]:
            macros[tag + "Claims"] = str(v["n_claims"])
            macros[tag + "Stmt"] = f"{v['statement_bytes']:,}"
with open(os.path.join(OUT, "clean-room.dat"), "w") as f:
    f.write("case accepted error\n")
    for name, v in verdicts.items():
        f.write(f"{name} {int(v['accepted'])} {{{(v['error'] or '').replace(' ', '~')}}}\n")

# Pad-span screen.
pad = load(PAD)
with open(os.path.join(OUT, "pad-span.dat"), "w") as f:
    f.write("k pad trials full rank125 rank126 rank127 rank128\n")
    for c in pad["cases"]:
        h = c["rank_histogram"]
        f.write(f"{c['k']} {c['pad_elements']} {c['trials']} {c['full_rank']} "
                + " ".join(str(h.get(str(r), 0)) for r in (125, 126, 127, 128)) + "\n")
k7 = pad["cases"][0]
with open(os.path.join(OUT, "pad-span-k7.dat"), "w") as f:
    f.write("rank count\n")
    for r in (125, 126, 127, 128):
        f.write(f"{r} {k7['rank_histogram'].get(str(r), 0)}\n")
macros["padSevenTrials"] = str(k7["trials"])
macros["padSevenFull"] = str(k7["full_rank"])
macros["padSevenRate"] = f"{100 * k7['full_rank'] / k7['trials']:.1f}"
macros["padControlTrials"] = str(pad["control_subfield64_k9"]["trials"])
macros["padControlMaxRank"] = str(pad["control_subfield64_k9"]["max_rank"])

with open(os.path.join(OUT, "numbers.tex"), "w") as f:
    f.write("% generated by paper/make-figures.py; do not edit\n")
    for k, v in sorted(macros.items()):
        f.write(f"\\newcommand{{\\n{k}}}{{{v}}}\n")

for key, label, prove, verify_ms, proof, rss, log_elems, groups, vgroups in rows:
    log.info(f"{key:7s} prove {prove:.3f}s verify {verify_ms:.2f}ms proof {proof} rss {rss} MiB l={log_elems}")
    log.info("   prove groups %s", {g: round(groups[g], 3) for g in PROVE_GROUPS})
    log.info("   verify groups ms %s", {g: round(vgroups[g], 2) for g in VERIFY_GROUPS})
log.info("verdicts %s", {k: v["accepted"] for k, v in verdicts.items()})
log.info("macros %d -> %s", len(macros), os.path.join(OUT, "numbers.tex"))
