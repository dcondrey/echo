#!/usr/bin/env python3
"""Generate the paper's data files and number macros from repository measurements.

Inputs (all committed under research/checkpoints/echo-progress-20261030/):
  wave62-bits/bind-measure/PREFIX-{st,par}-N.json   single-thread and all-core honest prover
      runs per fixture statement (--no-controls), N = 1, 2, ... in run order, every sample
      present is read; the /usr/bin/time -l output is in the matching .err (peak RSS)
  wave62-bits/bind-measure/PREFIX-cr-NAME-N.json    clean-room verifier, honest runs
  wave62-bits/bind-measure/cr-NAME-{flip,flip-late,altered-public}.json   rejected controls
  wave61-native-zk/ringswitch-pad-screen.json             pad-span rank screen

Outputs: research/paper/fig/*.dat (pgfplots tables) and research/paper/fig/numbers.tex (macros).
Every number printed in the paper's tables comes from here. A time is the lower median of its
samples (an observed run), with the minimum and maximum beside it; RSS is the maximum. The phase figure plots the three
profile statements (w1 at k = 9, mixed and typing at k = 5); prove-phases-all.dat has all five.
"""
import json
import logging
import os
from statistics import median_low

log = logging.getLogger("make-figures")
logging.basicConfig(level=logging.INFO, format="%(message)s")

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
# ECHO_BIND_MEASURE_DIR points the script at an uncommitted run directory for a dry run.
BM = os.environ.get("ECHO_BIND_MEASURE_DIR") or os.path.join(ROOT, "research/checkpoints/echo-progress-20261030/wave62-bits/bind-measure")
PAD = os.path.join(ROOT, "research/checkpoints/echo-progress-20261030/wave61-native-zk/ringswitch-pad-screen.json")
OUT = os.path.join(ROOT, "research/paper/fig")
os.makedirs(OUT, exist_ok=True)

# (macro key, plot row or None, label, k, prover file prefix, clean-room fixture name, cr prefix).
# LaTeX macro names cannot contain digits. `mixed` and `typing` are the profile statements
# (k = 5); the `Nine` keys are the same fixtures at the general bound k = 9.
# ECHO_BIND_RUN names the run whose files the directory holds (dry runs only; the committed
# directory holds one run). ECHO_BIND_RUN_K9_TYPING names the typing k = 9 run when it differs.
RUN = os.environ.get("ECHO_BIND_RUN", "final7")
RUN_K9_TYPING = os.environ.get("ECHO_BIND_RUN_K9_TYPING", RUN)
# The pre-streaming prover measured in the same quiet windows (its RSS and time are the "before").
BASE_RUN = os.environ.get("ECHO_BIND_BASE_RUN", "final7base")
FIXTURES = [
    ("wOne", "w1", "worst, E=1, k=9", 9, f"{RUN}-w1", "w1", RUN),
    ("mixedNine", None, "mixed, E=1709, k=9", 9, f"{RUN}-mixed", "mixed", RUN),
    ("mixed", "mixed", "mixed, E=1709, k=5", 5, f"{RUN}-mixed-k5", "mixed-k5", RUN),
    ("typingNine", None, "typing, E=100000, k=9", 9, f"{RUN_K9_TYPING}-typing-100k", "typing-100k", RUN),
    ("typing", "typing", "typing, E=100000, k=5", 5, f"{RUN}-typing-100k-k5", "typing-100k-k5", RUN),
]
PROVE_GROUPS = ["setup", "commit", "and-check", "lookups", "chain", "batch", "opening"]
VERIFY_GROUPS = ["statement", "and-check", "trees", "chain", "public", "batch", "opening"]
RSS_BUDGET_MIB = 256


def prove_group(name):
    """The prover's lap names. `and-check` and `lookups` are zero markers after their domains;
    `NAME: and-check` is the sum of that domain's univariate, setup and rounds (not its
    operands); `NAME: keccak` is the sum of that chain's sub-steps."""
    if name in ("place", "oracle", "ntt and channel"):
        return "setup"
    if name == "commit":
        return "commit"
    if name.endswith((": and-check", ": operands")):
        return "and-check"
    if name.startswith(("rblk: ", "cblk: ")):
        return "chain" if name.endswith((": keccak", ": layers")) else None
    if name.endswith((": tree", ": bottom", ": layers", ": leaf")):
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
    if name == "keccak and row 0":
        return "chain"
    if name.endswith(" tree"):
        return "trees"
    if name.endswith(" public"):
        return "public"
    if name == "batch (total)":
        return "batch"
    if name == "opening":
        return "opening"
    return None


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


def peak_rss_mib(err_path):
    """`/usr/bin/time -l`: "<bytes>  maximum resident set size"."""
    with open(err_path) as f:
        for line in f:
            if "maximum resident set size" in line:
                return int(line.split()[0]) / 2**20
    raise ValueError(f"no RSS in {err_path}")


def samples(stem):
    """Paths STEM-1.json, STEM-2.json, ... up to the first missing index."""
    out = []
    while os.path.exists(f"{stem}-{len(out) + 1}.json"):
        out.append(f"{stem}-{len(out) + 1}.json")
    return out


def fmt_s(x):
    return f"{x:.2f}" if x >= 1 else f"{x:.3f}"


macros = {}
rows = []
# Table 1: the row domains, from the committed shape of the typing export at k = 5.
shape = load(os.path.join(OUT, "domains-typing-100k-k5.json"))
def rows_cell(n):
    lg = n.bit_length() - 1
    return f"$2^{{{lg}}}$" if n == 1 << lg and lg >= 10 else f"{n:,}".replace(",", "{,}")
def num(n):
    return f"{n:,}".replace(",", "{,}")
lines = []
merged = {}
for d in shape["domains"]:
    key = (d["rows"], d["committed"], d["public"], d["relations"], d["log_n"])
    merged.setdefault(key, []).append(d["domain"])
for (rows_, committed, public, relations, log_n), names in merged.items():
    lb = rows_.bit_length() - 1 - 6
    lines.append(f"{', '.join(names)} & {rows_cell(rows_)} & {lb} & {num(committed)} ({num(public)}) & "
                 f"{num(relations)} & {log_n if log_n is not None else '--'} \\\\")
with open(os.path.join(OUT, "domains.tex"), "w") as f:
    f.write("% generated by paper/make-figures.py from fig/domains-typing-100k-k5.json; do not edit\n")
    f.write("\\begin{tabular*}{\\columnwidth}{@{\\extracolsep{\\fill}}lrrrrr@{}}\n\\toprule\n")
    f.write("Domain & Rows & $lb$ & Columns (public) & Relations & $\\log n$ \\\\\n\\midrule\n")
    f.write("\n".join(lines) + "\n\\bottomrule\n\\end{tabular*}\n")
macros["nDomains"] = str(shape["n_domains"])
macros["nLookups"] = str(shape["n_lookups"])

for key, plot, label, k, prefix, crname, crprefix in FIXTURES:
    par_paths = samples(os.path.join(BM, f"{prefix}-par"))
    st_paths = samples(os.path.join(BM, f"{prefix}-st"))
    assert len(par_paths) >= 3, f"{prefix}: {len(par_paths)} all-core runs"
    par = [load(p) for p in par_paths]
    st = [load(p) for p in st_paths]
    rss = max(peak_rss_mib(p[:-len(".json")] + ".err") for p in par_paths + st_paths)
    prove_all = [r["prove_s"] for r in par]
    prove = median_low(prove_all)
    prove_st = median_low([r["prove_s"] for r in st]) if st else None
    verify_ms = median_low([r["verify_s"] for r in par + st]) * 1000
    sig_ms = median_low([r["signatures_verify_s"] for r in par + st]) * 1000
    proof = par[0]["proof_bytes"]
    assert all(r["proof_bytes"] == proof for r in par + st), prefix
    log_elems = par[0]["log_elems"]
    ckpts = par[0]["checkpoints"]
    # Phase split of the median run, so that the groups add up to its prove time.
    best = group_sums(par[prove_all.index(prove)]["prove_phases"], prove_group, PROVE_GROUPS)
    groups = best
    residual = prove - sum(best.values())
    vruns = [group_sums(r["verify_phases_ms"], verify_group, VERIFY_GROUPS) for r in par + st]
    vgroups = {g: median_low([p[g] for p in vruns]) for g in VERIFY_GROUPS}
    rows.append((key, plot, label, prove, verify_ms, proof, rss, log_elems, groups, vgroups, residual))
    log.info(f"{key:10s} samples: all-core {len(par)}, single-thread {len(st)}; prove all-core "
             + " ".join(f"{x:.3f}" for x in prove_all))
    macros[f"{key}K"] = str(k)
    macros[f"{key}Prove"] = fmt_s(prove)
    macros[f"{key}ProveMin"] = fmt_s(min(prove_all))
    macros[f"{key}ProveMax"] = fmt_s(max(prove_all))
    macros[f"{key}Runs"] = str(len(par))
    if prove_st is not None:
        macros[f"{key}ProveSt"] = fmt_s(prove_st)
    macros[f"{key}Verify"] = f"{verify_ms:.1f}"
    macros[f"{key}VerifyAll"] = f"{verify_ms + sig_ms:.1f}"
    macros[f"{key}SigMs"] = f"{sig_ms:.2f}"
    macros[f"{key}Ckpts"] = str(ckpts)
    macros[f"{key}Proof"] = f"{proof:,}"
    macros[f"{key}ProofKiB"] = f"{proof / 1024:.0f}"
    macros[f"{key}Rss"] = f"{round(rss):,}"
    macros[f"{key}RssOver"] = f"{rss / RSS_BUDGET_MIB:.1f}"
    macros[f"{key}RssMargin"] = f"{RSS_BUDGET_MIB - rss:.1f}"
    macros[f"{key}RssPerElem"] = f"{rss * 2**20 / 2**log_elems:.0f}"
    macros[f"{key}LogElems"] = str(log_elems)
    for g in PROVE_GROUPS:
        macros[f"{key}{g.replace('-', '').capitalize()}"] = f"{groups[g]:.2f}"
    for g in VERIFY_GROUPS:
        macros[f"{key}V{g.replace('-', '').capitalize()}"] = f"{vgroups[g]:.2f}"
    base_paths = samples(os.path.join(BM, f"{BASE_RUN}-{crname}-par")) + samples(os.path.join(BM, f"{BASE_RUN}-{crname}-st"))
    if base_paths:
        base_par = [load(p) for p in samples(os.path.join(BM, f"{BASE_RUN}-{crname}-par"))]
        macros[f"{key}BaseProve"] = fmt_s(median_low([r["prove_s"] for r in base_par]))
        macros[f"{key}BaseRss"] = f"{round(max(peak_rss_mib(p[:-len('.json')] + '.err') for p in base_paths)):,}"
        assert all(r["proof_bytes"] == proof for r in base_par), f"{crname}: base proof size"
    # Clean-room verifier, honest runs.
    cr_paths = samples(os.path.join(BM, f"{crprefix}-cr-{crname}"))
    assert len(cr_paths) >= 3, f"{crname}: {len(cr_paths)} clean-room runs"
    cr = [load(p) for p in cr_paths]
    # The clean-room verifier derives the description from the export's shape and compares.
    assert all(v["accepted"] and v["description_checked"] and v["description_agrees"] for v in cr), crname
    macros[f"cr{key}Ms"] = f"{median_low([v['verify_ms'] for v in cr]):.0f}"
    macros[f"cr{key}DeriveMs"] = f"{median_low([v['derive_ms'] for v in cr]):.1f}"
    macros[f"{key}VerifyAllDerive"] = f"{verify_ms + sig_ms + median_low([v['derive_ms'] for v in cr]):.1f}"
    macros[f"cr{key}Claims"] = str(cr[0]["n_claims"])
    macros[f"cr{key}Stmt"] = f"{cr[0]['statement_bytes']:,}"

for fname, keep in (("prove-phases.dat", True), ("prove-phases-all.dat", False)):
    with open(os.path.join(OUT, fname), "w") as f:
        f.write("fixture label " + " ".join(PROVE_GROUPS) + " total\n")
        for key, plot, label, prove, _, _, _, _, groups, _, _ in rows:
            if keep and plot is None:
                continue
            f.write((plot or key) + " {" + label + "} " + " ".join(f"{groups[g]:.4f}" for g in PROVE_GROUPS)
                    + f" {prove:.4f}\n")

with open(os.path.join(OUT, "verify-phases.dat"), "w") as f:
    f.write("fixture label " + " ".join(VERIFY_GROUPS) + " total\n")
    for key, plot, label, _, verify_ms, _, _, _, _, vgroups, _ in rows:
        if plot is None:
            continue
        f.write(plot + " {" + label + "} " + " ".join(f"{vgroups[g]:.4f}" for g in VERIFY_GROUPS)
                + f" {verify_ms:.4f}\n")

# Clean-room verdicts on the controls (the honest runs are in the macros above).
verdicts = {}
for name in ["w1-flip", "w1-flip-late", "w1-altered-public", "mixed-k5-flip", "mixed-k5-flip-late",
             "typing-100k-k5-flip", "typing-100k-k5-flip-late"]:
    p = os.path.join(BM, f"cr-{name}.json")
    if os.path.exists(p):
        v = load(p)
        assert not v["accepted"], name
        verdicts[name] = v
with open(os.path.join(OUT, "clean-room.dat"), "w") as f:
    f.write("case accepted error\n")
    for name, v in verdicts.items():
        f.write(f"{name} {int(v['accepted'])} {{{(v['error'] or '').replace(' ', '~')}}}\n")
macros["crControls"] = str(len(verdicts))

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

ledger = load(os.path.join(ROOT, "spec/ietf/vectors/echo-soundness-ledger.json"))
vector_manifest = load(os.path.join(ROOT, "spec/ietf/vectors/packed/manifest.json"))
for entry in ledger["vectors"]:
    key = {"w1": "wOne", "mixed": "mixedNine", "mixed-k5": "mixed",
           "typing-100k-k5": "typing", "typing-100k": "typingNine"}[entry["name"]]
    macros[key + "LookupBits"] = f"{entry['lookup_union_negative_log2']:.2f}"
macros["typingContentClass"] = num(next(v["shape"]["C"] for v in vector_manifest["vectors"]
                                       if v["name"] == "typing-100k-k5"))

with open(os.path.join(OUT, "numbers.tex"), "w") as f:
    f.write("% generated by paper/make-figures.py; do not edit\n")
    if os.environ.get("ECHO_BIND_MEASURE_DIR"):
        f.write(f"% DRY RUN: produced from the uncommitted directory {BM}; regenerate from bind-measure/ before any use\n")
    for k, v in sorted(macros.items()):
        f.write(f"\\newcommand{{\\n{k}}}{{{v}}}\n")

for key, plot, label, prove, verify_ms, proof, rss, log_elems, groups, vgroups, residual in rows:
    log.info(f"{key:10s} prove {prove:.3f}s (ungrouped {residual:+.3f}s) verify {verify_ms:.2f}ms "
             f"proof {proof} rss {rss:.0f} MiB l={log_elems}")
    log.info("   prove groups %s", {g: round(groups[g], 3) for g in PROVE_GROUPS})
    log.info("   verify groups ms %s", {g: round(vgroups[g], 2) for g in VERIFY_GROUPS})
log.info("rejected controls %s", {k: v["error"] for k, v in verdicts.items()})
log.info("macros %d -> %s", len(macros), os.path.join(OUT, "numbers.tex"))
