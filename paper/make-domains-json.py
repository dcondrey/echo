"""fig/domains-<name>.json from an export: per domain the rows, committed and public column counts,
relation count and log n = ceil(log2(rows * relations / 64)); the lookup names.

    python3 make-domains-json.py EXPORT.json FIXTURE STEP_BUDGET > fig/domains-typing-100k-k5.json
"""
import json
import math
import sys

ORDER = ["step", "event", "final", "fbyte", "content", "rblk", "cblk", "ckpt", "rfin", "cfin", "dfa", "lkpub"]

doc = json.load(open(sys.argv[1]))
domains = []
for name in ORDER:
    d = doc["domains"][name]
    public = sum(1 for c in d["columns"] if c["transparent"])
    rel = len(d["relations"])
    log_n = math.ceil(math.log2(d["rows"] * rel / 64)) if rel else None
    domains.append({"domain": name.upper(), "rows": d["rows"], "committed": len(d["columns"]) - public,
                    "public": public, "relations": rel, "log_n": log_n})
out = {"source": f"experiments/echo-wave62-export-bits.py --binary --pow2 on {sys.argv[2]} at step budget {sys.argv[3]}; "
                 "columns counted from the export's domains[*].columns (transparent = public), relations from "
                 "domains[*].relations, log_n = ceil(log2(rows * relations / 64))",
       "fixture": sys.argv[2], "step_budget": int(sys.argv[3]), "n_domains": len(domains),
       "n_lookups": len(doc["lookups"]), "lookups": [lk["name"] for lk in doc["lookups"]], "domains": domains}
json.dump(out, sys.stdout, indent=1)
print()
