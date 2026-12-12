"""How the correlation role grouped the triage findings, measured against the reference key.

For each run with a valid correlation.json: the key facts the triage found automatically (score.json found_by),
how many of them the correlation placed in some incident, how many incidents the scenario's action facts are spread
over (one is the expected grouping for W2 to W4b, where all actions are one chain), the incidents that hold no key
fact, and the findings left as unrelated. W1 is benign: any incident there is an over-reading unless its assessment
says the activity is benign. Uses the automatic matches, not the author's marks.
Usage: python3 tools/agrupacion.py RESULTS_DIR [RESULTS_DIR...] > agrupacion.tsv   (e.g. resultados resultados/suplementaria resultados/gufo)
"""
import json
import sys
from pathlib import Path

ACTION_KINDS = {"observed_event", "configuration"}
rows = []
for root in map(Path, sys.argv[1:]):
    for d in sorted(root.glob("W[1-4]*-r[0-9]")):
        c_path, s_path = d / "correlation.json", d / "score.json"
        if not (c_path.is_file() and s_path.is_file()):
            continue
        c, s = json.loads(c_path.read_text(encoding="utf-8")), json.loads(s_path.read_text(encoding="utf-8"))
        inc = c.get("incidents") or []
        in_inc = {i: k for k, x in enumerate(inc) for i in x.get("findings") or []}
        found = [f for f in s["facts"] if f["found_by"]]
        found_req = [f for f in found if f["required"]]
        placed = [f for f in found_req if any(i in in_inc for i in f["found_by"])]
        actions = [f for f in found_req if f["kind"] in ACTION_KINDS]
        spread = {in_inc[i] for f in actions for i in f["found_by"] if i in in_inc}
        fact_findings = {i for f in found for i in f["found_by"]}
        empty = [x.get("title", "")[:70] for x in inc if not set(x.get("findings") or []) & fact_findings]
        rows.append({
            "run": d.name, "scenario": s["scenario"], "incidents": len(inc),
            "unrelated": len(c.get("unrelated") or []), "findings": s["findings"],
            "req_found": len(found_req), "req_in_incident": len(placed),
            "actions_found": len(actions), "action_incidents": len(spread),
            "incidents_without_key_fact": len(empty), "titles_without_key_fact": " | ".join(empty),
            "titles": " | ".join(x.get("title", "")[:70] for x in inc),
        })
cols = list(rows[0]) if rows else []
print("\t".join(cols))
for r in rows:
    print("\t".join(str(r[k]) for k in cols))
