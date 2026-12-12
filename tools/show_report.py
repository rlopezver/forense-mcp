"""Print a triage run compactly: meta, summary, and each finding with its citations. Usage: show_report.py RUN_DIR"""
import json
import sys
from pathlib import Path

d = Path(sys.argv[1])
m = json.loads((d / "meta.json").read_text(encoding="utf-8"))
print(f"model {m['model']} | {m['seconds']} s | steps {m['steps']} | stop {m['stop']} | tools {m['tool_calls']}")
r = json.loads((d / "report.json").read_text(encoding="utf-8"))
print("SUMMARY:", r["summary"][:500], "\n")
for i, f in enumerate(r["findings"]):
    cites = []
    for e in f["evidence"]:
        if e.get("record_id") is not None:
            cites.append(f"{e['file']}#{e['record_id']}")
        elif e.get("key"):
            cites.append(f"{e['file']} {e['key']} {e.get('value') or ''}".strip())
        else:
            cites.append(f"count: {(e.get('count_query') or '-')[:50]}")
    print(f"#{i:2d} [{f['kind'][:12]}/{f['confidence']}] {f['statement'][:110]}")
    print(f"      -> {'; '.join(cites)[:170]}")
