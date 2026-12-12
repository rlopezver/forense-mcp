"""Check the hash chain of one or more trace files (trace.jsonl, trace-<role>.jsonl).

Usage: python tools/verify_trace.py RUN_DIR_OR_TRACE [...]
A run folder is checked with the head recorded in its meta.json, so the last line is covered too.
Exit status 1 if any chain is broken."""
import json
import sys
from pathlib import Path

from forense_mcp.triage import verify_trace

bad = 0
for arg in sys.argv[1:]:
    p = Path(arg)
    traces = sorted(p.glob("trace*.jsonl")) if p.is_dir() else [p]
    for t in traces:
        meta = t.parent / ("meta.json" if t.name == "trace.jsonl" else t.name.replace("trace-", "meta-").replace(".jsonl", ".json"))
        head = json.loads(meta.read_text(encoding="utf-8")).get("trace_head") if meta.is_file() else None
        ok, detail = verify_trace(t, head)
        bad += ok is False
        print(f"{'OK  ' if ok else 'FAIL' if ok is False else 'N/A '} {t}: {detail}")
sys.exit(1 if bad else 0)
