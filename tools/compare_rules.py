"""Rule baseline: what the rule-based tools flag on the same evidence, in the same investigation window.

Runs Hayabusa (dfir-timeline, UTC, standard profile) and Chainsaw (hunt, the same Sigma rules from the Hayabusa
release, sigma-event-logs-all mapping) over each case's evidence/, keeps detections inside Case.window, and maps
them onto the reference key by (event_id, record_id). Writes baseline-rules.json and BASELINE-reglas.md.

Usage (on the M5): uv run --frozen python tools/compare_rules.py OUT_DIR
"""
import csv
import json
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import yaml

from forense_mcp.case import Case

RUNS = Path.home() / "tfm" / "scenarios" / "runs"
KEYS = Path.home() / "tfm" / "scenarios" / "reference"
CASES = {"W1": "W1-20261022T104648Z", "W2": "W2-20261022T105012Z", "W3": "W3-20261022T152229Z"}
HAYABUSA_SIGMA = "/opt/dfir/hayabusa-v4.2.0/rules"
CHAINSAW_MAPPING = "/opt/dfir/chainsaw-v2.17.1/chainsaw/mappings/sigma-event-logs-all.yml"


def utc(text: str) -> datetime:
    text = text.strip().replace("T", " ").replace("Z", "+00:00").replace(" +", "+")
    return datetime.fromisoformat(text).astimezone(timezone.utc)


def hayabusa(evidence: Path, tmp: Path) -> list[dict]:
    out = tmp / "hayabusa.csv"
    subprocess.run(["hayabusa", "dfir-timeline", "-d", str(evidence), "-o", str(out), "-w", "-q", "-K", "-U", "-C"],
                   check=True, capture_output=True, text=True)
    rows = list(csv.DictReader(out.open(encoding="utf-8-sig")))
    return [{"tool": "hayabusa", "time": utc(r["Timestamp"]), "rule": r["RuleTitle"], "level": r["Level"],
             "event_id": int(r["EventID"]), "record_id": int(r["RecordID"]) if r["RecordID"].isdigit() else None}
            for r in rows]


def chainsaw(evidence: Path, tmp: Path) -> list[dict]:
    out = tmp / "chainsaw.json"
    subprocess.run(["chainsaw", "hunt", str(evidence), "-s", HAYABUSA_SIGMA, "--mapping", CHAINSAW_MAPPING,
                    "--json", "-o", str(out), "--skip-errors", "-q"], check=True, capture_output=True, text=True)
    hits = []
    for d in json.loads(out.read_text(encoding="utf-8") or "[]"):
        system = (((d.get("document") or {}).get("data") or {}).get("Event") or {}).get("System") or {}
        eid = system.get("EventID")
        eid = eid.get("#text") if isinstance(eid, dict) else eid
        hits.append({"tool": "chainsaw", "time": utc(d["timestamp"]), "rule": d.get("name"), "level": d.get("level"),
                     "event_id": int(eid) if eid is not None else None,
                     "record_id": int(system["EventRecordID"]) if system.get("EventRecordID") is not None else None})
    return hits


def fact_records(key: dict) -> dict[tuple[int, int], list[str]]:
    by_record: dict[tuple[int, int], list[str]] = {}
    for fact in key["facts"]:
        for e in fact.get("evidence") or []:
            if "record_id" in e:
                by_record.setdefault((int(e["event_id"]), int(e["record_id"])), []).append(fact["id"])
    return by_record


def main(out_dir: str) -> None:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    results, md = {}, ["# Línea base: detecciones de reglas en la ventana de investigación", "",
                       "Hayabusa 4.2.0 y Chainsaw 2.17.1, con las mismas reglas Sigma (las de la versión de Hayabusa), "
                       "sobre las mismas evidencias y la misma ventana que ve el modelo. Las detecciones se cruzan con la "
                       "clave por (event_id, record_id).", ""]
    for name, run in CASES.items():
        case = Case.open(RUNS / run)
        lo, hi = case.window
        key = yaml.safe_load((KEYS / f"{name}.yaml").read_text(encoding="utf-8"))
        records = fact_records(key)
        with tempfile.TemporaryDirectory() as t:
            detections = hayabusa(case.root / "evidence", Path(t)) + chainsaw(case.root / "evidence", Path(t))
        inside = [d for d in detections if lo <= d["time"] <= hi]
        for d in inside:
            d["facts"] = records.get((d["event_id"], d["record_id"]), [])
        flagged = sorted({f for d in inside for f in d["facts"]})
        required = [f["id"] for f in key["facts"] if f["required"]]
        results[name] = {
            "case_id": case.case_id, "window": [lo.isoformat(), hi.isoformat()],
            "detections_whole_files": Counter(d["tool"] for d in detections),
            "detections_in_window": Counter(d["tool"] for d in inside),
            "levels_in_window": Counter(f"{d['tool']}:{d['level']}" for d in inside),
            "facts_flagged": flagged, "required_flagged": [f for f in flagged if f in required],
            "required_total": len(required),
            "rules_on_key_records": sorted({(d["tool"], d["rule"], d["level"], tuple(d["facts"])) for d in inside
                                            if d["facts"]}),
            "noise_in_window": sum(1 for d in inside if not d["facts"]),
        }
        r = results[name]
        md += [f"## {name} ({case.case_id})", "",
               f"- Detecciones en los ficheros completos: {dict(r['detections_whole_files'])}; en la ventana: "
               f"{dict(r['detections_in_window'])} (por nivel: {dict(r['levels_in_window'])}).",
               f"- Hechos exigidos con algún registro detectado: **{len(r['required_flagged'])}/{r['required_total']}** "
               f"({', '.join(r['required_flagged']) or 'ninguno'}). Detecciones en la ventana sin relación con la clave: "
               f"{r['noise_in_window']}.", "", "| Herramienta | Regla | Nivel | Hechos de la clave |", "|---|---|---|---|"]
        md += [f"| {tool} | {rule} | {level} | {', '.join(facts)} |" for tool, rule, level, facts in r["rules_on_key_records"]]
        md.append("")
    (out / "baseline-rules.json").write_text(json.dumps(results, indent=2, ensure_ascii=False, default=str),
                                             encoding="utf-8")
    (out / "BASELINE-reglas.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    for name, r in results.items():
        print(name, "in window:", dict(r["detections_in_window"]), "| required flagged:",
              f"{len(r['required_flagged'])}/{r['required_total']}", "| noise:", r["noise_in_window"])


if __name__ == "__main__":
    main(sys.argv[1])
