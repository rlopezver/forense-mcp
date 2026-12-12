"""Results across runs: one row per (case, model) from meta.json + score.json. Writes RESULTADOS-E06.md/.csv.
Usage: results_table.py TRIAGE_DIR"""
import csv
import json
import sys
from pathlib import Path

# The scenario comes from score.json (the key it was scored against). Older score.json files without it fall back to
# the opaque case id of the PEC2 runs; an unknown id keeps its raw prefix, so nothing is silently merged.
CASE = {"caso-12aba6f0": "W1", "caso-e1b98101": "W2", "caso-add3512f": "W3"}
root = Path(sys.argv[1])
rows = []
runs: dict[Path, Path] = {}  # a run folder and a readable link to it (W2-qwen3.8-27b-r1 -> caso-...) are one run
for p in sorted(root.iterdir()):
    if p.is_dir() and (p / "score.json").is_file() and (p / "meta.json").is_file():
        runs.setdefault(p.resolve(), p)
for d in sorted(runs.values()):
    m = json.loads((d / "meta.json").read_text(encoding="utf-8"))
    s = json.loads((d / "score.json").read_text(encoding="utf-8"))
    checked = s["checked_findings"]
    rows.append({
        "caso": s.get("scenario") or CASE.get(d.resolve().name[:13], d.resolve().name[:13]), "modelo": m["model"], "min": round(m["seconds"] / 60, 1), "segundos": m["seconds"],
        "turnos": m["steps"], "llamadas": sum(m["tool_calls"].values()), "tokens_gen": m["completion_tokens"],
        "hallazgos": s["findings"],
        "exigidos_auto": f"{s['required_found_auto']}/{s['required_total']}",
        "todos_auto": f"{s['all_found_auto']}/{s['all_total']}",
        "padre": sum(f["auto"] == "found (padre)" for f in s["facts"]),
        "candidatos": len(s["candidates_pending_review"]),
        "citas_invalidas": s["invalid_citations"], "sin_respaldo": len(s["unsupported"]),
        "solo_recuento": sum(1 for f in checked if f.get("count_only")),
        # Field-level citation (score.py verify_fields); absent in older score.json files, so default to empty.
        "exigidos_campos": s.get("required_found_with_fields", ""),
        "citas_con_campos": s.get("citations_with_fields", ""),
        "campos_contradichos": s.get("fields_contradicted", ""),
        "dir": d.name, "inicio": d.resolve().name.rsplit("-", 1)[-1],
    })
rows.sort(key=lambda r: (r["caso"], r["modelo"], r["inicio"]))  # repetitions in the order they ran
seen: dict[tuple, int] = {}
for r in rows:
    key = (r["caso"], r["modelo"])
    seen[key] = r["rep"] = seen.get(key, 0) + 1
cols = ["caso", "modelo", "rep", "min", "segundos", "turnos", "llamadas", "tokens_gen", "hallazgos", "exigidos_auto",
        "todos_auto", "padre", "candidatos", "citas_invalidas", "sin_respaldo", "solo_recuento",
        "exigidos_campos", "citas_con_campos", "campos_contradichos"]
with (root / "RESULTADOS-E06.csv").open("w", newline="", encoding="utf-8") as fh:
    w = csv.DictWriter(fh, fieldnames=cols + ["dir"], extrasaction="ignore")
    w.writeheader()
    w.writerows(rows)
md = ["# Resultados automáticos por caso y modelo (antes de la revisión humana)", "",
      "| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
md += ["| " + " | ".join(str(r[c]) for c in cols) + " |" for r in rows]

# Per configuration: mean and range over the repetitions (the spread is run-to-run variation, same settings).
def num(v):
    return int(v.split("/")[0]) if isinstance(v, str) else v

summary_cols = ["min", "turnos", "llamadas", "hallazgos", "exigidos_auto", "todos_auto", "citas_invalidas",
                "sin_respaldo"]
md += ["", "## Por configuración: media (mínimo-máximo) sobre las repeticiones", "",
       "| caso | modelo | n | " + " | ".join(summary_cols) + " |", "|" + "---|" * (len(summary_cols) + 3)]
for key in sorted(seen):
    group = [r for r in rows if (r["caso"], r["modelo"]) == key]
    cells = []
    for c in summary_cols:
        vals = [num(r[c]) for r in group]
        total = f"/{group[0][c].split('/')[1]}" if isinstance(group[0][c], str) else ""
        mean = sum(vals) / len(vals)
        if c == "min":  # mean of the recorded seconds, rounded once at the end, not the mean of rounded minutes
            mean = sum(r["segundos"] for r in group) / len(group) / 60
        cells.append(f"{mean:.1f}{total} ({min(vals)}-{max(vals)})")
    md.append(f"| {key[0]} | {key[1]} | {len(group)} | " + " | ".join(cells) + " |")
(root / "RESULTADOS-E06.md").write_text("\n".join(md) + "\n", encoding="utf-8")
print("\n".join(md))
