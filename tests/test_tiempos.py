"""Time means come from the recorded seconds and are rounded once, at the end (tools/results_table.py and
tools/fill_results.py). Averaging minutes already rounded per run gave 13,6 instead of 13,5 for W1 with Mistral Small 4
and 20,9 instead of 21,0 for W3 with Flash-Next; the seconds below are those of the published runs."""
import csv
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SECONDS = {("W1", "mistral-small-4:think"): [975.6, 647.2],
           ("W3", "qwen3.8-flash-next"): [1112.1, 1110.9, 1549.3],
           ("W3", "qwen3.8-27b"): [1822.3, 908.8, 1698.0]}


def runs(results: Path) -> None:
    for (case, model), secs in SECONDS.items():
        for i, s in enumerate(secs, 1):
            d = results / f"{case}-{model.replace(':', '_')}-r{i}"
            d.mkdir(parents=True)
            (d / "meta.json").write_text(json.dumps({"model": model, "seconds": s, "steps": 5,
                                                     "tool_calls": {"timeline": 2}, "completion_tokens": 1000}))
            (d / "score.json").write_text(json.dumps({
                "scenario": case, "checked_findings": [], "findings": 3, "required_found_auto": 2,
                "required_total": 12, "all_found_auto": 2, "all_total": 14, "facts": [],
                "candidates_pending_review": [], "invalid_citations": 0, "unsupported": []}))


def test_las_medias_de_tiempo_se_calculan_sobre_los_segundos(tmp_path):
    res = tmp_path / "resultados"
    res.mkdir()
    runs(res)
    subprocess.run([sys.executable, "-I", str(ROOT / "tools" / "results_table.py"), str(res)], check=True,
                   capture_output=True)
    md = (res / "RESULTADOS-E06.md").read_text(encoding="utf-8")
    assert "| W1 | mistral-small-4:think | 2 | 13.5 (10.8-16.3) |" in md
    assert "| W3 | qwen3.8-flash-next | 3 | 21.0 (18.5-25.8) |" in md
    rows = list(csv.DictReader(open(res / "RESULTADOS-E06.csv", encoding="utf-8")))
    assert sorted(r["min"] for r in rows if r["caso"] == "W1") == ["10.8", "16.3"]  # single runs keep one decimal
    assert sorted(float(r["segundos"]) for r in rows if r["caso"] == "W1") == [647.2, 975.6]
    drafts = tmp_path / "borradores"
    drafts.mkdir()
    (drafts / "05-resultados.plantilla.md").write_text("{{TABLA_COSTE}}\n\n{{RAPIDEZ}}\n", encoding="utf-8")
    subprocess.run([sys.executable, "-I", str(ROOT / "tools" / "fill_results.py"), str(res / "RESULTADOS-E06.csv"),
                    str(drafts)], check=True, capture_output=True)
    out = (drafts / "05-resultados.md").read_text(encoding="utf-8")
    assert "| W1 | Mistral Small 4 | 13,5 (10,8-16,3) |" in out
    assert "| W3 | Flash-Next | 21,0 (18,5-25,8) |" in out
    assert "en W3, con 21,0 minutos frente a 24,6" in out
