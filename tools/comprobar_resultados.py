"""Reproduce the published scores: rescore a copy of every run and compare its score.json byte for byte.

Usage: python tools/comprobar_resultados.py RESULTS_DIR KEY_DIR RUNS_DIR
  RESULTS_DIR  folder with one subfolder per run (report.json, score.json, meta.json, ...)
  KEY_DIR      folder with the frozen reference keys W1.yaml, W2.yaml, W3.yaml
  RUNS_DIR     folder with the scenario runs (evidence + MANIFEST.sha256), e.g. the extracted evidence archive
The published folders are never written: each run is scored in a temporary copy. Exit status 1 on any difference.
"""
import json
import shutil
import sys
import tempfile
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

from forense_mcp import score

results, keys, runs = map(Path, sys.argv[1:4])
same, differ = 0, []
with tempfile.TemporaryDirectory() as tmp:
    runs_seen = {}  # a folder and a link to it are one run
    for p in sorted(results.iterdir()):
        if (p / "report.json").is_file() and (p / "score.json").is_file():
            runs_seen.setdefault(p.resolve(), p)
    for d in sorted(runs_seen.values()):
        published = json.loads((d / "score.json").read_text(encoding="utf-8"))
        case = runs / Path(json.loads((d / "meta.json").read_text(encoding="utf-8"))["case_path"]).name
        copy = Path(tmp) / d.name
        shutil.copytree(d, copy)
        (copy / "REVISION-puntuacion.md").unlink(missing_ok=True)   # the copy gets a fresh sheet, the original keeps its marks
        with redirect_stdout(StringIO()):
            score.main([str(copy), str(keys / f"{published['scenario']}.yaml"), str(case)])
        if (copy / "score.json").read_bytes() == (d / "score.json").read_bytes():
            same += 1
        else:
            differ.append(d.name)
print(f"{same}/{same + len(differ)} puntuaciones idénticas" + (f"; distintas: {', '.join(differ)}" if differ else ""))
sys.exit(1 if differ else 0)
