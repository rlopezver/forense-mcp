"""Copy the author's review marks from one run's sheet to another whose report is byte-identical.

Some repetitions reproduced an earlier one exactly: Flash-Next r2 in W1–W3, and the Qwen4-35B-A3B repetitions on
Gufo (in W4b, r3 repeats r2). Their review sheets then differ only in headers. For each repetition of a W1–W4b
configuration whose report.json has the same SHA-256 as an earlier repetition's, the marks (last column of the fact
rows and the [x] of forbidden claims) are copied from the first repetition with that report. Everything else in the
later sheet must match line for line, or nothing is written. Run after marking the sheets of the distinct reports.
Usage: python -I copiar-marcas.py RESULTS_DIR
"""
import hashlib
import re
import sys
from pathlib import Path

ROW = re.compile(r"^(\| W\d+b?-F\d+ .*\|)\s*([^|]*?)\s*\|$")   # fact row: everything but the mark, then the mark
CLAIM = re.compile(r"^- \[([ xX])\] (.*)$")


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def copy(r1: Path, r2: Path) -> None:
    a = (r1 / "REVISION-puntuacion.md").read_text(encoding="utf-8").splitlines()
    b = (r2 / "REVISION-puntuacion.md").read_text(encoding="utf-8").splitlines()
    if len(a) != len(b):
        print(f"{r2.name}: different sheet length, not copied")
        return
    out, copied = [], 0
    for la, lb in zip(a, b):
        ma, mb = ROW.match(la), ROW.match(lb)
        ca, cb = CLAIM.match(la), CLAIM.match(lb)
        if ma and mb and ma.group(1) == mb.group(1):
            out.append(la); copied += bool(ma.group(2))
        elif ca and cb and ca.group(2) == cb.group(2):
            out.append(la); copied += ca.group(1) in "xX"
        elif bool(ma) != bool(mb) or bool(ca) != bool(cb) or ma or ca:
            print(f"{r2.name}: rows differ ({la[:60]!r} / {lb[:60]!r}), not copied")
            return
        else:
            out.append(lb)  # headers and prose stay the later sheet's own
    (r2 / "REVISION-puntuacion.md").write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"{r2.name}: {copied} marks copied from {r1.name} (identical report.json)")


root = Path(sys.argv[1])
for r1 in sorted(root.glob("W[1-4]*-r1")):
    first: dict[str, Path] = {}  # report SHA-256 -> first repetition with that report
    for r in sorted(root.glob(r1.name[:-1] + "[1-9]")):
        if not (r / "report.json").is_file():
            continue
        h = sha(r / "report.json")
        if h in first:
            copy(first[h], r)
        else:
            first[h] = r
