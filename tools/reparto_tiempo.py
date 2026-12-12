"""Split each configuration's triage time into reading the prompt and generating, from the traces.

The server reuses the part of the conversation it has already read (the usage reports it as cached_tokens), so each
model turn reads only its new prompt tokens. Over every turn of a configuration, a least-squares fit of
    seconds = new_prompt_tokens / reading_rate + generated_tokens / generation_rate
gives both rates and, from them, the share of the time spent on each. Used for section 5.6 of the memoria.

Usage: python tools/reparto_tiempo.py RESULTS_DIR    (folders <scenario>-<model>-rN with trace.jsonl)
"""
import json
import sys
from collections import defaultdict
from pathlib import Path


def turns(trace: Path):
    """(new prompt tokens, generated tokens, seconds) for each model turn of a trace."""
    prev = 0
    for line in trace.read_text(encoding="utf-8").splitlines():
        e = json.loads(line)
        if e.get("kind") != "model":
            continue
        u = e.get("usage") or {}
        p, g = u.get("prompt_tokens") or 0, u.get("completion_tokens") or 0
        cached = (u.get("prompt_tokens_details") or {}).get("cached_tokens") or 0
        new = p - cached if cached else max(p - prev, 0)
        prev = p + g
        if e.get("seconds"):
            yield new, g, e["seconds"]


def fit(rows):
    """Least squares without intercept for y = a*x1 + b*x2 (normal equations of a 2x2 system)."""
    s11 = sum(x1 * x1 for x1, _, _ in rows); s22 = sum(x2 * x2 for _, x2, _ in rows)
    s12 = sum(x1 * x2 for x1, x2, _ in rows)
    s1y = sum(x1 * y for x1, _, y in rows); s2y = sum(x2 * y for _, x2, y in rows)
    det = s11 * s22 - s12 * s12
    return (s1y * s22 - s2y * s12) / det, (s2y * s11 - s1y * s12) / det


def main(results: Path) -> None:
    groups = defaultdict(list)
    for d in sorted(results.glob("W*-r[0-9]")):
        if (d / "trace.jsonl").is_file():
            scenario, rest = d.name.split("-", 1)
            groups[("W4b" if scenario == "W4b" else "W1-W3", rest.rsplit("-r", 1)[0])] += list(turns(d / "trace.jsonl"))
    print("scenarios  model                     turns  reading tok/s  generation tok/s  reading %  generation %")
    for (sc, model), rows in sorted(groups.items()):
        a, b = fit(rows)
        total = sum(y for _, _, y in rows)
        read = sum(x1 for x1, _, _ in rows) * a / total * 100
        gen = sum(x2 for _, x2, _ in rows) * b / total * 100
        print(f"{sc:10s} {model:25s} {len(rows):5d}  {1 / a:13.0f}  {1 / b:16.1f}  {read:9.0f}  {gen:12.0f}")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
