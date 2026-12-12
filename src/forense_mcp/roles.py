"""Roles after triage: correlation and the technical report in Markdown.

Both roles work on report.json (and score.json, meta.json) of a finished, scored triage run. They have no tools and
cannot add citations: a deterministic validator rejects any incident that cites evidence no finding cited, and any
report line that cites something the triage did not, or drops the invalid mark of a citation score.py rejected.
The triage prompt and loop (triage.py) are not touched, so the triage configuration stays comparable.

Usage (on the M5): uv run --frozen python -m forense_mcp.roles --run TRIAGE_RUN_DIR [--model qwen3.8-27b]
                                                                [--roles correlacion,informe] [--base-url …]
Writes correlation.json, informe.md, trace-<rol>.jsonl and meta-<rol>.json next to the triage files.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field, ValidationError

from .triage import EvidenceRef, Trace, extract_json


class Incident(BaseModel):
    id: str = Field(description="I1, I2, …")
    title: str = Field(description="One sentence, in Spanish")
    findings: list[int] = Field(description="Indices of report.json findings that form the incident")
    evidence: list[EvidenceRef] = Field(default_factory=list, description="Only citations those findings already carry")
    timeline: list[str] = Field(default_factory=list, description="The observed findings, in time order, as text")
    assessment: str = Field(description="Reading of the whole, an interpretation")
    confidence: Literal["alta", "media", "baja"]


class Correlation(BaseModel):
    incidents: list[Incident]
    unrelated: list[int] = Field(default_factory=list)
    open_questions: list[str] = Field(default_factory=list)


CORRELATION_PROMPT = """Eres un analista forense que correlaciona los hallazgos de un triaje ya hecho sobre un caso \
Windows. Recibes un JSON con hallazgos numerados y citados, y la validación automática de cada cita. No tienes \
herramientas: no puedes consultar las evidencias ni añadir citas.

Agrupa los hallazgos en incidentes cuando compartan evidencia, linaje de procesos, cuentas, valores del Registro o una \
secuencia temporal. Para cada incidente da un título, los índices de los hallazgos que lo forman, su cronología y una \
lectura de conjunto marcada como interpretación con su confianza. Deja fuera (unrelated) lo que no se relacione, por \
ejemplo el arranque normal del sistema. No afirmes nada que los hallazgos no sostengan ni cites nada que ellos no \
citen. No uses citas marcadas como inválidas.

Responde SOLO con un objeto JSON válido (sin texto alrededor) con este esquema:
{schema}
Redacta en castellano. Deja los nombres de campo, rutas y valores tal como los escribe Windows."""

REPORT_PROMPT = """Eres un analista forense que redacta un informe técnico en castellano a partir de un triaje y una \
correlación ya hechos sobre un caso Windows. No tienes herramientas y no puedes añadir citas ni hechos.

Escribe en Markdown con estas secciones, en este orden y con estos títulos: 1. Resumen ejecutivo; 2. Alcance y \
limitaciones; 3. Cronología de lo observado; 4. Configuración; 5. Ausencias respaldadas por recuentos; 6. Incidentes; \
7. Interpretaciones; 8. Preguntas abiertas. Cada afirmación lleva al lado, entre acentos graves, las citas del hallazgo \
del que procede, en la forma `Security.evtx#2412` para un registro de eventos y `SOFTWARE Run\\LabSync` para un valor \
del Registro, y copia la marca de validez tal como la recibes (✔ válida, ✘ inválida). Separa siempre lo observado de \
la interpretación. Las preguntas abiertas no llevan citas: son lo que el triaje no resolvió, no afirmaciones. El informe es apoyo al análisis y no un dictamen, y debe decirlo en el resumen ejecutivo.

Responde SOLO con el Markdown del informe."""


def prompt_text(role: str) -> str:
    if role == "correlacion":
        return CORRELATION_PROMPT.format(schema=json.dumps(Correlation.model_json_schema(), ensure_ascii=False))
    return REPORT_PROMPT


def _identity(ref: dict) -> tuple | None:
    """The citation as an identity: (file, record_id) for events, (file, last key part, value) for the Registry."""
    if not isinstance(ref, dict) or not ref.get("file"):
        return None
    if ref.get("record_id") is not None:
        try:
            return ("evt", str(ref["file"]).lower(), int(ref["record_id"]))
        except (TypeError, ValueError):
            return None
    if ref.get("key"):
        return ("reg", str(ref["file"]).lower(), str(ref["key"]).lower().split("\\")[-1], str(ref.get("value") or "").lower())
    return None


def cited_evidence(report: dict, score: dict | None = None) -> tuple[set, set]:
    """(all identities cited by the triage, those score.py marked invalid)."""
    checked = (score or {}).get("checked_findings") or []
    src = checked if checked else report.get("findings") or []
    cited, invalid = set(), set()
    for f in src:
        for r in f.get("evidence") or []:
            ident = _identity(r)
            if ident:
                cited.add(ident)
                if r.get("valid") is False:
                    invalid.add(ident)
    return cited, invalid


def validate_correlation(corr: dict, report: dict, score: dict | None = None) -> list[str]:
    """Problems with a correlation against the triage it came from; empty when it keeps provenance."""
    problems = []
    n = len(report.get("findings") or [])
    cited, invalid = cited_evidence(report, score)
    seen = set()
    for inc in corr.get("incidents") or []:
        for i in inc.get("findings") or []:
            if not isinstance(i, int) or not 0 <= i < n:
                problems.append(f"{inc.get('id')}: hallazgo inexistente {i}")
            elif i in seen:
                problems.append(f"{inc.get('id')}: hallazgo {i} en más de un incidente")
            seen.add(i)
        for r in inc.get("evidence") or []:
            ident = _identity(r)
            if ident is None or ident not in cited:
                problems.append(f"{inc.get('id')}: cita que ningún hallazgo del triaje cita: {r}")
            elif ident in invalid:
                problems.append(f"{inc.get('id')}: cita marcada inválida por la validación: {r}")
    for i in corr.get("unrelated") or []:
        if not isinstance(i, int) or not 0 <= i < n:
            problems.append(f"unrelated: hallazgo inexistente {i}")
    return problems


CITE_EVT = re.compile(r"`([A-Za-z0-9_.-]+)#(\d+)`")
CITE_REG = re.compile(r"`([A-Za-z0-9_.-]+) ([^`#]+?)(?:\\([^`\\]+))?`")
# Hive file names a Registry citation starts with. Inline code that starts with anything else (a command line, a
# process chain) is not a citation and is not checked, so the report can quote commands in backticks.
HIVES = {"software", "system", "sam", "security", "default", "ntuser.dat", "usrclass.dat", "amcache.hve"}


HEADING = re.compile(r"^\s*(#{1,6}\s|\*\*\s*\d+\.)")  # a Markdown heading or a bold numbered title


REPORT_SECTIONS = ("1. Resumen ejecutivo", "2. Alcance y limitaciones", "3. Cronología de lo observado", "4. Configuración",
                   "5. Ausencias respaldadas por recuentos", "6. Incidentes", "7. Interpretaciones", "8. Preguntas abiertas")


def missing_sections(md: str) -> list[str]:
    """The report must have the eight sections the prompt asks for, as headings: a report cut short (for example by
    the token limit) can pass the citation checks with only its first sections."""
    heads = [" ".join(line.lower().replace("*", " ").replace("#", " ").split()) for line in md.splitlines()
             if HEADING.match(line)]
    return [f"falta la sección: {s}" for s in REPORT_SECTIONS if not any(s.lower() in h for h in heads)]


def validate_report_md(md: str, report: dict, score: dict | None = None) -> list[str]:
    """Problems with a Markdown report: every citation must be one the triage made, and a citation score.py marked
    invalid must carry ✘ on the same line. Lines without any citation are not checked (summary, headings, notes),
    and inline code is a Registry citation only when its first word is a hive file name."""
    problems = []
    cited, invalid = cited_evidence(report, score)
    hives = HIVES | {i[1] for i in cited if i[0] == "reg"}
    for line in md.splitlines():
        for m in CITE_EVT.finditer(line):
            ident = ("evt", m.group(1).lower(), int(m.group(2)))
            if ident not in cited:
                problems.append(f"cita que el triaje no hizo: {m.group(0)}")
            elif ident in invalid and "✘" not in line:
                problems.append(f"cita inválida sin su marca: {m.group(0)}")
        for m in CITE_REG.finditer(line):
            if "#" in m.group(0) or m.group(1).lower() not in hives:
                continue
            ident = ("reg", m.group(1).lower(), m.group(2).strip().lower().split("\\")[-1], (m.group(3) or "").lower())
            if ident not in cited:
                problems.append(f"cita que el triaje no hizo: {m.group(0)}")
            elif ident in invalid and "✘" not in line:
                problems.append(f"cita inválida sin su marca: {m.group(0)}")
    # Open questions are what the triage left unresolved: a citation there borrows support from a nearby finding.
    in_open = False
    for line in md.splitlines():
        if HEADING.match(line):
            in_open = "preguntas abiertas" in line.lower()
            continue
        if in_open:
            found = [m.group(0) for m in CITE_EVT.finditer(line)]
            found += [m.group(0) for m in CITE_REG.finditer(line) if "#" not in m.group(0) and m.group(1).lower() in hives]
            problems += [f"cita en las preguntas abiertas: {c}" for c in found]
    if not any(w in md.lower() for w in ("no es un dictamen", "no un dictamen", "no constituye un dictamen")):
        problems.append("el informe no dice que es apoyo al análisis y no un dictamen")
    return problems


def role_input(report: dict, score: dict | None, extra: dict | None = None) -> str:
    """What the role sees: the findings with each citation's validity, never the case or the key."""
    checked = (score or {}).get("checked_findings") or []
    findings = checked if checked else [{"index": i, **f} for i, f in enumerate(report.get("findings") or [])]
    payload = {"summary": report.get("summary"), "findings": [
        {"index": f.get("index", i), "kind": f.get("kind"), "confidence": f.get("confidence"), "statement": f.get("statement"),
         "evidence": [{k: v for k, v in r.items() if k in ("file", "record_id", "key", "value", "count_query", "valid")}
                      for r in f.get("evidence") or []]} for i, f in enumerate(findings)],
        "open_questions": report.get("open_questions") or [], **(extra or {})}
    return json.dumps(payload, ensure_ascii=False, indent=1)


def run_role(llm: Any, model: str, role: str, user: str, *, seed: int = 7, max_tokens: int = 16384,
             validate=None, trace: Trace | None = None) -> tuple[Any, dict]:
    """One model call without tools, one repair if the answer fails validation. Returns (result or None, stats).
    For correlacion the result is a Correlation; for informe, the Markdown text."""
    trace = trace or Trace(None)
    stats = {"steps": 0, "prompt_tokens": 0, "completion_tokens": 0, "repairs": 0, "stop": None, "problems": []}
    messages = [{"role": "system", "content": prompt_text(role)}, {"role": "user", "content": user}]
    trace.write("start", role=role, model=model, seed=seed, prompt_sha256=hashlib.sha256(prompt_text(role).encode()).hexdigest())
    for step in (1, 2):
        stats["steps"] = step
        t = time.time()
        resp = llm.chat.completions.create(model=model, messages=messages, temperature=0, seed=seed, max_tokens=max_tokens)
        msg = resp.choices[0].message
        usage = getattr(resp, "usage", None)
        if usage:
            stats["prompt_tokens"] += usage.prompt_tokens or 0
            stats["completion_tokens"] += usage.completion_tokens or 0
        finish = resp.choices[0].finish_reason
        trace.write("model", step=step, seconds=round(time.time() - t, 1), content=msg.content,
                    reasoning=(getattr(msg, "model_extra", None) or {}).get("reasoning_content"), finish=finish)
        messages.append({"role": "assistant", "content": msg.content or ""})
        if finish == "length":  # cut by the token limit: whatever arrived is incomplete, even if it validates
            result, problems = None, [f"respuesta cortada por el límite de {max_tokens} tokens"]
        else:
            try:
                result = Correlation.model_validate(extract_json(msg.content or "")) if role == "correlacion" else (msg.content or "")
                problems = validate(result.model_dump() if role == "correlacion" else result) if validate else []
            except (ValueError, ValidationError) as e:
                problems = [f"respuesta no válida: {str(e)[:1500]}"]
        if not problems:
            stats["stop"] = "ok"
            trace.write("stop", reason="ok")
            return result, stats
        stats["problems"] = problems
        if stats["repairs"] >= 1:
            stats["stop"] = "invalid after repair"
            trace.write("stop", reason=stats["stop"], problems=problems[:50])
            return None, stats
        stats["repairs"] += 1
        messages.append({"role": "user", "content": "La respuesta no supera la validación. Problemas: "
                         + "; ".join(problems[:20])[:3000] + ". Responde de nuevo completa, corregida."})
    return None, stats  # pragma: no cover


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="forense-roles", description=__doc__.split("\n\n")[0])
    ap.add_argument("--run", required=True, help="triage run folder with report.json (and score.json, meta.json)")
    ap.add_argument("--model", default="qwen3.8-27b")
    ap.add_argument("--base-url", default="http://127.0.0.1:8080/v1")
    ap.add_argument("--roles", default="correlacion,informe")
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args(argv)
    from openai import OpenAI  # here, so the validators and tests need no client
    run = Path(args.run)

    def load(name):
        p = run / name
        return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else None
    report, score, meta = load("report.json"), load("score.json"), load("meta.json") or {}
    if report is None:
        print(f"forense-roles: {run / 'report.json'} not found", file=sys.stderr)
        return 2
    llm = OpenAI(base_url=args.base_url, api_key="local", timeout=3600)
    rc = 0
    corr = load("correlation.json")
    for role in [r.strip() for r in args.roles.split(",") if r.strip()]:
        started = time.time()
        if role == "correlacion":
            user = role_input(report, score)
            result, stats = run_role(llm, args.model, role, user, seed=args.seed, trace=(trace := Trace(run / "trace-correlacion.jsonl")),
                                     validate=lambda c: validate_correlation(c, report, score))
            if result:
                corr = result.model_dump()
                (run / "correlation.json").write_text(json.dumps(corr, indent=2, ensure_ascii=False), encoding="utf-8")
        elif role == "informe":
            extra = {"correlation": corr, "run": {k: meta.get(k) for k in ("case_id", "model", "seed", "temperature", "seconds",
                                                                              "steps", "tool_calls", "prompt_sha256")}}
            user = role_input(report, score, extra)
            result, stats = run_role(llm, args.model, role, user, seed=args.seed, trace=(trace := Trace(run / "trace-informe.jsonl")),
                                     validate=lambda md: validate_report_md(md, report, score) + missing_sections(md))
            if result:
                (run / "informe.md").write_text(result, encoding="utf-8")
        else:
            print(f"forense-roles: unknown role {role}", file=sys.stderr)
            return 2
        (run / f"meta-{role}.json").write_text(json.dumps({
            "role": role, "model": args.model, "seed": args.seed, "temperature": 0,
            "prompt_sha256": hashlib.sha256(prompt_text(role).encode()).hexdigest(),
            "seconds": round(time.time() - started, 1), **stats, "trace_head": trace.head}, indent=2, ensure_ascii=False), encoding="utf-8")
        print(json.dumps({"role": role, "stop": stats["stop"], "seconds": round(time.time() - started, 1),
                          "problems": stats["problems"][:5]}, ensure_ascii=False))
        rc |= 0 if result else 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
