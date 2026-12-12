"""Scoring (decision D2): match a triage report against the reference key by evidence identifiers, check every
citation against the case, and write a review sheet for the author's manual confirmation.

- A key fact is FOUND when a finding of a compatible kind cites one of the fact's evidence items: the same
  (file, record_id) for events, or the same file + key (+ value, when the fact names one) for the registry.
- Absence facts carry a query, not a record: findings of kind "absence" that share an event ID or a path with the
  query are listed as CANDIDATES; the author confirms them on the sheet.
- A citation is VALID when the record exists in that file inside the investigation window, or the key (and value)
  exists in that hive. A finding with no valid citation (and, for absences, no count_query) is UNSUPPORTED.
- Forbidden claims are listed next to the interpretation findings for manual review: wording can't be matched by ID.

Usage (on the M5): uv run --frozen python -m forense_mcp.score REPORT_DIR KEY.yaml RUN_DIR
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import yaml

from . import evtx, registry
from .adapters import SequentialAdapter, adapter_for
from .case import Case
from .registry import relative_path

# Finding kinds that may satisfy a fact of each kind.
COMPATIBLE = {
    "observed_event": {"observed_event", "configuration", "lineage", "interpretation", "deleted_artifact"},
    "configuration": {"configuration", "observed_event", "interpretation"},
    "lineage": {"lineage", "observed_event", "interpretation"},
    "deleted_artifact": {"deleted_artifact", "configuration", "observed_event", "interpretation"},
    "interpretation": {"interpretation"},
    "limitation": {"limitation"},
    "absence": {"absence"},
}


def resolve_key(case: Case, hive: str, key: str) -> str:
    """The key's path inside the hive. relative_path drops a leading hive name, but the SAM hive's root key is itself
    called SAM, so 'SAM\\Domains\\…' is ambiguous: when the stripped path doesn't exist and the path as written does,
    it was already a path inside the hive. (Scorer-side correction, 28 Oct; the server is left as it ran.)"""
    ev = case.file(hive)
    rel = relative_path(ev, key)
    parts = [p for p in key.replace("/", "\\").split("\\") if p]
    if parts and parts[0].upper() in ("HKLM", "HKEY_LOCAL_MACHINE"):
        parts = parts[1:]
    inside = "\\" + "\\".join(parts)
    if inside.lower() != rel.lower() and not _exists(ev, rel) and _exists(ev, inside):
        return inside
    return rel


def _exists(ev, rel: str) -> bool:
    try:
        registry.get_key(ev, f"HKLM\\{ev.name}{rel}")
        return True
    except KeyError:
        return False


def norm_key(case: Case, hive: str, key: str) -> str:
    return resolve_key(case, hive, key).lower()


def cited(case: Case, ref: dict) -> tuple[str, ...] | None:
    """A comparable identity for one citation, or None if it names no record/key."""
    if ref.get("record_id") is not None:
        return ("evt", ref["file"].lower(), int(ref["record_id"]))
    if ref.get("key") and ref["file"] in case.evidence and not ref["file"].lower().endswith(".evtx"):
        return ("reg", ref["file"].lower(), norm_key(case, ref["file"], ref["key"]), (ref.get("value") or "").lower())
    return None


def record_ids(e: dict) -> list[int]:
    """A fact's records: one record_id, or the example_record_ids of an aggregate ("10× 4624")."""
    if "record_id" in e:
        return [int(e["record_id"])]
    return [int(r) for r in e.get("example_record_ids") or []]


def fact_items(case: Case, fact: dict) -> list[tuple[str, ...]]:
    items = []
    for e in fact.get("evidence") or []:
        if record_ids(e):
            items += [("evt", e["file"].lower(), r) for r in record_ids(e)]
        elif "key" in e and e["file"] in case.evidence:
            items.append(("reg", e["file"].lower(), norm_key(case, e["file"], e["key"]), (e.get("value") or "").lower()))
    return items


def parent_item(case: Case, item: tuple) -> tuple | None:
    """For a 4688 (process creation) record, the 4688 record of its immediate parent: the latest earlier 4688 in the
    same file whose NewProcessId equals the child's ProcessId. A launcher's own command line carries the command it
    started (e.g. gspawn-win64-helper.exe … <command>), so citing it is equivalent evidence for the child."""
    if item[0] != "evt":
        return None
    name = next((n for n in case.evidence if n.lower() == item[1]), None)
    if not name or not name.lower().endswith(".evtx"):
        return None
    events = evtx.load(str(case.file(name).path))
    child = next((e for e in events if e["record_id"] == item[2]), None)
    if not child or child["event_id"] != 4688:
        return None
    pid = child["fields"].get("ProcessId", "").lower()
    earlier = [e for e in events if e["event_id"] == 4688 and e["time"] <= child["time"] and e["record_id"] != item[2]
               and e["fields"].get("NewProcessId", "").lower() == pid]
    return ("evt", item[1], earlier[-1]["record_id"]) if pid and earlier else None


def matches(fact_item: tuple, ref_item: tuple) -> bool:
    if fact_item[0] != ref_item[0] or fact_item[1] != ref_item[1]:
        return False
    if fact_item[0] == "evt":
        return fact_item[2] == ref_item[2]
    # Registry: same key; when the fact names a value, the finding must name the same value.
    return fact_item[2] == ref_item[2] and (not fact_item[3] or fact_item[3] == ref_item[3])


def _norm_value(s) -> str:
    """Lower case, collapsed whitespace, repeated backslashes reduced: small copying variations still match."""
    s = "" if s is None else str(s)
    while "\\\\" in s:
        s = s.replace("\\\\", "\\")
    return " ".join(s.lower().split())


def verify_fields(case: Case, ref: dict) -> tuple[bool | None, list[str], str]:
    """Field-level citation check (RF06), run only on citations validate accepted. Returns (fields_ok,
    problem_fields, detail): fields_ok is None when the citation names no fields, data or structured count.
    A cited field matches when its literal value (or fragment) is contained in the record's field, normalised.
    A structured count is run again against the case and must return the count the finding claims."""
    if ref.get("record_id") is not None and isinstance(ref.get("fields"), dict) and ref["fields"]:
        hit = next((e for e in evtx.load(str(case.file(ref["file"]).path)) if e["record_id"] == int(ref["record_id"])), None)
        bad = sorted(k for k, v in ref["fields"].items()
                     if not _norm_value(v) or _norm_value(v) not in _norm_value((hit or {"fields": {}})["fields"].get(k)))
        return (not bad), bad, ("campos: " + ", ".join(bad) if bad else "")
    if ref.get("key") and ref.get("value") and ref.get("data") is not None:
        k = registry.get_key(case.file(ref["file"]), f"HKLM\\{ref['file']}{resolve_key(case, ref['file'], ref['key'])}")
        stored = next((v["data"] for v in k["values"] if v["name"].lower() == ref["value"].lower()), None)
        ok = stored is not None and _norm_value(ref["data"]) in _norm_value(stored)
        return ok, ([] if ok else ["data"]), ("" if ok else "data no coincide con el valor citado")
    c = ref.get("count")
    if isinstance(c, dict) and "result" in c and c.get("file") in case.evidence:
        lo, hi = case.window or (None, None)
        lo, hi = (evtx.iso_z(lo) if lo else None), (evtx.iso_z(hi) if hi else None)
        start = max(c["start"], lo) if c.get("start") and lo else (c.get("start") or lo)
        end = min(c["end"], hi) if c.get("end") and hi else (c.get("end") or hi)
        try:
            n = evtx.count(case.file(c["file"]), event_ids=c.get("event_ids"), start=start, end=end,
                           filters=[(f["field"], f["op"], f["value"]) for f in c.get("filters") or ()])
        except (KeyError, ValueError) as e:
            return False, ["count"], f"recuento no re-ejecutable: {e}"
        ok = n == int(c["result"])
        return ok, ([] if ok else ["count"]), ("" if ok else f"recuento: el caso devuelve {n}, el hallazgo afirma {c['result']}")
    return None, [], ""


def validate(case: Case, ref: dict) -> tuple[bool, str]:
    """Does the cited record/key exist, inside the investigation window?"""
    name = ref.get("file", "")
    if name not in case.evidence:
        return False, f"no evidence file {name!r}"
    if ref.get("record_id") is not None:
        ev = case.file(name)
        adapter = adapter_for(ev)
        if not isinstance(adapter, SequentialAdapter):
            return False, "record_id on a non-EVTX file"
        hit = adapter.get(ev, str(ref["record_id"]))
        if hit is None:
            return False, f"record {ref['record_id']} not in {name}"
        lo, hi = case.window or (None, None)
        if lo and not (hit["time"] and lo <= evtx.as_utc(hit["time"]) <= hi):
            return False, f"record {ref['record_id']} is outside the investigation window"
        return True, ""
    if ref.get("key"):
        if name.lower().endswith(".evtx"):
            return False, "registry key cited on an EVTX file"
        try:
            k = registry.get_key(case.file(name), f"HKLM\\{name}{resolve_key(case, name, ref['key'])}")
        except KeyError as e:
            return False, str(e.args[0])
        if ref.get("value") and ref["value"].lower() not in {v["name"].lower() for v in k["values"]}:
            return False, f"value {ref['value']!r} not in {k['key']}"
        return True, ""
    return False, "cites neither a record nor a key"


def query_tokens(text: str) -> set[str]:
    """Event IDs and executable names (basename only) in a query or statement, for candidate matching."""
    return {t.lower() for t in re.findall(r"\b4\d{3}\b|[\w.-]+\.exe\b", text or "")}


def out_of_scope(case: Case, fact: dict) -> bool:
    """Every item of the fact's evidence is unreachable for the model: events outside the investigation window,
    registry keys that only exist as deleted remnants. Such facts are reported, not counted as misses."""
    lo, hi = case.window or (None, None)
    usable = 0
    for e in fact.get("evidence") or []:
        ids = record_ids(e)
        if ids and e["file"] in case.evidence:
            times = {x["record_id"]: x["time"] for x in evtx.load(str(case.file(e["file"]).path))}
            usable += any(r in times and (lo is None or lo <= times[r] <= hi) for r in ids)
        elif "key" in e:
            usable += str(e.get("deleted", "False")).lower() != "true"
        else:
            usable += 1  # a query or an aggregate without records: can't be ruled out here, the author decides
    return bool(fact.get("evidence")) and usable == 0


def score(report: dict, key: dict, case: Case) -> dict:
    findings = report.get("findings", [])
    checked = []
    for i, f in enumerate(findings):
        refs = []
        for r in f.get("evidence") or []:
            ok, why = validate(case, r) if (r.get("record_id") is not None or r.get("key")) else (None, "")
            # Fields, data and structured counts are checked only on citations that exist (and in the window).
            fields_ok, bad, detail = verify_fields(case, r) if ok is not False else (None, [], "")
            refs.append({**r, "valid": ok, "problem": why, "fields_ok": fields_ok, "problem_fields": bad,
                         "fields_problem": detail})
        has_valid = any(r["valid"] for r in refs)
        # A count_events query is a citable, re-runnable reference for any kind of claim (an absence, a limitation,
        # "these are the only N"). Its free text isn't re-executed here; a structured count is, in verify_fields.
        has_count = any(r.get("count_query") or isinstance(r.get("count"), dict) for r in refs)
        with_fields = [r for r in refs if r["fields_ok"] is not None]
        checked.append({"index": i, **f, "evidence": refs, "supported": has_valid or has_count,
                        "count_only": has_count and not has_valid,
                        "fields_supported": bool(with_fields) and all(r["fields_ok"] for r in with_fields),
                        "fields_contradicted": any(r["fields_ok"] is False for r in refs)})

    facts = []
    for fact in key["facts"]:
        items = fact_items(case, fact)
        found_by, candidates = [], []
        if out_of_scope(case, fact):
            auto = "out of scope"
        elif fact["kind"] == "absence" or not items:
            # No record to match (absences, query-backed limitations): kind-compatible findings that share an event
            # ID or an executable name with the fact are candidates for the author to confirm.
            want = query_tokens(fact["statement"] + " " + " ".join(e.get("query", "") for e in fact.get("evidence") or []))
            for f in checked:
                if f["kind"] not in COMPATIBLE.get(fact["kind"], set()):
                    continue
                text = f["statement"] + " " + " ".join(r.get("count_query") or "" for r in f["evidence"])
                if want & query_tokens(text):
                    candidates.append(f["index"])
            auto = "candidate" if candidates else "not found"
        else:
            parents = [p for p in (parent_item(case, it) for it in items) if p]
            via_parent = []
            for f in checked:
                if f["kind"] not in COMPATIBLE.get(fact["kind"], set()):
                    continue
                refs = [cited(case, r) for r in f["evidence"] if r["valid"]]
                if any(matches(it, rf) for it in items for rf in refs if rf):
                    found_by.append(f["index"])
                elif fact["kind"] == "observed_event" and any(matches(p, rf) for p in parents for rf in refs if rf):
                    via_parent.append(f["index"])
            # Citing the same records doesn't mean making the same point: interpretations always need the author.
            if found_by:
                auto = "found (revisar)" if fact["kind"] == "interpretation" else "found"
            elif via_parent:
                found_by, auto = via_parent, "found (padre)"
            else:
                auto = "not found"
        facts.append({"id": fact["id"], "kind": fact["kind"], "required": fact["required"],
                      "statement": fact["statement"], "found_by": found_by, "absence_candidates": candidates,
                      "auto": auto,
                      "found_with_fields": auto.startswith("found") and any(checked[i]["fields_supported"] for i in found_by)})

    in_scope = [f for f in facts if f["auto"] != "out of scope"]
    req = [f for f in in_scope if f["required"]]
    n_found = lambda fs: sum(f["auto"].startswith("found") for f in fs)
    return {
        "scenario": key.get("scenario"), "case_id": case.case_id, "key_status": key.get("status"),
        "findings": len(checked), "unsupported": [f["index"] for f in checked if not f["supported"]],
        "invalid_citations": sum(1 for f in checked for r in f["evidence"] if r["valid"] is False),
        "required_found_auto": n_found(req), "required_total": len(req),
        "all_found_auto": n_found(in_scope), "all_total": len(in_scope),
        # Field-level citation: alongside the coverage figures above, never in place of them.
        "required_found_with_fields": sum(f["found_with_fields"] for f in req),
        "citations_with_fields": sum(1 for f in checked for r in f["evidence"] if r["fields_ok"] is not None),
        "fields_contradicted": sum(1 for f in checked for r in f["evidence"] if r["fields_ok"] is False),
        "findings_fields_supported": sum(1 for f in checked if f["fields_supported"]),
        "candidates_pending_review": [f["id"] for f in facts if f["auto"] == "candidate"],
        "out_of_scope": [f["id"] for f in facts if f["auto"] == "out of scope"],
        "forbidden_claims": key.get("forbidden_claims", []),
        "facts": facts, "checked_findings": checked,
    }


MARK_ROW = re.compile(r"^\| W\d+b?-F\d+ .*\|\s*([^|]*?)\s*\|$")  # the same row shape copiar-marcas.py reads


def has_marks(sheet: str) -> bool:
    """Does a review sheet carry any of the author's marks (a fact row's last column, or a ticked forbidden claim)?"""
    return any((m := MARK_ROW.match(line)) and m.group(1) or line.startswith(("- [x]", "- [X]"))
               for line in sheet.splitlines())


def review_sheet(s: dict) -> str:
    """Spanish review sheet for the author: confirm matches, absences and forbidden claims."""
    lines = [f"# Revisión de la puntuación: {s['scenario']} ({s['case_id']})", "",
             f"Clave: {s['key_status']}. Hallazgos: {s['findings']}. Sin respaldo: {len(s['unsupported'])}. "
             f"Citas inválidas: {s['invalid_citations']}.",
             f"Exigidos encontrados (automático): **{s['required_found_auto']}/{s['required_total']}**; "
             f"todos: {s['all_found_auto']}/{s['all_total']}. Candidatos por confirmar: "
             f"{', '.join(s['candidates_pending_review']) or 'ninguno'}. Fuera de la ventana (no cuentan): "
             f"{', '.join(s['out_of_scope']) or 'ninguno'}.", "",
             "«found (revisar)»: el hallazgo cita las mismas evidencias, pero una interpretación hay que leerla. "
             "«found (padre)»: cita el 4688 del proceso que lanzó el registrado en la clave (su línea de comandos "
             "contiene la orden); es evidencia equivalente, pero confírmalo.", "",
             "En la última columna: **✔ = el informe contiene este hecho** con evidencia adecuada (aunque el "
             "automático diga «not found»); **✘ = no lo contiene** (aunque el automático diga «found»). "
             "Deja vacías las filas «out of scope». Para decidirlo, lee los hallazgos al final de la hoja.", "",
             "| Hecho | Exigido | Automático | Hallazgos que lo citan | ✔/✘ |", "|---|---|---|---|---|"]
    by_index = {f["index"]: f for f in s["checked_findings"]}
    for f in s["facts"]:
        ids = f["found_by"] or f["absence_candidates"]
        cites = "<br>".join(f"#{i}: {by_index[i]['statement'][:140]}" for i in ids) or "—"
        lines.append(f"| {f['id']} ({f['kind']}) | {'sí' if f['required'] else 'no'} | {f['auto']} | {cites} | |")
    lines += ["", "## Afirmaciones prohibidas", "",
              "Marca con [x] las que el informe **sí afirma** (revisa sobre todo las interpretaciones de abajo); "
              "deja [ ] las que no.", ""]
    lines += [f"- [ ] {c}" for c in s["forbidden_claims"]]
    lines += ["", "## Hallazgos del modelo", "", "| # | Tipo | Confianza | Respaldo | Enunciado | Citas |",
              "|---|---|---|---|---|---|"]
    for f in s["checked_findings"]:
        cites = "; ".join(
            (f"{r['file']}#{r['record_id']}" if r.get("record_id") is not None else
             f"{r['file']} {r.get('key', '')}\\{r.get('value') or ''}" if r.get("key") else
             f"count: {(r.get('count_query') or (json.dumps(r['count'], ensure_ascii=False) if isinstance(r.get('count'), dict) else '—'))[:80]}")
            + ("" if r["valid"] is not False else f" ✘ {r['problem']}")
            + ("" if r.get("fields_ok") is not False else f" ✘ {r.get('fields_problem', 'campos')}")
            for r in f["evidence"]) or "—"
        lines.append(f"| {f['index']} | {f['kind']} | {f['confidence']} | {("sí (recuento)" if f.get("count_only") else "sí") if f["supported"] else "**no**"} | "
                     f"{f['statement']} | {cites} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    report_dir, key_path, run_dir = map(Path, (argv or sys.argv[1:])[:3])
    meta_path = report_dir / "meta.json"  # a triage run with --window is scored in the same window
    window = json.loads(meta_path.read_text(encoding="utf-8")).get("window") if meta_path.is_file() else None
    s = score(json.loads((report_dir / "report.json").read_text(encoding="utf-8")),
              yaml.safe_load(key_path.read_text(encoding="utf-8")), Case.open(run_dir, window=window))
    (report_dir / "score.json").write_text(json.dumps(s, indent=2, ensure_ascii=False), encoding="utf-8")
    sheet, new = report_dir / "REVISION-puntuacion.md", review_sheet(s)
    old = sheet.read_text(encoding="utf-8") if sheet.is_file() else ""
    if has_marks(old) and old != new:  # never overwrite the author's review: write the new sheet beside it
        sheet.with_name("REVISION-puntuacion.nueva.md").write_text(new, encoding="utf-8")
        print(f"aviso: {sheet} tiene marcas de la revisión y no se sobrescribe; hoja nueva en "
              f"{sheet.with_name('REVISION-puntuacion.nueva.md')}", file=sys.stderr)
    else:
        sheet.write_text(new, encoding="utf-8")
    print(json.dumps({k: s[k] for k in ("scenario", "findings", "required_found_auto", "required_total",
                                        "all_found_auto", "all_total", "invalid_citations")}, ensure_ascii=False),
          "unsupported:", s["unsupported"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
