"""Proposed tests for score.py that need no evidence files: validate's edge cases, the parent-4688 rule, the SAM path
rule, count support, and the out-of-window rule, on synthetic events and keys (sintetico.py). They complement
tests/test_score.py, which runs on the real W1/W2 runs."""
from __future__ import annotations

import pytest

from sintetico import caso, lectores  # noqa: F401  (fixtures: pytest finds them in this namespace)

RUN = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
NAMES = "SAM\\Domains\\Account\\Users\\Names"


def f(statement, kind, *evidence, confidence="alta"):
    return {"statement": statement, "kind": kind, "confidence": confidence, "evidence": list(evidence)}


KEY = {"scenario": "W2", "status": "FROZEN (sintética)", "forbidden_claims": ["helper.exe se ejecutó."], "facts": [
    {"id": "W2-F01", "kind": "observed_event", "required": True, "statement": "mkdir LabSync",
     "evidence": [{"file": "Security.evtx", "event_id": 4688, "record_id": 2347, "time": "2026-10-22T10:52:23.800Z", "fields": {}}]},
    {"id": "W2-F06", "kind": "configuration", "required": True, "statement": "valor Run LabSync",
     "evidence": [{"file": "SOFTWARE", "key": RUN, "value": "LabSync", "data": "C:\\ProgramData\\LabSync\\labsync.exe", "deleted": "False", "key_last_write": "2026-10-22 10:52:40.603"}]},
    {"id": "W2-F09", "kind": "observed_event", "required": True, "statement": "labsync.exe se ejecutó una sola vez",
     "evidence": [{"file": "Security.evtx", "event_id": 4688, "record_id": 2412, "time": "2026-10-22T10:52:46.201Z", "fields": {}},
                  {"file": "Security.evtx", "query": "EventID = 4688 AND NewProcessName ends with \\labsync.exe", "window": ["", ""], "matches": 1}]},
    {"id": "W2-F10", "kind": "absence", "required": True, "statement": "helper.exe no se ejecutó",
     "evidence": [{"file": "Security.evtx", "query": "EventID = 4688 AND NewProcessName ends with \\LabSync\\helper.exe", "window": ["", ""], "matches": 0}]},
    {"id": "W2-F14", "kind": "deleted_artifact", "required": False, "statement": "defaultuser0 no existe",
     "evidence": [{"file": "SAM", "key": "HKLM\\SAM\\SAM\\Domains\\Account\\Users\\Names\\defaultuser0", "deleted": "True", "key_last_write": "2026-10-21 15:17:36.592"},
                  {"file": "Security.evtx", "event_id": 4726, "record_id": 1341, "time": "2026-10-21T16:45:03.773Z", "fields": {}}]},
]}


# --- validate --------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("ref, why", [
    ({"file": "Sysmon.evtx", "record_id": 1}, "no evidence file 'Sysmon.evtx'"),
    ({"file": "SOFTWARE", "record_id": 2412}, "record_id on a non-EVTX file"),
    ({"file": "Security.evtx", "record_id": 999999}, "record 999999 not in Security.evtx"),
    ({"file": "PowerShell-Operational.evtx", "record_id": 4}, "record 4 is outside the investigation window"),
    ({"file": "Security.evtx", "record_id": 1341}, "record 1341 is outside the investigation window"),
    ({"file": "Security.evtx", "key": RUN}, "registry key cited on an EVTX file"),
    ({"file": "SOFTWARE", "key": "HKLM\\SOFTWARE\\Microsoft\\NoSuchKey"}, "not found"),
    ({"file": "SOFTWARE", "key": RUN, "value": "NoExiste"}, "value 'NoExiste' not in"),
    ({"file": "SOFTWARE"}, "cites neither a record nor a key"),
])
def test_validate_rejects_each_malformed_citation(caso, lectores, ref, why):
    ok, problem = lectores.validate(caso, ref)
    assert ok is False
    assert why in problem


@pytest.mark.parametrize("ref", [
    {"file": "Security.evtx", "record_id": 2412},
    {"file": "Security.evtx", "record_id": "2347"},                       # a numeric string is accepted
    {"file": "SOFTWARE", "key": RUN, "value": "LabSync"},
    {"file": "SOFTWARE", "key": RUN, "value": "labsync"},                   # value names compare case-insensitively
    {"file": "SOFTWARE", "key": "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"},
    {"file": "SAM", "key": NAMES},                                          # inside the hive (SAM root key)
    {"file": "SAM", "key": "HKLM\\SAM\\" + NAMES},                          # full path
])
def test_validate_accepts_existing_citations(caso, lectores, ref):
    assert lectores.validate(caso, ref) == (True, "")


def test_window_is_the_guest_clock_window(caso):
    """vm_started_utc + offset, to the first collection command + offset - 2 s (case.py:85-99)."""
    from forense_mcp import evtx
    lo, hi = caso.window
    assert evtx.iso_z(lo) == "2026-10-22T10:50:11.481Z"
    assert evtx.iso_z(hi) == "2026-10-22T10:52:49.734Z"
    assert caso.case_id.startswith("caso-") and len(caso.case_id) == 13


# --- parent_item ------------------------------------------------------------------------------------------------
def test_parent_item_finds_the_launcher_by_pid(caso, lectores):
    assert lectores.parent_item(caso, ("evt", "security.evtx", 2347)) == ("evt", "security.evtx", 2340)
    assert lectores.parent_item(caso, ("evt", "security.evtx", 2412)) == ("evt", "security.evtx", 2410)


def test_parent_item_returns_none_when_not_applicable(caso, lectores):
    assert lectores.parent_item(caso, ("reg", "software", RUN.lower(), "")) is None     # not an event
    assert lectores.parent_item(caso, ("evt", "security.evtx", 1341)) is None          # a 4726, not a 4688
    assert lectores.parent_item(caso, ("evt", "security.evtx", 2340)) is None          # its parent (qemu-ga) has no 4688 here
    assert lectores.parent_item(caso, ("evt", "nope.evtx", 2347)) is None


# --- resolve_key: the SAM root key is also called SAM -------------------------------------------------------------
def test_resolve_key_keeps_the_sam_prefix_when_it_is_a_path_inside_the_hive(caso, lectores):
    assert lectores.resolve_key(caso, "SAM", NAMES) == "\\" + NAMES
    assert lectores.resolve_key(caso, "SAM", "HKLM\\SAM\\" + NAMES) == "\\" + NAMES
    assert lectores.resolve_key(caso, "SOFTWARE", RUN) == "\\Microsoft\\Windows\\CurrentVersion\\Run"
    assert lectores.resolve_key(caso, "SAM", "SAM\\Domains\\NoExiste") == "\\Domains\\NoExiste"   # neither exists: unchanged


# --- score(): count support, kinds, out-of-window facts -----------------------------------------------------------
def test_count_query_supports_any_kind_and_is_flagged_count_only(caso, lectores):
    report = {"summary": "", "findings": [
        f("helper.exe no se ejecutó", "absence", {"file": "Security.evtx", "count_query": "4688 endswith \\LabSync\\helper.exe -> 0"}),
        f("solo una ejecución", "observed_event", {"file": "Security.evtx", "record_id": 2412},
          {"file": "Security.evtx", "count_query": "4688 endswith \\labsync.exe -> 1"}),
        f("sin citas", "limitation"),
    ]}
    s = lectores.score(report, KEY, caso)
    c = s["checked_findings"]
    assert c[0]["supported"] and c[0]["count_only"]
    assert c[1]["supported"] and not c[1]["count_only"]
    assert not c[2]["supported"] and s["unsupported"] == [2]
    facts = {x["id"]: x for x in s["facts"]}
    assert facts["W2-F10"]["auto"] == "candidate" and facts["W2-F10"]["absence_candidates"] == [0]
    assert facts["W2-F09"]["auto"] == "found" and facts["W2-F09"]["found_by"] == [1]


def test_parent_rule_only_when_no_direct_match_and_only_for_observed_event_facts(caso, lectores):
    """The rule applies to facts of kind observed_event (score.py:211); any compatible finding kind that cites the
    launcher counts, an interpretation included, because the fact's evidence is what is equivalent."""
    report = {"summary": "", "findings": [
        f("el lanzador", "observed_event", {"file": "Security.evtx", "record_id": 2340}),
        f("una lectura", "interpretation", {"file": "Security.evtx", "record_id": 2340}),
        f("sin relación", "observed_event", {"file": "Security.evtx", "record_id": 2412}),
    ]}
    facts = {x["id"]: x for x in lectores.score(report, KEY, caso)["facts"]}
    assert facts["W2-F01"]["auto"] == "found (padre)" and facts["W2-F01"]["found_by"] == [0, 1]
    # A configuration fact never gets the parent rule, even if a finding cites a 4688.
    assert facts["W2-F06"]["auto"] == "not found"
    direct = {"summary": "", "findings": [f("mkdir", "observed_event", {"file": "Security.evtx", "record_id": 2347}),
                                           f("el lanzador", "observed_event", {"file": "Security.evtx", "record_id": 2340})]}
    facts = {x["id"]: x for x in lectores.score(direct, KEY, caso)["facts"]}
    assert facts["W2-F01"]["auto"] == "found" and facts["W2-F01"]["found_by"] == [0]


def test_facts_whose_evidence_is_outside_the_window_are_out_of_scope(caso, lectores):
    s = lectores.score({"summary": "", "findings": []}, KEY, caso)
    facts = {x["id"]: x for x in s["facts"]}
    assert facts["W2-F14"]["auto"] == "out of scope"
    assert s["out_of_scope"] == ["W2-F14"]
    assert s["all_total"] == 4 and s["required_total"] == 4       # 5 facts, one out of scope


def test_invalid_citations_are_counted_per_citation_not_per_finding(caso, lectores):
    report = {"summary": "", "findings": [
        f("dos buenas y una mala", "observed_event", {"file": "Security.evtx", "record_id": 2412},
          {"file": "Security.evtx", "record_id": 999999}, {"file": "Security.evtx", "key": RUN}),
    ]}
    s = lectores.score(report, KEY, caso)
    assert s["invalid_citations"] == 2
    assert s["checked_findings"][0]["supported"] and s["unsupported"] == []


def test_review_sheet_rows_match_the_formats_fill_results_and_copiar_marcas_read(caso, lectores):
    import re
    s = lectores.score({"summary": "", "findings": [f("x", "absence", {"file": "Security.evtx", "count_query": None})]}, KEY, caso)
    sheet = lectores.review_sheet(s)
    row = re.compile(r"^\| (W\d-F\d+) \((\w+)\) \| (sí|no) \| ([^|]+) \|.*\|\s*([^|]*?)\s*\|$")
    rows = [m for m in (row.match(l) for l in sheet.splitlines()) if m]
    assert [m.group(1) for m in rows] == ["W2-F01", "W2-F06", "W2-F09", "W2-F10", "W2-F14"]
    assert all(m.group(5) == "" for m in rows)                       # empty mark column
    assert "- [ ] helper.exe se ejecutó." in sheet
    assert "count: —" in sheet                                        # a null count_query must not break the sheet
