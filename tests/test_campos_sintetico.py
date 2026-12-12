"""Tests for the field-level citation check in score.py (verify_fields, RF06) on the synthetic case of sintetico.py:
cited fields, the data of a Registry value and a structured count re-run against the case. No evidence files needed."""
from __future__ import annotations

from sintetico import caso, lectores  # noqa: F401  (fixtures: pytest finds them in this namespace)

RUN = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
PEC2_KEYS = ("required_found_auto", "required_total", "all_found_auto", "all_total", "invalid_citations",
             "unsupported", "candidates_pending_review", "out_of_scope")

KEY = {"scenario": "W2", "status": "FROZEN (sintética)", "forbidden_claims": [], "facts": [
    {"id": "W2-F06", "kind": "configuration", "required": True, "statement": "valor Run LabSync",
     "evidence": [{"file": "SOFTWARE", "key": RUN, "value": "LabSync", "data": "C:\\ProgramData\\LabSync\\labsync.exe",
                   "deleted": "False", "key_last_write": "2026-10-22 10:52:40.603"}]},
    {"id": "W2-F09", "kind": "observed_event", "required": True, "statement": "labsync.exe se ejecutó",
     "evidence": [{"file": "Security.evtx", "event_id": 4688, "record_id": 2412, "time": "2026-10-22T10:52:46.201Z", "fields": {}}]},
    {"id": "W2-F10", "kind": "absence", "required": True, "statement": "helper.exe no se ejecutó",
     "evidence": [{"file": "Security.evtx", "query": "EventID = 4688 AND NewProcessName ends with \\LabSync\\helper.exe",
                   "window": ["", ""], "matches": 0}]},
]}


def finding(kind, *evidence, statement="x"):
    return {"statement": statement, "kind": kind, "confidence": "alta", "evidence": list(evidence)}


def score_one(lectores, caso, *findings):
    return lectores.score({"summary": "", "findings": list(findings)}, KEY, caso)


def test_cited_field_that_matches_the_record(caso, lectores):
    s = score_one(lectores, caso, finding("observed_event", {"file": "Security.evtx", "record_id": 2412,
                                                              "fields": {"NewProcessName": "\\labsync.exe"}}))
    ref = s["checked_findings"][0]["evidence"][0]
    assert ref["valid"] is True and ref["fields_ok"] is True and ref["problem_fields"] == []
    assert s["checked_findings"][0]["fields_supported"] is True
    assert {f["id"]: f["found_with_fields"] for f in s["facts"]}["W2-F09"] is True
    assert s["citations_with_fields"] == 1 and s["fields_contradicted"] == 0 and s["findings_fields_supported"] == 1


def test_cited_field_that_contradicts_the_record(caso, lectores):
    s = score_one(lectores, caso, finding("observed_event", {"file": "Security.evtx", "record_id": 2412,
                                                              "fields": {"NewProcessName": "\\helper.exe"}}))
    f = s["checked_findings"][0]
    ref = f["evidence"][0]
    assert ref["valid"] is True                                  # the record exists: the PEC2 check still passes
    assert ref["fields_ok"] is False and ref["problem_fields"] == ["NewProcessName"]
    assert f["supported"] is True and f["fields_supported"] is False and f["fields_contradicted"] is True
    assert {x["id"]: x["found_with_fields"] for x in s["facts"]}["W2-F09"] is False
    assert s["fields_contradicted"] == 1


def test_small_copying_variations_still_match(caso, lectores):
    s = score_one(lectores, caso, finding("observed_event", {"file": "Security.evtx", "record_id": 2412,
                                                              "fields": {"NewProcessName": "C:\\\\ProgramData\\\\LABSYNC\\\\labsync.exe"}}))
    assert s["checked_findings"][0]["evidence"][0]["fields_ok"] is True


def test_registry_value_data(caso, lectores):
    good = {"file": "SOFTWARE", "key": RUN, "value": "LabSync", "data": "labsync.exe"}
    bad = {**good, "data": "helper.exe"}
    s = score_one(lectores, caso, finding("configuration", good), finding("configuration", bad))
    r_good, r_bad = (f["evidence"][0] for f in s["checked_findings"])
    assert r_good["fields_ok"] is True
    assert r_bad["valid"] is True and r_bad["fields_ok"] is False and r_bad["problem_fields"] == ["data"]


def test_structured_count_is_run_again_in_the_window(caso, lectores):
    count = {"file": "Security.evtx", "event_ids": [4688],
             "filters": [{"field": "NewProcessName", "op": "endswith", "value": "\\LabSync\\helper.exe"}], "result": 0}
    s = score_one(lectores, caso, finding("absence", {"file": "Security.evtx", "count": count}),
                  finding("absence", {"file": "Security.evtx", "count": {**count, "result": 3}}))
    ok, wrong = (f["evidence"][0] for f in s["checked_findings"])
    assert ok["fields_ok"] is True
    assert wrong["fields_ok"] is False and wrong["problem_fields"] == ["count"]
    assert "el caso devuelve 0" in wrong["fields_problem"] and "afirma 3" in wrong["fields_problem"]
    assert all(f["supported"] and f["count_only"] for f in s["checked_findings"])  # a count still supports, as in PEC2


def test_count_that_cannot_be_run_again(caso, lectores):
    count = {"file": "Security.evtx", "event_ids": [4688],
             "filters": [{"field": "NewProcessName", "op": "matches", "value": "helper"}], "result": 0}
    s = score_one(lectores, caso, finding("absence", {"file": "Security.evtx", "count": count}))
    ref = s["checked_findings"][0]["evidence"][0]
    assert ref["fields_ok"] is False and "recuento no re-ejecutable" in ref["fields_problem"]


def test_fields_are_not_checked_on_a_rejected_citation(caso, lectores):
    s = score_one(lectores, caso, finding("observed_event", {"file": "Security.evtx", "record_id": 999999,
                                                              "fields": {"NewProcessName": "\\labsync.exe"}}))
    ref = s["checked_findings"][0]["evidence"][0]
    assert ref["valid"] is False and ref["fields_ok"] is None and s["citations_with_fields"] == 0


def test_a_report_without_fields_scores_as_in_pec2(caso, lectores, monkeypatch):
    """The PEC2 figures must not depend on the new check: same score with verify_fields switched off."""
    report = [finding("observed_event", {"file": "Security.evtx", "record_id": 2412}),
              finding("configuration", {"file": "SOFTWARE", "key": RUN, "value": "LabSync"}),
              finding("absence", {"file": "Security.evtx", "count_query": "4688 helper.exe -> 0"}),
              finding("observed_event", {"file": "Security.evtx", "record_id": 999999})]
    new = score_one(lectores, caso, *report)
    monkeypatch.setattr(lectores, "verify_fields", lambda case, ref: (None, [], ""))
    off = score_one(lectores, caso, *report)
    assert {k: new[k] for k in PEC2_KEYS} == {k: off[k] for k in PEC2_KEYS}
    assert new["citations_with_fields"] == 0 and new["fields_contradicted"] == 0
    assert lectores.review_sheet(new) == lectores.review_sheet(off)


def test_review_sheet_marks_only_contradicted_citations(caso, lectores):
    s = score_one(lectores, caso,
                  finding("observed_event", {"file": "Security.evtx", "record_id": 2412,
                                             "fields": {"NewProcessName": "\\labsync.exe"}}, statement="bien"),
                  finding("observed_event", {"file": "Security.evtx", "record_id": 2410,
                                             "fields": {"CommandLine": "powershell.exe -enc"}}, statement="mal"))
    sheet = lectores.review_sheet(s)
    row = {l.split("|")[5].strip(): l for l in sheet.splitlines() if l.startswith("| ") and l.count("|") >= 7
           and l.split("|")[5].strip() in ("bien", "mal")}
    assert "✘" not in row["bien"]
    assert "✘ campos: CommandLine" in row["mal"]


def test_fragment_matching_accepts_a_substring_of_a_longer_name(caso, lectores):
    """Documents the default (fragment, not equality): "helper.exe" is inside "gspawn-win64-helper.exe ...", so a
    model that names the wrong program by its suffix is not caught. Equality would catch it but would also reject
    long command lines copied with small variations; the choice is stated in 3.7."""
    s = score_one(lectores, caso, finding("observed_event", {"file": "Security.evtx", "record_id": 2410,
                                                              "fields": {"CommandLine": "helper.exe"}}))
    assert s["checked_findings"][0]["evidence"][0]["fields_ok"] is True
