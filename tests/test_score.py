"""Scorer tests on W2 with hand-made reports: ID matching, kind compatibility, citation validation."""
from pathlib import Path

import pytest
import yaml

from forense_mcp.score import review_sheet, score
from conftest import KEYS, RUNS, W2_RUN

KEY = KEYS / "W2.yaml"
RUN_KEY = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"


@pytest.fixture(scope="module")
def key():
    if not KEY.is_file():
        pytest.skip("reference key W2.yaml not found")
    return yaml.safe_load(KEY.read_text(encoding="utf-8"))


def f(statement, kind, *evidence, confidence="alta"):
    return {"statement": statement, "kind": kind, "confidence": confidence, "evidence": list(evidence)}


def test_matching_validation_and_kinds(w2, key):
    report = {"summary": "", "findings": [
        f("labsync.exe se ejecutó una vez", "observed_event", {"file": "Security.evtx", "record_id": 2412}),  # F09
        f("Valor Run LabSync", "configuration", {"file": "SOFTWARE", "key": RUN_KEY, "value": "LabSync"}),   # F06
        f("La clave Run, sin valor concreto", "configuration", {"file": "SOFTWARE", "key": RUN_KEY}),        # neither
        f("helper.exe no se ejecutó", "absence", {"file": "Security.evtx",
          "count_query": "4688 NewProcessName endswith \\LabSync\\helper.exe -> 0"}),                        # F10 cand.
        f("Inventado", "observed_event", {"file": "Security.evtx", "record_id": 999999}),                    # invalid
        f("Del día anterior", "observed_event", {"file": "PowerShell-Operational.evtx", "record_id": 4}),    # outside
        f("Sin citas", "interpretation"),                                                                     # unsupported
    ]}
    s = score(report, key, w2)
    facts = {x["id"]: x for x in s["facts"]}
    assert facts["W2-F09"]["auto"] == "found" and facts["W2-F09"]["found_by"] == [0]
    assert facts["W2-F06"]["found_by"] == [1]                       # the value-less citation doesn't count for F06
    assert 2 not in facts["W2-F07"]["found_by"]
    assert facts["W2-F10"]["auto"] == "candidate" and facts["W2-F10"]["absence_candidates"] == [3]
    # F08 is an interpretation: an observed_event citing the same record must not satisfy it.
    assert facts["W2-F08"]["auto"] == "not found"
    assert s["unsupported"] == [4, 5, 6] and s["invalid_citations"] == 2
    bad = {r["problem"] for x in s["checked_findings"] for r in x["evidence"] if r["valid"] is False}
    assert any("not in Security.evtx" in p for p in bad) and any("outside the investigation window" in p for p in bad)
    assert s["required_found_auto"] == 2 and s["required_total"] == 12
    # defaultuser0 (4726 of 21 Oct + a deleted SAM key) is unreachable in the window: reported, not a miss.
    assert facts["W2-F14"]["auto"] == "out of scope" and s["out_of_scope"] == ["W2-F14"] and s["all_total"] == 13
    sheet = review_sheet(s)
    assert "| W2-F09 (observed_event) | sí | found |" in sheet and "Afirmaciones prohibidas" in sheet


def test_interpretations_and_query_only_facts_go_to_review(w2, key):
    report = {"summary": "", "findings": [
        f("Otra lectura de las mismas evidencias", "interpretation", {"file": "Security.evtx", "record_id": 2400}),
        f("No se puede verificar si helper.exe existe en disco", "limitation",
          {"file": "SOFTWARE", "key": RUN_KEY, "value": "LabHelper"}),
    ]}
    facts = {x["id"]: x for x in score(report, key, w2)["facts"]}
    assert facts["W2-F08"]["auto"] == "found (revisar)" and facts["W2-F08"]["found_by"] == [0]
    assert facts["W2-F12"]["auto"] == "candidate" and facts["W2-F12"]["absence_candidates"] == [1]


def test_aggregate_facts_and_empty_count_queries(w1):
    """W1-F14 is an aggregate ("10× 4624 …") with example_record_ids: matchable, never "out of scope".
    A citation whose count_query is null must not break the review sheet."""
    key_w1 = KEYS / "W1.yaml"
    if not key_w1.is_file():
        pytest.skip("reference key W1.yaml not found")
    k1 = yaml.safe_load(key_w1.read_text(encoding="utf-8"))
    example = next(e for e in next(x for x in k1["facts"] if x["id"] == "W1-F14")["evidence"])["example_record_ids"][0]
    report = {"summary": "", "findings": [
        f("Arranque normal: logons de servicio", "observed_event", {"file": "Security.evtx", "record_id": example}),
        f("Nada más", "absence", {"file": "Security.evtx", "count_query": None}),
    ]}
    s = score(report, k1, w1)
    facts = {x["id"]: x for x in s["facts"]}
    assert facts["W1-F14"]["auto"] == "found" and "W1-F14" not in s["out_of_scope"]
    assert "count: —" in review_sheet(s)


def test_citing_the_launcher_counts_as_parent_evidence(w2, key):
    """W2-F01 is cmd.exe /c mkdir (#2347); its launcher is gspawn-win64-helper.exe (#2340, whose NewProcessId is
    #2347's ProcessId). Citing the launcher is labelled "found (padre)"; an unrelated 4688 is not."""
    report = {"summary": "", "findings": [
        f("El agente lanzó mkdir", "observed_event", {"file": "Security.evtx", "record_id": 2340}),
        f("Otro proceso cualquiera", "observed_event", {"file": "Security.evtx", "record_id": 2412}),
    ]}
    facts = {x["id"]: x for x in score(report, key, w2)["facts"]}
    assert facts["W2-F01"]["auto"] == "found (padre)" and facts["W2-F01"]["found_by"] == [0]
    assert facts["W2-F09"]["auto"] == "found" and facts["W2-F09"]["found_by"] == [1]


def test_sam_paths_inside_the_hive_are_valid(w2, key):
    r"""The SAM hive's root key is also called SAM: 'SAM\Domains\…' is a path inside the hive, not 'HKLM\SAM' + 'Domains\…'.
    A subkey cited as a value stays invalid."""
    names = r"SAM\Domains\Account\Users\Names"
    report = {"summary": "", "findings": [
        f("Cuentas del SAM", "configuration", {"file": "SAM", "key": names}),                         # inside the hive
        f("Cuentas del SAM", "configuration", {"file": "SAM", "key": "HKLM\\SAM\\" + names}),         # full path
        f("labadmin como valor", "configuration", {"file": "SAM", "key": "HKLM\\SAM\\" + names, "value": "labadmin"}),
        f("Clave inexistente", "configuration", {"file": "SAM", "key": r"SAM\Domains\NoExiste"}),
    ]}
    valid = [r["valid"] for x in score(report, key, w2)["checked_findings"] for r in x["evidence"]]
    assert valid == [True, True, False, False]


def test_a_registry_key_cited_on_an_event_log_is_invalid(w2, key):
    """A key cited against an EVTX file must be reported as invalid, not crash the scorer by parsing it as a hive."""
    report = {"summary": "", "findings": [
        f("Sin valor Run nuevo", "absence", {"file": "Security.evtx", "key": RUN_KEY}),
    ]}
    s = score(report, key, w2)
    ref = s["checked_findings"][0]["evidence"][0]
    assert ref["valid"] is False and "EVTX" in ref["problem"]
    assert s["invalid_citations"] == 1
