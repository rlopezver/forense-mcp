"""Tests for the investigation window set by the analyst (--window), on the synthetic case of sintetico.py."""
from __future__ import annotations

import json

import pytest

from sintetico import caso, lectores  # noqa: F401  (fixtures: pytest finds them in this namespace)

PEC2_INFO_KEYS = ["case", "investigation_window", "scope", "integrity", "files"]


def test_without_window_case_info_is_as_in_pec2(caso):
    info = caso.info()
    assert list(info) == PEC2_INFO_KEYS                  # no new key: what the PEC2 runs saw
    assert info["investigation_window"][0].startswith("2026-10-22T10:50:11")
    assert caso.analyst_window is None


def test_analyst_window_replaces_the_recorded_one(caso, lectores):
    from forense_mcp.case import Case
    c = Case.open(caso.root, window=("2026-10-22T10:52:40Z", "2026-10-22T10:52:50Z"))
    info = c.info()
    assert info["investigation_window"] == ["2026-10-22T10:52:40.000Z", "2026-10-22T10:52:50.000Z"]
    assert info["window_source"] == "analyst" and "set by the analyst" in info["scope"]
    assert lectores.validate(c, {"file": "Security.evtx", "record_id": 2412}) == (True, "")        # 10:52:46
    ok, why = lectores.validate(c, {"file": "Security.evtx", "record_id": 2347})                   # 10:52:23
    assert not ok and "outside the investigation window" in why


def test_analyst_window_gives_a_window_to_a_case_without_metadata(caso):
    from forense_mcp.case import Case
    (caso.root / "run.json").unlink()
    assert Case.open(caso.root).window is None
    assert Case.open(caso.root, window=("2026-10-22T10:00:00Z", "2026-10-22T11:00:00Z")).window is not None


@pytest.mark.parametrize("window", [("2026-10-22T10:53:00Z", "2026-10-22T10:50:00Z"),   # reversed
                                    ("2026-10-22T10:50:00Z", "2026-10-22T10:50:00Z"),   # empty
                                    ("ayer", "hoy"), ("2026-10-22T10:50:00Z",)])
def test_bad_windows_are_refused(caso, window):
    from forense_mcp.case import Case
    with pytest.raises(ValueError):
        Case.open(caso.root, window=window)


def test_server_refuses_to_start_with_a_bad_window(caso, capsys):
    import forense_mcp
    with pytest.raises(SystemExit) as e:
        forense_mcp.main(["--case", str(caso.root), "--window", "2026-10-22T10:53:00Z", "2026-10-22T10:50:00Z"])
    assert e.value.code == 2 and "start before it ends" in capsys.readouterr().err


def test_scorer_uses_the_window_recorded_by_the_triage(caso, lectores, tmp_path, monkeypatch):
    key = tmp_path / "W2.yaml"
    key.write_text(json.dumps({"scenario": "W2", "status": "FROZEN (sintética)", "forbidden_claims": [], "facts": []}),
                   encoding="utf-8")
    report = {"summary": "", "findings": [{"statement": "mkdir", "kind": "observed_event", "confidence": "alta",
                                           "evidence": [{"file": "Security.evtx", "record_id": 2347}]}]}
    for name, meta in (("sin", {}), ("con", {"window": ["2026-10-22T10:52:40Z", "2026-10-22T10:52:50Z"]})):
        d = tmp_path / name
        d.mkdir()
        (d / "report.json").write_text(json.dumps(report), encoding="utf-8")
        (d / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
        lectores.main([str(d), str(key), str(caso.root)])
    sin = json.loads((tmp_path / "sin" / "score.json").read_text(encoding="utf-8"))
    con = json.loads((tmp_path / "con" / "score.json").read_text(encoding="utf-8"))
    assert sin["invalid_citations"] == 0     # 10:52:23 is inside the window from the run metadata
    assert con["invalid_citations"] == 1     # and outside the analyst's 10:52:40-10:52:50


def test_rescoring_never_overwrites_the_authors_marks(caso, lectores, tmp_path):
    key = tmp_path / "W2.yaml"
    key.write_text(json.dumps({"scenario": "W2", "status": "FROZEN (sintética)", "forbidden_claims": ["x se ejecutó."],
                               "facts": []}), encoding="utf-8")
    d = tmp_path / "run"
    d.mkdir()
    (d / "report.json").write_text(json.dumps({"summary": "", "findings": []}), encoding="utf-8")
    lectores.main([str(d), str(key), str(caso.root)])
    sheet = d / "REVISION-puntuacion.md"
    assert not lectores.has_marks(sheet.read_text(encoding="utf-8"))
    marked = sheet.read_text(encoding="utf-8").replace("- [ ] x se ejecutó.", "- [x] x se ejecutó.")
    sheet.write_text(marked, encoding="utf-8")
    (d / "report.json").write_text(json.dumps({"summary": "", "findings": [
        {"statement": "y", "kind": "interpretation", "confidence": "baja", "evidence": []}]}), encoding="utf-8")
    lectores.main([str(d), str(key), str(caso.root)])
    assert sheet.read_text(encoding="utf-8") == marked                  # the review is kept byte for byte
    assert (d / "REVISION-puntuacion.nueva.md").is_file()               # the new sheet goes beside it
