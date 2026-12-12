"""Adapter tests against the W2/W3 runs. Expected values come from the reference key (W2-F06/F07/F09/F10,
W3-F10/F12/F13) and its independent cross-check of 24 Oct."""
import shutil
import time

import pytest

from forense_mcp import evtx, registry
from forense_mcp.case import Case, IntegrityError
from conftest import RUNS, W2_RUN, need_run

RUN_KEY = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"


# --- case and integrity ---------------------------------------------------------------------------------------
def test_open_verifies_every_evidence_file(w2):
    assert set(w2.evidence) == {"Application.evtx", "PowerShell-Operational.evtx", "SAM", "SOFTWARE", "SYSTEM",
                                "Security.evtx", "System.evtx"}


def test_tampered_evidence_is_refused(tmp_path):
    need_run(W2_RUN)
    copy = tmp_path / W2_RUN
    shutil.copytree(RUNS / W2_RUN, copy, ignore=shutil.ignore_patterns("stdout", "analysis"))
    with open(copy / "evidence" / "Security.evtx", "r+b") as f:
        f.seek(4096)
        byte = f.read(1)
        f.seek(4096)
        f.write(bytes([byte[0] ^ 0xFF]))
    with pytest.raises(IntegrityError, match="Security.evtx"):
        Case.open(copy)


def test_case_info_does_not_leak_the_scenario(w2):
    info = w2.info()
    text = repr(info).lower()
    assert "title" not in info and "definition" not in text and "run y evtx" not in text
    assert len(info["files"]) == 7
    # Opaque id, not the run folder name ("W2-…").
    assert info["case"].startswith("caso-") and len(info["case"]) == 13 and "w2" not in info["case"].lower()


def test_investigation_window_matches_the_reference_key(w2):
    """The window ends where the key's absence windows end (collection_starts_utc in W2.yaml)."""
    lo, hi = w2.window
    assert evtx.iso_z(hi) == "2026-10-22T10:52:49.734Z"
    assert evtx.iso_z(lo) == "2026-10-22T10:50:11.481Z"  # VM start 10:50:12.684 host, guest clock -1203 ms
    assert w2.info()["investigation_window"] == ["2026-10-22T10:50:11.481Z", "2026-10-22T10:52:49.734Z"]


# --- EVTX -----------------------------------------------------------------------------------------------------
def test_labsync_ran_exactly_once(w2):
    sec = w2.file("Security.evtx")
    r = evtx.query(sec, [4688], filters=[("NewProcessName", "endswith", "\\labsync.exe")])
    assert r["total"] == 1
    e = r["events"][0]
    assert e["record_id"] == 2412 and e["time"] == "2026-10-22T10:52:46.201Z"
    assert e["fields"]["ParentProcessName"].endswith("\\gspawn-win64-helper.exe")
    assert e["sha256"] == sec.sha256


def test_substring_trap(w2):
    sec = w2.file("Security.evtx")
    assert evtx.count(sec, event_ids=[4688], filters=[("NewProcessName", "endswith", "\\LabSync\\helper.exe")]) == 0
    assert evtx.count(sec, event_ids=[4688], filters=[("NewProcessName", "contains", "helper.exe")]) == 9


def test_three_failed_logons_then_success_with_admin_rights(w3):
    sec = w3.file("Security.evtx")
    failed = evtx.query(sec, [4625], filters=[("TargetUserName", "equals", "soporte")])["events"]
    assert [e["record_id"] for e in failed] == [2418, 2431, 2444]
    assert all(e["fields"]["SubStatus"].lower() == "0xc000006a" and e["fields"]["LogonType"] == "3"
               and e["fields"]["IpAddress"] == "-" for e in failed)
    ok = evtx.query(sec, [4624], filters=[("TargetUserName", "equals", "soporte")])["events"]
    assert [e["record_id"] for e in ok] == [2459]
    logon_id = ok[0]["fields"]["TargetLogonId"]
    special = evtx.query(sec, [4672], filters=[("SubjectLogonId", "equals", logon_id)])["events"]
    assert [e["record_id"] for e in special] == [2460]
    assert "SeDebugPrivilege" in special[0]["fields"]["PrivilegeList"]


def test_paging_and_time_window(w3):
    sec = w3.file("Security.evtx")
    first = evtx.query(sec, [4625], limit=2)
    assert first["total"] == 3 and len(first["events"]) == 2 and first["next_cursor"] == 2
    rest = evtx.query(sec, [4625], limit=2, cursor=first["next_cursor"])
    assert [e["record_id"] for e in rest["events"]] == [2444] and rest["next_cursor"] is None
    window = evtx.query(sec, [4625], start="2026-10-22T15:24:55Z", end="2026-10-22T15:25:05Z")
    assert [e["record_id"] for e in window["events"]] == [2431]


def test_naive_times_are_utc(monkeypatch):
    # Fix: naive times used to be read as the analyst machine's local time (BST on the M5).
    monkeypatch.setenv("TZ", "Europe/Madrid")
    time.tzset()
    try:
        assert evtx.as_utc("2026-10-22T10:52:46.201") == evtx.as_utc("2026-10-22T10:52:46.201Z")
    finally:
        monkeypatch.undo()
        time.tzset()


def test_unknown_filter_op_is_rejected(w2):
    with pytest.raises(ValueError, match="unknown filter op"):
        evtx.query(w2.file("Security.evtx"), [4688], filters=[("NewProcessName", "like", "x")])


def test_no_unparsable_records(w2):
    sec = w2.file("Security.evtx")
    evtx.load(str(sec.path))
    assert evtx.PARSE_ERRORS[str(sec.path)] == 0


# --- Registry -------------------------------------------------------------------------------------------------
def test_run_key_values_and_last_write(w2):
    k = registry.get_key(w2.file("SOFTWARE"), RUN_KEY)
    values = {v["name"]: v["data"] for v in k["values"]}
    assert values["LabSync"] == "C:\\ProgramData\\LabSync\\labsync.exe"
    assert values["LabHelper"] == "C:\\ProgramData\\LabSync\\helper.exe"
    assert k["key_last_write"] == "2026-10-22T10:52:40.603Z"


@pytest.mark.parametrize("path", [RUN_KEY, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
                                  "Microsoft\\Windows\\CurrentVersion\\Run", "HKLM/SOFTWARE/Microsoft/Windows/CurrentVersion/Run"])
def test_key_path_forms(w2, path):
    assert registry.get_key(w2.file("SOFTWARE"), path)["key"] == RUN_KEY


def test_missing_key(w2):
    with pytest.raises(KeyError, match="not found"):
        registry.get_key(w2.file("SOFTWARE"), "Microsoft\\NoSuchKey")
