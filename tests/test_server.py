"""MCP server tests: fastmcp's in-process Client on build_server(...), against the W2/W3 runs. The adapter
results of test_adapters.py must come back unchanged through MCP."""
import asyncio
import re
import shutil

import pytest
from fastmcp import Client

from forense_mcp import evtx, main
from forense_mcp.case import Case, IntegrityError
from forense_mcp.server import UNTRUSTED, build_server
from conftest import RUNS, W1_RUN, W2_RUN, W3_RUN, W4B_RUN, need_run

RUN_KEY = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
TOOLS = {"case_info", "timeline", "query_events", "count_events", "get_registry_key"}


W2_WINDOW = ["2026-10-22T10:50:11.481Z", "2026-10-22T10:52:49.734Z"]


def _server(run, scope="window"):
    if not (RUNS / run).is_dir():
        pytest.skip(f"scenario run {run} not found under {RUNS}")
    return build_server(RUNS / run, scope)


@pytest.fixture(scope="module")
def s2():
    return _server(W2_RUN)


@pytest.fixture(scope="module")
def s2all():
    return _server(W2_RUN, "all")


@pytest.fixture(scope="module")
def s3():
    return _server(W3_RUN)


def call(server, tool: str, **args):
    """Tool result as structured data; a tool error raises fastmcp's ToolError."""
    async def go():
        async with Client(server) as c:
            return (await c.call_tool(tool, args)).data
    return asyncio.run(go())


def call_error(server, tool: str, **args) -> str:
    async def go():
        async with Client(server) as c:
            r = await c.call_tool(tool, args, raise_on_error=False)
            assert r.is_error
            return r.content[0].text
    return asyncio.run(go())


# --- schema and case ------------------------------------------------------------------------------------------
def test_exactly_five_tools_with_schemas_and_warning(s2):
    async def go():
        async with Client(s2) as c:
            return await c.list_tools()
    tools = asyncio.run(go())
    assert {t.name for t in tools} == TOOLS and len(tools) == 5
    for t in tools:
        assert t.input_schema["type"] == "object"
        assert UNTRUSTED in t.description
    schema = {t.name: t.input_schema for t in tools}
    assert schema["query_events"]["required"] == ["file"]
    assert schema["query_events"]["properties"]["limit"]["maximum"] == 200


def test_case_info_does_not_leak_the_title(s2):
    info = call(s2, "case_info")
    text = repr(info).lower()
    assert "title" not in info and "title" not in text and "definition" not in text and "run y evtx" not in text
    assert len(info["files"]) == 7
    assert info["case"].startswith("caso-") and "w2" not in text
    assert info["investigation_window"] == W2_WINDOW and "out of scope" in info["scope"]


# --- investigation window (the baseline's lab-setup.ps1 comment names the scenarios: PowerShell 4104 #4) ----------
LEAK = [{"field": "ScriptBlockText", "op": "contains", "value": "PEC1"}]


def test_leak_record_is_out_of_scope(s2, s2all):
    assert call(s2, "count_events", file="PowerShell-Operational.evtx", event_ids=[4104], filters=LEAK)["count"] == 0
    assert call(s2all, "count_events", file="PowerShell-Operational.evtx", event_ids=[4104], filters=LEAK)["count"] == 1
    # Asking for earlier times explicitly is clamped to the window, not an escape hatch.
    early = call(s2, "query_events", file="PowerShell-Operational.evtx", event_ids=[4104],
                 start="2026-10-21T00:00:00Z", end="2026-10-21T23:59:59Z")
    assert early["total"] == 0 and early["window"][0] == W2_WINDOW[0]


@pytest.mark.parametrize("run", [W1_RUN, W2_RUN, W3_RUN, W4B_RUN])
def test_no_scenario_markers_inside_the_window(run):
    """No field of any event the model can see names the scenarios or the coursework."""
    if not (RUNS / run).is_dir():
        pytest.skip(f"scenario run {run} not found under {RUNS}")
    case = Case.open(RUNS / run)
    lo, hi = case.window
    marker = re.compile(r"pec[1-4]|scenario|escenario|\bw[1-4]b?\b", re.IGNORECASE)
    for name in (n for n in case.evidence if n.endswith(".evtx")):
        events = evtx.query(case.file(name), start=lo, end=hi, limit=100_000)["events"]
        hits = [(name, e["record_id"], k, marker.search(v).group()) for e in events
                for k, v in e["fields"].items() if v and marker.search(v)]
        assert not hits, hits[:5]


def test_tampered_case_refuses_to_start(tmp_path, monkeypatch):
    need_run(W2_RUN)
    copy = tmp_path / W2_RUN
    shutil.copytree(RUNS / W2_RUN, copy, ignore=shutil.ignore_patterns("stdout", "analysis"))
    with open(copy / "evidence" / "SOFTWARE", "r+b") as f:
        f.seek(8192)
        byte = f.read(1)
        f.seek(8192)
        f.write(bytes([byte[0] ^ 0xFF]))
    with pytest.raises(IntegrityError, match="SOFTWARE"):
        build_server(copy)
    with pytest.raises(SystemExit) as stop:
        main(["--case", str(copy)])
    assert stop.value.code == 2


# --- timeline -------------------------------------------------------------------------------------------------
def test_timeline_w2(s2):
    t = call(s2, "timeline", start="2026-10-22T10:52:20Z", end="2026-10-22T10:52:50Z")
    entries = t["entries"]
    assert t["next_cursor"] is None and t["total"] == len(entries)
    assert [e["time"] for e in entries] == sorted(e["time"] for e in entries)
    by_record = {e["record_id"]: e for e in entries if e["source"] == "Security.evtx"}
    labsync = by_record[2412]
    assert labsync["time"] == "2026-10-22T10:52:46.201Z" and labsync["event_id"] == 4688
    assert "labsync.exe" in labsync["summary"] and labsync["sha256"] == t["sources"][0]["sha256"]
    assert "mkdir C:\\ProgramData\\LabSync" in by_record[2347]["summary"]
    assert by_record[2347]["summary"].startswith("4688 cmd.exe /c mkdir C:\\ProgramData\\LabSync (")
    run = [e for e in entries if e.get("key") == RUN_KEY]
    assert len(run) == 1 and run[0]["time"] == "2026-10-22T10:52:40.603Z" and run[0]["source"] == "SOFTWARE"
    assert "LabSync=C:\\ProgramData\\LabSync\\labsync.exe" in run[0]["summary"]


def test_timeline_sources_and_full_order(s2, s2all):
    t = call(s2, "timeline", limit=200)
    assert {s["file"] for s in t["sources"]} == {"Security.evtx", "PowerShell-Operational.evtx", "SOFTWARE"}
    assert t["total"] == sum(s["entries"] for s in t["sources"])
    assert t["window"] == W2_WINDOW and all(W2_WINDOW[0] <= e["time"] <= W2_WINDOW[1] for e in t["entries"])
    assert sum(s.get("outside_window", 0) for s in t["sources"]) > 900  # the system image's earlier history
    assert t["total"] < 300
    # Baseline-era entries only exist in exploration mode.
    assert call(s2, "timeline", start="2026-10-21T16:49:50Z", end="2026-10-21T16:49:51Z")["entries"] == []
    ps = call(s2all, "timeline", start="2026-10-21T16:49:50Z", end="2026-10-21T16:49:51Z")["entries"]
    assert [(e["source"], e["event_id"], e["record_id"]) for e in ps] == [("PowerShell-Operational.evtx", 4104, 8)]
    assert ps[0]["summary"].startswith("4104 script block 1/1 (empty): Get-ChildItem C:\\lab")


def test_timeline_pagination_returns_every_entry_once(s2):
    async def go():
        async with Client(s2) as c:
            seen, cursor, total = [], 0, None
            while cursor is not None:
                page = (await c.call_tool("timeline", {"limit": 5, "cursor": cursor})).data
                assert len(page["entries"]) <= 5
                total = page["total"]
                seen += page["entries"]
                cursor = page["next_cursor"]
            return seen, total
    seen, total = asyncio.run(go())
    ids = [(e["source"], e.get("record_id"), e.get("key")) for e in seen]
    assert len(ids) == total == len(set(ids))
    assert [e["time"] for e in seen] == sorted(e["time"] for e in seen)


# --- adapter results through MCP ------------------------------------------------------------------------------
def test_labsync_ran_exactly_once(s2):
    r = call(s2, "query_events", file="Security.evtx", event_ids=[4688],
             filters=[{"field": "NewProcessName", "op": "endswith", "value": "\\labsync.exe"}])
    assert r["total"] == 1 and [e["record_id"] for e in r["events"]] == [2412]
    assert r["events"][0]["time"] == "2026-10-22T10:52:46.201Z"


def test_substring_trap(s2):
    def n(op, value):
        return call(s2, "count_events", file="Security.evtx", event_ids=[4688],
                    filters=[{"field": "NewProcessName", "op": op, "value": value}])
    zero = n("endswith", "\\LabSync\\helper.exe")
    assert zero["count"] == 0 and zero["file"] == "Security.evtx" and len(zero["sha256"]) == 64
    assert zero["query"] == {"event_ids": [4688],
                             "filters": [{"field": "NewProcessName", "op": "endswith", "value": "\\LabSync\\helper.exe"}]}
    assert zero["window"] == W2_WINDOW
    # In the window the bare substring still catches the lab launcher: every scenario action runs through it.
    assert n("contains", "helper.exe")["count"] == n("endswith", "\\gspawn-win64-helper.exe")["count"] > 0


def test_count_window_is_echoed_in_utc(s3):
    r = call(s3, "count_events", file="Security.evtx", event_ids=[4625],
             start="2026-10-22T15:24:55", end="2026-10-22T17:25:05+02:00")
    assert r["count"] == 1 and r["window"] == ["2026-10-22T15:24:55.000Z", "2026-10-22T15:25:05.000Z"]


def test_failed_logons_then_success_with_admin_rights(s3):
    def ids(event_id, field, value):
        r = call(s3, "query_events", file="Security.evtx", event_ids=[event_id],
                 filters=[{"field": field, "op": "equals", "value": value}])
        return r["events"]
    assert [e["record_id"] for e in ids(4625, "TargetUserName", "soporte")] == [2418, 2431, 2444]
    ok = ids(4624, "TargetUserName", "soporte")
    assert [e["record_id"] for e in ok] == [2459]
    logon_id = ok[0]["fields"]["TargetLogonId"]
    assert [e["record_id"] for e in ids(4672, "SubjectLogonId", logon_id)] == [2460]
    assert [e["record_id"] for e in ids(4648, "TargetUserName", "soporte")] == [2458]
    # The same chain is in the timeline, in order.
    t = call(s3, "timeline", start="2026-10-22T15:24:50Z", end="2026-10-22T15:25:16Z")
    chain = [e["record_id"] for e in t["entries"] if e["record_id"] in (2418, 2431, 2444, 2458, 2459, 2460)]
    assert chain == [2418, 2431, 2444, 2458, 2459, 2460]


def test_run_key_values(s2):
    k = call(s2, "get_registry_key", hive="SOFTWARE", key_path=RUN_KEY)
    values = {v["name"]: v["data"] for v in k["values"]}
    assert values["LabSync"] == "C:\\ProgramData\\LabSync\\labsync.exe"
    assert values["LabHelper"] == "C:\\ProgramData\\LabSync\\helper.exe"
    assert k["key_last_write"] == "2026-10-22T10:52:40.603Z" and k["file"] == "SOFTWARE"


# --- errors ---------------------------------------------------------------------------------------------------
def test_bad_filter_op(s2):
    msg = call_error(s2, "query_events", file="Security.evtx",
                     filters=[{"field": "NewProcessName", "op": "like", "value": "x"}])
    assert "op" in msg and "endswith" in msg


def test_limit_over_200(s2):
    assert "200" in call_error(s2, "query_events", file="Security.evtx", limit=500)
    assert "200" in call_error(s2, "timeline", limit=500)


def test_unknown_file(s2):
    msg = call_error(s2, "query_events", file="Sysmon.evtx")
    assert "unknown EVTX file 'Sysmon.evtx'" in msg and "Security.evtx" in msg
    assert "unknown EVTX file" in call_error(s2, "count_events", file="SOFTWARE")


def test_unknown_hive_and_key(s2):
    assert "unknown registry hive 'NTUSER.DAT'" in call_error(s2, "get_registry_key", hive="NTUSER.DAT", key_path="X")
    assert "not found" in call_error(s2, "get_registry_key", hive="SOFTWARE", key_path="Microsoft\\NoSuchKey")


def test_bad_time(s2):
    assert "ISO 8601" in call_error(s2, "timeline", start="yesterday")
