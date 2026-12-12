"""Fixtures, synthetic data and stand-ins for the proposed tests (imported explicitly by each test file; this module is
deliberately NOT named conftest, because the prototype's tests do `from conftest import RUNS, …` and a second conftest
would shadow theirs when both sets are collected together).

Fixtures for the proposed tests: a synthetic case with a window, synthetic events and keys, and stand-ins for the
third-party readers (python-evtx, regipy) and for fastmcp/openai when they are not installed, so the prototype's
modules import and the tests run outside the uv environment. Inside the uv environment the real libraries load and the
stubs are never installed. These tests use pytest's monkeypatch on score.evtx.load and score.registry.get_key: they
replace the readers with synthetic data for the duration of one test, and nothing in prototipo/ is edited."""
from __future__ import annotations

import hashlib
import json
import sys
import types
from datetime import datetime, timezone
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))


def _stub(name: str, **attrs):
    if name in sys.modules:
        return sys.modules[name]
    mod = types.ModuleType(name)
    for k, v in attrs.items():
        setattr(mod, k, v)
    sys.modules[name] = mod
    return mod


def _install_stubs() -> list[str]:
    """Only for libraries that are missing: the uv environment has them all and gets no stub."""
    installed = []
    try:
        import Evtx.Evtx  # noqa: F401
    except ImportError:
        pkg = _stub("Evtx")
        pkg.__path__ = []
        _stub("Evtx.Evtx", Evtx=object)
        installed.append("python-evtx")
    try:
        import regipy.registry  # noqa: F401
    except ImportError:
        pkg = _stub("regipy")
        pkg.__path__ = []
        _stub("regipy.exceptions", RegistryKeyNotFoundException=type("RegistryKeyNotFoundException", (Exception,), {}))
        _stub("regipy.registry", RegistryHive=object)
        _stub("regipy.utils", convert_wintime=lambda *a, **k: None)
        installed.append("regipy")
    try:
        import fastmcp  # noqa: F401
    except ImportError:
        pkg = _stub("fastmcp", Client=object, FastMCP=object)
        pkg.__path__ = []
        _stub("fastmcp.client")
        _stub("fastmcp.client.transports", StdioTransport=object)
        _stub("fastmcp.exceptions", ToolError=type("ToolError", (Exception,), {}))
        installed.append("fastmcp")
    try:
        import mcp.types  # noqa: F401
    except ImportError:
        pkg = _stub("mcp")
        pkg.__path__ = []
        _stub("mcp.types", ToolAnnotations=lambda **kw: kw)
        installed.append("mcp")
    try:
        import openai  # noqa: F401
    except ImportError:
        _stub("openai", OpenAI=object)
        installed.append("openai")
    return installed


STUBS = _install_stubs()

# ---------------------------------------------------------------------------------------------------------------
# Synthetic evidence in the shape of W2: the lab launcher (#2340) starting cmd.exe mkdir (#2347), the labsync.exe
# run (#2412) with its launcher (#2410), and one record before the window (#1341, the 4726 of defaultuser0).
T = lambda s: datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(timezone.utc)  # noqa: E731
EVENTS = {
    "Security.evtx": (
        {"record_id": 1341, "event_id": 4726, "time": T("2026-10-21T16:45:03.773Z"), "channel": "Security", "computer": "WS-LAB01",
         "fields": {"TargetUserName": "defaultuser0", "SubjectUserName": "labadmin"}},
        {"record_id": 2340, "event_id": 4688, "time": T("2026-10-22T10:52:23.564Z"), "channel": "Security", "computer": "WS-LAB01",
         "fields": {"NewProcessId": "0x1A4", "NewProcessName": "C:\\Program Files\\Qemu-ga\\gspawn-win64-helper.exe",
                    "ProcessId": "0xC2C", "ParentProcessName": "C:\\Program Files\\Qemu-ga\\qemu-ga.exe",
                    "CommandLine": "gspawn-win64-helper.exe cmd.exe /c mkdir C:\\ProgramData\\LabSync", "SubjectUserName": "WS-LAB01$"}},
        {"record_id": 2347, "event_id": 4688, "time": T("2026-10-22T10:52:23.800Z"), "channel": "Security", "computer": "WS-LAB01",
         "fields": {"NewProcessId": "0xD3C", "NewProcessName": "C:\\Windows\\System32\\cmd.exe", "ProcessId": "0x1A4",
                    "ParentProcessName": "C:\\Program Files\\Qemu-ga\\gspawn-win64-helper.exe",
                    "CommandLine": "cmd.exe /c mkdir C:\\ProgramData\\LabSync", "SubjectUserName": "WS-LAB01$"}},
        {"record_id": 2410, "event_id": 4688, "time": T("2026-10-22T10:52:46.163Z"), "channel": "Security", "computer": "WS-LAB01",
         "fields": {"NewProcessId": "0x2B8", "NewProcessName": "C:\\Program Files\\Qemu-ga\\gspawn-win64-helper.exe",
                    "ProcessId": "0xC2C", "ParentProcessName": "C:\\Program Files\\Qemu-ga\\qemu-ga.exe",
                    "CommandLine": "gspawn-win64-helper.exe C:\\ProgramData\\LabSync\\labsync.exe", "SubjectUserName": "WS-LAB01$"}},
        {"record_id": 2412, "event_id": 4688, "time": T("2026-10-22T10:52:46.201Z"), "channel": "Security", "computer": "WS-LAB01",
         "fields": {"NewProcessId": "0x9F0", "NewProcessName": "C:\\ProgramData\\LabSync\\labsync.exe", "ProcessId": "0x2B8",
                    "ParentProcessName": "C:\\Program Files\\Qemu-ga\\gspawn-win64-helper.exe", "CommandLine": "", "SubjectUserName": "WS-LAB01$"}},
    ),
    "PowerShell-Operational.evtx": (
        {"record_id": 4, "event_id": 4104, "time": T("2026-10-21T16:49:50.000Z"), "channel": "Microsoft-Windows-PowerShell/Operational",
         "computer": "WS-LAB01", "fields": {"ScriptBlockText": "Get-ChildItem C:\\lab  # PEC1 scenarios W1 W2 W3"}},
    ),
}
RUN = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
KEYS = {
    ("SOFTWARE", "\\microsoft\\windows\\currentversion\\run"): {
        "file": "SOFTWARE", "sha256": "", "key": RUN, "key_last_write": "2026-10-22T10:52:40.603Z",
        "values": [{"name": "SecurityHealth", "type": "REG_EXPAND_SZ", "data": "%windir%\\system32\\SecurityHealthSystray.exe"},
                   {"name": "LabSync", "type": "REG_SZ", "data": "C:\\ProgramData\\LabSync\\labsync.exe"},
                   {"name": "LabHelper", "type": "REG_SZ", "data": "C:\\ProgramData\\LabSync\\helper.exe"}],
        "subkeys": []},
    # The SAM hive's root key is itself called SAM: the path inside the hive starts with \SAM\Domains.
    ("SAM", "\\sam\\domains\\account\\users\\names"): {
        "file": "SAM", "sha256": "", "key": "HKLM\\SAM\\SAM\\Domains\\Account\\Users\\Names",
        "key_last_write": "2026-10-22T10:52:40.000Z", "values": [], "subkeys": ["Administrator", "Guest", "labadmin"]},
}


@pytest.fixture
def caso(tmp_path):
    """A case folder with hashed dummy evidence, run.json and collection.jsonl, so Case.open and Case.window work."""
    root = tmp_path / "W2-20261022T105012Z"
    (root / "evidence").mkdir(parents=True)
    manifest = []
    for name in ("Security.evtx", "PowerShell-Operational.evtx", "SOFTWARE", "SAM"):
        data = f"dummy {name}".encode()
        (root / "evidence" / name).write_bytes(data)
        manifest.append(f"{hashlib.sha256(data).hexdigest()}  evidence/{name}")
    (root / "MANIFEST.sha256").write_text("\n".join(manifest) + "\n", encoding="utf-8")
    (root / "run.json").write_text(json.dumps({"scenario": "W2", "title": "Valor Run y EVTX de ejecución",
                                               "vm_started_utc": "2026-10-22T10:50:12.684Z",
                                               "clock_offset_ms_before": -1203, "clock_offset_ms_after": -1203,
                                               "collection_end_utc": "2026-10-22T10:53:30.000Z"}), encoding="utf-8")
    (root / "collection.jsonl").write_text(json.dumps({"id": "C-00", "host_start_utc": "2026-10-22T10:52:52.937Z",
                                                        "host_end_utc": "2026-10-22T10:52:53.000Z"}) + "\n", encoding="utf-8")
    from forense_mcp.case import Case
    return Case.open(root)


@pytest.fixture
def lectores(monkeypatch):
    """Replace the two readers the scorer uses with the synthetic data above, for one test."""
    from forense_mcp import score

    def load(path):
        name = Path(path).name
        return tuple(sorted(EVENTS.get(name, ()), key=lambda e: (e["time"], e["record_id"])))

    def get_key(ev, key_path):
        rel = score.registry.relative_path(ev, key_path).lower()
        hit = KEYS.get((ev.name.upper(), rel))
        if hit is None:
            raise KeyError(f"{ev.name}: key {rel} not found")
        return {**hit, "sha256": ev.sha256}

    monkeypatch.setattr(score.evtx, "load", load)
    monkeypatch.setattr(score.registry, "get_key", get_key)
    return score
