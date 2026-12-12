"""Extension test (CU6, RNF10): a new artifact type added as one adapter class, served by the existing tools and
validated by the scorer, without touching evtx.py, registry.py, the tools or their descriptions. The artifact is a
synthetic text log (one record per line: ISO time, then tab-separated field=value pairs). No lab evidence needed."""
from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path

import pytest
from fastmcp import Client

from forense_mcp import adapters, evtx
from forense_mcp.adapters import (ADAPTERS, Adapter, EvtxAdapter, HierarchicalAdapter, RegistryAdapter,
                                  SequentialAdapter, adapter_for)
from forense_mcp.case import Case, EvidenceFile

LOG = ("2026-10-22T10:51:00.000Z\tuser=labadmin\taction=logon\n"
       "2026-10-22T10:52:30.000Z\tuser=labadmin\taction=run\timage=C:\\ProgramData\\LabSync\\labsync.exe\n"
       "\n"
       "2026-10-22T10:52:31.000Z\tuser=svc\taction=run\timage=C:\\ProgramData\\LabSync\\helper.exe.bak\n"
       "2026-10-22T11:30:00.000Z\tuser=labadmin\taction=logoff\n")   # after the window: not served


class TextLogAdapter:
    """The whole extension: a sequential adapter for *.log text files, with the same provenance block as EVTX."""
    name = "textlog"

    def handles(self, ev: EvidenceFile) -> bool:
        return ev.name.lower().endswith(".log")

    def _records(self, ev):
        for n, line in enumerate(Path(ev.path).read_text(encoding="utf-8").splitlines(), 1):
            if line.strip():
                t, *pairs = line.split("\t")
                yield {"file": ev.name, "sha256": ev.sha256, "event_id": None, "record_id": n, "time": t,
                       "fields": dict(p.split("=", 1) for p in pairs)}

    def get(self, ev, record):
        r = next((r for r in self._records(ev) if str(r["record_id"]) == str(record)), None)
        return r and {"file": ev.name, "sha256": ev.sha256, "record": str(r["record_id"]), "time": r["time"],
                      "kind": "text", "fields": r["fields"]}

    def query(self, ev, event_ids=None, start=None, end=None, filters=(), limit=50, cursor=0):
        lo, hi = evtx.as_utc(start), evtx.as_utc(end)
        conds = evtx._conditions(filters)            # same operators and error message as EVTX
        hits = [r for r in self._records(ev) if (lo is None or evtx.as_utc(r["time"]) >= lo)
                and (hi is None or evtx.as_utc(r["time"]) <= hi)
                and all(fn(r["fields"].get(f, "").lower(), w) for f, fn, w in conds)]
        page = hits[cursor:cursor + limit] if limit > 0 else []
        more = limit > 0 and cursor + limit < len(hits)
        return {"total": len(hits), "events": page, "next_cursor": cursor + limit if more else None}

    def count(self, ev, **conditions):
        return self.query(ev, limit=0, **conditions)["total"]


@pytest.fixture
def caso_texto(tmp_path, monkeypatch):
    root = tmp_path / "X1-20261022T105012Z"
    (root / "evidence").mkdir(parents=True)
    files = {"actividad.log": LOG.encode(), "datos.bin": b"\x00\x01"}   # datos.bin: no adapter handles it
    for name, data in files.items():
        (root / "evidence" / name).write_bytes(data)
    (root / "MANIFEST.sha256").write_text("".join(f"{hashlib.sha256(d).hexdigest()}  evidence/{n}\n"
                                                  for n, d in files.items()), encoding="utf-8")
    (root / "run.json").write_text(json.dumps({"vm_started_utc": "2026-10-22T10:50:00.000Z", "clock_offset_ms_before": 0,
                                               "clock_offset_ms_after": 0,
                                               "collection_end_utc": "2026-10-22T10:55:00.000Z"}), encoding="utf-8")
    monkeypatch.setattr(adapters, "ADAPTERS", [*ADAPTERS, TextLogAdapter()])
    return root


def call(server, tool, **args):
    async def go():
        async with Client(server) as c:
            r = await c.call_tool(tool, args, raise_on_error=False)
            return r.is_error, "\n".join(getattr(x, "text", "") for x in r.content)
    return asyncio.run(go())


def test_the_prototype_adapters_meet_the_interface():
    assert isinstance(EvtxAdapter(), SequentialAdapter) and not isinstance(EvtxAdapter(), HierarchicalAdapter)
    assert isinstance(RegistryAdapter(), HierarchicalAdapter) and not isinstance(RegistryAdapter(), SequentialAdapter)
    assert isinstance(TextLogAdapter(), SequentialAdapter) and isinstance(TextLogAdapter(), Adapter)


def test_new_artifact_is_served_by_the_existing_tools(caso_texto):
    from forense_mcp.server import build_server
    server = build_server(caso_texto)
    err, out = call(server, "query_events", file="actividad.log",
                    filters=[{"field": "image", "op": "endswith", "value": "\\labsync.exe"}])
    data = json.loads(out)
    assert not err and data["total"] == 1
    hit = data["events"][0]
    assert hit["record_id"] == 2 and hit["file"] == "actividad.log" and len(hit["sha256"]) == 64   # provenance
    err, out = call(server, "count_events", file="actividad.log", filters=[{"field": "action", "op": "equals", "value": "run"}])
    assert not err and json.loads(out)["count"] == 2
    err, out = call(server, "count_events", file="actividad.log")
    assert json.loads(out)["count"] == 3                    # the 11:30 line is outside the investigation window
    err, out = call(server, "count_events", file="actividad.log", filters=[{"field": "image", "op": "contains", "value": "helper.exe"}])
    assert json.loads(out)["count"] == 1                    # the substring trap exists for any artifact (helper.exe.bak)


def test_the_scorer_validates_a_citation_of_the_new_artifact(caso_texto):
    from forense_mcp.score import validate
    case = Case.open(caso_texto)
    assert validate(case, {"file": "actividad.log", "record_id": 2}) == (True, "")
    assert validate(case, {"file": "actividad.log", "record_id": 99}) == (False, "record 99 not in actividad.log")
    ok, why = validate(case, {"file": "actividad.log", "record_id": 5})
    assert not ok and "outside the investigation window" in why


def test_a_file_without_adapter_gives_readable_errors(caso_texto):
    from forense_mcp.score import validate
    from forense_mcp.server import build_server
    case = Case.open(caso_texto)
    assert adapter_for(case.file("datos.bin")) is None
    server = build_server(caso_texto)
    err, out = call(server, "query_events", file="datos.bin")
    assert err and "unknown EVTX file 'datos.bin'" in out
    err, out = call(server, "get_registry_key", hive="datos.bin", key_path="x")
    assert err and "unknown registry hive" in out
    assert validate(case, {"file": "datos.bin", "record_id": 1}) == (False, "record_id on a non-EVTX file")
