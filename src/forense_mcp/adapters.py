"""Formal artifact adapter interface (RNF10, CU6).

An adapter turns one integrity-checked evidence file into records with provenance (file, sha256 and an identity
that can be cited inside the file). Two families share that core:
  * sequential adapters: records with a time and a record number, queried and counted (EVTX; a systemd journal
    export would be another);
  * hierarchical adapters: keys with values and a last-write time (registry hives).
The server and the scorer ask adapter_for(file) instead of calling evtx.py or registry.py by name, so a new artifact
type is one more class in ADAPTERS. EvtxAdapter and RegistryAdapter wrap the existing modules without changing what
they return: the PEC2 tools answer byte for byte as before.
"""
from __future__ import annotations

from typing import Any, Iterable, Protocol, TypedDict, runtime_checkable

from . import evtx, registry
from .case import EvidenceFile

HIVES = ("SAM", "SYSTEM", "SOFTWARE", "SECURITY", "NTUSER.DAT", "USRCLASS.DAT")


class Record(TypedDict):
    file: str
    sha256: str
    record: str          # citable identity inside the file: "2412", a key path, a journal cursor
    time: str | None     # ISO 8601 UTC with milliseconds, or None
    kind: str            # "event", "key", ...
    fields: dict[str, Any]


@runtime_checkable
class Adapter(Protocol):
    name: str

    def handles(self, ev: EvidenceFile) -> bool: ...

    def get(self, ev: EvidenceFile, record: str) -> Record | None: ...


@runtime_checkable
class SequentialAdapter(Adapter, Protocol):
    def query(self, ev: EvidenceFile, event_ids: Iterable[int] | None = None, start=None, end=None, filters=(),
              limit: int = 50, cursor: int = 0) -> dict: ...

    def count(self, ev: EvidenceFile, **conditions) -> int: ...


@runtime_checkable
class HierarchicalAdapter(Adapter, Protocol):
    def get_key(self, ev: EvidenceFile, key_path: str) -> dict: ...


class EvtxAdapter:
    name = "evtx"

    def handles(self, ev: EvidenceFile) -> bool:
        return ev.name.lower().endswith(".evtx")

    def get(self, ev: EvidenceFile, record: str) -> Record | None:
        """The event with that record_id, or None if it doesn't exist or the identity isn't a number."""
        try:
            rid = int(record)
        except (TypeError, ValueError):
            return None
        hit = next((e for e in evtx.load(str(ev.path)) if e["record_id"] == rid), None)
        if hit is None:
            return None
        return {"file": ev.name, "sha256": ev.sha256, "record": str(rid), "time": evtx.iso_z(hit["time"]),
                "kind": "event", "fields": {"event_id": hit["event_id"], **hit["fields"]}}

    def query(self, ev, event_ids=None, start=None, end=None, filters=(), limit=50, cursor=0) -> dict:
        return evtx.query(ev, event_ids, start, end, filters, limit, cursor)

    def count(self, ev, **conditions) -> int:
        return evtx.count(ev, **conditions)


class RegistryAdapter:
    name = "registry"

    def handles(self, ev: EvidenceFile) -> bool:
        return ev.name.upper() in HIVES

    def get_key(self, ev: EvidenceFile, key_path: str) -> dict:
        return registry.get_key(ev, key_path)

    def get(self, ev: EvidenceFile, record: str) -> Record | None:
        """The key at that path, or None if it doesn't exist."""
        if not record or not str(record).strip():
            return None
        try:
            k = self.get_key(ev, str(record))
        except KeyError:
            return None
        return {"file": ev.name, "sha256": ev.sha256, "record": k["key"], "time": k["key_last_write"], "kind": "key",
                "fields": {v["name"]: v["data"] for v in k["values"]}}


ADAPTERS: list[Adapter] = [EvtxAdapter(), RegistryAdapter()]


def adapter_for(ev: EvidenceFile, adapters: Iterable[Adapter] | None = None) -> Adapter | None:
    """The first adapter that handles the file, or None when no adapter does."""
    return next((a for a in (ADAPTERS if adapters is None else adapters) if a.handles(ev)), None)
