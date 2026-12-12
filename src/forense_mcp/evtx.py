"""EVTX adapter (python-evtx). Events come back with provenance in the same shape as the reference key's
evidence blocks: file, sha256, event_id, record_id, time (UTC, ms) and fields."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Iterable
from datetime import datetime, timezone
from functools import lru_cache

from Evtx.Evtx import Evtx

from .case import EvidenceFile

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
# Case-insensitive. Prefer "endswith" with a path separator for executables: a bare "contains helper.exe"
# also matches the lab launcher gspawn-win64-helper.exe.
OPS = {
    "equals": lambda value, wanted: value == wanted,
    "endswith": lambda value, wanted: value.endswith(wanted),
    "contains": lambda value, wanted: wanted in value,
}
PARSE_ERRORS: dict[str, int] = {}


def iso_z(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def as_utc(t: datetime | str | None) -> datetime | None:
    """Times without an offset are UTC (not the analyst machine's local time)."""
    if t is None:
        return None
    if isinstance(t, str):
        t = datetime.fromisoformat(t.replace("Z", "+00:00"))
    return t.replace(tzinfo=timezone.utc) if t.tzinfo is None else t.astimezone(timezone.utc)


def _parse(xml: str) -> dict:
    root = ET.fromstring(xml)
    s = root.find("e:System", NS)
    return {
        "record_id": int(s.findtext("e:EventRecordID", "", NS)),
        "event_id": int(s.findtext("e:EventID", "", NS)),
        "time": datetime.fromisoformat(s.find("e:TimeCreated", NS).get("SystemTime")),
        "channel": s.findtext("e:Channel", "", NS),
        "computer": s.findtext("e:Computer", "", NS),
        "fields": {d.get("Name"): (d.text or "") for d in root.findall("e:EventData/e:Data", NS) if d.get("Name")},
    }


@lru_cache(maxsize=16)
def load(path: str) -> tuple[dict, ...]:
    """All events of one (verified, immutable) file, parsed once. Unparsable records are counted, not hidden."""
    events, errors = [], 0
    with Evtx(path) as log:
        for record in log.records():
            try:
                events.append(_parse(record.xml()))
            except Exception:
                errors += 1
    PARSE_ERRORS[path] = errors
    return tuple(sorted(events, key=lambda e: (e["time"], e["record_id"])))


def provenance(ev: EvidenceFile, event: dict) -> dict:
    return {"file": ev.name, "sha256": ev.sha256, "event_id": event["event_id"], "record_id": event["record_id"],
            "time": iso_z(event["time"]), "fields": dict(event["fields"])}


def _conditions(filters: Iterable) -> list:
    out = []
    for f in filters or ():
        field, op, value = (f["field"], f["op"], f["value"]) if isinstance(f, dict) else f
        if op not in OPS:
            raise ValueError(f"unknown filter op {op!r}; use one of {sorted(OPS)}")
        out.append((field, OPS[op], str(value).lower()))
    return out


def query(ev: EvidenceFile, event_ids: Iterable[int] | None = None, start=None, end=None, filters=(),
          limit: int = 50, cursor: int = 0) -> dict:
    """Events matching all conditions, oldest first, one page at a time."""
    ids, lo, hi, conds = set(event_ids or ()), as_utc(start), as_utc(end), _conditions(filters)
    hits = [e for e in load(str(ev.path))
            if (not ids or e["event_id"] in ids) and (lo is None or e["time"] >= lo) and (hi is None or e["time"] <= hi)
            and all(fn(e["fields"].get(field, "").lower(), wanted) for field, fn, wanted in conds)]
    page = hits[cursor:cursor + limit] if limit > 0 else []
    more = limit > 0 and cursor + limit < len(hits)
    return {"total": len(hits), "events": [provenance(ev, e) for e in page], "next_cursor": cursor + limit if more else None}


def count(ev: EvidenceFile, **conditions) -> int:
    return query(ev, limit=0, **conditions)["total"]
