"""A forensic case: one scenario run folder (evidence/ + MANIFEST.sha256), integrity-checked when opened."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import cached_property
from pathlib import Path

# The window ends this long before evidence collection starts, as the reference key's absence windows do
# (m5-reference-build SLACK), so the collection's own commands are never in scope.
COLLECTION_SLACK = timedelta(seconds=2)
SCOPE_NOTE = ("Only events inside the investigation window are in scope: from the start-up of the system for this "
              "case to the start of evidence collection. Earlier history of the system image and the collection "
              "itself are out of scope; the registry is read as it was at collection time.")
SCOPE_NOTE_ANALYST = ("Only events inside the investigation window set by the analyst are in scope; the registry is "
                      "read as it was at collection time.")


class IntegrityError(Exception):
    """An evidence file is missing or its SHA-256 differs from the manifest."""


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


@dataclass(frozen=True)
class EvidenceFile:
    name: str
    path: Path
    sha256: str
    size: int


def _utc(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(timezone.utc)


def parse_window(window) -> tuple[datetime, datetime]:
    """The analyst's window: two ISO 8601 times (UTC when no offset is given), start before end."""
    try:
        start, end = window
        lo, hi = (_utc(t) if isinstance(t, str) else t.astimezone(timezone.utc) for t in (start, end))
    except (TypeError, ValueError):
        raise ValueError(f"the window must be two ISO 8601 times, e.g. 2026-10-22T10:50:00Z; got {window!r}") from None
    if lo >= hi:
        raise ValueError(f"the window must start before it ends; got {window!r}")
    return lo, hi


@dataclass(frozen=True)
class Case:
    root: Path
    meta: dict
    evidence: dict[str, EvidenceFile]
    analyst_window: tuple[datetime, datetime] | None = None

    @classmethod
    def open(cls, root: str | Path, window=None) -> Case:
        """Verify every evidence/ file listed in MANIFEST.sha256; refuse the case on any mismatch.
        window: (start, end) set by the analyst; it replaces the window derived from the run metadata."""
        root = Path(root)
        analyst = parse_window(window) if window else None
        evidence = {}
        for line in (root / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            digest, rel = line.split(None, 1)
            rel = rel.strip().lstrip("*")
            if not rel.startswith("evidence/"):
                continue
            path = root / rel
            if not path.is_file():
                raise IntegrityError(f"{rel}: listed in the manifest but missing")
            actual = sha256(path)
            if actual != digest:
                raise IntegrityError(f"{rel}: sha256 {actual} does not match the manifest ({digest})")
            evidence[path.name] = EvidenceFile(path.name, path, digest, path.stat().st_size)
        if not evidence:
            raise IntegrityError("the manifest lists no evidence files")
        meta_path = root / "run.json"
        meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.is_file() else {}
        return cls(root, meta, evidence, analyst)

    def file(self, name: str) -> EvidenceFile:
        try:
            return self.evidence[name]
        except KeyError:
            raise KeyError(f"no evidence file {name!r}; available: {sorted(self.evidence)}") from None

    @cached_property
    def case_id(self) -> str:
        """Opaque identifier derived from the manifest: the run folder name ("W2-…") would reveal the scenario."""
        return "caso-" + hashlib.sha256((self.root / "MANIFEST.sha256").read_bytes()).hexdigest()[:8]

    @cached_property
    def window(self) -> tuple[datetime, datetime] | None:
        """Investigation window in the guest's clock: system start-up to the start of evidence collection.
        Host timestamps from run.json/collection.jsonl are shifted by the measured guest-host clock offset.
        A window set by the analyst (Case.open(..., window=...)) takes precedence and is used as given."""
        if self.analyst_window:
            return self.analyst_window
        m = self.meta
        offsets = [m.get("clock_offset_ms_before"), m.get("clock_offset_ms_after")]
        if not m.get("vm_started_utc") or None in offsets:
            return None
        offset = timedelta(milliseconds=sum(offsets) / 2)
        collection = self.root / "collection.jsonl"
        first = json.loads(collection.read_text(encoding="utf-8").splitlines()[0]) if collection.is_file() else {}
        end = first.get("host_start_utc") or m.get("collection_end_utc")
        if not end:
            return None
        return _utc(m["vm_started_utc"]) + offset, _utc(end) + offset - COLLECTION_SLACK

    def info(self) -> dict:
        """What the model may know about the case. Deliberately omits the scenario title, definition and run
        folder name: they describe what was done and would contaminate the triage."""
        w = self.window
        info = {
            "case": self.case_id,
            "investigation_window": [t.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z" for t in w] if w else None,
            "scope": (SCOPE_NOTE_ANALYST if self.analyst_window else SCOPE_NOTE) if w else
                     "no investigation window recorded: the whole of each file is in scope",
            "integrity": "every file verified against MANIFEST.sha256",
            "files": [{"name": e.name, "sha256": e.sha256, "bytes": e.size} for e in self.evidence.values()],
        }
        if self.analyst_window:  # only then: without --window, case_info is exactly what the PEC2 runs saw
            info["window_source"] = "analyst"
        return info
