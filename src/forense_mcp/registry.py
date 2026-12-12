"""Registry adapter (regipy): one key's values, last-write time and subkeys, with provenance.
Limitation: regipy reads allocated keys only; deleted keys recovered from free space (as RECmd does) are not seen."""
from __future__ import annotations

from regipy.exceptions import RegistryKeyNotFoundException
from regipy.registry import RegistryHive
from regipy.utils import convert_wintime

from .case import EvidenceFile
from .evtx import iso_z


def relative_path(ev: EvidenceFile, key_path: str) -> str:
    """Accept 'HKLM\\SOFTWARE\\Microsoft\\…', 'SOFTWARE\\Microsoft\\…' or 'Microsoft\\…' for the SOFTWARE hive."""
    parts = [p for p in key_path.replace("/", "\\").split("\\") if p]
    if parts and parts[0].upper() in ("HKLM", "HKEY_LOCAL_MACHINE"):
        parts = parts[1:]
    if parts and parts[0].upper() == ev.name.upper():
        parts = parts[1:]
    return "\\" + "\\".join(parts)


def _data(value):
    return value.hex() if isinstance(value, (bytes, bytearray)) else value


def get_key(ev: EvidenceFile, key_path: str) -> dict:
    rel = relative_path(ev, key_path)
    try:
        key = RegistryHive(str(ev.path)).get_key(rel)
    except RegistryKeyNotFoundException:
        raise KeyError(f"{ev.name}: key {rel} not found") from None
    return {
        "file": ev.name,
        "sha256": ev.sha256,
        "key": f"HKLM\\{ev.name}{rel}",
        "key_last_write": iso_z(convert_wintime(key.header.last_modified, as_json=False)),
        "values": [{"name": v.name, "type": v.value_type, "data": _data(v.value)} for v in key.iter_values()],
        "subkeys": [s.name for s in key.iter_subkeys()],
    }
