"""Cross-check a reference key against the prototype's own readers (python-evtx, regipy), as done for W2 and W3 in
PEC2: the key was generated with EvtxECmd and RECmd, so agreement between the two toolchains is evidence that the key
says what the files contain.

For every evidence entry of every fact: the file's SHA-256 against the verified manifest; an event (record_id) re-read
and compared on event_id, time and every field the key quotes; a Registry value re-read and compared on its data and
the key's last-write time; an absence (window + matches) re-counted. Anything else is listed as not checked.

Usage: uv run python tools/verificar_clave.py RUN_DIR KEY.yaml   (e.g. "$FORENSE_RUNS/W2-20261022T105012Z" escenarios/clave/W2.yaml)
"""
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

from forense_mcp import evtx
from forense_mcp.adapters import adapter_for
from forense_mcp.case import Case

run, key = Path(sys.argv[1]), yaml.safe_load(Path(sys.argv[2]).read_text(encoding="utf-8"))
case = Case.open(run)  # raises if any evidence file does not match MANIFEST.sha256
ok = bad = skipped = 0


def report(good: bool, what: str) -> None:
    global ok, bad
    ok += good
    bad += not good
    if not good:
        print("  MISMATCH", what)


def norm(v) -> str:
    """Hex numbers compare by value: python-evtx pads them (0x0000000000000dd0), EvtxECmd does not (0xDD0)."""
    s = str(v).strip()
    if s.lower().startswith("0x"):
        return str(int(s, 16))
    # Lists such as PrivilegeList: EvtxECmd joins them with ", ", python-evtx keeps the event's newlines and tabs.
    return " ".join(sorted(re.split(r"[\s,]+", s))) if re.search(r"[\n\t]|, ", s) else s


def iso(s: str) -> datetime:
    return datetime.fromisoformat(str(s).replace("Z", "+00:00").replace(" ", "T")).replace(tzinfo=timezone.utc)


for name, digest in key.get("evidence", {}).items():
    report(name in case.evidence and case.evidence[name].sha256 == digest, f"hash of {name}")

for fact in key["facts"]:
    for e in fact.get("evidence", []):
        ev = case.evidence.get(e["file"])
        if ev is None:
            report(False, f"{fact['id']}: {e['file']} not in the case")
            continue
        if e.get("sha256") and e["sha256"] != ev.sha256:
            report(False, f"{fact['id']}: sha256 of {e['file']}")
        a = adapter_for(ev)
        if e.get("record_id") is not None:
            rec = a.get(ev, str(e["record_id"]))
            if rec is None:
                report(False, f"{fact['id']}: record {e['record_id']} missing")
                continue
            report(rec["fields"].get("event_id") == e.get("event_id"), f"{fact['id']} #{e['record_id']} event_id")
            if e.get("time"):
                report(abs((iso(rec["time"]) - iso(e["time"])).total_seconds()) < 0.001,
                       f"{fact['id']} #{e['record_id']} time {rec['time']} vs {e['time']}")
            for f, v in (e.get("fields") or {}).items():
                report(norm(rec["fields"].get(f)) == norm(v),
                       f"{fact['id']} #{e['record_id']} {f}: prototype {rec['fields'].get(f)!r} vs key {v!r}")
        elif e.get("key") and e.get("value") is not None:
            path = e["key"].split("\\", 2)[2] if e["key"].upper().startswith("HKLM\\") else e["key"]
            k = a.get_key(ev, path)
            vals = {v["name"]: v["data"] for v in k["values"]}
            report(str(vals.get(e["value"])) == str(e.get("data")),
                   f"{fact['id']} {e['key']}\\{e['value']}: prototype {vals.get(e['value'])!r} vs key {e.get('data')!r}")
            if e.get("key_last_write"):
                report(abs((iso(k["key_last_write"]) - iso(e["key_last_write"])).total_seconds()) < 0.001,
                       f"{fact['id']} last write {k['key_last_write']} vs {e['key_last_write']}")
        elif "matches" in e and e.get("window"):
            # The key's queries are written for people; the forms used in W1 to W4b are parsed here, and a query
            # with a condition this parser does not know is reported as not checkable instead of being miscounted.
            qtext = e.get("query", "")
            ids = [int(x) for x in re.findall(r"EventID = (\d+)", qtext)]
            ids += [int(x) for m in re.findall(r"EventID in \(([\d,]+)\)", qtext) for x in m.split(",")]
            rest = re.sub(r"EventID (= \d+|in \([\d,]+\))|\(count of executions\)|after W\w+-\d+", "", qtext)
            q = evtx.query(ev, ids or None, iso(e["window"][0]), iso(e["window"][1]), (), 10000, 0)
            items = q.get("events") or []
            field = lambda x, f: str((x.get("fields") or x).get(f, "")).lower()
            if (m := re.search(r"LogonType in \(([\d,]+)\)", rest)):
                items = [x for x in items if field(x, "LogonType") in set(m.group(1).split(","))]
                rest = rest.replace(m.group(0), "")
            if (m := re.search(r"NewProcessName ends with (\S+)", rest)):
                items = [x for x in items if field(x, "NewProcessName").endswith(m.group(1).lower())]
                rest = rest.replace(m.group(0), "")
            if (m := re.search(r"CommandLine contains (\S+)", rest)):
                items = [x for x in items if m.group(1).lower() in field(x, "CommandLine")]
                rest = rest.replace(m.group(0), "")
            for m in list(re.finditer(r"(\w+) = (\S+)", rest)):  # a field equal to a value, e.g. TargetUserName
                items = [x for x in items if field(x, m.group(1)) == m.group(2).lower()]
                rest = rest.replace(m.group(0), "")
            if (m := re.search(r"NOT (.+)$", rest)):
                items = [x for x in items if m.group(1).strip().lower() not in field(x, "CommandLine")]
                rest = rest.replace(m.group(0), "")
            if re.sub(r"\bAND\b", "", rest).strip():
                skipped += 1
                print(f"  not checked: {fact['id']} query condition {rest.strip()!r}")
                continue
            report(len(items) == e["matches"], f"{fact['id']} count: prototype {len(items)} vs key {e['matches']}")
        else:
            skipped += 1
            print(f"  not checked: {fact['id']} {sorted(e)}")

print(f"{key.get('scenario')} ({run.name}): {ok} comparisons agree, {bad} disagree, {skipped} evidence entries not checkable")
sys.exit(1 if bad else 0)
