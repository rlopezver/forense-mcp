"""Tests for the hash-chained trace (RNF03). No evidence, server or model needed."""
from __future__ import annotations

import json

from forense_mcp.triage import GENESIS, Trace, verify_trace


def write_three(path):
    t = Trace(path)
    t.write("start", model="m")
    t.write("tool", name="case_info", result="{}")
    t.write("stop", reason="report")
    return t


def test_an_untouched_trace_verifies_with_its_head(tmp_path):
    p = tmp_path / "trace.jsonl"
    t = write_three(p)
    first = json.loads(p.read_text(encoding="utf-8").splitlines()[0])
    assert first["prev"] == GENESIS and list(first)[-1] == "prev"   # existing fields keep their order
    ok, detail = verify_trace(p, t.head)
    assert ok is True and "3 lines" in detail


def test_editing_a_line_breaks_the_chain_after_it(tmp_path):
    p = tmp_path / "trace.jsonl"
    write_three(p)
    lines = p.read_text(encoding="utf-8").splitlines()
    lines[1] = lines[1].replace('"case_info"', '"timeline"')
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ok, detail = verify_trace(p)
    assert ok is False and detail.startswith("line 3")


def test_removing_a_line_breaks_the_chain(tmp_path):
    p = tmp_path / "trace.jsonl"
    write_three(p)
    lines = p.read_text(encoding="utf-8").splitlines()
    p.write_text("\n".join([lines[0], lines[2]]) + "\n", encoding="utf-8")
    assert verify_trace(p)[0] is False


def test_the_head_catches_an_edit_to_the_last_line(tmp_path):
    p = tmp_path / "trace.jsonl"
    t = write_three(p)
    lines = p.read_text(encoding="utf-8").splitlines()
    lines[2] = lines[2].replace('"report"', '"max_steps"')
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert verify_trace(p)[0] is True                  # the chain alone cannot see it
    assert verify_trace(p, t.head)[0] is False         # the head in meta.json can


def test_appending_continues_the_chain(tmp_path):
    p = tmp_path / "trace.jsonl"
    write_three(p)
    t = Trace(p)
    t.write("extra")
    assert verify_trace(p, t.head)[0] is True


def test_a_pec2_trace_is_reported_as_unchained(tmp_path):
    p = tmp_path / "trace.jsonl"
    p.write_text(json.dumps({"t": 0, "kind": "start"}) + "\n", encoding="utf-8")
    ok, detail = verify_trace(p)
    assert ok is None and "PEC2" in detail
