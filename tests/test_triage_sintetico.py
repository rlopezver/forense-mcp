"""Proposed tests for triage.py's report validation and repair path with a fake model AND a fake MCP client, so they
need neither evidence nor a server. tests/test_triage.py already covers the loop against the real server in-process;
these add the cases that never reach a tool: schema violations, the single repair, max_steps, and extract_json."""
from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace as NS

import pytest

import sintetico  # noqa: F401  (installs the stand-ins and the src path before forense_mcp is imported)
from forense_mcp.triage import SYSTEM_PROMPT, TASK, Trace, TriageReport, extract_json, prompt_text, triage

GOOD = {"summary": "Un valor Run apunta a una copia de whoami.exe.",
        "findings": [{"statement": "Existe el valor Run LabSync.", "kind": "configuration", "confidence": "alta",
                      "evidence": [{"file": "SOFTWARE", "key": "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "value": "LabSync"}]}],
        "open_questions": []}


class FakeClient:
    """Stands in for fastmcp.Client: lists two tools and answers every call with a canned result."""
    def __init__(self, result="{\"count\": 0}", error=False):
        self.result, self.error, self.calls = result, error, []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def list_tools(self):
        return [NS(name="case_info", description="d", input_schema={"type": "object"}),
                NS(name="count_events", description="d", input_schema={"type": "object"})]

    async def call_tool(self, name, args, raise_on_error=False):
        self.calls.append((name, args))
        return NS(content=[NS(text=self.result)], is_error=self.error)


class FakeLLM:
    def __init__(self, script):
        self.script, self.seen = list(script), []
        self.chat = NS(completions=NS(create=self.create))

    def create(self, **kw):
        # A deep copy: the loop keeps appending to the same message list after each call.
        self.seen.append({**kw, "messages": json.loads(json.dumps(kw["messages"], default=str))})
        content, calls = self.script.pop(0)
        msg = NS(content=content, tool_calls=calls, model_extra={})
        return NS(choices=[NS(message=msg, finish_reason="tool_calls" if calls else "stop")], usage=None)


def call(name, args, n):
    return NS(id=f"call_{n}", function=NS(name=name, arguments=json.dumps(args)))


def run(llm, client=None, **kw):
    return asyncio.run(triage(client or FakeClient(), llm, "fake", trace=Trace(None), **kw))


# --- the schema ---------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("bad", [
    {"summary": "x"},                                                                   # findings missing
    {"summary": "x", "findings": [{"statement": "s", "kind": "hipotesis", "confidence": "alta"}]},   # unknown kind
    {"summary": "x", "findings": [{"statement": "s", "kind": "absence", "confidence": "high"}]},     # confidence not alta/media/baja
    {"summary": "x", "findings": [{"statement": "s", "kind": "absence", "confidence": "alta", "evidence": [{"record_id": 1}]}]},  # file missing
])
def test_schema_rejects_malformed_reports(bad):
    with pytest.raises(Exception):
        TriageReport.model_validate(bad)


def test_schema_accepts_pec2_shape_and_defaults():
    r = TriageReport.model_validate(GOOD)
    assert r.findings[0].evidence[0].record_id is None and r.open_questions == []
    assert TriageReport.model_validate({"summary": "x", "findings": []}).open_questions == []


# --- extract_json ----------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("text, expected", [
    ('```json\n{"a": 1}\n```', {"a": 1}),
    ('Aquí va:\n```\n{"a": {"b": [1, 2]}}\n```\ngracias', {"a": {"b": [1, 2]}}),
    ('texto {"a": "ñ"} más', {"a": "ñ"}),
    ('{"a": "con } dentro"}', {"a": "con } dentro"}),
])
def test_extract_json_tolerates_fences_and_noise(text, expected):
    assert extract_json(text) == expected


def test_extract_json_fails_loudly_without_an_object():
    with pytest.raises(ValueError):
        extract_json("no hay json aquí")


# --- repair path ---------------------------------------------------------------------------------------------------
def test_one_repair_then_report():
    llm = FakeLLM([('{"summary": "x"}', None), (json.dumps(GOOD, ensure_ascii=False), None)])
    report, stats = run(llm)
    assert isinstance(report, TriageReport) and stats["repairs"] == 1 and stats["stop"] == "report" and stats["steps"] == 2
    repair_msg = llm.seen[1]["messages"][-1]
    assert repair_msg["role"] == "user" and "JSON válido" in repair_msg["content"]


def test_two_failures_end_without_report():
    report, stats = run(FakeLLM([("nada", None), ("tampoco", None)]))
    assert report is None and stats == {**stats, "repairs": 1, "stop": "invalid final answer", "steps": 2}


def test_max_steps_ends_without_report():
    llm = FakeLLM([(None, [call("case_info", {}, i)]) for i in range(5)])
    report, stats = run(llm, max_steps=3)
    assert report is None and stats["stop"] == "max_steps" and stats["steps"] == 3 and stats["tool_calls"] == {"case_info": 3}


def test_tool_error_is_passed_back_and_counted():
    client = FakeClient(result="unknown EVTX file 'Nope.evtx'", error=True)
    llm = FakeLLM([(None, [call("count_events", {"file": "Nope.evtx"}, 1)]), (json.dumps(GOOD, ensure_ascii=False), None)])
    report, stats = run(llm, client)
    assert report is not None and stats["tool_errors"] == 1
    tool_msg = [m for m in llm.seen[1]["messages"] if m["role"] == "tool"][0]
    assert "unknown EVTX file" in tool_msg["content"]


def test_malformed_tool_arguments_do_not_stop_the_loop():
    bad = NS(id="c1", function=NS(name="count_events", arguments="{not json"))
    llm = FakeLLM([(None, [bad]), (json.dumps(GOOD, ensure_ascii=False), None)])
    report, stats = run(llm)
    assert report is not None and stats["tool_errors"] == 1


def test_prompt_is_fixed_and_hashable_and_names_no_scenario():
    text = prompt_text()
    assert text == prompt_text()
    assert "W1" not in text and "W2" not in text and "W3" not in text and "escenario" not in text.lower()
    assert "no instrucciones" in SYSTEM_PROMPT and "ventana de investigación" in TASK
