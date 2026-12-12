"""Agent loop tests with a scripted fake model (no LLM needed): tool calls go through the real MCP server
in-process; the report is validated and repaired once; nothing the model sees names the run or the scenarios."""
import asyncio
import json
from types import SimpleNamespace as NS

import pytest
from fastmcp import Client

from forense_mcp.server import build_server
from forense_mcp.triage import Trace, TriageReport, extract_json, triage
from conftest import RUNS, W2_RUN

GOOD = {"summary": "Se creó un valor Run que apunta a una copia de whoami.exe.",
        "findings": [{"statement": "Existe el valor Run LabSync.", "kind": "configuration", "confidence": "alta",
                      "evidence": [{"file": "SOFTWARE", "key": "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
                                    "value": "LabSync"}]},
                     {"statement": "labsync.exe se ejecutó una vez.", "kind": "observed_event", "confidence": "alta",
                      "evidence": [{"file": "Security.evtx", "record_id": 2412}]}],
        "open_questions": []}


def call(name, args, n):
    return NS(id=f"call_{n}", function=NS(name=name, arguments=json.dumps(args)))


class FakeLLM:
    """Plays a fixed script and records every message list it is sent."""
    def __init__(self, script):
        self.script, self.seen = list(script), []
        self.chat = NS(completions=NS(create=self.create))

    def create(self, **kw):
        self.seen.append(json.loads(json.dumps(kw["messages"], default=str)))
        content, calls = self.script.pop(0)
        msg = NS(content=content, tool_calls=calls, model_extra={"reasoning_content": "pienso"})
        usage = NS(prompt_tokens=100, completion_tokens=10, model_dump=lambda: {"prompt_tokens": 100})
        return NS(choices=[NS(message=msg, finish_reason="tool_calls" if calls else "stop")], usage=usage)


@pytest.fixture(scope="module")
def server():
    if not (RUNS / W2_RUN).is_dir():
        pytest.skip("W2 run not found")
    return build_server(RUNS / W2_RUN)


def test_loop_tools_repair_and_trace(server, tmp_path):
    llm = FakeLLM([
        (None, [call("case_info", {}, 1)]),
        (None, [call("count_events", {"file": "Security.evtx", "event_ids": [4688], "filters": [
            {"field": "NewProcessName", "op": "endswith", "value": "\\labsync.exe"}]}, 2),
                call("query_events", {"file": "Nope.evtx"}, 3)]),
        ('{"summary": "x"}', None),                       # invalid: no findings -> one repair
        ("```json\n" + json.dumps(GOOD, ensure_ascii=False) + "\n```", None),
    ])
    report, stats = asyncio.run(triage(Client(server), llm, "fake", trace=Trace(tmp_path / "trace.jsonl")))
    assert isinstance(report, TriageReport) and len(report.findings) == 2
    assert stats["stop"] == "report" and stats["repairs"] == 1 and stats["steps"] == 4
    assert stats["tool_calls"] == {"case_info": 1, "count_events": 1, "query_events": 1} and stats["tool_errors"] == 1
    # The count came back through MCP and is in the conversation the model saw.
    tool_msgs = [m for m in llm.seen[2] if m["role"] == "tool"]
    assert json.loads(tool_msgs[1]["content"])["count"] == 1
    assert "unknown EVTX file" in tool_msgs[2]["content"]
    # Leak guard: nothing sent to the model names the run folder or the coursework.
    sent = json.dumps(llm.seen, ensure_ascii=False)
    assert W2_RUN not in sent and "W2-2026" not in sent and "PEC1" not in sent and "caso-" in sent
    kinds = [json.loads(line)["kind"] for line in (tmp_path / "trace.jsonl").read_text(encoding="utf-8").splitlines()]
    assert kinds[0] == "start" and kinds[-1] == "stop" and kinds.count("tool") == 3


def test_gives_up_after_one_failed_repair(server):
    llm = FakeLLM([("no es json", None), ("tampoco", None)])
    report, stats = asyncio.run(triage(Client(server), llm, "fake"))
    assert report is None and stats["stop"] == "invalid final answer" and stats["repairs"] == 1


def test_extract_json_tolerates_fences_and_noise():
    assert extract_json('Aquí está:\n```json\n{"a": 1}\n```') == {"a": 1}
    assert extract_json('texto {"a": {"b": 2}} más') == {"a": {"b": 2}}
