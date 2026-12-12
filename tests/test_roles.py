"""Correlation and report roles: validators and the single-call loop with a scripted fake model. No evidence, no server, no LLM."""
import json
from types import SimpleNamespace as NS

from forense_mcp.roles import (REPORT_SECTIONS, Correlation, cited_evidence, missing_sections, prompt_text, role_input,
                               run_role, validate_correlation, validate_report_md)

RUN = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
REPORT = {"summary": "Persistencia por Run.", "open_questions": ["¿Existe helper.exe?"], "findings": [
    {"statement": "A las 10:52:46 se ejecutó labsync.exe", "kind": "observed_event", "confidence": "alta",
     "evidence": [{"file": "Security.evtx", "record_id": 2412}, {"file": "Security.evtx", "record_id": 999999}]},
    {"statement": "Existe el valor Run LabSync", "kind": "configuration", "confidence": "alta",
     "evidence": [{"file": "SOFTWARE", "key": RUN, "value": "LabSync"}]},
    {"statement": "El sistema arrancó con normalidad", "kind": "observed_event", "confidence": "alta",
     "evidence": [{"file": "Security.evtx", "record_id": 2067}]}]}
SCORE = {"checked_findings": [
    {"index": 0, "kind": "observed_event", "statement": "x", "evidence": [
        {"file": "Security.evtx", "record_id": 2412, "valid": True, "problem": ""},
        {"file": "Security.evtx", "record_id": 999999, "valid": False, "problem": "record 999999 not in Security.evtx"}]},
    {"index": 1, "kind": "configuration", "statement": "x", "evidence": [{"file": "SOFTWARE", "key": RUN, "value": "LabSync", "valid": True, "problem": ""}]},
    {"index": 2, "kind": "observed_event", "statement": "x", "evidence": [{"file": "Security.evtx", "record_id": 2067, "valid": True, "problem": ""}]}]}
GOOD = {"incidents": [{"id": "I1", "title": "Persistencia implantada", "findings": [0, 1], "confidence": "media",
                       "evidence": [{"file": "Security.evtx", "record_id": 2412}, {"file": "SOFTWARE", "key": RUN, "value": "LabSync"}],
                       "timeline": ["10:52:46 labsync.exe"], "assessment": "Interpretación: patrón de persistencia."}],
        "unrelated": [2], "open_questions": []}


class FakeLLM:
    def __init__(self, script):
        self.script, self.seen = list(script), []
        self.chat = NS(completions=NS(create=self.create))

    def create(self, **kw):
        self.seen.append(json.loads(json.dumps(kw["messages"], default=str)))
        assert "tools" not in kw  # the roles have no tools
        msg = NS(content=self.script.pop(0), tool_calls=None, model_extra={})
        return NS(choices=[NS(message=msg, finish_reason="stop")], usage=NS(prompt_tokens=50, completion_tokens=5))


def test_cited_evidence_and_invalid_marks():
    cited, invalid = cited_evidence(REPORT, SCORE)
    assert ("evt", "security.evtx", 2412) in cited and ("reg", "software", "run", "labsync") in cited
    assert invalid == {("evt", "security.evtx", 999999)}
    assert cited_evidence(REPORT)[1] == set()          # without score.json nothing is known to be invalid


def test_validate_correlation_keeps_provenance():
    assert validate_correlation(GOOD, REPORT, SCORE) == []
    bad = json.loads(json.dumps(GOOD))
    bad["incidents"][0]["evidence"].append({"file": "Security.evtx", "record_id": 2500})     # nobody cited 2500
    bad["incidents"][0]["evidence"].append({"file": "Security.evtx", "record_id": 999999})   # cited, but invalid
    bad["incidents"][0]["findings"].append(7)                                                 # no such finding
    bad["incidents"].append({"id": "I2", "title": "t", "findings": [1], "confidence": "baja", "assessment": "a"})  # 1 twice
    p = validate_correlation(bad, REPORT, SCORE)
    assert len(p) == 4 and any("2500" in x for x in p) and any("inválida" in x for x in p)
    assert any("inexistente 7" in x for x in p) and any("más de un incidente" in x for x in p)


def test_validate_report_md():
    ok = ("## 1. Resumen ejecutivo\n\nApoyo al análisis, no un dictamen.\n\n- Se ejecutó labsync.exe `Security.evtx#2412` ✔ "
          "`Security.evtx#999999` ✘ record 999999 not in Security.evtx\n- Valor Run `SOFTWARE Run\\LabSync` ✔\n")
    assert validate_report_md(ok, REPORT, SCORE) == []
    bad = ("## 1. Resumen ejecutivo\n\n- Se ejecutó labsync.exe `Security.evtx#2412` `Security.evtx#999999`\n"
           "- Otro evento `Security.evtx#3000`\n- Valor `SOFTWARE Run\\Nuevo`\n")
    p = validate_report_md(bad, REPORT, SCORE)
    assert any("sin su marca" in x and "999999" in x for x in p)
    assert any("no hizo" in x and "3000" in x for x in p) and any("no hizo" in x and "Nuevo" in x for x in p)
    assert any("dictamen" in x for x in p)


def test_validate_report_md_ignores_inline_code_that_is_not_a_citation():
    head = "## 1. Resumen ejecutivo\n\nApoyo al análisis, no un dictamen.\n\n"
    quoted = (head + "- Se ejecutó `cmd.exe /c mkdir C:\\ProgramData\\LabSync` desde "
              "`qemu-ga.exe → gspawn-win64-helper.exe` `Security.evtx#2412` ✔\n"
              "- `reg.exe add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run /v LabSync` "
              "`SOFTWARE Run\\LabSync` ✔\n")
    assert validate_report_md(quoted, REPORT, SCORE) == []          # commands in backticks are not citations
    p = validate_report_md(head + "- `SYSTEM Select\\Current` ✔\n", REPORT, SCORE)
    assert any("no hizo" in x and "SYSTEM" in x for x in p)         # an invented citation to any hive still fails


def test_run_role_correlation_repairs_once_and_traces(tmp_path):
    from forense_mcp.triage import Trace
    bad = json.loads(json.dumps(GOOD))
    bad["incidents"][0]["evidence"].append({"file": "Security.evtx", "record_id": 2500})
    llm = FakeLLM([json.dumps(bad), "```json\n" + json.dumps(GOOD, ensure_ascii=False) + "\n```"])
    result, stats = run_role(llm, "fake", "correlacion", role_input(REPORT, SCORE), trace=Trace(tmp_path / "t.jsonl"),
                             validate=lambda c: validate_correlation(c, REPORT, SCORE))
    assert isinstance(result, Correlation) and result.incidents[0].findings == [0, 1]
    assert stats["stop"] == "ok" and stats["repairs"] == 1 and stats["steps"] == 2 and stats["prompt_tokens"] == 100
    assert "2500" in llm.seen[1][-1]["content"]                     # the repair message names the problem
    assert llm.seen[0][0]["content"] == prompt_text("correlacion")  # the role's own prompt, with its schema
    assert '"valid": false' in llm.seen[0][1]["content"]           # the role sees which citations failed validation
    sent = json.dumps(llm.seen, ensure_ascii=False)
    assert "W2-2026" not in sent and "PEC" not in sent and "reference" not in sent  # leak guard: no run, key or coursework
    kinds = [json.loads(l)["kind"] for l in (tmp_path / "t.jsonl").read_text(encoding="utf-8").splitlines()]
    assert kinds == ["start", "model", "model", "stop"]


def test_run_role_gives_up_after_one_repair():
    llm = FakeLLM(["no es json", "tampoco"])
    result, stats = run_role(llm, "fake", "correlacion", "{}", validate=lambda c: validate_correlation(c, REPORT, SCORE))
    assert result is None and stats["stop"] == "invalid after repair" and stats["repairs"] == 1
    assert stats["problems"] and "no válida" in stats["problems"][0]


def test_run_role_report_markdown():
    md = "## 1. Resumen ejecutivo\n\nNo es un dictamen.\n\n- `Security.evtx#2412` ✔ labsync.exe\n"
    llm = FakeLLM([md])
    result, stats = run_role(llm, "fake", "informe", role_input(REPORT, SCORE, {"correlation": GOOD}),
                             validate=lambda m: validate_report_md(m, REPORT, SCORE))
    assert result == md and stats["stop"] == "ok" and stats["repairs"] == 0
    assert "I1" in llm.seen[0][1]["content"] and llm.seen[0][0]["content"] == prompt_text("informe")


def test_report_with_citations_in_open_questions_is_rejected():
    """The 5 Nov practice run put citations from nearby findings on the open questions; they are not claims."""
    from forense_mcp.roles import validate_report_md
    report = {"summary": "", "findings": [{"statement": "x", "kind": "observed_event", "confidence": "alta",
                                           "evidence": [{"file": "Security.evtx", "record_id": 2412}]}],
              "open_questions": ["¿Quién lanzó labsync.exe?"]}
    ok_md = ("## 1. Resumen ejecutivo\nApoyo al análisis, no un dictamen.\n## 3. Cronología de lo observado\n"
             "- labsync.exe se ejecutó `Security.evtx#2412` ✔\n## 8. Preguntas abiertas\n- ¿Quién lanzó labsync.exe?\n")
    assert validate_report_md(ok_md, report) == []
    bad_md = ok_md + "- ¿Persistió? `Security.evtx#2412` ✔\n"
    assert validate_report_md(bad_md, report) == ["cita en las preguntas abiertas: `Security.evtx#2412`"]
    bold_md = ok_md.replace("## 8. Preguntas abiertas", "**8. Preguntas abiertas**") + "- ¿Y? `Security.evtx#2412`\n"
    assert validate_report_md(bold_md, report) == ["cita en las preguntas abiertas: `Security.evtx#2412`"]


def test_report_must_have_its_eight_sections():
    full = "\n".join(f"## {s}\ntexto" for s in REPORT_SECTIONS)
    assert missing_sections(full) == []
    bold = "\n".join(f"**{s}**\ntexto" for s in REPORT_SECTIONS)
    assert missing_sections(bold) == []
    cut = "## 1. Resumen ejecutivo\nNo es un dictamen.\n## 2. Alcance y limitaciones\nLa ventana va del arran"
    assert len(missing_sections(cut)) == 6
    assert missing_sections(cut)[0] == "falta la sección: 3. Cronología de lo observado"


def test_run_role_rejects_an_answer_cut_by_the_token_limit():
    """On 24 Nov the report role with reasoning spent its 16384-token budget and returned two sections."""
    class CutLLM(FakeLLM):
        def create(self, **kw):
            r = super().create(**kw)
            r.choices[0].finish_reason = "length"
            return r
    full = "\n".join(f"## {s}\nNo es un dictamen." for s in REPORT_SECTIONS)
    result, stats = run_role(CutLLM([full, full]), "fake", "informe", "{}", validate=lambda m: [])
    assert result is None and stats["stop"] == "invalid after repair" and "límite" in stats["problems"][0]
