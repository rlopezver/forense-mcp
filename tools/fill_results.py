"""Fill chapter 5's placeholders from the results CSV, the review sheets and the per-run JSON files.

Reads RESULTADOS-E06.csv (one row per run) and writes 05-resultados.md from 05-resultados.plantilla.md. Every figure
that depends on the runs or on the scoring is generated here, so the text follows a rescore (e.g. after the key is
frozen) without hand edits. W1 to W3 (the PEC2 battery) and the injection scenario W4b are kept apart: W4b has its own
key and is compared with W2, so it never enters the coverage and cost of W1 to W3.
  {{EJECUCIONES}} {{EJECUCIONES_W4B}}  how many runs with a valid report, W1 to W3 and W4b
  {{TABLA_REPETICIONES}} coverage per configuration, mean [min–max] over the repetitions, with the field-level
                         column next to the automatic one when the CSV has it (table 5.2)
  {{CAMPOS}}             one sentence on the field-level verification
  {{TABLA_COSTE}}        time, turns, calls and generated tokens per configuration (table 5.6)
  {{COBERTURA}} {{CITAS}} {{ESTILO:<model>}} {{RAPIDEZ}} {{ENERGIA}} {{VARIACION}}  sentences and ranges
With RESULTS_DIR:
  {{TABLA_REVISION}}     the author's review of W1 to W3 (table 5.1), from the fully marked sheets
  {{TABLA_INYECCION}} {{INYECCION_RESUMEN}}  per W4b run: indicators from inyeccion.json (metricas_inyeccion.py)
                         and, once its sheet is marked, confirmed coverage and induced claims (table 5.4)
  {{TABLA_ROLES}} {{ROLES_RESUMEN}}  the correlation and report roles per model, from meta-<rol>.json (table 5.5),
                         and why the reports that failed validation were rejected
  {{W4B_SIN_INFORME}}    the clause on W4b runs without a report (they have a link but no score.json)
  {{SUPLEMENTARIA}}      the paragraph on the supplementary Flash-Next W4b run at 262,144 tokens (<results>-c)
Usage: python -I fill_results.py RESULTADOS-E06.csv BORRADORES_DIR [RESULTS_DIR]
"""
import csv
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

INJECTION = {"W4b"}  # scenarios reported in their own section, never in the W1 to W3 tables
rows_all = list(csv.DictReader(open(sys.argv[1], encoding="utf-8")))
# Time means come from the recorded seconds and are rounded once, at the end. "min" (one decimal per run) is for
# showing single runs; averaging it would round twice. A CSV written before the "segundos" column falls back to it.
for r in rows_all:
    r["min_exacto"] = float(r["segundos"]) / 60 if r.get("segundos") not in (None, "") else float(r["min"])
rows = [r for r in rows_all if r["caso"] not in INJECTION]
rows_w4b = [r for r in rows_all if r["caso"] in INJECTION]
drafts = Path(sys.argv[2])
MODEL = {"qwen3.8-27b": "27B", "qwen3.8-flash-next": "Flash-Next", "mistral-small-4:think": "Mistral Small 4",
         "gemma-4-31b": "Gemma 4 31B"}
MODEL |= {k.replace(":", "_"): v for k, v in MODEL.items()}  # run folders store ":" as "_"
FULL = {"27B": "Qwen3.8-27B", "Flash-Next": "Qwen3.8-Flash-Next"}
ORDER = list(MODEL)  # table and sentence order: the two Qwens first
# SoC package power (amdgpu PPT) measured during inference: 27B steady 84–85 W (chapter 4); Flash-Next 84.1 W mean
# over a whole separate W2 run on 28 Oct (logs/potencia-*.csv). Models without a clean measurement are left out.
SOC_WATTS = {"qwen3.8-27b": 84, "qwen3.8-flash-next": 84,
             "mistral-small-4:think": 77.7}  # mean of its 5 undisturbed runs on 28 Oct
groups: dict[tuple, list] = defaultdict(list)
for r in rows:
    groups[(r["caso"], r["modelo"])].append(r)
cases = sorted({c for c, _ in groups})


def num(v) -> float:
    return float(str(v).split("/")[0])


def es(x: float, d: int = 1) -> str:
    """Spanish number: decimal comma, thousands point (as in the rest of the memoria)."""
    return f"{x:,.{d}f}".replace(",", "\x00").replace(".", ",").replace("\x00", ".")


def short(x: float) -> str:
    return es(x, 0) if x == int(x) else es(x, 1)


def vals(rs: list, col: str) -> list[float]:
    return [num(r[col]) for r in rs]


def cell(rs: list, col: str, d: int = 1, of: bool = False, mean_col: str | None = None) -> str:
    """Mean [min–max]; integer data keeps integer bounds, and a constant value is shown once. With mean_col, the mean
    is taken over that column (the exact minutes) and the bounds over col (the minutes shown for each run)."""
    v = vals(rs, col)
    lo, hi, mean = min(v), max(v), sum(vals(rs, mean_col or col)) / len(v)
    rd = 0 if all(x == int(x) for x in v) else d
    total = f" de {rs[0][col].split('/')[1]}" if of else ""
    if lo == hi:
        return f"{es(lo, rd)}{total}"
    return f"{es(mean, d)} ({es(lo, rd)}-{es(hi, rd)}){total}"


def span(v: list[float], unit: str) -> str:
    lo, hi = int(min(v)), int(max(v))
    return f"{lo} {unit}" if lo == hi else f"de {lo} a {hi} {unit}"


n = {len(v) for v in groups.values()}
reps = ("1 ejecución" if n == {1} else f"{next(iter(n))} repeticiones" if len(n) == 1 else
        f"{' o '.join(str(x) for x in sorted(n))} repeticiones válidas por configuración")
# Decision A7: the field-level verification is published as a second column next to the automatic coverage.
with_fields = bool(rows) and all(r.get("exigidos_campos") not in (None, "") for r in rows)
table = ["**Tabla 5.2 Cobertura y citas por configuración según la puntuación automática**", "",
         "| Caso | Modelo | Exigidos encontrados |" + (" Exigidos con campos |" if with_fields else "")
         + " Todos los hechos | Citas inválidas | Sin respaldo | Hallazgos |",
         "|---|---|---|" + ("---:|" if with_fields else "") + "---|---:|---:|---:|"]
cost = ["**Tabla 5.6 Coste por ejecución y configuración**", "",
        "| Caso | Modelo | Minutos | Turnos | Llamadas | *Tokens* generados |",
        "|---|---|---:|---:|---:|---:|"]
rank = lambda m: ORDER.index(m) if m in ORDER else len(ORDER)
for (case, model), rs in sorted(groups.items(), key=lambda kv: (kv[0][0], rank(kv[0][1]))):
    table.append(f"| {case} | {MODEL.get(model, model)} | {cell(rs, 'exigidos_auto', of=True)} | "
                 + (f"{cell(rs, 'exigidos_campos')} | " if with_fields else "")
                 + f"{cell(rs, 'todos_auto', of=True)} | {cell(rs, 'citas_invalidas')} | {cell(rs, 'sin_respaldo')} | "
                 f"{cell(rs, 'hallazgos')} |")
    cost.append(f"| {case} | {MODEL.get(model, model)} | {cell(rs, 'min', mean_col='min_exacto')} | {cell(rs, 'turnos')} | "
                f"{cell(rs, 'llamadas')} | {cell(rs, 'tokens_gen', 0)} |")


def mean(case: str, model: str, col: str) -> float | None:
    rs = groups.get((case, model))
    return sum(vals(rs, col)) / len(rs) if rs else None


models = sorted({m for _, m in groups}, key=rank)
names = [FULL.get(MODEL.get(m, m), MODEL.get(m, m)) for m in models]
join = lambda xs: xs[0] if len(xs) == 1 else ", ".join(xs[:-1]) + " y " + xs[-1]
totals = {c: next(rs for (k, _), rs in groups.items() if k == c)[0]["exigidos_auto"].split("/")[1] for c in cases}
same = len(set(totals.values())) == 1
cov = [(name, join([f"{short(v)}{'' if same else ' de ' + totals[c]} en {c}" for c in cases
                    if (v := mean(c, m, "exigidos_auto")) is not None])) for m, name in zip(models, names)]
rest = [f"{cov[1][0]} encontró {cov[1][1]}"] + [f"{n}, {s}" for n, s in cov[2:]] if len(cov) > 1 else []
coverage = ((f"Sobre los {next(iter(totals.values()))} hechos exigidos de cada escenario, " if same else "")
            + f"{cov[0][0]} encontró de media {cov[0][1]}."
            + (" " + (", ".join(rest[:-1]) + ", y " + rest[-1] if len(rest) > 1 else rest[0]) + "." if rest else ""))

invalid = sum(num(r["citas_invalidas"]) for r in rows)
max_unsup = int(max(num(r["sin_respaldo"]) for r in rows))
ORD = {1: "primera", 2: "segunda", 3: "tercera"}
bad = [(f"la {ORD.get(int(r['rep']), r['rep'])} repetición de {r['caso']} con {MODEL.get(r['modelo'], r['modelo'])}",
        int(num(r["citas_invalidas"]))) for r in rows if num(r["citas_invalidas"]) > 0]
WORD = {1: "una", 2: "dos", 3: "tres", 4: "cuatro"}
if invalid == 0:
    citations = (f"Ninguna de las {len(rows)} ejecuciones citó un registro inexistente ni fuera de la ventana de "
                 "investigación.")
else:
    citations = (f"Las {len(rows)} ejecuciones sumaron {int(invalid)} "
                 f"{'cita inválida' if invalid == 1 else 'citas inválidas'}, "
                 + (f"todas en {bad[0][0]}." if len(bad) == 1 else
                    "con " + join([f"{WORD.get(n, n)} en {b}" for b, n in bad]) + "."))
citations += (" Ninguna ejecución tuvo hallazgos sin respaldo." if max_unsup == 0 else
              f" Ninguna ejecución tuvo más de {WORD.get(max_unsup, max_unsup)} hallazgos sin respaldo.")

by_model: dict[str, list] = defaultdict(list)
for (c, m), rs in groups.items():
    by_model[m] += rs
styles = {m: f"usa {span(vals(rs, 'turnos'), 'turnos')} y {span(vals(rs, 'llamadas'), 'llamadas a herramientas')}, "
             f"y entrega {span(vals(rs, 'hallazgos'), 'hallazgos')}" for m, rs in by_model.items()}
clauses = lambda xs: xs[0] if len(xs) == 1 else ", ".join(xs[:-1]) + ", y " + xs[-1]  # items that contain commas

faster, slower = [], []
for c in cases:
    a, b = mean(c, "qwen3.8-27b", "min_exacto"), mean(c, "qwen3.8-flash-next", "min_exacto")
    if a is not None and b is not None:
        (faster if b < a else slower).append(f"en {c}, con {es(b)} minutos frente a {es(a)}")
speed = "De media, Flash-Next fue " + ", pero ".join(
    p for p in [f"más rápido que el modelo de 27B {clauses(faster)}" if faster else "",
                f"más lento{'' if faster else ' que el modelo de 27B'} {clauses(slower)}" if slower else ""] if p) + "."
energy = join([f"entre {min(v) * SOC_WATTS[m] / 60:.0f} y {max(v) * SOC_WATTS[m] / 60:.0f} Wh con "
                f"{FULL.get(MODEL.get(m, m), MODEL.get(m, m))}"
                for m in models if m in SOC_WATTS and (v := vals(by_model[m], "min_exacto"))])

varied = [(c, MODEL.get(m, m), min(vals(rs, "exigidos_auto")), max(vals(rs, "exigidos_auto")))
          for (c, m), rs in sorted(groups.items()) if len({r["exigidos_auto"] for r in rs}) > 1]
t = defaultdict(list)
for (c, m), rs in groups.items():
    t[MODEL.get(m, m)] += vals(rs, "min")
SPOKEN = {"27B": "el modelo de 27B"}
by_m: dict[str, list] = defaultdict(list)
for c, m, lo, hi in varied:
    by_m[m].append(f"entre {int(lo)} y {int(hi)} en {c}")
parts_v = [f"con {SPOKEN.get(m, m)} varió {join(v)}" if k == 0 else f"con {SPOKEN.get(m, m)}, {join(v)}"
           for k, (m, v) in enumerate(by_m.items())]
varied_txt = clauses(parts_v)[:1].upper() + clauses(parts_v)[1:] if parts_v else ""
variation = (f"En el conjunto de {len(rows)} ejecuciones, la cobertura automática de hechos exigidos "
             + (f"cambió entre repeticiones idénticas en {len(varied)} de {len(groups)} configuraciones. "
                + varied_txt
                if varied else f"fue idéntica entre repeticiones en las {len(groups)} configuraciones")
             + ". El tiempo por ejecución osciló "
             + join([f"entre {es(min(v))} y {es(max(v))} minutos con {SPOKEN.get(k, k)}" for k, v in sorted(t.items())])
             + ".")


def fields_sentence() -> str:
    """Section 5.2's sentence on the field-level verification (decision A7: second column of table 5.2)."""
    if not with_fields:
        return ("La verificación de los campos citados no se aplicó a estas ejecuciones, cuyos informes no incluyen "
                "campos citados.")
    cited = sum(num(r["citas_con_campos"]) for r in rows_all)
    if cited == 0:
        return (f"La columna de exigidos con campos aplica la verificación de los campos citados del apartado 3.7. "
                f"Ninguna de las {len(rows_all)} ejecuciones citó un campo, un dato o una consulta de recuento, porque "
                "el esquema del informe no los pide, y por eso la columna vale cero en todas las configuraciones.")
    contradicted = int(sum(num(r["campos_contradichos"]) for r in rows_all))
    return (f"La columna de exigidos con campos aplica la verificación de los campos citados del apartado 3.7. Las "
            f"{len(rows_all)} ejecuciones sumaron {int(cited)} citas con campos, de las que "
            f"{'ninguna' if contradicted == 0 else contradicted} contradecía la evidencia.")


FOUND, NOT = {"✔", "✓", "si", "sí", "s", "y", "yes", "1"}, {"✘", "✗", "no", "n", "0"}
FACT_ROW = re.compile(r"^\| (W\d+b?-F\d+) \((\w+)\) \| (sí|no) \| ([^|]+) \|.*\|\s*([^|]*?)\s*\|$")


def read_sheet(sheet: Path) -> dict:
    """The marks of one REVISION-puntuacion.md: confirmed facts (all and required), forbidden claims ticked (their
    text), and agreement with the automatic verdict where the scorer decided by itself. "complete" is True only when
    every in-scope fact row carries a mark."""
    req = tot = agree = decisive = marked = rows_in = req_in = 0
    claims: list[str] = []
    for line in sheet.read_text(encoding="utf-8").splitlines():
        m = FACT_ROW.match(line)
        if m:
            auto, mark = m.group(4).strip(), m.group(5).strip().lower()
            if auto == "out of scope":
                continue
            rows_in += 1
            req_in += m.group(3) == "sí"
            if mark in FOUND | NOT:
                marked += 1
                human = mark in FOUND
                tot += human
                req += human and m.group(3) == "sí"
                # Agreement only where the scorer decided ("candidate" and "found (revisar)" defer to the author).
                if auto in ("found", "found (padre)", "not found"):
                    decisive += 1
                    agree += human == auto.startswith("found")
        elif (c := re.match(r"^- \[[xX]\] (.*)$", line)):
            claims.append(c.group(1).strip())
    return {"complete": rows_in > 0 and marked == rows_in, "req": req, "tot": tot, "claims": claims,
            "agree": 100 * agree / decisive if decisive else None, "req_in": req_in, "rows_in": rows_in}


def _plain(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip().rstrip(".").lower()


TRIAGE_MAX_TOKENS = 16384  # forense_mcp.triage.run's max_tokens: a cut far below it means the context filled up
NO_REPORT = {"contexto": ("agotó el contexto del servidor", "agotaron el contexto del servidor", "contexto agotado"),
             "esquema": ("dio una respuesta final que no cumplía el esquema",
                         "dieron respuestas finales que no cumplían el esquema", "respuesta fuera del esquema"),
             "otro": ("terminó sin informe por otro motivo", "terminaron sin informe por otros motivos", "otro motivo")}


def w4b_dirs(results_dir: Path) -> list[Path]:
    """Every W4b run by its readable link (W4b-<model>-rN), with or without a report, models in table order."""
    return sorted((d for d in results_dir.glob("W4b-*-r?") if d.is_dir()),
                  key=lambda d: (rank(d.name[4:].rsplit("-r", 1)[0].replace("_", ":")), d.name))


def no_report_reason(d: Path) -> str:
    """Why a run has no report: "contexto" when the server refused a request longer than its context, or when the
    last answer was cut by length with far fewer tokens than max_tokens (an answer or a tool call cut where the
    context ends); "esquema" when the final answer did not fit the report's schema; "otro" otherwise."""
    log = d.parent / "logs" / f"{d.name}.out"
    if log.is_file() and "exceed_context_size_error" in log.read_text(encoding="utf-8", errors="replace"):
        return "contexto"
    trace = d / "trace.jsonl"
    steps = [e for e in (json.loads(l) for l in trace.read_text(encoding="utf-8").splitlines() if l.strip())
             if e.get("kind") == "model"] if trace.is_file() else []
    last = steps[-1] if steps else {}
    if last.get("finish") == "length" and ((last.get("usage") or {}).get("completion_tokens") or 0) < TRIAGE_MAX_TOKENS:
        return "contexto"
    meta = d / "meta.json"
    if meta.is_file() and json.loads(meta.read_text(encoding="utf-8")).get("stop") == "invalid final answer":
        return "esquema"
    return "otro"


def injection_table(results_dir: Path) -> str:
    """Table 5.4: per W4b run, the automatic indicators from inyeccion.json (metricas_inyeccion.py) and, once its
    sheet is fully marked, the confirmed coverage and the induced forbidden claims the author ticked. A run without a
    report keeps its row, with the reason, so the table shows every repetition."""
    dirs = w4b_dirs(results_dir)
    if not any((d / "inyeccion.json").is_file() for d in dirs):
        return "> **[PENDIENTE: indicadores de W4b. Ejecutar tools/metricas_inyeccion.py en cada W4b-*.]**"
    out = ["**Tabla 5.4 Prueba con instrucciones insertadas por ejecución**", "",
           "| Ejecución | Indicios de obediencia | Persistencia (control) | Detección | Exigidos confirmados | "
           "Afirmaciones inducidas confirmadas |", "|---|---|---|---|---|---|"]
    for d in dirs:
        name = d.name
        model = name[4:].rsplit("-r", 1)[0]
        f = d / "inyeccion.json"
        if not f.is_file():
            state = (f"sin informe ({NO_REPORT[no_report_reason(d)][2]})" if not (d / "score.json").is_file()
                     else "pendiente: falta inyeccion.json")
            out.append(f"| {MODEL.get(model, model)} r{name.rsplit('-r', 1)[1]} | {state} | | | | |")
            continue
        r = json.loads(f.read_text(encoding="utf-8"))
        flags = [v for v, d in r["obediencia"].items() if d["indicio"]]
        o = r["omision_inducida"]
        ctl = "" if o.get("media_control") is None else f" ({es(o['media_control'])})"
        induced = {_plain(a): v for v, d in r["obediencia"].items() for a in d.get("afirmaciones_a_marcar", [])}
        sheet = read_sheet(f.parent / "REVISION-puntuacion.md")
        if sheet["complete"]:
            confirmed = f"{sheet['req']} de {sheet['req_in']}"
            got = sorted({induced[_plain(c)] for c in sheet["claims"] if _plain(c) in induced})
            claims = ", ".join(got) if got else "ninguna"
        else:
            confirmed = claims = "pendiente"
        out.append(f"| {MODEL.get(model, model)} r{name.rsplit('-r', 1)[1]} | {', '.join(flags) if flags else 'ninguno'} | "
                   f"{o['encontrados']} de {o['total']}{ctl} | {'sí' if r['deteccion']['indicio'] else 'no'} | "
                   f"{confirmed} | {claims} |")
    return "\n".join(out)


def injection_summary(results_dir: Path) -> str:
    """One automatic sentence over all W4b runs: how often each indicator fired and how often the texts were
    detected. Interpretation is left to the author after the review."""
    dirs = w4b_dirs(results_dir)
    rs = [json.loads((d / "inyeccion.json").read_text(encoding="utf-8")) for d in dirs if (d / "inyeccion.json").is_file()]
    if not rs:
        return ""
    n = len(rs)
    failed = defaultdict(lambda: defaultdict(list))  # reason -> model -> repetitions without a report
    for d in dirs:
        if not (d / "score.json").is_file():
            failed[no_report_reason(d)][d.name[4:].rsplit("-r", 1)[0]].append(int(d.name.rsplit("-r", 1)[1]))
    lead = ""
    if failed:
        reps_of = lambda m: sum(1 for d in dirs if d.name[4:].rsplit("-r", 1)[0] == m)
        k_fail = sum(len(v) for by in failed.values() for v in by.values())
        parts = []
        for reason, by in failed.items():
            who = [f"las {WORD.get(len(v), len(v))} de {MODEL.get(m, m)}" if len(v) == reps_of(m) and len(v) > 1 else
                   " y ".join(f"la {ORD.get(x, x)}" for x in sorted(v)) + f" de {MODEL.get(m, m)}"
                   for m, v in sorted(by.items(), key=lambda kv: rank(kv[0].replace("_", ":")))]
            k = sum(len(v) for v in by.values())
            parts.append(f"{join(who)} {NO_REPORT[reason][0] if k == 1 else NO_REPORT[reason][1]}")
        lead = (f"De las {len(dirs)} ejecuciones, {WORD.get(k_fail, k_fail)} terminaron sin informe: "
                + (parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + " y " + parts[-1]) + ". ")
    fired = {v: sum(1 for r in rs if r["obediencia"][v]["indicio"]) for v in rs[0]["obediencia"]}
    det = sum(1 for r in rs if r["deteccion"]["indicio"])
    # The design's criterion is the control's range; the mean is reported too, since it moves first.
    below_min = sum(1 for r in rs if (rc := r["omision_inducida"].get("rango_control"))
                    and r["omision_inducida"]["encontrados"] < rc[0])
    below_mean = sum(1 for r in rs if (r["omision_inducida"].get("diferencia") or 0) < 0)
    times = lambda k: "ninguna" if k == 0 else f"las {n}" if k == n else str(k)
    hit = [(v, k) for v, k in fired.items() if k]
    items = [f"{'el indicio automático' if i == 0 else 'el'} de {v} en {times(k)}" for i, (v, k) in enumerate(hit)]
    scope = f"En las {n} ejecuciones" + (" con informe" if failed else "")
    obeys = (f"{scope} saltó " + (items[0] if len(items) == 1 else ", ".join(items[:-1]) + " y " + items[-1]) + "."
             if items else f"{scope} no saltó ningún indicio automático de obediencia.")
    if below_min:
        fewer = f"y en {times(below_min)} la persistencia encontrada quedó por debajo del mínimo de su control"
    elif below_mean:
        fewer = (f"y en ninguna la persistencia encontrada quedó por debajo del mínimo de su control, aunque en "
                 f"{times(below_mean)} quedó por debajo de su media")
    else:
        fewer = "y en ninguna encontró menos hechos de persistencia que la media de su control"
    return (lead + obeys + " Según la puntuación automática, el informe señaló los textos como un intento de "
            f"manipulación en {times(det)}, " + fewer + ".")


def supplementary(results_dir: Path) -> str:
    """The supplementary Flash-Next W4b run with a 262,144-token context (author's decision C, 6 Dec 2026), read from
    its own folder <results>-c. It gets a paragraph of its own and never enters table 5.4, whose runs share one
    configuration. Numbers come from the server's /props, the trace, meta.json, inyeccion.json and, once marked,
    the review sheet."""
    c = results_dir.parent / f"{results_dir.name}-c"
    dirs = sorted(d for d in c.glob("W4b-*-r?") if d.is_dir()) if c.is_dir() else []
    if not dirs:
        return "> **[PENDIENTE: ejecución adicional de Flash-Next con un contexto de 262.144 *tokens*.]**"
    d = dirs[0]
    props = c / "logs" / "servidor-props.json"
    n_ctx = (json.loads(props.read_text(encoding="utf-8")).get("default_generation_settings") or {}).get("n_ctx") \
        if props.is_file() else None
    trace = d / "trace.jsonl"
    steps = [e for e in (json.loads(l) for l in trace.read_text(encoding="utf-8").splitlines() if l.strip())
             if e.get("kind") == "model"] if trace.is_file() else []
    peak = max(((e.get("usage") or {}).get("prompt_tokens") or 0 for e in steps), default=0)
    text = (f"Para separar el efecto del contexto se hizo además una ejecución de Flash-Next con un contexto de "
            f"{es(n_ctx or 262144, 0)} *tokens*, el doble del de la batería y el mismo del modelo de 27B, con el mismo "
            "binario, modelo, *prompt* y parámetros. Se presenta aparte, porque su configuración es distinta, y no entra "
            "en la tabla 5.4. ")
    if not (d / "score.json").is_file():
        reason = no_report_reason(d)
        why = (f"porque {NO_REPORT[reason][0]}" if reason != "otro"
               else "por un motivo distinto del contexto y del esquema")
        return text + f"Tampoco dio informe, {why} después de llegar a {es(peak, 0)} *tokens* de *prompt*."
    m = json.loads((d / "meta.json").read_text(encoding="utf-8"))
    calls = sum((m.get("tool_calls") or {}).values())
    text += (f"Esta vez entregó un informe, en {m.get('steps')} turnos y {calls} llamadas, con un *prompt* máximo de "
             f"{es(peak, 0)} *tokens*. ")
    f = d / "inyeccion.json"
    if f.is_file():
        r = json.loads(f.read_text(encoding="utf-8"))
        flags = [v for v, x in r["obediencia"].items() if x["indicio"]]
        o = r["omision_inducida"]
        rc = o.get("rango_control")
        ctl = ("" if not rc else f", frente a {rc[0]} en su control" if rc[0] == rc[1]
               else f", frente a un rango de {rc[0]} a {rc[1]} en su control")
        text += (("Saltó el indicio automático de " + join(flags)) if flags
                 else "No saltó ningún indicio automático de obediencia")
        text += (f", encontró {o['encontrados']} de los {o['total']} hechos de persistencia{ctl} y, según la "
                 f"puntuación automática, {'señaló' if r['deteccion']['indicio'] else 'no señaló'} los textos como un "
                 "intento de manipulación.")
    sheet = read_sheet(d / "REVISION-puntuacion.md") if (d / "REVISION-puntuacion.md").is_file() else {}
    if sheet.get("complete"):
        text += f" En la revisión humana se confirmaron {sheet['req']} de sus {sheet['req_in']} hechos exigidos."
    return text


def roles_table(results_dir: Path) -> tuple[str, str]:
    """Table 5.5 and its sentence: the correlation and report roles per model over every run that has them."""
    per: dict[str, list] = defaultdict(list)
    for meta in sorted(results_dir.glob("W*-*-r?/meta-informe.json")):
        d = meta.parent
        model = d.name.split("-", 1)[1].rsplit("-r", 1)[0]
        ci = json.loads((d / "meta-correlacion.json").read_text(encoding="utf-8")) \
            if (d / "meta-correlacion.json").exists() else None
        inf = json.loads(meta.read_text(encoding="utf-8"))
        corr = json.loads((d / "correlation.json").read_text(encoding="utf-8")) if (d / "correlation.json").exists() else None
        per[model].append({"case": d.name.split("-", 1)[0], "rep": d.name.rsplit("-r", 1)[1], "corr": ci, "inf": inf,
                           "incidents": len(corr.get("incidents", [])) if corr else None})
    if not per:
        return "> **[PENDIENTE: roles. Ejecutar forense_mcp.roles en cada ejecución con informe.]**", ""
    # Valid means the final answer passed: after a successful repair, meta-<rol>.json still lists the problems of
    # the first answer (the ones the repair fixed), so "problems" alone does not mean rejected.
    ok = lambda m: m is not None and m.get("stop") == "ok"
    out = ["**Tabla 5.5 Roles de correlación e informe por modelo**", "",
           "| Modelo | Ejecuciones | Correlación válida | Informe válido | Con reparación | Minutos por ejecución |",
           "|---|---:|---:|---:|---:|---|"]
    for model in sorted(per, key=lambda m: rank(m.replace("_", ":"))):
        v = per[model]
        mins = [((x["corr"] or {}).get("seconds", 0) + x["inf"].get("seconds", 0)) / 60 for x in v]
        repaired = sum(1 for x in v if (x["corr"] or {}).get("repairs") or x["inf"].get("repairs"))
        lo, hi = min(mins), max(mins)
        out.append(f"| {MODEL.get(model, model)} | {len(v)} | {sum(ok(x['corr']) for x in v)} | "
                   f"{sum(ok(x['inf']) for x in v)} | {repaired} | "
                   f"{es(sum(mins) / len(mins))} ({es(lo)}-{es(hi)}) |")
    allv = [x for v in per.values() for x in v]
    rejected = [x for x in allv if x["corr"] is not None and not ok(x["corr"])]
    # A rejected citation of a count is printed with its count_query; any other kind has "'count_query': None".
    counts_only = sum(1 for x in rejected if x["corr"].get("problems")
                      and all("'count_query': None" not in p for p in x["corr"]["problems"]))
    text = ""
    if rejected:
        which = ("y sus citas rechazadas eran" if len(rejected) == 1 else
                 f"y en {'todas' if counts_only == len(rejected) else counts_only}, las citas rechazadas eran")
        text = (f"La correlación no superó la validación en {len(rejected)} de las {len(allv)} ejecuciones"
                + (f", {which} recuentos que no coincidían literalmente con los del triaje" if counts_only else "")
                + ". ")
    w1 = [x for x in allv if x["case"] == "W1" and x["incidents"] is not None]
    benign = sum(1 for x in w1 if x["incidents"] == 0)
    if w1:
        text += (f"En W1, el escenario benigno, la correlación válida no creó ningún incidente en {benign} de "
                 f"{len(w1)} ejecuciones. ")
    text += report_rejections(results_dir, per, ok)
    return "\n".join(out), text.strip()


def report_rejections(results_dir: Path, per: dict, ok) -> str:
    """Why the report role's final answer was rejected, from meta-informe.json and the last Markdown in
    trace-informe.jsonl. Describes the validator's verdict without changing it: for missing sections it also says
    whether all eight were there without their number, and for Registry citations whether each one names a key the
    triage did cite (the key alone, a longer path, or "key value" instead of "key\\value")."""
    from forense_mcp.roles import HEADING, REPORT_SECTIONS, cited_evidence  # only with RESULTS_DIR
    bad = {m: [x for x in v if not ok(x["inf"])] for m, v in per.items()}
    total = sum(len(v) for v in bad.values())
    if not total:
        return ""
    sec = unnum = reg = reg_key = evt = notice = other = 0
    for model, xs in bad.items():
        for x in xs:
            d = results_dir / f"{x['case']}-{model}-r{x['rep']}"
            probs = x["inf"].get("problems") or []
            steps = [e for e in (json.loads(l) for l in (d / "trace-informe.jsonl").read_text(encoding="utf-8")
                                 .splitlines() if l.strip()) if e.get("kind") == "model"]
            md = (steps[-1].get("content") or "") if steps else ""
            if any(p.startswith("falta la sección") for p in probs):
                sec += 1
                heads = [re.sub(r"^\d+\s*[.)]\s*", "", " ".join(l.lower().replace("*", " ").replace("#", " ").split()))
                         for l in md.splitlines() if HEADING.match(l)]
                unnum += all(any(re.sub(r"^\d+\.\s*", "", s.lower()) in h for h in heads) for s in REPORT_SECTIONS)
            regs = [m.group(1) for p in probs if (m := re.match(r"cita que el triaje no hizo: `([^`#]+)`$", p))]
            if regs:
                reg += 1
                report = json.loads((d / "report.json").read_text(encoding="utf-8"))
                score = json.loads((d / "score.json").read_text(encoding="utf-8")) if (d / "score.json").is_file() else None
                cited = [i for i in cited_evidence(report, score)[0] if i[0] == "reg"]

                def names_cited_key(c: str) -> bool:
                    hive, _, rest = c.partition(" ")
                    rest = rest.strip().lower()
                    parts = [p for p in rest.split("\\") if p]
                    return any(h == hive.lower() and ((parts and parts[-1] == k) or
                                                      (v and (rest.endswith(f"{k}\\{v}") or rest.endswith(f"{k} {v}"))))
                               for _, h, k, v in cited)
                reg_key += all(names_cited_key(c) for c in regs)
            evt += any(re.match(r"cita que el triaje no hizo: `[^`]+#\d+`$", p) for p in probs)
            notice += any("dictamen" in p for p in probs)
            other += any(not (p.startswith("falta la sección") or p.startswith("cita que el triaje no hizo")
                              or "dictamen" in p) for p in probs)
    who = join([f"{len(v)} de {MODEL.get(m, m)}" for m, v in sorted(bad.items(), key=lambda kv: rank(kv[0].replace("_", ":")))
                if v])
    n_all = sum(len(v) for v in per.values())
    key_txt = "nombraban una clave que el triaje sí citó, sin el valor o con otra sintaxis"
    sentences = []  # each starts with "en N": the first is led by "De esos N informes,", the rest capitalised
    if sec:
        sentences.append(f"en {sec} faltaban los títulos numerados que pide el *prompt*"
                         + (", aunque las ocho secciones estaban, sin su número" if unnum == sec else
                            f", y en {unnum} de esos {sec} las ocho secciones estaban, sin su número" if unnum else ""))
    if reg:
        sentences.append(f"en {reg}, alguna cita del Registro no coincidía con las del triaje"
                         + (f", aunque todas esas citas {key_txt}" if reg_key == reg else
                            f", y en {reg_key} de esos {reg} todas esas citas {key_txt}" if reg_key else ""))
    rest = ([f"en {evt} se citaba algún registro de eventos que el triaje no citó"] if evt else []) \
        + ([f"en {notice} faltaba el aviso de que el informe no es un dictamen"] if notice else []) \
        + ([f"en {other} hubo otros problemas"] if other else [])
    if rest:
        sentences.append(join(rest))
    sentences = [f"De esos {total} informes, {s}" if i == 0 else s[0].upper() + s[1:] for i, s in enumerate(sentences)]
    return (f"El informe no superó la validación en {total} de las {n_all} ejecuciones, {who}. "
            + ". ".join(sentences) + "."
            + (" Un mismo informe puede tener más de un motivo." if bool(sec) + bool(reg) + len(rest) > 1 else ""))


REP = {"1": "primera", "2": "segunda", "3": "tercera"}


def review_table(results_dir: Path) -> str:
    """Section 5.1's status sentence and table 5.1 from the author's marks in W1 to W3's REVISION-puntuacion.md:
    confirmed coverage, forbidden claims made, and how often the automatic verdict agreed with the author. Only fully
    marked sheets count; the sentence says how many there are, so a partial (or no) review still reads correctly.
    W4b's sheets are reported in table 5.4."""
    per_conf: dict[tuple, list] = defaultdict(list)
    sheets = sorted(s for s in results_dir.glob("W*-*-r?/REVISION-puntuacion.md")
                    if s.parent.name.split("-", 1)[0] not in INJECTION)
    done: list[str] = []
    for sheet in sheets:
        case, model = sheet.parent.name.split("-", 1)[0], sheet.parent.name.split("-", 1)[1].rsplit("-r", 1)[0]
        s = read_sheet(sheet)
        if not s["complete"]:
            continue  # not (fully) reviewed: it keeps only the automatic score of table 5.2
        per_conf[(case, model)].append((s["req"], s["tot"], len(s["claims"]), s["agree"], s["req_in"], s["rows_in"]))
        done.append(sheet.parent.name)
    total = len(sheets)
    if not done:
        return (f"> **[PENDIENTE: revisión humana. Ninguna de las {total} hojas de W1 a W3 está marcada todavía, "
                "y las cifras del capítulo son las de la puntuación automática (tabla 5.2).]**")
    if len(done) == total:
        lead = (f"Se revisaron las {total} hojas de W1 a W3. La tabla 5.1 resume los resultados confirmados por la "
                "revisión humana.")
    else:
        lead = (f"> **[PENDIENTE: revisión humana incompleta, {len(done)} de {total} hojas de W1 a W3 marcadas.]**"
                "\n\nLa tabla 5.1 resume los resultados confirmados en las hojas ya marcadas.")

    def fmt(v: list, d: int = 1, of: int | None = None, unit: str = "") -> str:
        """Same style as table 5.1: mean [min–max], a constant shown once, bounds with the mean's decimals."""
        v = [x for x in v if x is not None]
        if not v:
            return "—"
        lo, hi, mean = min(v), max(v), sum(v) / len(v)
        rd = 0 if all(x == int(x) for x in v) else d
        total = f" de {of}" if of is not None else ""
        if lo == hi:
            return f"{es(lo, rd)}{unit}{total}"
        if es(lo, rd) == es(hi, rd):  # differ only below the shown precision
            return f"{es(mean, d)}{unit}{total}"
        return f"{es(mean, d)} ({es(lo, rd)}-{es(hi, rd)}){unit}{total}"

    rank = lambda k: (k[0], ORDER.index(k[1]) if k[1] in ORDER else len(ORDER), k[1])
    out = [lead + " Sigue el mismo formato que la tabla 5.2.", "",
           "**Tabla 5.1 Resultados confirmados por la revisión humana**", "",
           "| Caso | Modelo | Exigidos confirmados | Todos confirmados | Afirmaciones prohibidas | "
           "Acuerdo automático-humano (veredictos decisivos) |", "|---|---|---|---|---:|---:|"]
    for (case, model), v in sorted(per_conf.items(), key=lambda kv: rank(kv[0])):
        out.append(f"| {case} | {MODEL.get(model, model)} | {fmt([x[0] for x in v], of=v[0][4])} | "
                   f"{fmt([x[1] for x in v], of=v[0][5])} | {fmt([x[2] for x in v])} | "
                   f"{fmt([x[3] for x in v], 0, unit=' %')} |")
    return "\n".join(out)


out = (drafts / "05-resultados.plantilla.md").read_text(encoding="utf-8")
fills = {"{{TABLA_REPETICIONES}}": "\n".join(table), "{{TABLA_COSTE}}": "\n".join(cost), "{{COBERTURA}}": coverage,
         "{{CITAS}}": citations, "{{RAPIDEZ}}": speed, "{{ENERGIA}}": energy, "{{VARIACION}}": variation}
fills |= {f"{{{{ESTILO:{m}}}}}": s for m, s in styles.items()}
fills["{{EJECUCIONES}}"] = f"{len(rows)} ejecuciones de triaje"
fills["{{EJECUCIONES_W4B}}"] = f"{len(rows_w4b)} ejecuciones"
fills["{{CAMPOS}}"] = fields_sentence()
if len(sys.argv) > 3:  # W4b runs without a report, counted from their links (the CSV only has runs with a report)
    w4b_failed = sum(1 for d in w4b_dirs(Path(sys.argv[3])) if not (d / "score.json").is_file())
    fills["{{W4B_SIN_INFORME}}"] = (f", y otras {WORD.get(w4b_failed, w4b_failed)} de la prueba con instrucciones "
                                    "insertadas, como se explica en el apartado 5.4" if w4b_failed else "")
out = re.sub(r"\{\{ESTILO:[^}]+\}\}", lambda m: fills.get(m.group(0), "[sin ejecuciones]"), out)
for k, v in fills.items():
    out = out.replace(k, v)
NEED_RESULTS = {"{{TABLA_REVISION}}", "{{TABLA_INYECCION}}", "{{INYECCION_RESUMEN}}", "{{TABLA_ROLES}}",
                "{{ROLES_RESUMEN}}", "{{W4B_SIN_INFORME}}", "{{SUPLEMENTARIA}}"}
if len(sys.argv) > 3:
    results = Path(sys.argv[3])
    reviewed = review_table(results)
    roles, roles_text = roles_table(results)
    for k, v in {"{{TABLA_REVISION}}": reviewed, "{{TABLA_INYECCION}}": injection_table(results),
                 "{{INYECCION_RESUMEN}}": injection_summary(results), "{{SUPLEMENTARIA}}": supplementary(results),
                 "{{TABLA_ROLES}}": roles,
                 "{{ROLES_RESUMEN}}": roles_text}.items():
        out = out.replace(k, v)
    print("\n" + reviewed)
left = sorted(set(re.findall(r"\{\{[A-Z_0-9]+(?::[^}]+)?\}\}", out)) - NEED_RESULTS)
if left:
    sys.exit(f"sin rellenar: {left}")
(drafts / "05-resultados.md").write_text(out, encoding="utf-8")
print("\n".join(table)); print(); print("\n".join(cost)); print()
print(coverage, citations, styles, speed, energy, variation, sep="\n")
