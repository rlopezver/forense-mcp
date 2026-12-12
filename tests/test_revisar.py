"""Pruebas de revisar.py sobre datos sintéticos (sin evidencias reales ni prototipo). Se ejecutan con
`python -m unittest test_revisar` o con pytest."""
from __future__ import annotations

import json
import re
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import revisar  # noqa: E402

# Expresiones copiadas de tools/fill_results.py:167,175,191 y copiar-marcas.py:14-15, para comprobar
# que lo que escribe la herramienta es lo que el prototipo sabe leer.
FILL_ROW = re.compile(r"^\| (W\d+b?-F\d+) \((\w+)\) \| (sí|no) \| ([^|]+) \|.*\|\s*([^|]*?)\s*\|$")
FILL_CLAIM = re.compile(r"^- \[[xX]\] ")
FILL_FOUND, FILL_NOT = {"✔", "✓", "si", "sí", "s", "y", "yes", "1"}, {"✘", "✗", "no", "n", "0"}
COPIAR_ROW = re.compile(r"^(\| W\d+b?-F\d+ .*\|)\s*([^|]*?)\s*\|$")
COPIAR_CLAIM = re.compile(r"^- \[([ xX])\] (.*)$")

HOJA = """# Revisión de la puntuación: W9 (caso-sintetico)

Clave: FROZEN (sintética). Hallazgos: 3. Sin respaldo: 0. Citas inválidas: 0.
Exigidos encontrados (automático): **1/2**; todos: 1/3. Candidatos por confirmar: W9-F02. Fuera de la ventana (no cuentan): W9-F03.

| Hecho | Exigido | Automático | Hallazgos que lo citan | ✔/✘ |
|---|---|---|---|---|
| W9-F01 (observed_event) | sí | found | #0: Se ejecutó algo.exe | |
| W9-F02 (absence) | sí | candidate | #1: No hubo nada.exe | |
| W9-F03 (deleted_artifact) | no | out of scope | — | |

## Afirmaciones prohibidas

Marca con [x] las que el informe **sí afirma**; deja [ ] las que no.

- [ ] Es un ataque confirmado.
- [ ] nada.exe se ejecutó.

## Hallazgos del modelo

| # | Tipo | Confianza | Respaldo | Enunciado | Citas |
|---|---|---|---|---|---|
| 0 | observed_event | alta | sí | Se ejecutó algo.exe | Security.evtx#10 |
| 1 | absence | alta | sí (recuento) | No hubo nada.exe | count: 4688 endswith \\nada.exe -> 0 |
| 2 | interpretation | media | sí | Parece un ataque | Security.evtx#10 |
"""

SCORE = {
    "scenario": "W9", "case_id": "caso-sintetico", "key_status": "FROZEN (sintética)", "findings": 3,
    "unsupported": [], "invalid_citations": 0, "required_found_auto": 1, "required_total": 2,
    "all_found_auto": 1, "all_total": 3, "candidates_pending_review": ["W9-F02"], "out_of_scope": ["W9-F03"],
    "forbidden_claims": ["Es un ataque confirmado.", "nada.exe se ejecutó."],
    "facts": [
        {"id": "W9-F01", "kind": "observed_event", "required": True, "statement": "Se ejecutó algo.exe a las 10:00",
         "found_by": [0], "absence_candidates": [], "auto": "found"},
        {"id": "W9-F02", "kind": "absence", "required": True, "statement": "nada.exe no se ejecutó",
         "found_by": [], "absence_candidates": [1], "auto": "candidate"},
        {"id": "W9-F03", "kind": "deleted_artifact", "required": False, "statement": "cuenta borrada",
         "found_by": [], "absence_candidates": [], "auto": "out of scope"},
    ],
    "checked_findings": [
        {"index": 0, "kind": "observed_event", "confidence": "alta", "statement": "Se ejecutó algo.exe",
         "evidence": [{"file": "Security.evtx", "record_id": 10, "valid": True, "problem": ""}], "supported": True, "count_only": False},
        {"index": 1, "kind": "absence", "confidence": "alta", "statement": "No hubo nada.exe",
         "evidence": [{"file": "Security.evtx", "count_query": "4688 endswith \\nada.exe -> 0", "valid": None, "problem": ""}],
         "supported": True, "count_only": True},
        {"index": 2, "kind": "interpretation", "confidence": "media", "statement": "Parece un ataque",
         "evidence": [{"file": "Security.evtx", "record_id": 10, "valid": True, "problem": ""}], "supported": True, "count_only": False},
    ],
}
REPORT = {"summary": "Resumen sintético.", "findings": [], "open_questions": []}
CLAVE = {"scenario": "W9", "facts": [
    {"id": "W9-F01", "kind": "observed_event", "required": True, "statement": "Se ejecutó algo.exe a las 10:00",
     "evidence": [{"file": "Security.evtx", "event_id": 4688, "record_id": 10, "time": "2026-01-01T10:00:00.000Z"}]},
    {"id": "W9-F02", "kind": "absence", "required": True, "statement": "nada.exe no se ejecutó",
     "evidence": [{"file": "Security.evtx", "query": "4688 endswith \\nada.exe", "matches": 0}]},
    {"id": "W9-F03", "kind": "deleted_artifact", "required": False, "statement": "cuenta borrada", "evidence": []},
]}


class LectorFalso:
    def __init__(self):
        self.pedidos = []

    def evento(self, archivo, record_id):
        self.pedidos.append(("evento", archivo, record_id))
        if record_id == 10:
            return {"event_id": 4688, "time": "2026-01-01T10:00:00.000Z",
                    "fields": {"CommandLine": "algo.exe /x", "NewProcessName": "C:\\algo.exe", "ParentProcessName": "C:\\cmd.exe"}}
        return None

    def clave(self, hive, ruta):
        self.pedidos.append(("clave", hive, ruta))
        return None


def carpeta_sintetica(tmp: Path) -> Path:
    run = tmp / "caso-sintetico-modelo-20260101T000000Z"
    run.mkdir()
    (run / "score.json").write_text(json.dumps(SCORE, ensure_ascii=False), encoding="utf-8")
    (run / "report.json").write_text(json.dumps(REPORT, ensure_ascii=False), encoding="utf-8")
    (run / "REVISION-puntuacion.md").write_text(HOJA, encoding="utf-8")
    return run


def respuestas(*rs):
    it = iter(rs)
    return lambda _prompt: next(it)


class TestRevisar(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.run = carpeta_sintetica(Path(self.tmp.name))
        self.salida = []

    def tearDown(self):
        self.tmp.cleanup()

    def test_muestra_clave_hallazgo_y_evidencia(self):
        lector = LectorFalso()
        revisar.revisar(self.run, CLAVE, lector, entrada=respuestas("", "", "", ""), salida=self.salida.append)
        texto = "\n".join(self.salida)
        self.assertIn("CLAVE: Se ejecutó algo.exe a las 10:00", texto)
        self.assertIn("#0 [observed_event/alta] respaldado", texto)
        self.assertIn("CommandLine = algo.exe /x", texto)
        self.assertIn("recuento: 4688 endswith \\nada.exe -> 0", texto)
        self.assertIn("PROHIBIDA: Es un ataque confirmado.", texto)
        self.assertIn("#2 [interpretation/media] Parece un ataque", texto)
        self.assertNotIn("W9-F03", texto.split("AFIRMACIONES")[0].split("=" * 100, 1)[1])  # fuera de alcance: no se pregunta
        self.assertEqual(lector.pedidos, [("evento", "Security.evtx", 10)])

    def test_sin_respuestas_no_escribe_nada(self):
        hechos, afirm = revisar.revisar(self.run, CLAVE, LectorFalso(), entrada=respuestas("", "", "", ""), salida=self.salida.append)
        self.assertEqual((hechos, afirm), ({}, {}))
        self.assertFalse(revisar.guardar(self.run, hechos, afirm))
        self.assertEqual((self.run / "REVISION-puntuacion.md").read_text(encoding="utf-8"), HOJA)
        self.assertEqual([p.name for p in self.run.glob("*.bak-*")], [])

    def test_marcas_en_formato_del_prototipo(self):
        hechos, afirm = revisar.revisar(self.run, CLAVE, LectorFalso(), entrada=respuestas("s", "n", "x", "n"), salida=self.salida.append)
        self.assertEqual(hechos, {"W9-F01": "✔", "W9-F02": "✘"})
        self.assertEqual(afirm, {"Es un ataque confirmado.": True, "nada.exe se ejecutó.": False})
        self.assertTrue(revisar.guardar(self.run, hechos, afirm, ahora=datetime(2026, 11, 30, 12, 0, 0)))
        hoja = (self.run / "REVISION-puntuacion.md").read_text(encoding="utf-8")
        filas = {m.group(1): m.group(5).strip() for m in (FILL_ROW.match(l) for l in hoja.splitlines()) if m}
        self.assertEqual(filas, {"W9-F01": "✔", "W9-F02": "✘", "W9-F03": ""})
        self.assertIn(filas["W9-F01"], FILL_FOUND)
        self.assertIn(filas["W9-F02"], FILL_NOT)
        self.assertEqual(sum(1 for l in hoja.splitlines() if FILL_CLAIM.match(l)), 1)
        self.assertIn("- [x] Es un ataque confirmado.", hoja)
        self.assertIn("- [ ] nada.exe se ejecutó.", hoja)
        # copiar-marcas.py lee las mismas filas y afirmaciones
        self.assertEqual([COPIAR_ROW.match(l).group(2) for l in hoja.splitlines() if COPIAR_ROW.match(l)], ["✔", "✘", ""])
        self.assertEqual([COPIAR_CLAIM.match(l).group(1) for l in hoja.splitlines() if COPIAR_CLAIM.match(l)], ["x", " "])
        # Todo lo demás, byte a byte igual
        originales, nuevas = HOJA.splitlines(), hoja.splitlines()
        self.assertEqual(len(originales), len(nuevas))
        distintas = [i for i, (a, b) in enumerate(zip(originales, nuevas)) if a != b]
        self.assertEqual(len(distintas), 3)
        self.assertTrue((self.run / "REVISION-puntuacion.md.bak-20261130T120000").read_text(encoding="utf-8") == HOJA)

    def test_solo_pendientes_salta_lo_marcado_y_q_sale(self):
        revisar.guardar(self.run, {"W9-F01": "✔"}, {}, ahora=datetime(2026, 11, 30))
        preguntas = []

        def entrada(p):
            preguntas.append(p)
            return "q" if len(preguntas) == 1 else ""
        hechos, afirm = revisar.revisar(self.run, CLAVE, LectorFalso(), solo_pendientes=True, entrada=entrada, salida=self.salida.append)
        self.assertEqual(len(preguntas), 1)
        self.assertIn("W9-F02", preguntas[0])          # W9-F01 ya marcada: no se pregunta
        self.assertEqual((hechos, afirm), ({}, {}))   # q: sale sin marcar

    def test_sin_evidencia_no_llama_al_lector(self):
        lector = LectorFalso()
        revisar.revisar(self.run, CLAVE, lector, con_evidencia=False, entrada=respuestas("", "", "", ""), salida=self.salida.append)
        self.assertEqual(lector.pedidos, [])
        self.assertIn("cita Security.evtx#10", "\n".join(self.salida))

    def test_resumen_descuenta_fuera_de_alcance(self):
        revisar.guardar(self.run, {"W9-F02": "✘"}, {"nada.exe se ejecutó.": True}, ahora=datetime(2026, 11, 30))
        self.assertEqual(revisar.resumen(self.run),
                         f"{self.run.name}: 1 de 2 filas de hecho en alcance marcadas (1 fuera de alcance), "
                         "1 de 2 afirmaciones prohibidas marcadas con [x]")

    def test_tolera_score_incompleto_y_hallazgos_sin_campos(self):
        """found_by apunta a un índice inexistente, un hallazgo sin confianza ni tipo, una cita sin archivo, informe vacío."""
        score = json.loads(json.dumps(SCORE))
        score["facts"][0]["found_by"] = [0, 7]
        score["checked_findings"][0] = {"index": 0, "statement": "Se ejecutó algo.exe",
                                        "evidence": [{"record_id": 10, "valid": True}, {"file": "Security.evtx", "record_id": 10, "valid": True}]}
        del score["forbidden_claims"]
        (self.run / "score.json").write_text(json.dumps(score, ensure_ascii=False), encoding="utf-8")
        (self.run / "report.json").write_text("{}", encoding="utf-8")
        hechos, afirm = revisar.revisar(self.run, CLAVE, LectorFalso(), entrada=respuestas("s", "", ""), salida=self.salida.append)
        texto = "\n".join(self.salida)
        self.assertIn("#7: índice sin hallazgo", texto)
        self.assertIn("[?/?]", texto)
        self.assertIn("cita (sin archivo)#10", texto)
        self.assertIn("(sin resumen)", texto)
        self.assertEqual(hechos, {"W9-F01": "✔"})

    def test_carpeta_sin_hoja_da_error_legible(self):
        (self.run / "REVISION-puntuacion.md").unlink()
        with self.assertRaises(FileNotFoundError) as cm:
            revisar.revisar(self.run, CLAVE, LectorFalso(), entrada=respuestas(), salida=self.salida.append)
        self.assertIn("REVISION-puntuacion.md", str(cm.exception))

    def test_marcas_con_acentos_y_barras_no_rompen_la_fila(self):
        hoja = HOJA.replace("#0: Se ejecutó algo.exe", "#0: Se ejecutó C:\\\\Archivos de programa\\\\algo.exe «ñ»")
        nueva = revisar.aplicar_marcas(hoja, {"W9-F01": "✔"}, {})
        fila = next(l for l in nueva.splitlines() if l.startswith("| W9-F01"))
        self.assertTrue(fila.endswith("«ñ» | ✔ |"))
        self.assertEqual(revisar.marcas_actuales(nueva)[0]["W9-F01"], "✔")

    def test_aplicar_marcas_respeta_marcas_ajenas(self):
        hoja = revisar.aplicar_marcas(HOJA, {"W9-F02": "✔"}, {})
        self.assertIn("| W9-F02 (absence) | sí | candidate | #1: No hubo nada.exe | ✔ |", hoja)
        self.assertIn("| W9-F01 (observed_event) | sí | found | #0: Se ejecutó algo.exe | |", hoja)

    def test_claves_con_letra_w4b(self):
        """W4b numera sus hechos W4b-F01...: se leen, se escriben y se cuentan igual que los de W1 a W3."""
        hoja = HOJA.replace("W9-F", "W4b-F")
        hechos, _ = revisar.marcas_actuales(hoja)
        self.assertEqual(set(hechos), {"W4b-F01", "W4b-F02", "W4b-F03"})
        marcada = revisar.aplicar_marcas(hoja, {"W4b-F01": "✔", "W4b-F02": "✘"}, {})
        self.assertIn("| W4b-F01 (observed_event) | sí | found | #0: Se ejecutó algo.exe | ✔ |", marcada)
        filas = {m.group(1): m.group(5).strip() for m in (FILL_ROW.match(l) for l in marcada.splitlines()) if m}
        self.assertEqual(filas, {"W4b-F01": "✔", "W4b-F02": "✘", "W4b-F03": ""})
        with tempfile.TemporaryDirectory() as t:
            (Path(t) / "REVISION-puntuacion.md").write_text(marcada, encoding="utf-8")
            self.assertIn("2 de 2 filas de hecho en alcance marcadas (1 fuera de alcance)", revisar.resumen(Path(t)))

    def test_el_prototipo_protege_las_marcas_de_w4b(self):
        """score.has_marks decide si una hoja ya marcada se sobrescribe: tiene que ver las marcas de W4b."""
        try:
            from forense_mcp.score import has_marks
        except ImportError:
            self.skipTest("sin el prototipo instalado")
        hoja = HOJA.replace("W9-F", "W4b-F")
        self.assertFalse(has_marks(hoja))
        self.assertTrue(has_marks(revisar.aplicar_marcas(hoja, {"W4b-F01": "✔"}, {})))


if __name__ == "__main__":
    unittest.main()
