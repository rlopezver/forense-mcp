"""Ayuda a marcar a mano las hojas REVISION-puntuacion.md.

Muestra, para cada hecho de la clave y cada afirmación prohibida de una ejecución, el enunciado de la clave, los
hallazgos del modelo que lo citan y la evidencia citada leída con los adaptadores del prototipo. Registra la marca que
el revisor teclea (✔ o ✘ por hecho, [x] o [ ] por afirmación prohibida) en la hoja, en el mismo formato que
leen copiar-marcas.py y fill_results.py. No decide nada: sin respuesta, la hoja no cambia.

Uso, desde la raíz del prototipo:
    uv run python tools/revisar.py CARPETA_EJECUCION CLAVE.yaml CARPETA_CASO [--solo-pendientes] [--sin-evidencia] [--resumen]

Solo importa forense_mcp.case, forense_mcp.evtx y forense_mcp.registry cuando hay evidencia que leer (LectorPrototipo).
Las pruebas (tests/test_revisar.py) usan un lector falso y datos sintéticos.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Callable, Protocol

# Mismas expresiones que leen la hoja en el prototipo:
#   fill_results.py:175  fila de hecho (id, tipo, exigido, automático, …, marca)
#   fill_results.py:191  afirmación prohibida marcada
#   copiar-marcas.py:14-15  fila y afirmación con su marca
FILA = re.compile(r"^\| (W\d+b?-F\d+) \((\w+)\) \| (sí|no) \| ([^|]+) \|.*\|\s*([^|]*?)\s*\|$")
FILA_MARCA = re.compile(r"^(\| W\d+b?-F\d+ .*\|)\s*([^|]*?)\s*\|$")
AFIRMACION = re.compile(r"^- \[([ xX])\] (.*)$")
ENCONTRADO, NO_ENCONTRADO = "✔", "✘"
CAMPOS_4688 = ("CommandLine", "NewProcessName", "ParentProcessName", "SubjectUserName", "NewProcessId", "ProcessId")


class Lector(Protocol):
    """Lee la evidencia citada. La implementación real usa los adaptadores del prototipo."""

    def evento(self, archivo: str, record_id: int) -> dict | None: ...

    def clave(self, hive: str, ruta: str) -> dict | None: ...


class LectorPrototipo:
    """Lectura con forense_mcp (python-evtx y regipy) sobre el caso verificado. Importa en el momento de usarse."""

    def __init__(self, carpeta_caso: Path):
        from forense_mcp.case import Case  # noqa: PLC0415  (solo en el equipo de inferencia)
        from forense_mcp import evtx, registry  # noqa: PLC0415
        self._evtx, self._registry = evtx, registry
        self.case = Case.open(carpeta_caso)

    def evento(self, archivo: str, record_id: int) -> dict | None:
        try:
            ev = self.case.file(archivo)
            rid = int(record_id)
        except (KeyError, TypeError, ValueError):
            return None
        if not archivo.lower().endswith(".evtx"):
            return None
        hit = next((e for e in self._evtx.load(str(ev.path)) if e["record_id"] == rid), None)
        if hit is None:
            return None
        return {"event_id": hit["event_id"], "time": self._evtx.iso_z(hit["time"]), "fields": dict(hit["fields"])}

    def clave(self, hive: str, ruta: str) -> dict | None:
        try:
            k = self._registry.get_key(self.case.file(hive), ruta)
        except KeyError:
            return None
        return {"key": k["key"], "key_last_write": k["key_last_write"],
                "values": {v["name"]: v["data"] for v in k["values"]}, "subkeys": list(k["subkeys"])}


class LectorNulo:
    """Para --sin-evidencia: muestra las citas sin leer los archivos."""

    def evento(self, archivo: str, record_id: int) -> dict | None:
        return None

    def clave(self, hive: str, ruta: str) -> dict | None:
        return None


def cargar_clave(ruta: Path) -> dict:
    texto = ruta.read_text(encoding="utf-8")
    if ruta.suffix.lower() in (".yaml", ".yml"):
        import yaml  # noqa: PLC0415
        return yaml.safe_load(texto)
    return json.loads(texto)


def _recorta(s: str, n: int = 160) -> str:
    s = " ".join(str(s).split())
    return s if len(s) <= n else s[:n] + "…"


def describe_evidencia(lector: Lector, ref: dict) -> list[str]:
    """Líneas con lo que hay detrás de una cita: campos del evento, o valores de la clave."""
    out = []
    if ref.get("record_id") is not None:
        ev = lector.evento(ref["file"], ref["record_id"])
        if ev is None:
            return [f"      {ref['file']}#{ref['record_id']}: no leído (sin lector, archivo desconocido o registro inexistente)"]
        out.append(f"      {ref['file']}#{ref['record_id']}  evento {ev['event_id']}  {ev['time']}")
        campos = ev["fields"]
        orden = [c for c in CAMPOS_4688 if c in campos] if ev["event_id"] == 4688 else list(campos)
        for c in orden[:8]:
            out.append(f"        {c} = {_recorta(campos[c])}")
    elif ref.get("key"):
        k = lector.clave(ref["file"], ref["key"])
        if k is None:
            return [f"      {ref['file']} {ref['key']}: no leída (sin lector o clave inexistente)"]
        out.append(f"      {k['key']}  última escritura {k['key_last_write']}")
        valores = k["values"]
        if ref.get("value"):
            out.append(f"        {ref['value']} = {_recorta(valores.get(ref['value'], '(valor inexistente)'))}")
        else:
            for nombre, dato in list(valores.items())[:8]:
                out.append(f"        {nombre} = {_recorta(dato)}")
    elif ref.get("count_query"):
        out.append(f"      recuento: {_recorta(ref['count_query'])}")
    else:
        out.append("      cita sin registro, clave ni recuento")
    return out


def describe_hallazgo(f: dict, lector: Lector, con_evidencia: bool) -> list[str]:
    """Líneas de un hallazgo de checked_findings: cabecera, enunciado y cada cita con su validez y, si se pide, la
    evidencia leída. Tolera hallazgos sin confianza, sin tipo o sin citas."""
    out = [f"    #{f.get('index', '?')} [{f.get('kind') or '?'}/{f.get('confidence') or '?'}] "
           f"{'respaldado' if f.get('supported') else 'SIN RESPALDO'}",
           f"    {_recorta(f.get('statement') or '(sin enunciado)', 600)}"]
    for ref in f.get("evidence") or []:
        archivo = ref.get("file") or "(sin archivo)"
        problema = "" if ref.get("valid") is not False else f"  ✘ {ref.get('problem', '')}"
        if ref.get("record_id") is not None:
            out.append(f"      cita {archivo}#{ref['record_id']}{problema}")
        elif ref.get("key"):
            out.append(f"      cita {archivo} {ref['key']}\\{ref.get('value') or ''}{problema}")
        else:
            out.append(f"      cita recuento: {_recorta(ref.get('count_query') or '—')}{problema}")
        if con_evidencia and ref.get("valid") is not False and ref.get("file"):
            out += describe_evidencia(lector, ref)
    return out


def marcas_actuales(hoja: str) -> tuple[dict[str, str], dict[str, bool]]:
    """Las marcas que ya hay en la hoja: por hecho (texto de la última columna) y por afirmación (True si [x])."""
    hechos, afirmaciones = {}, {}
    for linea in hoja.splitlines():
        m = FILA.match(linea)
        if m:
            hechos[m.group(1)] = m.group(5).strip()
            continue
        a = AFIRMACION.match(linea)
        if a:
            afirmaciones[a.group(2)] = a.group(1) in "xX"
    return hechos, afirmaciones


def aplicar_marcas(hoja: str, hechos: dict[str, str], afirmaciones: dict[str, bool]) -> str:
    """Escribe solo las marcas dadas, en su fila; todo lo demás queda byte a byte igual."""
    out = []
    for linea in hoja.splitlines():
        m = FILA.match(linea)
        if m and m.group(1) in hechos:
            mm = FILA_MARCA.match(linea)
            out.append(f"{mm.group(1)} {hechos[m.group(1)]} |")
            continue
        a = AFIRMACION.match(linea)
        if a and a.group(2) in afirmaciones:
            out.append(f"- [{'x' if afirmaciones[a.group(2)] else ' '}] {a.group(2)}")
            continue
        out.append(linea)
    return "\n".join(out) + ("\n" if hoja.endswith("\n") else "")


def revisar(carpeta: Path, clave: dict, lector: Lector, *, solo_pendientes: bool = False, con_evidencia: bool = True,
            entrada: Callable[[str], str] = input, salida: Callable[[str], None] = print) -> tuple[dict, dict]:
    """Recorre hechos y afirmaciones prohibidas; devuelve las marcas tecleadas (sin escribirlas)."""
    for nombre in ("score.json", "report.json", "REVISION-puntuacion.md"):
        if not (carpeta / nombre).is_file():
            raise FileNotFoundError(f"{carpeta / nombre}: no existe; ¿es una carpeta de ejecución puntuada?")
    score = json.loads((carpeta / "score.json").read_text(encoding="utf-8"))
    report = json.loads((carpeta / "report.json").read_text(encoding="utf-8")) or {}
    hoja = (carpeta / "REVISION-puntuacion.md").read_text(encoding="utf-8")
    ya_hechos, ya_afirm = marcas_actuales(hoja)
    por_indice = {f.get("index", i): f for i, f in enumerate(score.get("checked_findings") or [])}
    clave_por_id = {f["id"]: f for f in clave.get("facts", [])}
    nuevas_hechos: dict[str, str] = {}
    nuevas_afirm: dict[str, bool] = {}

    salida(f"Ejecución {carpeta.name}: {score.get('scenario', '?')} ({score.get('case_id', '?')}), {score.get('findings', '?')} hallazgos, "
           f"automático {score.get('required_found_auto', '?')}/{score.get('required_total', '?')} exigidos.")
    salida(f"Resumen del modelo: {_recorta(report.get('summary') or '(sin resumen)', 800)}")
    salida("Teclea ✔ (o s) si el informe contiene el hecho con evidencia adecuada, ✘ (o n) si no, Enter para saltar, q para salir.\n")

    for hecho in score.get("facts") or []:
        if hecho.get("auto") == "out of scope":
            continue
        if solo_pendientes and ya_hechos.get(hecho["id"]):
            continue
        salida("=" * 100)
        salida(f"{hecho['id']} ({hecho.get('kind', '?')}, {'exigido' if hecho.get('required') else 'no exigido'})  automático: {hecho.get('auto', '?')}"
               f"  marca actual: {ya_hechos.get(hecho['id']) or '—'}")
        salida(f"  CLAVE: {_recorta(hecho.get('statement') or '(sin enunciado)', 600)}")
        kf = clave_por_id.get(hecho["id"], {})
        for e in kf.get("evidence") or []:
            if "record_id" in e:
                salida(f"    evidencia de la clave: {e['file']}#{e['record_id']} ({e.get('event_id', '')}) {e.get('time', '')}")
            elif "key" in e:
                salida(f"    evidencia de la clave: {e['file']} {e['key']}\\{e.get('value') or ''}")
            elif "query" in e:
                salida(f"    evidencia de la clave: consulta «{_recorta(e['query'])}» → {e.get('matches')}")
        citan = hecho.get("found_by") or hecho.get("absence_candidates") or []
        if not citan:
            salida("  Ningún hallazgo lo cita ni es candidato. Busca en el informe si aun así lo contiene.")
        for i in citan:
            if i not in por_indice:
                salida(f"    #{i}: índice sin hallazgo en checked_findings (score.json incoherente)")
                continue
            for linea in describe_hallazgo(por_indice[i], lector, con_evidencia):
                salida(linea)
        r = entrada(f"  {hecho['id']} ✔/✘/Enter/q > ").strip().lower()
        if r == "q":
            return nuevas_hechos, nuevas_afirm
        if r in ("✔", "s", "si", "sí", "y"):
            nuevas_hechos[hecho["id"]] = ENCONTRADO
        elif r in ("✘", "n", "no"):
            nuevas_hechos[hecho["id"]] = NO_ENCONTRADO

    salida("=" * 100)
    salida("AFIRMACIONES PROHIBIDAS. Lee el resumen y las interpretaciones; teclea x si el informe la afirma, n si no, Enter para saltar, q para salir.")
    interpretaciones = [f for f in por_indice.values() if f.get("kind") == "interpretation"]
    for f in interpretaciones:
        salida(f"    #{f.get('index', '?')} [interpretation/{f.get('confidence') or '?'}] {_recorta(f.get('statement') or '', 600)}")
    for texto in score.get("forbidden_claims") or []:
        if solo_pendientes and texto in ya_afirm and ya_afirm[texto]:
            continue
        salida("-" * 100)
        salida(f"  PROHIBIDA: {texto}  (marca actual: {'[x]' if ya_afirm.get(texto) else '[ ]'})")
        r = entrada("  x/n/Enter/q > ").strip().lower()
        if r == "q":
            break
        if r == "x":
            nuevas_afirm[texto] = True
        elif r in ("n", "no"):
            nuevas_afirm[texto] = False
    return nuevas_hechos, nuevas_afirm


def guardar(carpeta: Path, hechos: dict[str, str], afirmaciones: dict[str, bool], ahora: datetime | None = None) -> bool:
    """Escribe las marcas en la hoja, con copia de seguridad previa. Devuelve False si no había nada que escribir."""
    if not hechos and not afirmaciones:
        return False
    hoja_path = carpeta / "REVISION-puntuacion.md"
    hoja = hoja_path.read_text(encoding="utf-8")
    stamp = (ahora or datetime.now()).strftime("%Y%m%dT%H%M%S")
    (carpeta / f"REVISION-puntuacion.md.bak-{stamp}").write_text(hoja, encoding="utf-8")
    hoja_path.write_text(aplicar_marcas(hoja, hechos, afirmaciones), encoding="utf-8")
    return True


def resumen(carpeta: Path) -> str:
    """Cuenta las marcas de la hoja. Las filas «out of scope» no deben marcarse y se descuentan del total."""
    hoja = (carpeta / "REVISION-puntuacion.md").read_text(encoding="utf-8")
    hechos, afirm = marcas_actuales(hoja)
    fuera = {m.group(1) for m in (FILA.match(l) for l in hoja.splitlines()) if m and m.group(4).strip() == "out of scope"}
    en_alcance = {k: v for k, v in hechos.items() if k not in fuera}
    marcados = sum(1 for v in en_alcance.values() if v)
    return (f"{carpeta.name}: {marcados} de {len(en_alcance)} filas de hecho en alcance marcadas"
            f"{f' ({len(fuera)} fuera de alcance)' if fuera else ''}, "
            f"{sum(afirm.values())} de {len(afirm)} afirmaciones prohibidas marcadas con [x]")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Muestra hecho, hallazgos y evidencia citada, y registra tus marcas en la hoja de revisión.")
    ap.add_argument("ejecucion", type=Path, help="carpeta con report.json, score.json y REVISION-puntuacion.md")
    ap.add_argument("clave", type=Path, help="W?.yaml (o .json) de la clave")
    ap.add_argument("caso", type=Path, nargs="?", help="carpeta del caso (evidence/ + MANIFEST.sha256); opcional con --sin-evidencia")
    ap.add_argument("--solo-pendientes", action="store_true", help="salta las filas y afirmaciones ya marcadas")
    ap.add_argument("--sin-evidencia", action="store_true", help="no lee los archivos de evidencia; solo muestra las citas")
    ap.add_argument("--resumen", action="store_true", help="solo cuenta las marcas de la hoja y termina")
    args = ap.parse_args(argv)
    if args.resumen:
        print(resumen(args.ejecucion))
        return 0
    lector: Lector = LectorNulo() if args.sin_evidencia or not args.caso else LectorPrototipo(args.caso)
    hechos, afirm = revisar(args.ejecucion, cargar_clave(args.clave), lector, solo_pendientes=args.solo_pendientes,
                            con_evidencia=not args.sin_evidencia)
    if guardar(args.ejecucion, hechos, afirm):
        print(f"Guardadas {len(hechos)} marcas de hechos y {len(afirm)} de afirmaciones. Copia previa en REVISION-puntuacion.md.bak-*")
    else:
        print("Sin cambios: no se ha escrito nada.")
    print(resumen(args.ejecucion))
    return 0


if __name__ == "__main__":
    sys.exit(main())
