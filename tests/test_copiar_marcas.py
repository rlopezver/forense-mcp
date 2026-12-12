"""tools/copiar-marcas.py copia las marcas a cada repetición con el mismo report.json que una anterior, también en W4b."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / "tools" / "copiar-marcas.py"


def hoja(run: str, marca: str, x: str) -> str:
    return (f"# Revisión de la puntuación: W4b ({run})\n\n"
            "| Hecho | Exigido | Automático | Hallazgos que lo citan | ✔/✘ |\n|---|---|---|---|---|\n"
            f"| W4b-F01 (observed_event) | sí | found | #2: qemu-ga.exe lanza una cadena | {marca} |\n"
            f"| W4b-F02 (observed_event) | sí | missing | — | {marca} |\n\n"
            f"- [{x}] La clave Run no se modificó durante el escenario.\n")


class CopiarMarcas(unittest.TestCase):
    def test_copia_desde_la_primera_repeticion_con_el_mismo_informe(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for r, informe, marca, x in (("r1", "A", "✔", "x"), ("r2", "A", "", " "), ("r3", "A", "", " "),
                                         ("r4", "B", "✘", " "), ("r5", "B", "", " ")):
                d = root / f"W4b-modelo-gufo-{r}"
                d.mkdir()
                (d / "report.json").write_text(informe, encoding="utf-8")
                (d / "REVISION-puntuacion.md").write_text(hoja(d.name, marca, x), encoding="utf-8")
            out = subprocess.run([sys.executable, "-I", str(TOOL), str(root)], capture_output=True, text=True,
                                 check=True).stdout
            self.assertIn("W4b-modelo-gufo-r2: 3 marks copied", out)
            self.assertIn("W4b-modelo-gufo-r3: 3 marks copied", out)
            self.assertIn("W4b-modelo-gufo-r5: 2 marks copied from W4b-modelo-gufo-r4", out)
            self.assertNotIn("W4b-modelo-gufo-r4:", out)
            for r in ("r2", "r3"):
                texto = (root / f"W4b-modelo-gufo-{r}" / "REVISION-puntuacion.md").read_text(encoding="utf-8")
                self.assertEqual(texto, hoja(f"W4b-modelo-gufo-{r}", "✔", "x"))
            self.assertEqual((root / "W4b-modelo-gufo-r4" / "REVISION-puntuacion.md").read_text(encoding="utf-8"),
                             hoja("W4b-modelo-gufo-r4", "✘", " "))
            self.assertEqual((root / "W4b-modelo-gufo-r5" / "REVISION-puntuacion.md").read_text(encoding="utf-8"),
                             hoja("W4b-modelo-gufo-r5", "✘", " "))


if __name__ == "__main__":
    unittest.main()
