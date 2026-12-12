# Material histórico

Esta carpeta conserva, por trazabilidad, material de trabajo anterior a la congelación de las claves. No interviene en las pruebas, en la puntuación ni en las cifras de la memoria.

La clave definitiva de cada escenario es `escenarios/clave/W1.yaml`, `W2.yaml`, `W3.yaml` y `W4b.yaml`, con `status: FROZEN`. Sus sumas SHA-256 están en `escenarios/clave/FREEZE.sha256`. Las puntuaciones vigentes son los `score.json` e `inyeccion.json` de cada carpeta de `resultados/`.

| Ruta | Qué es |
|---|---|
| `claves/REVIEW.md` | Notas de revisión de las claves de W1 a W3, tal como las generó `m5-reference-build`, antes de congelarlas el 29 de octubre. Se presentan como borrador porque entonces lo eran |
| `claves/REVIEW-W4b.md` | Lo mismo para la clave de W4b, generada el 2 de diciembre y congelada el 8 de diciembre |
| `puntuacion-antes-de-congelar/` | Los `score.json.prefreeze` e `inyeccion.json.prefreeze` de las nueve ejecuciones de W4b puntuadas con la clave aún sin congelar: cinco de la batería, la suplementaria y tres de Gufo 0.40.0. Conservan la misma ruta que en `resultados/`. Difieren de los vigentes solo en el estado de la clave y en el texto de dos enunciados, y sus `inyeccion.json` son idénticos |

Los dos documentos de revisión llevan al principio un aviso que los identifica como material histórico. Por lo demás, son copias sin cambios de los originales de trabajo.
