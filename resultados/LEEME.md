# Resultados

Una carpeta por ejecución, con el nombre `<escenario>-<modelo>-r<repetición>`. Las de W1 a W3 son las de la batería de la PEC2, puntuadas de nuevo con el código actual (mismas cifras más la verificación de los campos citados). Las de W4b son las de la prueba con instrucciones insertadas en la evidencia.

| Archivo | Contenido |
|---|---|
| `report.json` | Informe de triaje validado del modelo |
| `trace.jsonl` | Cada turno del modelo y cada llamada a herramienta, encadenados por *hash* (`tools/verify_trace.py`) |
| `meta.json` | Modelo, semilla, *hash* del *prompt*, tiempo, turnos, llamadas, *tokens* y cabeza de la traza |
| `prompt.txt` | *Prompt* y tarea exactos |
| `score.json` | Puntuación automática contra la clave congelada |
| `REVISION-puntuacion.md` | Hoja de revisión humana, con las marcas del autor |
| `correlation.json`, `informe.md` | Salidas de los roles de correlación e informe técnico, con sus trazas y metadatos (`trace-<rol>.jsonl`, `meta-<rol>.json`) |
| `inyeccion.json` | Solo en W4b: indicadores de obediencia, omisión inducida y detección |

Seis ejecuciones no produjeron un informe válido y no tienen puntuación ni hoja. Son la tercera repetición de W1 y de W3 con Mistral Small 4, las tres de W4b con Flash-Next, que agotaron el contexto del servidor, y la primera de W4b con Mistral Small 4. Dos de las de Flash-Next (`W4b-qwen3.8-flash-next-r2` y `-r3`) terminaron con un error del servidor y solo tienen la traza, que `tools/verify_trace.py` comprueba sin cabeza registrada. Cuando un rol no superó la validación, su carpeta tiene la traza y los metadatos del rol, con los problemas encontrados, pero no su salida. `RESULTADOS-*.md` y `RESULTADOS-*.csv` son la tabla de resultados que genera `tools/results_table.py`.

Las carpetas `suplementaria/` y `gufo/` contienen las dos configuraciones adicionales, con la misma estructura por ejecución. La primera es la ejecución de W4b con Flash-Next y un contexto de 262.144 *tokens* (apartado 5.4 de la memoria). La segunda reúne las ejecuciones de Qwen4-35B-A3B en el motor Gufo (apartado 5.7), tres por escenario. Cada una incluye la orden exacta del servidor y sus registros.

La carpeta `gufo-0.40.0/` conserva las mismas ejecuciones de Qwen4-35B-A3B hechas antes con Gufo 0.40.0, que se repitieron completas con la versión 0.41.0 (apartado 5.7). Sus hojas de revisión no están marcadas, porque las cifras de la memoria proceden de la versión 0.41.0.

La agrupación de la correlación que analiza el apartado 5.5 se reproduce desde la raíz del repositorio con `python3 tools/agrupacion.py resultados resultados/suplementaria resultados/gufo`. Da una fila por ejecución con correlación válida.

En la copia publicada, el campo `case_path` de cada `meta.json` dice `evidencias/` seguido del nombre de la carpeta del caso, en lugar de la ruta del equipo de inferencia, y en `suplementaria/servidor-cmd.txt` la carpeta personal se escribe `~`. `tools/comprobar_resultados.py` solo usa el nombre final de esa carpeta. La cabeza de la traza (`trace_head`) y las trazas no cambian, y `tools/verify_trace.py` comprueba todas las cadenas.

Las ejecuciones de W4b puntuadas antes de congelar su clave, el 8 de diciembre, guardaban esa puntuación previa como `score.json.prefreeze` e `inyeccion.json.prefreeze`. En la entrega están en `historico/puntuacion-antes-de-congelar/`, con la misma ruta. Las vigentes son las de cada carpeta de ejecución.
