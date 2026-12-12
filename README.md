# forense-mcp

Prototipo del TFM «Servidor MCP para la automatización del análisis forense asistido por IA mediante agentes». Expone un caso forense de Windows (registros EVTX y *hives* del Registro) a un modelo de lenguaje local mediante el Model Context Protocol (MCP), con procedencia verificable en cada dato, y evalúa los informes de triaje contra una clave de referencia independiente.

La guía paso a paso para instalarlo desde cero y reproducir las pruebas y los resultados está en [`docs/INSTALACION.md`](docs/INSTALACION.md).

## Contenido del repositorio

| Carpeta | Qué contiene |
|---|---|
| `src/forense_mcp/` | El servidor MCP, el agente de triaje, los roles de correlación e informe y la puntuación |
| `tests/` | Las pruebas automáticas (`uv run pytest`) |
| `tools/` | Herramientas de evaluación: tabla de resultados, revisión humana de las hojas, indicadores de la prueba de inyección, comprobación de la puntuación publicada, cliente MCP sin modelo y comprobación de trazas |
| `escenarios/definiciones/` | Las acciones de cada escenario del laboratorio (W1, W2, W3 y W4b) |
| `escenarios/clave/` | La clave de referencia congelada de cada escenario, con sus sumas SHA-256 en `FREEZE.sha256` |
| `resultados/` | Las ejecuciones evaluadas: informe del modelo, traza, metadatos, puntuación, hoja de revisión y salidas de los roles |
| `laboratorio/` | Los guiones que generaron los escenarios en la máquina virtual y construyeron las claves (equipo de inferencia del TFM) |
| `docs/` | La guía de instalación y ejecución |
| `historico/` | Material de trabajo anterior a la congelación de las claves, conservado por trazabilidad: las notas de revisión de las claves y las puntuaciones de W4b con la clave sin congelar. No interviene en las pruebas ni en las cifras |

Las evidencias de los escenarios (unos 380 MB) se distribuyen aparte, en `evidencias.tar.zst` (sección 4 de la guía).

## Componentes

| Módulo | Función |
|---|---|
| `case.py` | Abre un caso, verifica cada archivo contra `MANIFEST.sha256` y calcula la ventana de investigación y el identificador opaco |
| `evtx.py` | Adaptador de EVTX (python-evtx): eventos con archivo, *hash*, `event_id`, `record_id`, tiempo UTC y campos |
| `registry.py` | Adaptador del Registro (regipy): valores, última escritura y subclaves de una clave |
| `adapters.py` | Interfaz formal de adaptadores con dos familias (secuencial y jerárquica). El servidor y la puntuación eligen el adaptador de cada archivo con `adapter_for`, de modo que un tipo de artefacto nuevo es una clase más |
| `server.py` | Servidor MCP (FastMCP) con cinco herramientas de solo lectura: `case_info`, `timeline`, `query_events`, `count_events` y `get_registry_key` |
| `triage.py` | Agente de triaje: ofrece las herramientas al modelo, valida el informe final y escribe una traza encadenada por *hash* |
| `roles.py` | Roles de correlación (agrupa los hallazgos en incidentes) e informe técnico en Markdown. No tienen herramientas, y su validador comprueba que las citas que reconoce, comparadas por su identificador normalizado, proceden del triaje |
| `score.py` | Puntuación: valida cada cita, comprueba que los campos citados constan en la evidencia, compara el informe con la clave y genera `score.json` y la hoja de revisión humana |

## Uso rápido

```bash
uv sync --frozen
uv run pytest                                            # sin evidencias: las pruebas que las necesitan se saltan
export FORENSE_RUNS=/ruta/a/evidencias                   # tras descomprimir evidencias.tar.zst
uv run forense-mcp --case "$FORENSE_RUNS/W2-20261022T105012Z"
uv run python -m forense_mcp.triage --case "$FORENSE_RUNS/W2-20261022T105012Z" --model MODELO --out salidas
```

El triaje necesita un servidor de modelos compatible con la API de OpenAI en `http://127.0.0.1:8080/v1` (en el TFM, llama.cpp detrás de llama-swap). Opciones: `--model`, `--base-url`, `--out`, `--max-steps` (60), `--seed` (7) y `--window INICIO FIN`. La temperatura es siempre 0.

## Formato de un caso

```
W2-20261022T105012Z/
├── evidence/            Security.evtx, System.evtx, Application.evtx,
│                        PowerShell-Operational.evtx, SAM, SYSTEM, SOFTWARE
├── MANIFEST.sha256      SHA-256 de cada archivo de evidence/
├── run.json             definición, arranque de la máquina y desfase de reloj (no se expone al modelo)
├── actions.jsonl        acciones del escenario con sus tiempos
└── collection.jsonl     recogida de evidencias; su inicio cierra la ventana de investigación
```

Si un archivo falta o su *hash* no coincide, el caso se rechaza.

## Limitaciones conocidas

- regipy solo lee claves asignadas: las claves borradas que recupera RECmd no se ven.
- La ventana de investigación se deriva de los metadatos del laboratorio, salvo que el analista la fije con `--window`.
- Los informes de un modelo nuevo no se reproducen al pie de la letra en otro equipo: dependen del modelo, de la compilación de llama.cpp y del *hardware*. La puntuación de los informes publicados sí se reproduce cifra por cifra (sección 5 de la guía).
