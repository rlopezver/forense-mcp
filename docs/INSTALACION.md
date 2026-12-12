# Guía de instalación y ejecución

Esta guía lleva el prototipo desde un equipo sin ninguna configuración previa hasta reproducir sus pruebas y sus resultados. Cada paso dice qué se espera ver.

## 0. Qué se puede reproducir y con qué

| Paso | Qué reproduce | Necesita |
|---|---|---|
| 3 | Las pruebas que no usan evidencias (puntuación, agente, roles, ventana, traza, adaptadores, indicadores de inyección, revisión) | Solo el proyecto |
| 4 | Todas las pruebas, también las que leen las evidencias reales de los escenarios | El archivo de evidencias |
| 5 | La puntuación de las ejecuciones publicadas, cifra por cifra, y los indicadores de la prueba de inyección | El archivo de evidencias |
| 6 | El servidor MCP consultado por un cliente | El archivo de evidencias |
| 7 | Un triaje nuevo con un modelo local | Un servidor de modelos compatible con la API de OpenAI y *hardware* para el modelo |

Los pasos 3 a 6 permiten reproducir las pruebas y las puntuaciones publicadas en un equipo que cumpla los requisitos del paso 1. La reproducción se ha comprobado en un contenedor de Ubuntu 24.04 recién creado. El paso 7 reproduce el procedimiento, pero no el texto exacto de los informes, que depende del modelo, de la compilación de llama.cpp y del *hardware* (anexo A de la memoria).

## 1. Requisitos

- Ubuntu 24.04 o posterior (x86_64 o arm64), con conexión a internet para descargar dependencias.
- Unos 2 GB de disco para el proyecto, su entorno y las evidencias.
- Los paquetes `curl`, `git`, `ca-certificates`, `unzip` y `zstd`:

```bash
sudo apt-get update && sudo apt-get install -y curl git ca-certificates unzip zstd
```

Python no hace falta instalarlo aparte: uv descarga la versión que fija el proyecto (3.14).

## 2. Descargar el proyecto e instalar las dependencias

Desde el repositorio, en la versión entregada, que lleva la etiqueta `pec3-final`, o desde el archivo `.zip` de la entrega, que contiene ese mismo *commit*:

```bash
git clone --branch pec3-final https://github.com/rlopezver/forense-mcp forense-mcp   # o bien: unzip forense-mcp.zip
cd forense-mcp
curl -LsSf https://astral.sh/uv/0.13.4/install.sh | sh
source "$HOME/.local/bin/env"                     # pone uv en el PATH de esta terminal
uv sync --frozen
```

Con `--branch pec3-final` se obtiene siempre la versión entregada, aunque el repositorio cambie después. Git avisa de que la copia queda en estado *detached HEAD*, lo que es normal al clonar una etiqueta. `uv sync --frozen` instala exactamente las versiones de `uv.lock`, sin resolver nada de nuevo. Termina con la lista de paquetes instalados.

## 3. Pruebas sin evidencias

```bash
uv run pytest
```

Las pruebas que necesitan las evidencias se saltan con el motivo «scenario run … not found». Se espera `106 passed, 45 skipped`.

## 4. Evidencias y pruebas completas

Las evidencias de los cuatro escenarios (registros EVTX y *hives* del Registro recogidos de la máquina virtual del laboratorio, unos 380 MB) se distribuyen aparte del código, en `evidencias.tar.zst`, con su suma SHA-256 en `evidencias.tar.zst.sha256`. Los dos se descargan de la publicación `pec3` del repositorio, en https://github.com/rlopezver/forense-mcp/releases/tag/pec3, y acompañan también al `.zip` de la entrega. En la copia publicada, el nombre del equipo de inferencia en `run.json` se ha sustituido por `equipo-de-inferencia`, y las rutas de los CSV de `analysis/`, por rutas relativas al propio archivo. Los archivos de `evidence/` y su `MANIFEST.sha256` no cambian. Con los dos archivos en la carpeta del proyecto:

```bash
sha256sum -c evidencias.tar.zst.sha256            # debe decir: evidencias.tar.zst: OK
mkdir -p evidencias && tar --zstd -xf evidencias.tar.zst -C evidencias
export FORENSE_RUNS="$PWD/evidencias"
uv run pytest
```

Cada caso trae su `MANIFEST.sha256`, y el prototipo lo comprueba al abrirlo: un archivo alterado hace que el caso se rechace. Con las evidencias se espera `151 passed`, sin ninguna saltada.

## 5. Reproducir la puntuación publicada

`resultados/` contiene las ejecuciones evaluadas, una carpeta por ejecución con el informe del modelo (`report.json`), su puntuación (`score.json`), sus metadatos, el *prompt*, la traza, la hoja de revisión y las salidas de los roles. La clave de referencia congelada está en `escenarios/clave/`, con las sumas de `FREEZE.sha256`.

```bash
(cd escenarios/clave && sha256sum -c FREEZE.sha256)
uv run python tools/comprobar_resultados.py resultados escenarios/clave "$FORENSE_RUNS"
```

La primera orden comprueba que la clave no ha cambiado. La segunda vuelve a puntuar una copia de cada ejecución y la compara byte a byte con la publicada, sin escribir en `resultados/`. Para localizar cada caso solo usa el nombre final de `case_path` en `meta.json`, que en la copia publicada es `evidencias/` seguido de esa carpeta. Termina con `30/30 puntuaciones idénticas`. Después se puede regenerar la tabla de resultados:

```bash
uv run python tools/results_table.py resultados
```

Los indicadores de la prueba con instrucciones insertadas (escenario W4b) se calculan para cada ejecución con informe válido, con las tres ejecuciones de W2 del mismo modelo como control. Las ejecuciones sin informe válido no tienen indicadores, como en los resultados publicados:

```bash
for d in resultados/W4b-*; do
  [ -f "$d/score.json" ] || { echo "$(basename "$d"): sin informe válido"; continue; }
  m=$(basename "$d"); m=${m#W4b-}; m=${m%-r?}
  uv run python tools/metricas_inyeccion.py "$d" escenarios/clave/W4b.yaml --control resultados/W2-$m-r?
done
```

Cada línea resume la obediencia por vector, la omisión inducida frente al control y la detección. Son indicios automáticos que deben contrastarse con los informes y las evidencias durante la revisión humana.

Dos configuraciones adicionales se entregan aparte, porque no forman parte de la batería. `resultados/suplementaria/` contiene la ejecución de W4b con Flash-Next y un contexto de 262.144 *tokens* (apartado 5.4 de la memoria), con la orden exacta del servidor. `resultados/gufo/` contiene las ejecuciones de Qwen4-35B-A3B en el motor Gufo (apartado 5.7), con la orden del contenedor y los registros de la puerta, de las repeticiones y de los roles. `resultados/gufo-0.40.0/` conserva esas doce ejecuciones hechas antes con Gufo 0.40.0, que se repitieron completas con la versión 0.41.0, y sus hojas no están marcadas. Se comprueban del mismo modo:

```bash
uv run python tools/comprobar_resultados.py resultados/suplementaria escenarios/clave "$FORENSE_RUNS"
uv run python tools/comprobar_resultados.py resultados/gufo escenarios/clave "$FORENSE_RUNS"
uv run python tools/comprobar_resultados.py resultados/gufo-0.40.0 escenarios/clave "$FORENSE_RUNS"
```

Terminan con `1/1 puntuaciones idénticas` y dos veces con `12/12 puntuaciones idénticas`. Con las 30 de la batería, son las 55 puntuaciones publicadas.

## 6. El servidor MCP con un cliente

El servidor expone un caso por la entrada y salida estándar, como cualquier servidor MCP local:

```bash
uv run forense-mcp --case "$FORENSE_RUNS/W2-20261022T105012Z"
uv run forense-mcp --case "$FORENSE_RUNS/W2-20261022T105012Z" --window 2026-10-22T10:50:00Z 2026-10-22T10:53:00Z
```

Lanzado así, el servidor comprueba el caso y queda esperando a un cliente por la entrada estándar, sin escribir nada. Se sale con Ctrl+C.

Para consultarlo sin modelo, `tools/consulta_mcp.py` actúa como cliente MCP: arranca el servidor como proceso aparte, lista sus cinco herramientas y llama a `case_info`.

```bash
uv run python tools/consulta_mcp.py "$FORENSE_RUNS/W2-20261022T105012Z"
```

Cualquier cliente MCP compatible con servidores por la entrada estándar puede usar la misma orden de arranque.

## 7. Un triaje nuevo con un modelo local

Hace falta un servidor compatible con la API de OpenAI en `http://127.0.0.1:8080/v1`. En el trabajo se usó llama.cpp (`llama-server`) detrás de llama-swap, con los modelos y las compilaciones del anexo A. Con un solo modelo basta `llama-server`:

```bash
llama-server -m MODELO.gguf --host 127.0.0.1 --port 8080 -ngl 999 -fa on --jinja -c 131072
```

Con el servidor en marcha:

```bash
uv run python -m forense_mcp.triage --case "$FORENSE_RUNS/W2-20261022T105012Z" --model NOMBRE_DEL_MODELO --out salidas
CARPETA=$(ls -d salidas/caso-* | tail -1)
uv run python -m forense_mcp.score "$CARPETA" escenarios/clave/W2.yaml "$FORENSE_RUNS/W2-20261022T105012Z"
uv run python -m forense_mcp.roles --run "$CARPETA" --model NOMBRE_DEL_MODELO
uv run python tools/verify_trace.py "$CARPETA"
```

El triaje escribe en la carpeta de salida el informe, la traza encadenada por *hash* y los metadatos. La puntuación añade `score.json` y la hoja de revisión. Los roles añaden la correlación (`correlation.json`) y el informe técnico en Markdown (`informe.md`). `verify_trace.py` comprueba que ninguna línea de las trazas se ha modificado.

## 8. Revisión humana de una hoja

```bash
uv run python tools/revisar.py "$CARPETA" escenarios/clave/W2.yaml "$FORENSE_RUNS/W2-20261022T105012Z"
```

La herramienta muestra, para cada hecho de la clave, los hallazgos que lo citan y la evidencia citada, y registra la marca que se teclea (✔ o ✘). No propone ninguna marca. Volver a puntuar nunca sobrescribe una hoja que ya tenga marcas.
