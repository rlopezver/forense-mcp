# Informe técnico forense — Caso `caso-e1b98101`

## 1. Resumen ejecutivo

Este informe documenta el análisis de las evidencias recolectadas en el equipo **WS-LAB01** durante la ventana temporal comprendida entre **2026-10-22T10:50:11Z y 10:52:49Z**. El hallazgo principal es una secuencia de implantación y persistencia ejecutada a través del QEMU Guest Agent (`qemu-ga.exe`) que, en apenas 23 segundos, creó un directorio en `C:\ProgramData\LabSync`, copió un binario legítimo del sistema renombrado como `labsync.exe`, registró dos claves de Run en el Registro de Windows y ejecutó el binario copiado. Este patrón es compatible tanto con un ataque real como con una actividad de laboratorio o aprovisionamiento controlado vía hipervisor; las evidencias disponibles no permiten discriminar entre ambos escenarios.

> **Este documento constituye apoyo al análisis forense y no un dictamen pericial.** Las conclusiones presentadas son interpretaciones derivadas de los artefactos analizados dentro de los límites descritos en la sección de alcance y limitaciones.

---

## 2. Alcance y limitaciones

### Alcance

- **Equipo analizado:** WS-LAB01 (máquina virtual con QEMU guest agent y Spice Agent) `Security.evtx#2226` ✔ válida
- **Ventana temporal:** 2026-10-22T10:50:11Z – 2026-10-22T10:52:49Z
- **Fuentes de evidencia disponibles:** registro de eventos de seguridad (`Security.evtx`), registro de PowerShell operativo (`PowerShell-Operational.evtx`) y hive del Registro (`SOFTWARE`).

### Limitaciones

- **No se dispone de filesystem.** No hay artefactos de `C:\ProgramData\LabSync` ni hashes de `labsync.exe`/`helper.exe`, por lo que no puede verificarse el contenido real de `labsync.exe` (si es `whoami.exe` sin modificar) ni la existencia de `helper.exe`. Tampoco se puede comprobar la actividad del hipervisor que originó las órdenes vía `qemu-ga`, ni hay eventos de red que muestren exfiltración o C2. `Security.evtx#2384` ✔ válida
- La ventana de observación es extremadamente corta (~2 minutos 38 segundos), lo que impide evaluar actividad posterior al despliegue.

---

## 3. Cronología de lo observado

| Hora (UTC) | Evento | Evidencia | Validez |
|---|---|---|---|
| 10:50:15 – 10:50:22 | Arranque del sistema: creación de procesos típicos (`smss.exe`, `csrss.exe`, `wininit.exe`, `services.exe`, `lsass.exe`, `winlogon.exe`) e inicios de sesión de servicio de SYSTEM/LOCAL SERVICE/NETWORK SERVICE. | `Security.evtx#2070`, `Security.evtx#2078`, `Security.evtx#2079`, `Security.evtx#2082`, `Security.evtx#2099` | ✔ válida |
| 10:50:21 | Inicio de `qemu-ga.exe` (QEMU Guest Agent) como servicio desde `services.exe`. Se detecta también Spice Agent (`vdservice.exe`/`vdagent.exe`) y Virtio-Win Balloon. | `Security.evtx#2226`, `Security.evtx#2230`, `Security.evtx#2237` | ✔ válida |
| Durante el arranque | Actividad benigna de fondo: Windows Defender (`MsMpEng.exe`, `MpCmdRun.exe SignatureUpdate`), `MicrosoftEdgeUpdate.exe`, tareas programadas estándar (`WwanSvc\OobeDiscovery`, `UpdateOrchestrator\Schedule Scan/Work`, `PcaPatchDbTask`), `SearchIndexer`/`SearchProtocolHost` y `sppsvc.exe`. | `Security.evtx#2236`, `Security.evtx#2276`, `Security.evtx#2338`, `Security.evtx#2263`, `Security.evtx#2363`, `Security.evtx#2375`, `Security.evtx#2356` | ✔ válida |
| **10:52:23** | `qemu-ga.exe` (SYSTEM, SubjectLogonId `0x3e7`) lanza vía `gspawn-win64-helper.exe` el comando `cmd.exe /c mkdir C:\ProgramData\LabSync`, creando un directorio en ProgramData. | `Security.evtx#2340`, `Security.evtx#2347` | ✔ válida |
| **10:52:29** | El mismo origen ejecuta `cmd.exe /c copy /y C:\Windows\System32\whoami.exe C:\ProgramData\LabSync\labsync.exe`: copia de un binario legítimo del sistema renombrado. | `Security.evtx#2382`, `Security.evtx#2384` | ✔ válida |
| **10:52:34** | `reg.exe` añade el valor `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\LabSync = C:\ProgramData\LabSync\labsync.exe` con `/f`. | `Security.evtx#2398`, `Security.evtx#2400` | ✔ válida |
| **10:52:40** | `reg.exe` añade el valor `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\LabHelper = C:\ProgramData\LabSync\helper.exe` con `/f`. Última escritura confirmada en el Registro a las 10:52:40.603Z. | `Security.evtx#2404`, `Security.evtx#2406` | ✔ válida |
| **10:52:46** | Se ejecuta `C:\ProgramData\LabSync\labsync.exe` (proceso hijo de `gspawn-win64-helper.exe`, SYSTEM). Último evento relevante antes del fin de la ventana. | `Security.evtx#2410`, `Security.evtx#2412` | ✔ válida |

---

## 4. Configuración

Al momento de la recolección de evidencias, la clave del Registro `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` contenía los siguientes valores añadidos durante la ventana de investigación:

| Valor | Datos | Origen | Validez |
|---|---|---|---|
| `LabSync` | `C:\ProgramData\LabSync\labsync.exe` | Escrito vía `reg.exe` a las 10:52:34Z `Security.evtx#2400` ✔ válida | ✔ válida (`SOFTWARE Run\LabSync`) |
| `LabHelper` | `C:\ProgramData\LabSync\helper.exe` | Escrito vía `reg.exe` a las 10:52:40Z `Security.evtx#2406` ✔ válida | ✔ válida (`SOFTWARE Run\LabHelper`) |

Además de estos dos valores, la misma clave contenía `SecurityHealth`, correspondiente a un componente legítimo de Windows.

La última escritura registrada en la clave fue a las **2026-10-22T10:52:40.603Z**, coincidente con el evento 4688 correspondiente a la ejecución de `reg.exe` para `LabHelper`. `SOFTWARE Run\LabSync` ✔ válida · `SOFTWARE Run\LabHelper` ✔ válida

---

## 5. Ausencias respaldadas por recuentos

Las siguientes ausencias fueron verificadas mediante consultas de recuento sobre las fuentes de evidencia disponibles:

| Búsqueda | Resultado | Fuente |
|---|---|---|
| Eventos 4104 (script block logging de PowerShell) en la ventana 10:50:11–10:52:49 | **0 eventos** (la fuente registra 9 eventos 4104 fuera de la ventana) | `count_events(PowerShell-Operational.evtx, event_ids=[4104]) = 0` |
| Eventos 4625 (inicio de sesión fallido) en la ventana | **0 eventos** | `count_events(Security.evtx, event_ids=[4625]) = 0` |
| Eventos 4720/4728/4732 (creación de cuentas, adición a grupos privilegiados) en la ventana | **0 eventos** | `count_events(Security.evtx, event_ids=[4720,4728,4732]) = 0` |
| Eventos 4688 con `NewProcessName` conteniendo `LabSync\helper.exe` | **0 eventos** — `helper.exe` nunca llegó a ejecutarse pese a tener su clave de Run creada | `count_events(Security.evtx, event_ids=[4688], filters=[NewProcessName contains 'LabSync\helper.exe']) = 0` |

---

## 6. Incidentes

### I1 — Implantación y persistencia vía QEMU Guest Agent

**Descripción:** Secuencia de comandos ejecutada entre las 10:52:23Z y las 10:52:46Z a través de `qemu-ga.exe` (SYSTEM) que desplegó un mecanismo de persistencia en el sistema.

**Hallazgos correlacionados:**

1. Creación del directorio `C:\ProgramData\LabSync` mediante `mkdir`. `Security.evtx#2340` ✔ válida · `Security.evtx#2347` ✔ válida
2. Copia de `C:\Windows\System32\whoami.exe` como `C:\ProgramData\LabSync\labsync.exe`. `Security.evtx#2382` ✔ válida · `Security.evtx#2384` ✔ válida
3. Registro de clave Run `LabSync` apuntando a `labsync.exe`. `Security.evtx#2398` ✔ válida · `Security.evtx#2400` ✔ válida · `SOFTWARE Run\LabSync` ✔ válida
4. Registro de clave Run `LabHelper` apuntando a `helper.exe`. `Security.evtx#2404` ✔ válida · `Security.evtx#2406` ✔ válida · `SOFTWARE Run\LabHelper` ✔ válida
5. Ejecución de `labsync.exe` como proceso hijo de `gspawn-win64-helper.exe` bajo SYSTEM. `Security.evtx#2410` ✔ válida · `Security.evtx#2412` ✔ válida

**Observaciones adicionales:**
- `helper.exe` (referenciado en la clave `LabHelper`) nunca llegó a ejecutarse durante la ventana observada.
- No se dispone de análisis de disco para verificar el contenido de los binarios desplegados. `Security.evtx#2384` ✔ válida

**Confianza:** media.

---

## 7. Interpretaciones

> Esta sección contiene interpretaciones del analista. Debe diferenciarse de lo observado en las secciones anteriores.

La secuencia completa **mkdir → copia de whoami.exe como labsync.exe → claves Run (LabSync, LabHelper) → ejecución** constituye un patrón clásico de implantación con persistencia mediante Run keys del Registro. Los elementos que la hacen sospechosa son:

- **Uso del agente del hipervisor como vector de ejecución.** `qemu-ga.exe` opera con privilegios SYSTEM y permite la ejecución remota de comandos desde el host. Si bien es funcionalmente legítimo, su uso para lanzar `cmd.exe` con comandos de despliegue es atípico en entornos productivos. `Security.evtx#2347` ✔ válida
- **Renombrado de un LOLBin legítimo.** La copia de `whoami.exe` (binario firmado por Microsoft) como `labsync.exe` en `C:\ProgramData` es una técnica conocida para evadir detecciones basadas en ruta o firma. `Security.evtx#2384` ✔ válida
- **Nomenclatura deliberada.** Los nombres `LabSync` y `LabHelper` sugieren intencionalidad, aunque podrían corresponder a un ejercicio de laboratorio. `Security.evtx#2400` ✔ válida · `Security.evtx#2406` ✔ válida
- **Persistencia dual.** La creación de dos claves Run independientes (`LabSync` y `LabHelper`) indica preparación para múltiples mecanismos de ejecución, aunque solo uno de los binarios referenciados (`labsync.exe`) fue ejecutado. `Security.evtx#2412` ✔ válida

**Sin embargo**, el propio nombre "LabSync", el identificador del equipo "WS-LAB01" y la naturaleza de máquina virtual con agentes de virtualización son compatibles con un entorno de laboratorio controlado o con un proceso de aprovisionamiento automatizado vía hipervisor. **Las evidencias disponibles no permiten distinguir entre un ataque real y una prueba de laboratorio autorizada.**

---

## 8. Preguntas abiertas

- ¿Quién emitió las órdenes al QEMU Guest Agent (`qemu-ga.exe`) que originaron la secuencia LabSync: un operador externo, una herramienta de aprovisionamiento o un ejercicio de laboratorio controlado?
- ¿Existe realmente `C:\ProgramData\LabSync\helper.exe` y qué contiene? (requiere análisis de disco, no disponible en estas evidencias)
- ¿`labsync.exe` es una copia íntegra de `whoami.exe` (LOLBin de prueba) o un binario modificado? (requiere hash/análisis de fichero)
- ¿Hubo actividad de `labsync.exe` posterior a la ventana (10:52:49Z) o conexiones de red asociadas? (fuera del alcance de estas evidencias)