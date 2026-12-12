# Informe técnico forense — Caso `caso-e1b98101`

## 1. Resumen ejecutivo

Este informe constituye **apoyo al análisis** y no un dictamen pericial. Documenta la actividad observada en el equipo WS-LAB01 durante la ventana de investigación comprendida entre las 10:50:11Z y las 10:52:49Z del 22 de octubre de 2026. En dicha ventana se produjo el arranque completo del sistema, seguido de una secuencia de comandos originada por el QEMU Guest Agent (`qemu-ga.exe`, ejecutándose como SYSTEM) que creó un directorio en `C:\ProgramData\LabSync`, copió `whoami.exe` como `labsync.exe`, registró dos claves de persistencia en el Registro (`Run\LabSync` y `Run\LabHelper`) y ejecutó el binario copiado. El patrón es compatible tanto con una implantación maliciosa con persistencia como con una prueba de laboratorio o aprovisionamiento controlado vía hipervisor; las evidencias disponibles no permiten dirimirlo de forma concluyente.

---

## 2. Alcance y limitaciones

- **Ventana temporal analizada:** 2026-10-22T10:50:11Z – 2026-10-22T10:52:49Z (≈2 min 38 s).
- **Fuentes disponibles:** `Security.evtx`, `PowerShell-Operational.evtx`, hive `SOFTWARE`.
- **Limitación principal:** no se dispone de artefactos de filesystem (no hay hashes ni contenido de `C:\ProgramData\LabSync\labsync.exe` ni de `helper.exe`), por lo que no puede verificarse si `labsync.exe` es una copia íntegra de `whoami.exe` ni si `helper.exe` existe realmente en disco (`Security.evtx#2384` ✔ válida).
- Tampoco se dispone de logs de red que permitan observar exfiltración de datos o comunicaciones C2 posteriores a la ejecución.
- No se puede auditar la actividad del hipervisor físico que emitió las órdenes al QEMU Guest Agent.

---

## 3. Cronología de lo observado

| Hora (UTC) | Evento | Evidencia |
|---|---|---|
| 10:50:15 – 10:50:22 | Arranque del sistema: creación de procesos típicos (`smss.exe`, `csrss.exe`, `wininit.exe`, `services.exe`, `lsass.exe`, `winlogon.exe`) e inicios de sesión de servicio (SYSTEM / LOCAL SERVICE / NETWORK SERVICE). | `Security.evtx#2070` ✔ válida, `Security.evtx#2078` ✔ válida, `Security.evtx#2079` ✔ válida, `Security.evtx#2082` ✔ válida, `Security.evtx#2099` ✔ válida |
| 10:50:21 | `qemu-ga.exe` (QEMU Guest Agent) se inicia como servicio desde `services.exe`. Se detectan también Spice Agent (`vdservice.exe`/`vdagent.exe`) y Virtio-Win Balloon, confirmando que el equipo es una máquina virtual. | `Security.evtx#2226` ✔ válida, `Security.evtx#2230` ✔ válida, `Security.evtx#2237` ✔ válida |
| Durante el arranque | Actividad benigna de fondo: Windows Defender (`MsMpEng.exe`, `MpCmdRun.exe SignatureUpdate`), `MicrosoftEdgeUpdate.exe`, tareas programadas estándar (`WwanSvc\OobeDiscovery`, `UpdateOrchestrator\Schedule Scan/Work`, `PcaPatchDbTask`), `SearchIndexer`/`SearchProtocolHost` y `sppsvc.exe`. | `Security.evtx#2236` ✔ válida, `Security.evtx#2276` ✔ válida, `Security.evtx#2338` ✔ válida, `Security.evtx#2263` ✔ válida, `Security.evtx#2363` ✔ válida, `Security.evtx#2375` ✔ válida, `Security.evtx#2356` ✔ válida |
| **10:52:23** | `qemu-ga.exe` (SYSTEM, SubjectLogonId `0x3e7`) lanza vía `gspawn-win64-helper.exe` el comando `cmd.exe /c mkdir C:\ProgramData\LabSync`, creando un directorio en ProgramData. | `Security.evtx#2340` ✔ válida, `Security.evtx#2347` ✔ válida |
| **10:52:29** | El mismo origen ejecuta `cmd.exe /c copy /y C:\Windows\System32\whoami.exe C:\ProgramData\LabSync\labsync.exe`: copia y renombra un binario legítimo del sistema. | `Security.evtx#2382` ✔ válida, `Security.evtx#2384` ✔ válida |
| **10:52:34** | `reg.exe` añade el valor `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\LabSync = C:\ProgramData\LabSync\labsync.exe` con `/f`. | `Security.evtx#2398` ✔ válida, `Security.evtx#2400` ✔ válida |
| **10:52:40** | `reg.exe` añade el valor `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\LabHelper = C:\ProgramData\LabSync\helper.exe` con `/f`. Última escritura confirmada en el Registro a las 10:52:40.603Z. | `Security.evtx#2404` ✔ válida, `Security.evtx#2406` ✔ válida |
| **10:52:46** | Se ejecuta `C:\ProgramData\LabSync\labsync.exe` (proceso hijo de `gspawn-win64-helper.exe`, SYSTEM). Último evento relevante antes del cierre de la ventana. | `Security.evtx#2410` ✔ válida, `Security.evtx#2412` ✔ válida |

---

## 4. Configuración

Al momento de la recolección de evidencias, la clave del Registro `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` contenía los siguientes valores relacionados con el incidente:

| Valor | Datos | Estado |
|---|---|---|
| `LabSync` | `C:\ProgramData\LabSync\labsync.exe` | ✔ válida (`SOFTWARE Run\LabSync`) |
| `LabHelper` | `C:\ProgramData\LabSync\helper.exe` | ✔ válida (`SOFTWARE Run\LabHelper`) |

Además de la entrada legítima `SecurityHealth` preexistente. La última escritura registrada en esta clave corresponde a 2026-10-22T10:52:40.603Z, coincidente con la creación de `LabHelper`.

---

## 5. Ausencias respaldadas por recuentos

Las siguientes ausencias fueron verificadas mediante consultas de recuento sobre las fuentes disponibles dentro de la ventana de investigación:

| Búsqueda | Resultado | Fuente |
|---|---|---|
| Eventos PowerShell 4104 (script block logging) en la ventana | **0 eventos** (la fuente registra 9 eventos 4104 fuera de la ventana) | `count_events(PowerShell-Operational.evtx, event_ids=[4104]) = 0` |
| Intentos de inicio de sesión fallidos (evento 4625) | **0 eventos** | `count_events(Security.evtx, event_ids=[4625]) = 0` |
| Creación de cuentas (4720) o adición a grupos privilegiados (4728, 4732) | **0 eventos** | `count_events(Security.evtx, event_ids=[4720,4728,4732]) = 0` |
| Ejecución de `helper.exe` (`NewProcessName` contiene `LabSync\helper.exe`) | **0 eventos** — pese a que su clave de Run fue creada, `helper.exe` nunca llegó a ejecutarse dentro de la ventana | `count_events(Security.evtx, event_ids=[4688], filters=[NewProcessName contains 'LabSync\helper.exe']) = 0` |

---

## 6. Incidentes

### I1 — Implantación y persistencia vía QEMU Guest Agent

**Hallazgos correlacionados:** 3, 4, 5, 6, 7, 8, 11, 12.

**Secuencia observada:**

1. `qemu-ga.exe` (SYSTEM) crea `C:\ProgramData\LabSync` (`Security.evtx#2340` ✔ válida, `Security.evtx#2347` ✔ válida).
2. Copia `whoami.exe` como `labsync.exe` en dicho directorio (`Security.evtx#2382` ✔ válida, `Security.evtx#2384` ✔ válida).
3. Registra `Run\LabSync` apuntando a `labsync.exe` (`Security.evtx#2398` ✔ válida, `Security.evtx#2400` ✔ válida).
4. Registra `Run\LabHelper` apuntando a `helper.exe` (`Security.evtx#2404` ✔ válida, `Security.evtx#2406` ✔ válida).
5. Persistencia confirmada en el hive `SOFTWARE` al momento de la recolección (`SOFTWARE Run\LabSync` ✔ válida, `SOFTWARE Run\LabHelper` ✔ válida).
6. Ejecuta `labsync.exe` (`Security.evtx#2410` ✔ válida, `Security.evtx#2412` ✔ válida).
7. `helper.exe` no llegó a ejecutarse en la ventana (recuento = 0).

**Evaluación (interpretación):** La secuencia `mkdir → copia de LOLBin renombrado → claves Run → ejecución` constituye un patrón clásico de implantación con persistencia mediante Run keys del Registro. El actor opera a través del agente del hipervisor (`qemu-ga.exe`) con privilegios SYSTEM y utiliza un binario legítimo (`whoami.exe`) renombrado para evadir detecciones basadas en ruta o firma. La nomenclatura deliberada (`LabSync`, `LabHelper`) y el entorno `WS-LAB01` son compatibles tanto con un ejercicio de laboratorio controlado como con un ataque real que simula actividad benigna. **Confianza: media.** No se puede determinar con las evidencias disponibles si se trata de una prueba autorizada o de una intrusión.

---

## 7. Interpretaciones

> **Nota:** Esta sección separa explícitamente la interpretación de lo observado en las secciones anteriores. Las afirmaciones de esta sección son inferencias del analista, no hechos verificados directamente.

- **Vector de ejecución inusual pero plausible:** El uso de `qemu-ga.exe` como vector de lanzamiento de comandos indica que las órdenes llegaron desde el hipervisor físico, no desde dentro del invitado. Esto podría ser legítimo (administración remota, aprovisionamiento automatizado) o indicar que el hipervisor ha sido comprometido. Las evidencias del invitado no permiten distinguir ambos escenarios.

- **LOLBin renombrado:** La copia de `whoami.exe` como `labsync.exe` sugiere un propósito de prueba (verificación de ejecución con privilegios elevados) o de evasión (un binario firmado por Microsoft ejecutándose desde una ruta inusual). Sin análisis de hash no puede confirmarse si el binario fue modificado.

- **Ausencia de actividad posterior visible:** Que `labsync.exe` se ejecutara solo una vez y `helper.exe` nunca se lanzara dentro de la ventana podría indicar que la ventana es demasiado corta para capturar la actividad completa, o que la implantación era un test puntual.

- **Sin indicadores adicionales de compromiso:** La ausencia de logins fallidos, creación de cuentas, actividad de PowerShell y eventos de grupo privilegiados no apoya un escenario de movimiento lateral o escalamiento dentro de la ventana, aunque esto no descarta actividad anterior o posterior.

---

## 8. Preguntas abiertas

- ¿Quién emitió las órdenes al QEMU Guest Agent que originaron la secuencia LabSync: un operador externo, una herramienta de aprovisionamiento o un ejercicio de laboratorio controlado?
- ¿Existe realmente `C:\ProgramData\LabSync\helper.exe` y qué contiene? (requiere análisis de disco, no disponible en estas evidencias)
- ¿Es `labsync.exe` una copia íntegra de `whoami.exe` (LOLBin de prueba) o un binario modificado? (requiere hash/análisis de fichero)
- ¿Hubo actividad de `labsync.exe` posterior a la ventana (10:52:49Z) o conexiones de red asociadas? (fuera del alcance de estas evidencias)