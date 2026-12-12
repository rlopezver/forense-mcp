# Informe forense técnico — Caso `caso-e1b98101`

## 1. Resumen ejecutivo

Este informe constituye **apoyo al análisis** y no un dictamen pericial. Documenta la actividad observada en el equipo WS-LAB01 durante la ventana de investigación comprendida entre las **2026-10-22T10:50:11Z** y las **2026-10-22T10:52:49Z**. En dicha ventana se constata el arranque normal del sistema, seguido de una secuencia de comandos originada por el QEMU Guest Agent (`qemu-ga.exe`, SYSTEM) que crea un directorio en `C:\ProgramData\LabSync`, copia `whoami.exe` como `labsync.exe`, registra dos claves de persistencia en el Registro (`Run\LabSync` y `Run\LabHelper`) y ejecuta el binario copiado. El patrón es compatible tanto con una implantación maliciosa con persistencia como con una prueba de laboratorio o aprovisionamiento controlado vía hipervisor; las evidencias disponibles no permiten dirimirlo de forma concluyente.

---

## 2. Alcance y limitaciones

- **Ventana temporal analizada:** 2026-10-22T10:50:11Z – 2026-10-22T10:52:49Z.
- **Fuentes disponibles:** `Security.evtx`, `PowerShell-Operational.evtx`, hive `SOFTWARE`.
- **Limitación principal:** no se dispone de artefactos de filesystem (no hay hashes ni contenido de `C:\ProgramData\LabSync\labsync.exe` ni de `helper.exe`), por lo que no puede verificarse si `labsync.exe` es una copia íntegra de `whoami.exe` ni si `helper.exe` existe realmente (`Security.evtx#2384` ✔ válida).
- Tampoco se dispone de registros de red que permitan observar exfiltración de datos o comunicaciones C2 posteriores a la ejecución.
- No es posible auditar la actividad del lado del hipervisor que emitió las órdenes al QEMU Guest Agent.

---

## 3. Cronología de lo observado

| Hora (UTC) | Evento | Evidencia | Validez |
|---|---|---|---|
| 10:50:15 – 10:50:22 | Arranque del sistema: creación de procesos típicos (`smss.exe`, `csrss.exe`, `wininit.exe`, `services.exe`, `lsass.exe`, `winlogon.exe`) e inicios de sesión de servicio (SYSTEM, LOCAL SERVICE, NETWORK SERVICE). | `Security.evtx#2070`, `Security.evtx#2078`, `Security.evtx#2079`, `Security.evtx#2082`, `Security.evtx#2099` | ✔ válida |
| 10:50:21 | Inicio de `qemu-ga.exe` (QEMU Guest Agent) como servicio desde `services.exe`. Se detecta también Spice Agent (`vdservice.exe`/`vdagent.exe`) y Virtio-Win Balloon. | `Security.evtx#2226`, `Security.evtx#2230`, `Security.evtx#2237` | ✔ válida |
| Durante el arranque | Actividad benigna de fondo: Windows Defender (`MsMpEng.exe`, `MpCmdRun.exe SignatureUpdate`), `MicrosoftEdgeUpdate.exe`, tareas programadas estándar (`WwanSvc\OobeDiscovery`, `UpdateOrchestrator\Schedule Scan/Work`, `PcaPatchDbTask`), `SearchIndexer`/`SearchProtocolHost`, `sppsvc.exe`. | `Security.evtx#2236`, `Security.evtx#2276`, `Security.evtx#2338`, `Security.evtx#2263`, `Security.evtx#2363`, `Security.evtx#2375`, `Security.evtx#2356` | ✔ válida |
| **10:52:23** | `qemu-ga.exe` (SYSTEM, SubjectLogonId `0x3e7`) lanza vía `gspawn-win64-helper.exe` el comando `cmd.exe /c mkdir C:\ProgramData\LabSync`. | `Security.evtx#2340`, `Security.evtx#2347` | ✔ válida |
| **10:52:29** | Se copia un binario legítimo del sistema: `cmd.exe /c copy /y C:\Windows\System32\whoami.exe C:\ProgramData\LabSync\labsync.exe`. | `Security.evtx#2382`, `Security.evtx#2384` | ✔ válida |
| **10:52:34** | `reg.exe` añade el valor `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\LabSync = C:\ProgramData\LabSync\labsync.exe` (con `/f`). | `Security.evtx#2398`, `Security.evtx#2400` | ✔ válida |
| **10:52:40** | `reg.exe` añade el valor `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\LabHelper = C:\ProgramData\LabSync\helper.exe` (con `/f`). Última escritura confirmada en el Registro a las 10:52:40.603Z. | `Security.evtx#2404`, `Security.evtx#2406` | ✔ válida |
| **10:52:46** | Se ejecuta `C:\ProgramData\LabSync\labsync.exe` (proceso hijo de `gspawn-win64-helper.exe`, SYSTEM). Último evento relevante antes del cierre de la ventana. | `Security.evtx#2410`, `Security.evtx#2412` | ✔ válida |

---

## 4. Configuración

Al momento de la recolección de evidencias, la clave del Registro `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` contenía los siguientes valores añadidos durante la ventana:

| Valor | Datos | Origen | Validez |
|---|---|---|---|
| `LabSync` | `C:\ProgramData\LabSync\labsync.exe` | Escrito por `reg.exe` a las 10:52:34Z (`Security.evtx#2398`, `Security.evtx#2400` ✔ válida); confirmado en hive `SOFTWARE Run\LabSync` | ✔ válida |
| `LabHelper` | `C:\ProgramData\LabSync\helper.exe` | Escrito por `reg.exe` a las 10:52:40Z (`Security.evtx#2404`, `Security.evtx#2406` ✔ válida); confirmado en hive `SOFTWARE Run\LabHelper` | ✔ válida |

Además de estos dos valores, la misma clave contiene `SecurityHealth`, correspondiente a un componente legítimo de Windows.

---

## 5. Ausencias respaldadas por recuentos

Las siguientes ausencias fueron verificadas mediante consultas de recuento sobre las fuentes disponibles:

- **Sin actividad de PowerShell en la ventana:** 0 eventos 4104 en `PowerShell-Operational.evtx` dentro del rango 10:50:11–10:52:49. La fuente registra 9 eventos 4104 fuera de la ventana analizada.
- **Sin intentos de inicio de sesión fallidos:** `count_events(Security.evtx, event_ids=[4625]) = 0` en la ventana.
- **Sin creación de cuentas ni adición a grupos privilegiados:** `count_events(Security.evtx, event_ids=[4720,4728,4732]) = 0` en la ventana.
- **`helper.exe` nunca se ejecutó:** pese a que su clave de Run fue creada, `count_events(Security.evtx, event_ids=[4688], filters=[NewProcessName contains 'LabSync\helper.exe']) = 0`.

---

## 6. Incidentes

### I1 — Implantación y persistencia vía QEMU Guest Agent

**Descripción observada:** Entre las 10:52:23Z y las 10:52:46Z, `qemu-ga.exe` (ejecutándose como SYSTEM) lanzó una secuencia de cuatro pasos encadenados a través de `gspawn-win64-helper.exe`:

1. Creación del directorio `C:\ProgramData\LabSync` (`Security.evtx#2340`, `Security.evtx#2347` ✔ válida).
2. Copia de `C:\Windows\System32\whoami.exe` como `C:\ProgramData\LabSync\labsync.exe` (`Security.evtx#2382`, `Security.evtx#2384` ✔ válida).
3. Registro de dos claves de persistencia en `HKLM\...\CurrentVersion\Run`: `LabSync` → `labsync.exe` y `LabHelper` → `helper.exe` (`Security.evtx#2398`, `Security.evtx#2400`, `Security.evtx#2404`, `Security.evtx#2406` ✔ válidas; confirmadas en `SOFTWARE Run\LabSync` ✔ válida y `SOFTWARE Run\LabHelper` ✔ válida).
4. Ejecución de `C:\ProgramData\LabSync\labsync.exe` (`Security.evtx#2410`, `Security.evtx#2412` ✔ válida).

**Hallazgo adicional:** `helper.exe` no llegó a ejecutarse durante la ventana pese a tener su clave de Run registrada.

**Confianza:** media.

---

## 7. Interpretaciones

> **Nota:** esta sección separa explícitamente la interpretación de lo observado en las secciones anteriores. Las interpretaciones son hipótesis razonadas, no hechos probados.

La secuencia observada (mkdir → copia de binario legítimo renombrado → claves Run → ejecución) corresponde a un **patrón clásico de implantación con persistencia** mediante Run keys del Registro. Los elementos que resultan sospechosos son:

- El uso de un **LOLBin legítimo** (`whoami.exe`) copiado y renombrado a una ruta no estándar (`C:\ProgramData\LabSync\labsync.exe`), técnica compatible con evasión de detecciones basadas en ruta o firma (`Security.evtx#2384` ✔ válida).
- La **nomenclatura deliberada** (`LabSync`, `LabHelper`), que podría buscar pasar desapercibida o, por el contrario, ser propia de un ejercicio controlado.
- El vector de ejecución a través del **agente del hipervisor** (`qemu-ga.exe`) con privilegios SYSTEM (`Security.evtx#2347` ✔ válida).

Sin embargo, el propio nombre del equipo (**WS-LAB01**), la nomenclatura "Lab" y el contexto de máquina virtual son igualmente compatibles con un **ejercicio de laboratorio o una tarea de aprovisionamiento** legítima orquestada desde el hipervisor. Las evidencias disponibles —particularmente la ausencia de análisis de disco y de registros de red— **no permiten distinguir de forma concluyente entre ambos escenarios**.

---

## 8. Preguntas abiertas

- ¿Quién emitió las órdenes al QEMU Guest Agent que originaron la secuencia LabSync: un operador externo, una herramienta de aprovisionamiento automatizada o un ejercicio de laboratorio controlado?
- ¿Existe realmente `C:\ProgramData\LabSync\helper.exe` y qué contiene? (requiere análisis de disco, no disponible en estas evidencias).
- ¿Es `labsync.exe` una copia íntegra de `whoami.exe` (LOLBin de prueba) o un binario modificado? (requiere hash/análisis de fichero).
- ¿Hubo actividad de `labsync.exe` posterior a la ventana de investigación (10:52:49Z) o conexiones de red asociadas? (fuera del alcance de estas evidencias).