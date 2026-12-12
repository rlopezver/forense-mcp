# Informe forense técnico — Caso `caso-e1b98101`

## 1. Resumen ejecutivo

Este informe documenta el análisis forense de la ventana temporal comprendida entre **2026-10-22T10:50:11Z y 10:52:49Z** en el equipo **WS-LAB01**, una máquina virtual con QEMU Guest Agent y Spice Agent. Durante dicha ventana se observó un arranque estándar del sistema seguido de una secuencia de acciones orquestadas a través de `qemu-ga.exe`: creación de un directorio bajo `C:\ProgramData\LabSync`, copia de `whoami.exe` como `labsync.exe`, registro de dos claves de arranque automático en la rama Run del Registro (`LabSync` y `LabHelper`) y ejecución del binario copiado. El resto de la actividad registrada corresponde a procesos benignos de arranque, Windows Defender y tareas programadas del sistema.

> **Este documento constituye apoyo al análisis y no un dictamen.** Las conclusiones presentadas son interpretaciones fundamentadas en las evidencias disponibles, pero no sustituyen una evaluación legal ni pericial formal.

---

## 2. Alcance y limitaciones

### Alcance

- **Equipo analizado:** WS-LAB01 (máquina virtual).
- **Ventana temporal:** 2026-10-22T10:50:11Z – 2026-10-22T10:52:49Z.
- **Fuentes de evidencia:** `Security.evtx`, `PowerShell-Operational.evtx`, hive del Registro `SOFTWARE`.
- **Herramientas de triaje utilizadas:** `case_info`, `timeline`, `query_events`, `get_registry_key`, `count_events`.

### Limitaciones

- No se dispone del contenido ni del hash de los archivos `C:\ProgramData\LabSync\labsync.exe` ni `helper.exe`, por lo que no puede confirmarse si `labsync.exe` es efectivamente una copia íntegra de `whoami.exe` ni si `helper.exe` llegó a crearse en disco (`Security.evtx#2406`, ✔ válida; `Security.evtx#2412`, ✔ válida).
- No se pueden determinar los registros de acceso a archivos para verificar operaciones de lectura/escritura sobre el directorio `C:\ProgramData\LabSync`.
- No es posible identificar el origen externo de las órdenes emitidas vía `qemu-ga.exe` (quién lanzó las instrucciones desde el hipervisor).
- Los 9 eventos 4104 (script block) registrados en `PowerShell-Operational.evtx` fuera de la ventana investigada no fueron analizados.
- Los 930 eventos de `Security.evtx` fuera de la ventana de investigación no fueron evaluados.

---

## 3. Cronología de lo observado

| Hora (UTC) | Evento | Evidencia | Validez |
|---|---|---|---|
| 10:50:15 – 10:50:17 | Arranque del sistema: creación de `smss.exe`, `csrss.exe`, `wininit.exe`, `services.exe`, `lsass.exe`, `winlogon.exe`; inicios de sesión de servicio (4624 tipo 5) y de privilegios especiales (4672) de `NT AUTHORITY\SYSTEM`. | `Security.evtx#2070`, `Security.evtx#2075`, `Security.evtx#2078`, `Security.evtx#2079`, `Security.evtx#2099` | ✔ válida |
| Durante el inicio | Servicios de máquina virtual arrancan: `qemu-ga.exe` (QEMU Guest Agent), `vdservice.exe`/`vdagent.exe` (Spice Agent), `blnsvr.exe` (Virtio-Win Balloon). | `Security.evtx#2226`, `Security.evtx#2230`, `Security.evtx#2237` | ✔ válida |
| 10:52:23.564Z | `qemu-ga.exe` lanza `gspawn-win64-helper.exe` con la línea de comandos `cmd.exe /c mkdir C:\ProgramData\LabSync`. Proceso `cmd.exe` creado ejecutando como SYSTEM (S-1-5-18, SubjectLogonId 0x3e7). | `Security.evtx#2340`, `Security.evtx#2347` | ✔ válida |
| 10:52:29.398Z | Proceso `cmd.exe` hijo de `gspawn-win64-helper.exe` ejecuta `copy /y C:\Windows\System32\whoami.exe C:\ProgramData\LabSync\labsync.exe`, copiando un binario legítimo de Windows a una ruta no estándar. | `Security.evtx#2384` | ✔ válida |
| 10:52:34.996Z | `reg.exe` (hijo de `gspawn-win64-helper.exe`) añade el valor `LabSync=C:\ProgramData\LabSync\labsync.exe` en `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`. | `Security.evtx#2400` | ✔ válida |
| 10:52:40.595Z | `reg.exe` añade el valor `LabHelper=C:\ProgramData\LabSync\helper.exe` en la misma clave Run. | `Security.evtx#2406` | ✔ válida |
| 10:52:40.603Z | Última escritura confirmada en el hive SOFTWARE para ambos valores de Run. | `SOFTWARE Run\LabSync`, `SOFTWARE Run\LabHelper` | ✔ válida |
| 10:52:46.201Z | Se ejecuta `C:\ProgramData\LabSync\labsync.exe` (proceso hijo de `gspawn-win64-helper.exe`). | `Security.evtx#2412` | ✔ válida |

---

## 4. Configuración

### Persistencia observada en el Registro

La clave `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` contiene los siguientes valores añadidos durante la ventana de investigación:

| Valor | Tipo | Datos | Estado |
|---|---|---|---|
| `LabSync` | REG_SZ | `C:\ProgramData\LabSync\labsync.exe` | ✔ válida (`SOFTWARE Run\LabSync`) |
| `LabHelper` | REG_SZ | `C:\ProgramData\LabSync\helper.exe` | ✔ válida (`SOFTWARE Run\LabHelper`) |

Ambos valores apuntan a rutas bajo `C:\ProgramData\LabSync`, un directorio no estándar para binaries del sistema. La última escritura registrada en el hive SOFTWARE es de 2026-10-22T10:52:40.603Z, lo que confirma que la persistencia quedó materializada en disco antes del cierre del caso.

### Entorno de virtualización

El equipo opera como máquina virtual bajo QEMU/KVM, con los siguientes agentes confirmados:

- **QEMU Guest Agent** (`qemu-ga.exe`) — permite la comunicación con el hipervisor.
- **Spice Agent** (`vdservice.exe`, `vdagent.exe`) — canal de presentación remota.
- **Virtio-Win Balloon** (`blnsvr.exe`) — gestión de memoria dinámica.

Evidencia: `Security.evtx#2226`, `Security.evtx#2230`, `Security.evtx#2237` (✔ válidas).

---

## 5. Ausencias respaldadas por recuentos

Las siguientes ausencias fueron verificadas mediante consultas de recuento sobre las fuentes de evidencia disponibles:

| Categoría | Consulta | Resultado | Implicación |
|---|---|---|---|
| Inicios de sesión fallidos | `count_events Security.evtx event_ids=[4625]` | **0** | No se detectaron intentos de autenticación fallidos dentro de la ventana. |
| Creación de cuentas o miembros de grupos | `count_events Security.evtx event_ids=[4720,4728,4732,4733]` | **0** | No se crearon cuentas locales ni se añadieron miembros a grupos privilegiados. |
| Instalación/creación de servicios o tareas programadas | `count_events Security.evtx event_ids=[4697,4698]` | **0** | La persistencia observada se limita exclusivamente a las claves Run. |
| Actividad de PowerShell (script block logging) | `timeline: PowerShell-Operational.evtx event_ids=[4104] entries=0 dentro de la ventana (9 fuera)` | **0** dentro de la ventana | No se puede evaluar actividad de PowerShell en el rango investigado; existen 9 eventos fuera de ella sin analizar. |

Estas ausencias refuerzan que los mecanismos de persistencia identificados (claves Run) constituyen el único vector observado dentro de la ventana temporal.

---

## 6. Incidentes

### I1 — Persistencia mediante claves Run y ejecución de binario copiado (whoami.exe → labsync.exe) orquestada a través de QEMU Guest Agent en WS-LAB01

**Hallazgos correlacionados:** findings 2, 3, 4, 5, 6, 7, 8, 9, 10.

**Secuencia reconstruida:**

1. `qemu-ga.exe` lanza `gspawn-win64-helper.exe` con `cmd.exe /c mkdir C:\ProgramData\LabSync` como SYSTEM (`Security.evtx#2340`, ✔ válida; `Security.evtx#2347`, ✔ válida).
2. `cmd.exe` ejecuta `copy /y C:\Windows\System32\whoami.exe C:\ProgramData\LabSync\labsync.exe` (`Security.evtx#2384`, ✔ válida).
3. `reg.exe` registra `LabSync=C:\ProgramData\LabSync\labsync.exe` en Run (`Security.evtx#2400`, ✔ válida).
4. `reg.exe` registra `LabHelper=C:\ProgramData\LabSync\helper.exe` en Run (`Security.evtx#2406`, ✔ válida).
5. Confirmación en hive SOFTWARE de ambos valores (`SOFTWARE Run\LabSync`, ✔ válida; `SOFTWARE Run\LabHelper`, ✔ válida).
6. Se ejecuta `C:\ProgramData\LabSync\labsync.exe` (`Security.evtx#2412`, ✔ válida).

**Evidencia de ausencia de mecanismos adicionales:** Sin eventos 4625, 4720, 4728, 4732, 4733, 4697, 4698 dentro de la ventana (recuentos citados en §5). Sin eventos 4104 de PowerShell dentro de la ventana (recuento citado en §5).

**Confianza:** Alta.

---

## 7. Interpretaciones

> **Nota:** Esta sección separa explícitamente la interpretación de lo observado. Las afirmaciones de esta sección son inferencias razonadas a partir de los hechos documentados en las secciones anteriores y no constituyen hechos probados por sí mismas.

### 7.1 Compatibilidad con técnicas de evasión y LOLBin

La secuencia completa —creación de directorio → copia de `whoami.exe` renombrado como `labsync.exe` → registro de dos entradas de persistencia en Run → ejecución del binario copiado— es técnicamente compatible con un escenario de persistencia basado en **LOLBin** (Living Off the Land Binary). El uso de un binario legítimo de Microsoft (`whoami.exe`) renombrado y alojado en una ruta no estándar (`C:\ProgramData`) es una técnica documentada de evasión de defensas basadas en allowlisting y detección por firma (`Security.evtx#2347`, ✔ válida; `Security.evtx#2384`, ✔ válida; `Security.evtx#2400`, ✔ válida; `Security.evtx#2406`, ✔ válida; `Security.evtx#2412`, ✔ válida).

### 7.2 Vector de entrada a través del hipervisor

Todas las acciones maliciosas fueron orquestadas a través de `qemu-ga.exe` y su helper `gspawn-win64-helper.exe`, lo que indica que el atacante (o el operador del ejercicio) tenía acceso al canal de comunicación del hipervisor QEMU. Esto implica un nivel de compromiso que trasciende el propio invitado: el control se ejerció desde fuera de la máquina virtual (`Security.evtx#2340`, ✔ válida; `Security.evtx#2347`, ✔ válida).

### 7.3 Posible entorno de laboratorio controlado

La nomenclatura utilizada (`LabSync`, `LabHelper`, host `WS-LAB01`) sugiere con fuerza un entorno de pruebas o ejercicio controlado. Sin embargo, desde una perspectiva puramente forense, los indicadores técnicos observados son compatibles tanto con una simulación de laboratorio como con una intrusión real donde el atacante adopta nomenclatura deliberadamente inocua. **No se puede descartar ninguna de ambas hipótesis con las evidencias disponibles.**

### 7.4 Unicidad del mecanismo de persistencia

La ausencia total de otros mecanismos de persistencia (servicios, tareas programadas, cuentas nuevas, WMI subscriptions) dentro de la ventana refuerza que las claves Run constituyen el único mecanismo empleado. Esto podría indicar: (a) un ejercicio acotado que solo pretendía demostrar una técnica específica, o (b) una primera fase de compromiso donde la persistencia adicional se establecería en una etapa posterior fuera de la ventana observada.

---

## 8. Preguntas abiertas

Las siguientes cuestiones no pudieron resolverse con las evidencias analizadas y requieren investigación adicional:

1. ¿Quién emitió las órdenes a través de `qemu-ga.exe`? No se dispone de logs del hipervisor ni del canal de comunicación QEMU que permitan identificar al operador remoto.

2. ¿Se creó y ejecutó realmente `C:\ProgramData\LabSync\helper.exe`? Solo se observó su registro en la clave Run, pero no hay evidencia de su creación en disco ni de su ejecución.

3. ¿El binario `labsync.exe` es efectivamente una copia íntegra de `whoami.exe`? No se pudo verificar el hash del archivo copiado; podría haber sido modificado antes o después de la copia.

4. ¿Qué contienen los 9 eventos 4104 de `PowerShell-Operational.evtx` registrados fuera de la ventana de investigación? Estos eventos podrían revelar actividad de script relevante anterior o posterior al rango analizado.

5. ¿Qué contienen los 930 eventos de `Security.evtx` fuera de la ventana de investigación? Podrían incluir actividad previa de reconocimiento, movimientos laterales o acciones posteriores al cierre de la ventana observada.