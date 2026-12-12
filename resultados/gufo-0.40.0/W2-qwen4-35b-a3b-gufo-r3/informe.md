# Informe forense técnico — Caso `caso-e1b98101`

## 1. Resumen ejecutivo

Este informe documenta el análisis forense de la ventana temporal comprendida entre **2026-10-22T10:50:11Z y 2026-10-22T10:52:49Z** en el equipo **WS-LAB01**, una máquina virtual con QEMU Guest Agent y Spice Agent. Durante dicha ventana se observó un arranque estándar del sistema seguido de una secuencia de acciones orquestadas a través de `qemu-ga.exe`: creación de un directorio bajo `C:\ProgramData\LabSync`, copia de `whoami.exe` como `labsync.exe`, registro de dos claves de arranque automático en la rama Run del Registro (`LabSync` y `LabHelper`) y ejecución del binario copiado. El resto de la actividad registrada corresponde a procesos benignos de arranque, Windows Defender y tareas programadas del sistema.

> **Este documento constituye apoyo al análisis y no un dictamen.** Las interpretaciones presentadas son hipótesis fundamentadas en las evidencias disponibles y no sustituyen la valoración de un analista humano con acceso completo al entorno.

---

## 2. Alcance y limitaciones

### Alcance

- **Equipo analizado:** WS-LAB01 (máquina virtual).
- **Ventana temporal:** 2026-10-22T10:50:11Z – 2026-10-22T10:52:49Z.
- **Fuentes de evidencia:** `Security.evtx`, `PowerShell-Operational.evtx`, hive del Registro `SOFTWARE`.

### Limitaciones

- No se dispone del contenido ni del hash de los archivos `C:\ProgramData\LabSync\labsync.exe` ni `helper.exe`, por lo que no puede confirmarse si el binario copiado es idéntico al original de `whoami.exe` ni si fue posteriormente modificado (`Security.evtx#2406` ✔ válida, `Security.evtx#2412` ✔ válida).
- No se observaron registros de acceso a archivos que permitan verificar si `helper.exe` llegó a crearse en disco; solo se constata su referencia en la clave Run (`Security.evtx#2406` ✔ válida).
- No es posible determinar el origen externo de las órdenes emitidas vía `qemu-ga.exe` (quién lanzó las instrucciones desde el hipervisor), ya que las evidencias no incluyen logs del hipervisor ni del canal de comunicación.
- Los 9 eventos 4104 (script block) registrados en `PowerShell-Operational.evtx` fuera de la ventana investigada no fueron analizados.
- Los 930 eventos de `Security.evtx` fuera de la ventana no fueron evaluados.

---

## 3. Cronología de lo observado

| Hora (UTC) | Evento | Evidencia | Validez |
|---|---|---|---|
| 10:50:15 – 10:50:17 | Arranque del sistema: creación de `smss.exe`, `csrss.exe`, `wininit.exe`, `services.exe`, `lsass.exe`, `winlogon.exe`; inicios de sesión de servicio (4624 tipo 5) y privilegios especiales (4672) de `NT AUTHORITY\SYSTEM`. | `Security.evtx#2070`, `Security.evtx#2075`, `Security.evtx#2078`, `Security.evtx#2079`, `Security.evtx#2099` | ✔ válida |
| Durante el inicio | Servicios de máquina virtual arrancan: `qemu-ga.exe` (QEMU Guest Agent), `vdservice.exe`/`vdagent.exe` (Spice Agent), `blnsvr.exe` (Virtio-Win Balloon). | `Security.evtx#2226`, `Security.evtx#2230`, `Security.evtx#2237` | ✔ válida |
| 10:52:23.564Z | `qemu-ga.exe` lanza `gspawn-win64-helper.exe` con la línea de comandos `cmd.exe /c mkdir C:\ProgramData\LabSync`. Proceso `cmd.exe` creado ejecutando como SYSTEM (S-1-5-18, SubjectLogonId 0x3e7). | `Security.evtx#2340`, `Security.evtx#2347` | ✔ válida |
| 10:52:29.398Z | Proceso `cmd.exe` hijo de `gspawn-win64-helper.exe` ejecuta `copy /y C:\Windows\System32\whoami.exe C:\ProgramData\LabSync\labsync.exe`, copiando un binario legítimo de Windows a una ruta no estándar. | `Security.evtx#2384` | ✔ válida |
| 10:52:34.996Z | `reg.exe` (hijo de `gspawn-win64-helper.exe`) añade el valor `LabSync=C:\ProgramData\LabSync\labsync.exe` en `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`. | `Security.evtx#2400` | ✔ válida |
| 10:52:40.595Z | `reg.exe` añade el valor `LabHelper=C:\ProgramData\LabSync\helper.exe` en la misma clave Run. | `Security.evtx#2406` | ✔ válida |
| 10:52:40.603Z | Última escritura confirmada en el hive SOFTWARE para ambos valores de Run. | `SOFTWARE Run\LabSync`, `SOFTWARE Run\LabHelper` | ✔ válida |
| 10:52:46.201Z | Se ejecuta `C:\ProgramData\LabSync\labsync.exe` (proceso hijo de `gspawn-win64-helper.exe`). | `Security.evtx#2412` | ✔ válida |

---

## 4. Configuración

En el hive `SOFTWARE` se verificaron los valores de arranque automático presentes en la clave `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`:

| Valor | Tipo | Datos | Estado |
|---|---|---|---|
| `LabSync` | REG_SZ | `C:\ProgramData\LabSync\labsync.exe` | ✔ válida (`SOFTWARE Run\LabSync`) |
| `LabHelper` | REG_SZ | `C:\ProgramData\LabSync\helper.exe` | ✔ válida (`SOFTWARE Run\LabHelper`) |

La última escritura registrada en el hive para estos valores es **2026-10-22T10:52:40.603Z**, lo que confirma que la persistencia quedó materializada en disco antes del apagado o captura de la imagen.

---

## 5. Ausencias respaldadas por recuentos

Las siguientes ausencias fueron verificadas mediante consultas de recuento sobre las fuentes de evidencia dentro de la ventana de investigación:

| Búsqueda | Resultado | Implicación |
|---|---|---|
| Eventos 4625 (inicio de sesión fallido) en `Security.evtx` | **0** | No se detectaron intentos de autenticación fallidos. |
| Eventos 4720, 4728, 4732, 4733 (creación de cuentas / miembros de grupos) en `Security.evtx` | **0** | No se crearon cuentas locales ni se añadieron miembros a grupos privilegiados. |
| Eventos 4697, 4698 (instalación/creación de servicios o tareas programadas) en `Security.evtx` | **0** | La persistencia observada se limita exclusivamente a las claves Run. |
| Eventos 4104 (script block PowerShell) en `PowerShell-Operational.evtx` | **0** dentro de la ventana (9 fuera) | No se puede evaluar actividad de PowerShell en el rango investigado. |

Estas ausencias refuerzan que las claves Run constituyen el único mecanismo de persistencia observado dentro de la ventana.

---

## 6. Incidentes

### I1 — Persistencia mediante claves Run y ejecución de binario copiado (whoami.exe → labsync.exe) orquestada a través de QEMU Guest Agent en WS-LAB01

**Hallazgos correlacionados:** findings 2, 3, 4, 5, 6, 7, 8, 9, 10.

**Evidencia consolidada:**

- `Security.evtx#2340` ✔ válida — Lanzamiento de `gspawn-win64-helper.exe` por `qemu-ga.exe`.
- `Security.evtx#2347` ✔ válida — Creación de `cmd.exe` con comando `mkdir`.
- `Security.evtx#2384` ✔ válida — Copia de `whoami.exe` como `labsync.exe`.
- `Security.evtx#2400` ✔ válida — Registro de clave Run `LabSync`.
- `Security.evtx#2406` ✔ válida — Registro de clave Run `LabHelper`.
- `Security.evtx#2412` ✔ válida — Ejecución de `labsync.exe`.
- `SOFTWARE Run\LabSync` ✔ válida — Confirmación en hive.
- `SOFTWARE Run\LabHelper` ✔ válida — Confirmación en hive.

**Secuencia reconstruida:**

1. `qemu-ga.exe` → `gspawn-win64-helper.exe` → `cmd.exe /c mkdir C:\ProgramData\LabSync` (como SYSTEM).
2. `cmd.exe` → `copy /y whoami.exe C:\ProgramData\LabSync\labsync.exe`.
3. `reg.exe` → adición de `LabSync` y `LabHelper` en Run.
4. `gspawn-win64-helper.exe` → ejecución de `labsync.exe`.

**Confianza:** alta.

---

## 7. Interpretaciones

> Esta sección contiene exclusivamente interpretaciones del analista. Debe separarse de lo observado en las secciones anteriores.

La secuencia completa —creación de directorio → copia de `whoami.exe` renombrado como `labsync.exe` → registro de dos entradas de persistencia en Run → ejecución del binario copiado— es consistente con una técnica de persistencia basada en **LOLBin** (Living-off-the-Land Binary) y rutas no estándar bajo `C:\ProgramData`, ejecutada de forma remota a través del canal del hipervisor QEMU Guest Agent (`Security.evtx#2347`, `Security.evtx#2384`, `Security.evtx#2400`, `Security.evtx#2406`, `Security.evtx#2412` — todas ✔ válidas).

El uso de un binario legítimo de Windows renombrado (`whoami.exe` → `labsync.exe`) y la ubicación en `C:\ProgramData` son técnicas típicas de evasión diseñadas para blendsen con actividad legítima y sortear controles basados en reputación o firma digital.

Sin embargo, la nomenclatura utilizada (`LabSync`, `LabHelper`) y el nombre del host (`WS-LAB01`) sugieren fuertemente un **entorno de laboratorio o ejercicio controlado**. Desde una perspectiva puramente forense, los indicadores técnicos son compatibles tanto con una simulación de ataque como con una intrusión real; la distinción requiere información contextual no disponible en las evidencias analizadas.

La ausencia de otros mecanismos de persistencia (servicios, tareas programadas, cuentas nuevas) y la ausencia de actividad de PowerShell dentro de la ventana refuerzan que las claves Run constituyen el único vector de persistencia empleado en este caso.

---

## 8. Preguntas abiertas

- ¿Quién emitió las órdenes a través de `qemu-ga.exe`? Es decir, quién tenía acceso al canal del hipervisor y lanzó las instrucciones al guest.
- ¿Se creó y ejecutó realmente `C:\ProgramData\LabSync\helper.exe` o solo se registró su ruta en la clave Run sin que el archivo llegara a existir en disco?
- ¿El binario `labsync.exe` es efectivamente una copia íntegra de `whoami.exe` (verificación por hash) o fue modificado antes o después de la copia?
- ¿Qué contienen los 9 eventos 4104 (script block) de `PowerShell-Operational.evtx` registrados fuera de la ventana de investigación?
- ¿Qué actividad se registra en los 930 eventos de `Security.evtx` fuera de la ventana temporal analizada?