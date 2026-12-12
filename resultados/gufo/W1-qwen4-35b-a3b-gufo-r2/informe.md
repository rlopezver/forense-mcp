# Informe forense técnico — Caso cas-12aba6f0

## 1. Resumen ejecutivo

El presente informe constituye un **apoyo al análisis** y no un dictamen pericial. Documenta la actividad observada en el sistema WS-LAB01 durante la ventana de investigación comprendida entre **2026-10-22T10:46:51Z** y **2026-10-22T10:49:44Z**. En dicha ventana se produjo el arranque completo del sistema operativo y una posterior secuencia de comandos de inventario ejecutados a través del QEMU Guest Agent, todo ello compatible con una operación legítima de gestión desde el hipervisor o del propio proceso de adquisición de evidencias. No se detectaron indicios de compromiso dentro de la ventana analizada. La confianza global de las conclusiones es **media**, condicionada por las limitaciones expuestas en la sección 2.

---

## 2. Alcance y limitaciones

Las evidencias analizadas proceden de los registros `Security.evtx` y `PowerShell-Operational.evtx`, así como del hive del Registro `SOFTWARE`. Se examinaronsolo 258 entradas dentro de la ventana temporal; **930 eventos de Security.evtx quedaron fuera de la ventana** (`Security.evtx#timeline`).

Limitaciones identificadas:

- **No se dispone de Sysmon**, por lo que no puede verificarse actividad de red, creación de procesos detallada ni modificaciones en el sistema de archivos más allá de lo registrado por el log de seguridad.
- **No hay registros de red ni archivos**, impidiendo comprobar el contenido íntegro de los comandos recibidos por el guest agent desde el hipervisor ni la autoría de dicha operación.
- **Actividad anterior al arranque no cubierta**: los 930 eventos previos a la ventana no fueron analizados, por lo que no puede descartarse un compromiso previo en la imagen del sistema (`Security.evtx#timeline`).

---

## 3. Cronología de lo observado

| Hora (UTC) | Evento | Evidencia | Validez |
|---|---|---|---|
| ≈10:46:51 | Inicio de la ventana. Cadena de arranque típica: `smss.exe` → `csrss.exe` → `wininit.exe` → `services.exe` → `lsass.exe`. Inicios de sesión de servicio tipo 5 de NT AUTHORITY\SYSTEM y otros servicios. | `Security.evtx#2070`, `Security.evtx#2078`, `Security.evtx#2079`, `Security.evtx#2098` | ✔ válida |
| Post-arranque | `qemu-ga.exe` se inicia como servicio desde `services.exe` con línea de comandos `"C:\Program Files\Qemu-ga\qemu-ga.exe" -d --retry-path`. Se observan Spice Agent (`vdservice.exe`, `vdagent.exe`) y Virtio-Win (`blnsvr.exe`). | `Security.evtx#2226`, `Security.evtx#2227`, `Security.evtx#2238` | ✔ válida |
| Durante el arranque | Tareas programadas estándar actualizadas por el sistema: WwanSvc\OobeDiscovery, CertificateServicesClient\KeyPreGenTask, UpdateOrchestrator, PcaPatchDbTask, SoftwareProtectionPlatform\SvcRestartTask. | `Security.evtx#2268`, `Security.evtx#2277`, `Security.evtx#2359`, `Security.evtx#2427` | ✔ válida |
| 10:49:03 – 10:49:41 | `qemu-ga.exe` ejecuta vía `gspawn-win64-helper.exe` la secuencia de reconocimiento/inventario: `whoami /all`, `ipconfig /all`, `systeminfo`, `mkdir C:\Users\Public\Documents\Informes`, `echo resumen.txt`, `tasklist /v`, `reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`. | `Security.evtx#2343`, `Security.evtx#2388`, `Security.evtx#2404`, `Security.evtx#2416`, `Security.evtx#2422`, `Security.evtx#2431`, `Security.evtx#2437` | ✔ válida |

---

## 4. Configuración

La clave del Registro `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` contiene un único valor:

| Valor | Datos | Última escritura | Observación |
|---|---|---|---|
| `SecurityHealth` | `%windir%\system32\SecurityHealthSystray.exe` | 2024-04-01T07:28:55Z | Fecha anterior a la ventana; sin persistencia maliciosa añadida en la ventana. |

Evidencia: `SOFTWARE Run\SecurityHealth` ✔ válida

---

## 5. Ausencias respaldadas por recuentos

Las siguientes ausencias fueron verificadas mediante consultas de recuento sobre los registros disponibles:

| Búsqueda | Resultado | Implicación |
|---|---|---|
| Eventos 4624 LogonType=10 (interactivo remoto) | **0** | Sin inicios de sesión interactivos remotos en la ventana. |
| Eventos 4625 (inicio de sesión fallido) | **0** | Sin intentos de autenticación fallidos. |
| Eventos 4624 LogonType=2 (interactivo local) | **4** (cuentas UMFD-0/UMFD-1/DWM-1, records 2102, 2104, 2114, 2115) | Corresponden a cuentas de servicio internas del sistema. |
| Eventos 4720, 4722, 4724, 4725, 4726, 4728, 4732, 4733, 4738, 4740 (cuentas y grupos) | **0** | Sin creación/modificación/bloqueo de cuentas ni cambios de membresía en grupo. |
| Eventos 4697, 4698 (instalación/creación de servicios y tareas) | **0** | Sin instalación de servicios ni tareas programadas no estándar. |
| Eventos 4104 en PowerShell-Operational.evtx (scripts) | **0** en ventana (9 fuera de ventana) | Sin ejecución de scripts PowerShell registrada dentro de la ventana. |

---

## 6. Incidentes

### I1 — Arranque del sistema WS-LAB01 y posterior operación de inventario remoto vía QEMU Guest Agent

**Hallazgos correlacionados:** 0, 1, 2, 3, 4, 5, 6, 7, 8

**Descripción observada:** El sistema arrancó de forma normal dentro de la ventana. Tras el arranque, el QEMU Guest Agent (`qemu-ga.exe`) recibió instrucciones desde el hipervisor y ejecutó una secuencia de comandos de reconocimiento e inventario a través de `gspawn-win64-helper.exe`: obtención de identidad (`whoami /all`), configuración de red (`ipconfig /all`), información del sistema (`systeminfo`), listado de procesos (`tasklist /v`), consulta de la clave Run del Registro (`reg query`) y creación de un directorio e archivo de informe en `C:\Users\Public\Documents\Informes`. Paralelamente, Windows actualizó tareas programadas estándar del sistema. No se observaron inicios de sesión interactivos, creación de cuentas, servicios maliciosos, tareas no estándar ni scripts PowerShell.

**Evidencia consolidada:** `Security.evtx#2070`, `Security.evtx#2078`, `Security.evtx#2079`, `Security.evtx#2098`, `Security.evtx#2226`, `Security.evtx#2227`, `Security.evtx#2238`, `Security.evtx#2343`, `Security.evtx#2388`, `Security.evtx#2404`, `Security.evtx#2416`, `Security.evtx#2422`, `Security.evtx#2431`, `Security.evtx#2437`, `Security.evtx#2268`, `Security.evtx#2277`, `Security.evtx#2359`, `Security.evtx#2427`, `SOFTWARE Run\SecurityHealth` — todas ✔ válidas.

**Confianza:** media.

---

## 7. Interpretaciones

> **Nota:** Esta sección separa explícitamente la interpretación de lo observado en las secciones anteriores. Las interpretaciones son inferencias razonables a partir de la evidencia disponible y están sujetas a las limitaciones descritas.

- La secuencia de comandos lanzados por `qemu-ga.exe` (recolección de identidad, red, sistema, lista de procesos y clave Run, más la creación de un informe en `C:\Users\Public\Documents\Informes`) es **consistente con una operación de inventario/gestión remota legítima** ejecutada desde el hipervisor mediante el guest agent, no con actividad intrusiva (`Security.evtx#2343`, `Security.evtx#2416`, `Security.evtx#2422`, `Security.evtx#2437` — ✔ válidas). Confianza: **media**.

- El equipo WS-LAB01 es inequívocamente una **máquina virtual bajo QEMU**, dado que se observan tres agentes de virtualización concurrentes: QEMU Guest Agent, Spice Agent y Virtio-Win (`Security.evtx#2226`, `Security.evtx#2227`, `Security.evtx#2238` — ✔ válidas). Confianza: **alta**.

- La ausencia total de indicadores de compromiso dentro de la ventana (sin logons interactivos, sin cuentas nuevas, sin servicios maliciosos, sin PowerShell, sin persistencia en Run) refuerza la hipótesis de actividad benigna, aunque **no permite descartar un compromiso previo** a la ventana analizada (`Security.evtx#timeline` — limitación).

---

## 8. Preguntas abiertas

- ¿Quién operaba el hipervisor que envió las órdenes al QEMU Guest Agent (whoami/ipconfig/systeminfo/tasklist/reg query y la creación del informe)?
- ¿Qué causó los 9 eventos 4104 de PowerShell-Operational.evtx previos a la ventana de investigación?
- ¿Existe actividad previa al arranque (fuera de la ventana) que indique compromiso previo en la imagen del sistema?