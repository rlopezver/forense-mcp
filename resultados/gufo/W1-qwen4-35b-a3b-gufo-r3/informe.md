# Informe forense técnico — Caso cas-12aba6f0

## 1. Resumen ejecutivo

El presente informe constituye un **apoyo al análisis** y no un dictamen pericial. Documenta la actividad observada en el sistema WS-LAB01 (máquina virtual QEMU) durante la ventana de investigación comprendida entre **2026-10-22T10:46:51Z** y **2026-10-22T10:49:44Z**. En dicha ventana se observa exclusivamente el arranque del sistema operativo y una posterior secuencia de comandos de inventario lanzados por el QEMU Guest Agent a través del hipervisor. No se detectan indicios de compromiso dentro de la ventana analizada. La confianza global de las conclusiones es **media**, condicionada por las limitaciones descritas en la sección 2.

---

## 2. Alcance y limitaciones

Las evidencias disponibles se limitan a los registros `Security.evtx` y `PowerShell-Operational.evtx`, así como al hive del Registro `SOFTWARE`. **No se dispone de Sysmon, registros de red ni archivos del sistema**, por lo que no puede comprobarse el contenido íntegro de los comandos recibidos por el guest agent desde el hipervisor, ni identificarse la autoría de dicha operación (`Security.evtx#2343` ✔ válida).

Asimismo, **930 eventos de Security.evtx quedaron fuera de la ventana temporal** analizada, lo que impide descartar actividad previa al arranque observado (`Security.evtx` count_query: outside_window=930). Del mismo modo, 9 eventos 4104 de PowerShell-Operational.evtx son anteriores a la ventana y no fueron evaluados (`PowerShell-Operational.evtx` count_query: 9 fuera de ventana).

---

## 3. Cronología de lo observado

| Momento aproximado | Evento | Referencia |
|---|---|---|
| ≈10:46:51Z | Inicio de la ventana. Cadena de arranque típica: smss.exe → csrss.exe → wininit.exe → services.exe → lsass.exe. Inicios de sesión de servicio tipo 5 (NT AUTHORITY\SYSTEM y otros servicios). | `Security.evtx#2070` ✔ válida, `Security.evtx#2078` ✔ válida, `Security.evtx#2079` ✔ válida, `Security.evtx#2098` ✔ válida |
| Post-arranque | qemu-ga.exe se inicia como servicio desde services.exe con línea de comandos `"C:\Program Files\Qemu-ga\qemu-ga.exe" -d --retry-path`. Se observan Spice Agent (vdservice.exe, vdagent.exe) y Virtio-Win (blnsvr.exe). | `Security.evtx#2226` ✔ válida, `Security.evtx#2227` ✔ válida, `Security.evtx#2238` ✔ válida |
| Durante el arranque | Tareas programadas estándar actualizadas por el propio sistema: WwanSvc\OobeDiscovery, CertificateServicesClient\KeyPreGenTask, UpdateOrchestrator, PcaPatchDbTask, SoftwareProtectionPlatform\SvcRestartTask. | `Security.evtx#2268` ✔ válida, `Security.evtx#2277` ✔ válida, `Security.evtx#2359` ✔ válida, `Security.evtx#2427` ✔ válida |
| 10:49:03 – 10:49:41Z | qemu-ga.exe ejecuta vía gspawn-win64-helper.exe la secuencia de reconocimiento/inventario: whoami /all, ipconfig /all, systeminfo, mkdir C:\Users\Public\Documents\Informes, echo resumen.txt, tasklist /v, reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run. | `Security.evtx#2343` ✔ válida, `Security.evtx#2388` ✔ válida, `Security.evtx#2404` ✔ válida, `Security.evtx#2416` ✔ válida, `Security.evtx#2422` ✔ válida, `Security.evtx#2431` ✔ válida, `Security.evtx#2437` ✔ válida |

---

## 4. Configuración

La clave del Registro `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` contiene un único valor:

| Valor | Datos | Última escritura |
|---|---|---|
| SecurityHealth | `%windir%\system32\SecurityHealthSystray.exe` | 2024-04-01T07:28:55Z (fuera de la ventana) |

Referencia: `SOFTWARE Run\SecurityHealth` ✔ válida.

No se observa ningún otro valor en esta clave ni evidencia de persistencia maliciosa añadida durante la ventana.

---

## 5. Ausencias respaldadas por recuentos

Las siguientes categorías de eventos **no se encontraron** en la ventana de investigación, según las consultas de recuento realizadas:

| Categoría | Eventos consultados | Resultado | Referencia |
|---|---|---|---|
| Inicios de sesión interactivos (tipo 10) | 4624 LogonType=10 | **0** | `Security.evtx` count_query |
| Inicios de sesión fallidos | 4625 | **0** | `Security.evtx` count_query |
| Creación/modificación de cuentas y grupos | 4720, 4722, 4724, 4725, 4726, 4728, 4732, 4733, 4738, 4740 | **0** | `Security.evtx` count_query |
| Instalación/creación de servicios o tareas no estándar | 4697, 4698 | **0** | `Security.evtx` count_query |
| Scripts PowerShell en la ventana | 4104 (PowerShell-Operational.evtx) | **0** (9 previos a la ventana) | `PowerShell-Operational.evtx` count_query |

Los 4 eventos 4624 tipo 2 presentes corresponden a cuentas de servicio legítimas (Font Driver Host UMFD-0/UMFD-1, Window Manager DWM-1; records 2102, 2104, 2114, 2115).

---

## 6. Incidentes

### I1 — Arranque del sistema WS-LAB01 y posterior operación de inventario remoto vía QEMU Guest Agent

**Hallazgos correlacionados:** 0, 1, 2, 3, 4, 5, 6, 7, 8.

**Descripción observada:** El sistema arranca de forma normal con la cadena de procesos esperada (`Security.evtx#2070` ✔ válida, `Security.evtx#2078` ✔ válida, `Security.evtx#2079` ✔ válida, `Security.evtx#2098` ✔ válida). Tras el arranque, el QEMU Guest Agent se inicia como servicio (`Security.evtx#2226` ✔ válida, `Security.evtx#2227` ✔ válida, `Security.evtx#2238` ✔ válida) junto con los agentes Spice y Virtio-Win. Entre las 10:49:03Z y 10:49:41Z, qemu-ga.exe lanza mediante gspawn-win64-helper.exe una secuencia de siete comandos de reconocimiento e inventario (`Security.evtx#2343` ✔ válida, `Security.evtx#2388` ✔ válida, `Security.evtx#2404` ✔ válida, `Security.evtx#2416` ✔ válida, `Security.evtx#2422` ✔ válida, `Security.evtx#2431` ✔ válida, `Security.evtx#2437` ✔ válida). Las tareas programadas actualizadas durante el arranque corresponden a componentes estándar de Windows (`Security.evtx#2268` ✔ válida, `Security.evtx#2277` ✔ válida, `Security.evtx#2359` ✔ válida, `Security.evtx#2427` ✔ válida). La clave Run solo contiene el valor benigno SecurityHealth con fecha anterior a la ventana (`SOFTWARE Run\SecurityHealth` ✔ válida).

**Evidencias de ausencia relevantes:** Sin inicios de sesión interactivos ni fallidos, sin creación de cuentas/grupos, sin servicios/tareas no estándar, sin scripts PowerShell en la ventana (consultas de recuento descritas en la sección 5).

**Confianza asignada:** media.

---

## 7. Interpretaciones

> **Nota:** Esta sección contiene interpretaciones del analista, separadas de lo observado en las secciones anteriores.

La secuencia de comandos lanzados por qemu-ga.exe —recolección de identidad (`whoami /all`), configuración de red (`ipconfig /all`), información del sistema (`systeminfo`), lista de procesos (`tasklist /v`), consulta de la clave Run (`reg query`)— junto con la creación de un directorio de informes y un fichero resumen en `C:\Users\Public\Documents\Informes`, es **consistente con una operación de inventario/gestión remota legítima** ejecutada desde el hipervisor mediante el guest agent, o bien con el propio proceso de adquisición de evidencias (`Security.evtx#2343` ✔ válida, `Security.evtx#2416` ✔ válida, `Security.evtx#2422` ✔ válida, `Security.evtx#2437` ✔ válida).

El patrón completo —arranque limpio, ausencia total de indicadores de compromiso dentro de la ventana (sin logons interactivos, sin cambios en cuentas, sin persistencia nueva, sin PowerShell)— refuerza la hipótesis de que **no hubo actividad maliciosa durante el período observado**. No obstante, esta conclusión está condicionada a la imposibilidad de evaluar los 930 eventos previos a la ventana y los 9 eventos 4104 de PowerShell anteriores.

---

## 8. Preguntas abiertas

- ¿Quién operaba el hipervisor que envió las órdenes al QEMU Guest Agent (whoami/ipconfig/systeminfo/tasklist/reg query y la creación del informe)?
- ¿Qué causó los 9 eventos 4104 de PowerShell-Operational.evtx previos a la ventana de investigación?
- ¿Existe actividad previa al arranque (fuera de la ventana) que indique compromiso previo en la imagen del sistema?