# Informe técnico forense — Caso caso-12aba6f0

## 1. Resumen ejecutivo

El presente informe constituye un **documento de apoyo al análisis** y no un dictamen pericial. Se basa exclusivamente en los hallazgos obtenidos durante el triaje y la correlación automatizados sobre la máquina virtual WS-LAB01, cubriendo la ventana temporal comprendida entre el **2026-10-22T10:46:51Z** y las **2026-10-22T10:49:44Z**. La actividad observada es, en su mayoría, compatible con un arranque estándar de Windows y con operaciones de inventario/recolección orquestadas desde el hipervisor a través del QEMU Guest Agent. No se detectaron indicadores concluyentes de compromiso (inicios de sesión fallidos, creación de cuentas, servicios maliciosos ni persistencia en Run), aunque tampoco puede descartarse de forma definitiva una explotación del canal qemu-ga por parte de un atacante con acceso al hipervisor.

---

## 2. Alcance y limitaciones

- La ventana de investigación abarca únicamente **258 entradas de Security.evtx**; quedan **930 entradas fuera de la ventana**, por lo que no es posible verificar la actividad previa al arranque observado `Security.evtx`.
- No se dispone de evidencias de sistema de archivos (filesystem) que permitan confirmar escrituras adicionales más allá de las registradas en los eventos de seguridad `Security.evtx#2416` `Security.evtx#2422`.
- No se conoce el origen del canal de guest agent (hipervisor concreto, credenciales utilizadas ni si el acceso fue autorizado).
- El contenido de los comandos ejecutados solo es accesible a través de la línea de comandos registrada en los eventos; no se dispone de la salida/stdout de dichos comandos.
- Los 9 eventos 4104 de PowerShell-Operational.evtx situados fuera de la ventana no han sido analizados `PowerShell-Operational.evtx`.

---

## 3. Cronología de lo observado

| Hora (UTC) | Evento | Referencia |
|---|---|---|
| 10:46:56 – 10:47:03 | Arranque del sistema: creación de procesos típicos (smss.exe, csrss.exe, wininit.exe, services.exe, lsass.exe, winlogon.exe) y despliegue masivo de svchost.exe de servicios, todo con linaje estándar ✔ válida | `Security.evtx#2070` `Security.evtx#2075` `Security.evtx#2078` `Security.evtx#2079` `Security.evtx#2100` |
| Durante el arranque | Inicio de servicios propios de máquina virtual: qemu-ga.exe (QEMU Guest Agent), vdservice.exe/vdagent.exe (Spice Agent) y blnsvr.exe (Virtio-Win Balloon) ✔ válida | `Security.evtx#2226` `Security.evtx#2227` `Security.evtx#2238` |
| Durante el arranque | Tres eventos 4648 (credenciales explícitas) correspondientes a logons internos del sistema: Font Driver Host\UMFD-0, UMFD-1 y Window Manager\DWM-1, iniciados por wininit.exe/winlogon.exe ✔ válida | `Security.evtx#2101` `Security.evtx#2103` `Security.evtx#2113` |
| Durante el arranque | Actualizaciones de tareas programadas (eventos 4702) que afectan solo a tareas estándar de Microsoft: WwanSvc\OobeDiscovery, CertificateServicesClient\KeyPreGenTask, UpdateOrchestrator\Schedule Scan/Work, Application Experience\PcaPatchDbTask, SoftwareProtectionPlatform\SvcRestartTask, sin rutas de ejecución sospechosas ✔ válida | `Security.evtx#2268` `Security.evtx#2277` `Security.evtx#2359` `Security.evtx#2367` `Security.evtx#2427` |
| 10:49:03 – 10:49:41 | Ejecución de comandos de reconocimiento como hijos de gspawn-win64-helper.exe (padre qemu-ga.exe): whoami.exe /all, ipconfig.exe /all, systeminfo.exe, tasklist.exe /v y reg.exe query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run ✔ válida | `Security.evtx#2343` `Security.evtx#2388` `Security.evtx#2404` `Security.evtx#2431` `Security.evtx#2437` |
| Mismo periodo | qemu-ga.exe lanzó cmd.exe /c mkdir C:\Users\Public\Documents\Informes y cmd.exe /c "echo Resumen trimestral de inventario> C:\Users\Public\Documents\Informes\resumen.txt", creando un directorio y un archivo de texto ✔ válida | `Security.evtx#2416` `Security.evtx#2422` |

---

## 4. Configuración

- La clave **HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run** contiene únicamente el valor **SecurityHealth = %windir%\system32\SecurityHealthSystray.exe**, con última escritura fechada el 2024-04-01T07:28:55Z (fuera de la ventana de investigación). No se observa ninguna entrada de persistencia sospechosa en Run al momento de la recolección ✔ válida `SOFTWARE Run\SecurityHealth`.

---

## 5. Ausencias respaldadas por recuentos

Las siguientes ausencias se han verificado mediante consultas de recuento sobre los registros disponibles:

| Búsqueda | Resultado | Referencia |
|---|---|---|
| Inicios de sesión fallidos (event_id 4625) en Security.evtx dentro de la ventana | **0 eventos** | `count_events(file=Security.evtx, event_ids=[4625]) -> 0` |
| Creación/modificación de cuentas y grupos (event_ids 4720, 4722, 4724, 4725, 4726, 4728, 4732, 4733, 4738, 4740) en Security.evtx | **0 eventos** | `count_events(file=Security.evtx, event_ids=[4720,4722,4724,4725,4726,4728,4732,4733,4738,4740]) -> 0` |
| Instalación de servicios o tareas planificadas nuevas (event_ids 4697, 4698) en Security.evtx | **0 eventos** | `count_events(file=Security.evtx, event_ids=[4697,4698]) -> 0` |
| Scripts de PowerShell registrados (event_id 4104) en PowerShell-Operational.evtx dentro de la ventana | **0 eventos** (9 fuera de ventana) | `timeline source PowerShell-Operational.evtx: entries=0 en ventana, 9 fuera de ventana (event_id 4104)` |

---

## 6. Incidentes

No se ha identificado ningún incidente de seguridad concluyente dentro de la ventana de investigación. Las actividades observadas son compatibles con comportamiento operativo legítimo (arranque del sistema, servicios de virtualización, tareas programadas estándar de Microsoft y comandos de inventario vía guest agent). Las ausencias verificadas (Sección 5) refuerzan esta valoración al no detectarse inicios de sesión fallidos, creación de cuentas, instalación de servicios maliciosos ni persistencia en Run.

---

## 7. Interpretaciones

> **Nota:** Esta sección separa explícitamente la interpretación de lo observado en las secciones anteriores. Las interpretaciones tienen un nivel de confianza indicado y no constituyen afirmaciones fácticas adicionales.

- **Compatibilidad con actividad de inventario/recolección automatizada (confianza media):** La secuencia de comandos de reconocimiento (whoami /all, ipconfig /all, systeminfo, tasklist /v, reg query Run) seguida de la creación de un directorio y un archivo de texto ("Resumen trimestral de inventario") es consistente con una operación de inventario orquestada desde el hipervisor a través del QEMU Guest Agent ✔ válida `Security.evtx#2338` `Security.evtx#2343` `Security.evtx#2414` `Security.evtx#2420`.

- **No se puede descartar actividad maliciosa:** Un atacante con acceso al canal qemu-ga (por ejemplo, mediante compromisión del hipervisor o de las credenciales de gestión de virtualización) podría reproducir exactamente el mismo patrón de comandos. Las evidencias disponibles en la ventana no permiten distinguir entre administración legítima y uso indebido del canal de guest agent.

- **Ausencia de persistencia:** El estado de la clave Run al momento de la recolección (solo SecurityHealth legítimo) indica que, si se hubiera producido algún intento de persistencia, este no se materializó en dicha clave o fue eliminado antes de la captura. Sin embargo, otras técnicas de persistencia (WMI, DLL side-loading, servicios) no han sido evaluadas exhaustivamente más allá de los recuentos de la Sección 5.

---

## 8. Preguntas abiertas

- ¿Quién orquestó los comandos vía qemu-ga: un administrador o sistema de automatización legítimo, o se trató de un acceso no autorizado al canal del hipervisor?
- ¿Qué contienen los 9 eventos 4104 de PowerShell-Operational.evtx que quedaron fuera de la ventana de investigación?
- ¿Se produjo alguna escritura adicional en el sistema de archivos más allá del mkdir y el echo observados? No se dispone de evidencias de filesystem para responder.