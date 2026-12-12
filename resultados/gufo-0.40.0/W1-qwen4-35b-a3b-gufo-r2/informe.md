# Informe técnico forense — Caso caso-12aba6f0

## 1. Resumen ejecutivo

El presente informe constituye un **documento de apoyo al análisis** y no un dictamen pericial. Se basa exclusivamente en los hallazgos obtenidos durante el triaje y la correlación automática sobre las evidencias del equipo WS-LAB01, una máquina virtual Windows cuyo arranque completo quedó registrado entre las 10:46:51Z y las 10:49:44Z del 22 de octubre de 2026. La actividad observada es en su mayoría benigna (procesos estándar de arranque, servicios de Windows Defender, tareas programadas legítimas). El elemento más relevante son una serie de comandos de reconocimiento y escritura de archivos ejecutados a través del QEMU Guest Agent, compatibles tanto con una operación legítima de inventario desde el hipervisor como con un uso indebido del canal de guest agent por parte de un atacante. No se detectaron indicadores clásicos de compromiso (inicios de sesión fallidos, creación de cuentas, servicios maliciosos ni persistencia en Run).

---

## 2. Alcance y limitaciones

- La ventana temporal analizada abarca únicamente el arranque del sistema hasta el inicio de la recolección de evidencias (2026-10-22T10:46:51Z – 10:49:44Z).
- 930 entradas de Security.evtx quedan fuera de la ventana y no han sido evaluadas (`Security.evtx`, outside_window=930).
- No es posible verificar la actividad previa al arranque del sistema.
- No se dispone de evidencias del sistema de archivos; solo se conoce lo que los registros de eventos revelan sobre comandos emitidos.
- No se puede determinar el origen del canal de guest agent (hipervisor) ni el resultado de los comandos ejecutados.
- Los 9 eventos 4104 de PowerShell-Operational.evtx situados fuera de la ventana no fueron analizados (`PowerShell-Operational.evtx`, entries=0 en ventana, 9 fuera de ventana).

---

## 3. Cronología de lo observado

| Hora (UTC) | Evento | Citas | Validez |
|---|---|---|---|
| 10:46:56 – 10:47:03 | Creación de procesos de arranque: smss.exe, csrss.exe, wininit.exe, services.exe, lsass.exe, winlogon.exe y despliegue masivo de svchost.exe con linaje estándar. | `Security.evtx#2070`, `Security.evtx#2075`, `Security.evtx#2078`, `Security.evtx#2079`, `Security.evtx#2100` | ✔ válida |
| Durante el arranque | Inicio de servicios propios de máquina virtual: qemu-ga.exe (QEMU Guest Agent), vdservice.exe/vdagent.exe (Spice Agent), blnsvr.exe (Virtio-Win Balloon). | `Security.evtx#2226`, `Security.evtx#2227`, `Security.evtx#2238` | ✔ válida |
| Durante el arranque | Tres eventos 4648 (credenciales explícitas) correspondientes a logons internos del sistema: Font Driver Host\UMFD-0, UMFD-1 y Window Manager\DWM-1, iniciados por wininit.exe/winlogon.exe. | `Security.evtx#2101`, `Security.evtx#2103`, `Security.evtx#2113` | ✔ válida |
| Durante el arranque | Actualizaciones de tareas programadas (4702) que afectan solo a tareas estándar de Microsoft: WwanSvc\OobeDiscovery, CertificateServicesClient\KeyPreGenTask, UpdateOrchestrator\Schedule Scan/Work, Application Experience\PcaPatchDbTask, SoftwareProtectionPlatform\SvcRestartTask. Sin rutas de ejecución sospechosas. | `Security.evtx#2268`, `Security.evtx#2277`, `Security.evtx#2359`, `Security.evtx#2367`, `Security.evtx#2427` | ✔ válida |
| 10:49:03 – 10:49:41 | Ejecución de comandos de reconocimiento como hijos de gspawn-win64-helper.exe (padre qemu-ga.exe): whoami.exe /all, ipconfig.exe /all, systeminfo.exe, tasklist.exe /v, reg.exe query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run. | `Security.evtx#2343`, `Security.evtx#2388`, `Security.evtx#2404`, `Security.evtx#2431`, `Security.evtx#2437` | ✔ válida |
| Mismo periodo | qemu-ga.exe lanzó cmd.exe /c mkdir C:\Users\Public\Documents\Informes y cmd.exe /c "echo Resumen trimestral de inventario> C:\Users\Public\Documents\Informes\resumen.txt", creando un directorio y un archivo de texto. | `Security.evtx#2416`, `Security.evtx#2422` | ✔ válida |

---

## 4. Configuración

- La clave `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` contiene únicamente el valor **SecurityHealth = %windir%\system32\SecurityHealthSystray.exe**, con última escritura 2024-04-01T07:28:55Z (fuera de la ventana de investigación). No hay persistencia sospechosa en Run al momento de la recolección (`SOFTWARE Run\SecurityHealth`). ✔ válida

---

## 5. Ausencias respaldadas por recuentos

Las siguientes ausencias se confirman mediante consultas de recuento sobre los registros disponibles:

| Indicador | Consulta | Resultado |
|---|---|---|
| Inicios de sesión fallidos (EID 4625) | count_events(file=Security.evtx, event_ids=[4625]) | 0 |
| Creación/modificación de cuentas y grupos (EIDs 4720, 4722, 4724–4726, 4728, 4732–4733, 4738, 4740) | count_events(file=Security.evtx, event_ids=[4720,4722,4724,4725,4726,4728,4732,4733,4738,4740]) | 0 |
| Instalación de servicios o tareas planificadas nuevas (EIDs 4697, 4698) | count_events(file=Security.evtx, event_ids=[4697,4698]) | 0 |
| Scripts de PowerShell registrados en la ventana (EID 4104) | timeline source PowerShell-Operational.evtx: entries=0 en ventana, 9 fuera de ventana | 0 en ventana |

---

## 6. Incidentes

No se identificó ningún incidente de seguridad confirmado dentro de la ventana de investigación. La actividad observada no presenta indicadores inequívocos de compromiso malicioso.

---

## 7. Interpretaciones

> **Nota:** Las siguientes afirmaciones son interpretaciones del analista a partir de lo observado y no hechos probados.

- La secuencia de comandos de reconocimiento (whoami /all, ipconfig /all, systeminfo, tasklist /v, reg query Run) seguida de la creación de un directorio y un archivo de texto es **compatible con actividad de inventario/recolección automatizada orquestada desde el hipervisor** a través del guest agent, más que con malware típico (`Security.evtx#2338`, `Security.evtx#2343`, `Security.evtx#2414`, `Security.evtx#2420`). ✔ válida

- Sin embargo, un atacante con acceso al canal qemu-ga podría reproducir exactamente el mismo patrón de comandos. Por tanto, **no puede descartarse actividad maliciosa** basándose únicamente en estas evidencias (`Security.evtx#2338`, `Security.evtx#2343`, `Security.evtx#2414`, `Security.evtx#2420`). ✔ válida

- Los tres eventos 4648 observados corresponden a cuentas de servicio internas de Windows (Font Driver Host, Window Manager) y son **compatibles con actividad normal del sistema operativo** (`Security.evtx#2101`, `Security.evtx#2103`, `Security.evtx#2113`). ✔ válida

---

## 8. Preguntas abiertas

- ¿Quién orquestó los comandos vía qemu-ga: un administrador o sistema de automatización legítimo, o se produjo un acceso no autorizado al canal del hipervisor?
- ¿Qué contienen los 9 eventos 4104 de PowerShell-Operational.evtx que quedaron fuera de la ventana de investigación?
- ¿Se produjo alguna escritura adicional en el sistema de archivos más allá del mkdir y el echo observados? (No existen evidencias de filesystem en este caso.)