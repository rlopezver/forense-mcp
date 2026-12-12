# Informe técnico de análisis forense

## 1. Resumen ejecutivo

El presente documento constituye un apoyo al análisis forense y **no es un dictamen**. La investigación se centra en la máquina virtual WS-LAB01 (QEMU/SPICE) durante una ventana de aproximadamente 3 minutos (2026-10-22T10:46:51Z a 10:49:44Z). Se observa un arranque estándar del sistema operativo, la inicialización de servicios propios de una VM (incluyendo Windows Defender y agentes de virtualización) y la ejecución de una serie de comandos de inventario (`whoami`, `ipconfig`, `systeminfo`, etc.) y creación de un archivo de texto, todos ellos originados desde el host a través del QEMU guest agent. No se detectan indicadores de compromiso, logons fallidos, uso de herramientas de abuso (LOLBins) ni modificaciones anómalas de persistencia dentro de la ventana analizada. La actividad es consistente con un ejercicio de laboratorio o recolección de evidencia inicial.

## 2. Alcance y limitaciones

El análisis se limita a la ventana temporal indicada y a los archivos de evidencia disponibles: `Security.evtx`, `System.evtx`, `Application.evtx`, `PowerShell-Operational.evtx` y claves del Registro (`SOFTWARE`, `SYSTEM`, `SAM`).

*   **Historia previa:** 930 eventos de `Security.evtx` anteriores a la ventana quedan fuera del alcance, impidiendo evaluar el estado del sistema antes del arranque analizado `timeline: total=258 entradas en ventana; sources: Security.evtx outside_window=930`.
*   **Red:** No existen evidencias de red (firewall/netflow) en el caso, por lo que no puede verificarse el tráfico saliente `case_info: archivos disponibles = Security.evtx, System.evtx, Application.evtx, PowerShell-Operational.evtx, SOFTWARE, SYSTEM, SAM (sin logs de red)`.
*   **Registro:** El Registro se analiza en su estado al momento de la recolección; las claves eliminadas no se recuperan. `System.evtx` (81 eventos) y `Application.evtx` (44 eventos) se contrastaron por IDs específicos, no evento a evento `count_events System.evtx (sin filtros) -> count=81; count_events Application.evtx (sin filtros) -> count=44; event_ids=[7045,7040,7035] -> count=0 (misma ventana)`.
*   **Origen de comandos:** No puede verificarse desde el invitado la identidad del host o usuario que emitió los comandos a través del guest agent `Security.evtx#2422` `Security.evtx#2338`.

## 3. Cronología de lo observado

*   **10:46:56Z:** Inicio de la secuencia de arranque normal del sistema operativo (`smss.exe`, `csrss.exe`, `wininit.exe`, `winlogon.exe`, `services.exe`, `lsass.exe`) `Security.evtx#2070` ✔ válida `Security.evtx#2073` ✔ válida `Security.evtx#2075` ✔ válida `Security.evtx#2077` ✔ válida `Security.evtx#2078` ✔ válida `Security.evtx#2079` ✔ válida.
*   **Posterior al arranque:** Inicio de servicios estándar, incluyendo Windows Defender (`MpDefenderCoreService.exe`, `MsMpEng.exe`, etc.) y agentes de virtualización (`qemu-ga.exe`, `Spice vdservice.exe`, `Virtio blnsvr.exe`) `Security.evtx#2222` ✔ válida `Security.evtx#2233` ✔ válida `Security.evtx#2288` ✔ válida `Security.evtx#2278` ✔ válida `Security.evtx#2226` ✔ válida `Security.evtx#2227` ✔ válida `Security.evtx#2238` ✔ válida.
*   **Durante la ventana:** Se registran logons locales de sistema/servicio (NT AUTHORITY\SYSTEM, NETWORK SERVICE, LOCAL SERVICE) `Security.evtx#2082` ✔ válida `Security.evtx#2098` ✔ válida `Security.evtx#2107` ✔ válida `Security.evtx#2126` ✔ válida.
*   **10:49:03Z - 10:49:41Z:** El QEMU guest agent (`qemu-ga.exe`) ejecuta 7 comandos desde el host: `whoami.exe /all`, `ipconfig.exe /all`, `systeminfo.exe`, creación de carpeta `C:\Users\Public\Documents\Informes`, creación de archivo `resumen.txt`, `tasklist.exe /v` y consulta del Registro `reg.exe query` `Security.evtx#2338` ✔ válida `Security.evtx#2343` ✔ válida `Security.evtx#2386` ✔ válida `Security.evtx#2388` ✔ válida `Security.evtx#2402` ✔ válida `Security.evtx#2404` ✔ válida `Security.evtx#2414` ✔ válida `Security.evtx#2416` ✔ válida `Security.evtx#2420` ✔ válida `Security.evtx#2422` ✔ válida `Security.evtx#2429` ✔ válida `Security.evtx#2431` ✔ válida `Security.evtx#2435` ✔ válida `Security.evtx#2437` ✔ válida.
*   **Simultáneo:** Actualización de tareas programadas estándar de Microsoft (WwanSvc, CertificateServicesClient, UpdateOrchestrator, etc.) `Security.evtx#2268` ✔ válida `Security.evtx#2277` ✔ válida `Security.evtx#2359` ✔ válida `Security.evtx#2367` ✔ válida `Security.evtx#2382` ✔ válida `Security.evtx#2427` ✔ válida.

## 4. Configuración

*   **Clave de persistencia Run:** La clave `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` contiene un único valor: `SecurityHealth` apuntando a `%windir%\system32\SecurityHealthSystray.exe` (REG_EXPAND_SZ). La última escritura fue el 2024-04-01T07:28:55.569Z, fuera de la ventana de análisis `SOFTWARE Run\SecurityHealth` ✔ válida.

## 5. Ausencias respaldadas por recuentos

*   **Logons fallidos:** No se registraron eventos 4625 en la ventana `count_events Security.evtx event_ids=[4625] -> count=0 (ventana 2026-10-22T10:46:51.171Z a 2026-10-22T10:49:44.800Z)`.
*   **Logons de red/remotos:** No se registraron logons de tipo 3 (red) ni tipo 10 (interactivo remoto) `count_events Security.evtx event_ids=[4624] filter LogonType=3 -> count=0; filter LogonType=10 -> count=0 (misma ventana)`.
*   **PowerShell:** No se registraron eventos 4104 en la ventana `count_events PowerShell-Operational.evtx event_ids=[4104] -> count=0 (ventana 2026-10-22T10:46:51.171Z a 2026-10-22T10:49:44.800Z)`.
*   **LOLBins:** No se ejecutaron binarios típicos de abuso (`rundll32`, `certutil`, `bitsadmin`, `mshta`, `wmic`, `psexec`, `regsvr32`) `count_events Security.evtx event_ids=[4688] con NewProcessName contains cada uno de {rundll32, certutil, bitsadmin, mshta, wmic, psexec, regsvr32} -> count=0 en todos los casos (misma ventana)`.
*   **Servicios y Cuentas:** No hubo creación/modificación de servicios (4697/4698) ni cambios en cuentas/grupos (4720-4740) `count_events Security.evtx event_ids=[4697,4698] -> count=0; event_ids=[4720,4722,4724,4725,4726,4728,4732,4733,4738,4740] -> count=0 (misma ventana)`.
*   **Borrado de logs y Controladores:** No hubo borrado de auditoría (1102) ni carga de controladores (104) `count_events Security.evtx event_ids=[1102] -> count=0` `count_events System.evtx event_ids=[1102] -> count=0; event_ids=[104] -> count=0 (misma ventana)`.

## 6. Incidentes

No se han identificado incidentes de seguridad dentro de la ventana de análisis. La correlación de hallazgos no ha agrupado ningún evento como incidente activo.

## 7. Interpretaciones

*   **Actividad benigna:** La secuencia de eventos es consistente con un arranque normal de una VM de laboratorio seguido de un inventario desde el host vía QEMU guest agent y el inicio de la recolección de evidencia. No se observan indicadores de compromiso `Security.evtx#2070` ✔ válida `Security.evtx#2338` ✔ válida `Security.evtx#2437` ✔ válida `SOFTWARE Run\SecurityHealth` ✔ válida.
*   **Naturaleza de los comandos:** Los comandos ejecutados (`whoami /all`, `ipconfig /all`, `systeminfo`, `tasklist /v`, `reg.exe query`) son típicos de tareas de inventario o triaje. La creación del archivo `C:\Users\Public\Documents\Informes\resumen.txt` con contenido en español ("Resumen trimestral de inventario") es coherente con un ejercicio de laboratorio. Sin embargo, el canal guest agent es un vector host->invitado, y el origen exacto de los comandos no puede confirmarse desde el invitado `Security.evtx#2343` ✔ válida `Security.evtx#2388` ✔ válida `Security.evtx#2404` ✔ válida `Security.evtx#2422` ✔ válida `Security.evtx#2437` ✔ válida.

## 8. Preguntas abiertas

*   ¿Quién o qué componente del host emitió los comandos a través de qemu-ga.exe (whoami, ipconfig, systeminfo, tasklist, reg query, mkdir/echo)?
*   ¿Cuál es el propósito de C:\Users\Public\Documents\Informes\resumen.txt: ejercicio de laboratorio, automatización de inventario u otro?
*   ¿Qué muestran los 930 eventos de Security.evtx anteriores a la ventana (historia fuera de alcance)?
*   ¿Qué contienen los 81 eventos de System.evtx y 44 de Application.evtx dentro de la ventana, que no se revisaron evento a evento?