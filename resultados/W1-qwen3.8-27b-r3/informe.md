# Informe técnico de análisis forense

## 1. Resumen ejecutivo

El presente documento constituye un **apoyo al análisis** forense y **no es un dictamen** pericial definitivo. El análisis se centra en la ventana temporal comprendida entre el `2026-10-22T10:46:51Z` y el `10:49:44Z` en la máquina virtual `WS-LAB01$`. Durante este periodo, se observó el arranque estándar del sistema operativo y aproximadamente tres minutos de actividad post-arranque. Se registraron 147 creaciones de proceso y 51 inicios de sesión, todos ellos atribuibles a cuentas del sistema o servicios internos. No se detectaron inicios de sesión interactivos ni de red, ni fallos de autenticación. La única actividad no estándar identificada corresponde a una secuencia de comandos ejecutados por el agente de invitado `qemu-ga.exe` (reconocimiento del sistema y creación de un archivo de texto), que concluye 3,5 segundos antes del fin de la ventana analizada. Esta actividad es compatible con la automatización del hipervisor o el inicio de la recolección de evidencia, y no presenta indicios de intrusión desde dentro del invitado.

## 2. Alcance y limitaciones

El análisis se limita a los registros de eventos de seguridad (`Security.evtx`) y de PowerShell (`PowerShell-Operational.evtx`) dentro de la ventana temporal especificada, así como a la lectura puntual de una clave del Registro.

**Limitaciones identificadas:**
*   No se dispone de evidencias de red (firewall, DNS, netflow), por lo que no es posible verificar conexiones salientes.
*   No se dispone de evidencia de sistema de archivos, impidiendo verificar el contenido real de los archivos creados.
*   El Registro se analiza en su estado al momento de la recolección; no se recuperan claves eliminadas.
*   Los eventos fuera de la ventana (930 en Security, 9 en PowerShell) quedan fuera del alcance.
*   El origen de los comandos emitidos a través de `qemu-ga` (lado anfitrión) no es observable desde el invitado.
*   Los eventos de creación de proceso no incluyen hashes de los binarios ejecutados.

## 3. Cronología de lo observado

*   **10:46:56.851Z**: Inicio del sistema. Primer evento de creación de proceso `Registry` (PID 0x60) sin proceso padre, seguido de la secuencia estándar de arranque (`smss.exe`, `csrss.exe`, `wininit.exe`, `winlogon.exe`, `services.exe`, `lsass.exe`). `Security.evtx#2067` ✔ válida, `Security.evtx#2070` ✔ válida, `Security.evtx#2073` ✔ válida, `Security.evtx#2075` ✔ válida, `Security.evtx#2077` ✔ válida, `Security.evtx#2078` ✔ válida, `Security.evtx#2079` ✔ válida.
*   **10:46:51Z - 10:49:44Z**: Actividad continua de servicios de Windows Defender (`MpDefenderCoreService.exe`, `MsMpEng.exe`, `MpCmdRun.exe`, `NisSrv.exe`) y servicios de integración de la VM (`qemu-ga.exe`, `Spice Agent`, `Virtio-Win`). `Security.evtx#2222` ✔ válida, `Security.evtx#2233` ✔ válida, `Security.evtx#2278` ✔ válida, `Security.evtx#2288` ✔ válida, `Security.evtx#2226` ✔ válida, `Security.evtx#2227` ✔ válida, `Security.evtx#2237` ✔ válida, `Security.evtx#2274` ✔ válida, `Security.evtx#2301` ✔ válida, `Security.evtx#2310` ✔ válida, `Security.evtx#2312` ✔ válida, `Security.evtx#2314` ✔ válida, `Security.evtx#2316` ✔ válida, `Security.evtx#2318` ✔ válida, `Security.evtx#2320` ✔ válida, `Security.evtx#2322` ✔ válida, `Security.evtx#2238` ✔ válida.
*   **10:49:03.281Z - 10:49:41.277Z**: Ejecución de comandos por `qemu-ga.exe` (PID 0x948) mediante `gspawn-win64-helper.exe`. Secuencia: `whoami.exe /all`, `ipconfig.exe /all`, `systeminfo.exe`, `cmd.exe /c mkdir C:\Users\Public\Documents\Informes`, `cmd.exe /c "echo Resumen trimestral de inventario> C:\Users\Public\Documents\Informes\resumen.txt"`, `tasklist.exe /v` y `reg.exe query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`. `Security.evtx#2338` ✔ válida, `Security.evtx#2343` ✔ válida, `Security.evtx#2386` ✔ válida, `Security.evtx#2388` ✔ válida, `Security.evtx#2402` ✔ válida, `Security.evtx#2404` ✔ válida, `Security.evtx#2414` ✔ válida, `Security.evtx#2416` ✔ válida, `Security.evtx#2420` ✔ válida, `Security.evtx#2422` ✔ válida, `Security.evtx#2429` ✔ válida, `Security.evtx#2431` ✔ válida, `Security.evtx#2435` ✔ válida, `Security.evtx#2437` ✔ válida.

## 4. Configuración

*   **Persistencia en Registro**: La clave `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` contiene un único valor, `SecurityHealth`, apuntando a `%windir%\system32\SecurityHealthSystray.exe`. La última modificación fue el `2024-04-01T07:28:55.569Z`, fuera de la ventana analizada. No se observa persistencia anómala. `SOFTWARE Run\SecurityHealth` ✔ válida.
*   **Tareas Programadas**: Se registraron 9 actualizaciones de tareas programadas (evento 4702), todas correspondientes a tareas estándar de Microsoft creadas por `SYSTEM` durante el arranque (ej. `WwanSvc\OobeDiscovery`, `UpdateOrchestrator\Schedule Scan`). `Security.evtx#2268` ✔ válida, `Security.evtx#2269` ✔ válida, `Security.evtx#2277` ✔ válida, `Security.evtx#2359` ✔ válida, `Security.evtx#2367` ✔ válida, `Security.evtx#2371` ✔ válida, `Security.evtx#2382` ✔ válida, `Security.evtx#2384` ✔ válida, `Security.evtx#2427` ✔ válida.

## 5. Ausencias respaldadas por recuentos

*   **Fallos de autenticación**: 0 eventos 4625 en la ventana. `Security.evtx` (count 4625 = 0).
*   **Inicios de sesión interactivos o de red**: 0 eventos 4624 de tipo 3 (red) o 10 (interactivo). Los 51 inicios de sesión registrados son de tipo 0 (interno), 2 (batch) o 5 (servicio). `Security.evtx` (count 4624 LogonType 3 = 0), `Security.evtx` (count 4624 LogonType 10 = 0).
*   **Actividad de PowerShell**: 0 creaciones de proceso con `powershell` en el nombre y 0 eventos 4104 dentro de la ventana. `Security.evtx` (count 4688 NewProcessName contains 'powershell' = 0), `PowerShell-Operational.evtx` (count 4104 in window = 0).
*   **Uso de LOLBins o descarga de contenido**: 0 eventos 4688 con `rundll32`, `mshta`, `certutil`, `bitsadmin`, `regsvr32`, `wscript`, `cscript` en el nombre del proceso, y 0 líneas de comando con `iwr` o `curl`. `Security.evtx` (count 4688 NewProcessName contains 'rundll32' = 0), `Security.evtx` (count 4688 NewProcessName contains 'mshta' = 0), `Security.evtx` (count 4688 NewProcessName contains 'certutil' = 0), `Security.evtx` (count 4688 NewProcessName contains 'bitsadmin' = 0), `Security.evtx` (count 4688 NewProcessName contains 'regsvr32' = 0), `Security.evtx` (count 4688 NewProcessName contains 'wscript' = 0), `Security.evtx` (count 4688 NewProcessName contains 'cscript' = 0), `Security.evtx` (count 4688 CommandLine contains 'iwr' = 0), `Security.evtx` (count 4688 CommandLine contains 'curl' = 0).
*   **Instalación de servicios o cambios de cuentas**: 0 eventos 4697/4698 (servicios) y 0 eventos de gestión de cuentas/grupos (4720-4740). `Security.evtx` (count 4697,4698 = 0), `Security.evtx` (count 4720,4722,4724,4725,4726,4728,4732,4733,4738,4740 = 0).
*   **Procesos desde rutas no estándar**: 0 procesos creados desde `\Temp\`, `AppData` o `C:\Users\Public`. `Security.evtx` (count 4688 NewProcessName contains '\Temp\' = 0), `Security.evtx` (count 4688 NewProcessName contains 'AppData' = 0), `Security.evtx` (count 4688 NewProcessName contains 'Public' = 0).

## 6. Incidentes

No se identifican incidentes de seguridad (intrusión, malware, exfiltración) dentro de la ventana analizada. La única actividad que requiere atención es la ejecución de comandos por `qemu-ga.exe`, detallada en la cronología. Esta actividad no se clasifica como incidente de intrusión en el invitado, sino como actividad de gestión/automatización externa.

## 7. Interpretaciones

*   **Naturaleza de la actividad de qemu-ga**: La secuencia de comandos (`whoami`, `ipconfig`, `systeminfo`, `tasklist`, `reg query`) es típica de reconocimiento, pero su origen es el agente de invitado de QEMU, que ejecuta órdenes desde el hipervisor. Dado que el último comando termina 3,5 segundos antes del fin de la ventana (definida como inicio de recolección de evidencia) y crea un archivo de contenido inofensivo ("Resumen trimestral de inventario"), la interpretación más probable es que se trate de automatización del anfitrión para preparar el escenario o iniciar la recolección, y no de un atacante operando dentro del invitado. `Security.evtx#2435` ✔ válida, `Security.evtx#2437` ✔ válida, `Security.evtx#2420` ✔ válida, `Security.evtx#2422` ✔ válida.
*   **Integridad del sistema**: La ausencia de inicios de sesión de usuario, fallos de autenticación, uso de LOLBins y procesos desde rutas sospechosas, junto con la presencia de servicios de seguridad activos (Defender), sugiere que el sistema estaba en un estado operativo normal y no comprometido al inicio de la ventana.

## 8. Preguntas abiertas

*   ¿Quién emitió los comandos a través de `qemu-ga` (lado hipervisor/anfitrión) y si ese anfitrión es de confianza?
*   ¿El comando `reg.exe query` de la clave Run y `tasklist /v` forman parte del procedimiento de recolección de evidencia o de la preparación del escenario?
*   ¿Qué contiene `C:\Users\Public\Documents\Informes\resumen.txt` y existen otros archivos en esa carpeta?
*   ¿Hubo actividad de red durante la ventana?
*   ¿Qué son los 9 eventos 4104 de PowerShell-Operational fuera de la ventana?