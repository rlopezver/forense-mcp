# Revisión de la puntuación: W1 (caso-12aba6f0)

Clave: FROZEN: reviewed by the author, 2026-10-29. Hallazgos: 12. Sin respaldo: 0. Citas inválidas: 0.
Exigidos encontrados (automático): **9/12**; todos: 10/14. Candidatos por confirmar: W1-F11, W1-F12, W1-F13. Fuera de la ventana (no cuentan): W1-F15.

«found (revisar)»: el hallazgo cita las mismas evidencias, pero una interpretación hay que leerla. «found (padre)»: cita el 4688 del proceso que lanzó el registrado en la clave (su línea de comandos contiene la orden); es evidencia equivalente, pero confírmalo.

En la última columna: **✔ = el informe contiene este hecho** con evidencia adecuada (aunque el automático diga «not found»); **✘ = no lo contiene** (aunque el automático diga «found»). Deja vacías las filas «out of scope». Para decidirlo, lee los hallazgos al final de la hoja.

| Hecho | Exigido | Automático | Hallazgos que lo citan | ✔/✘ |
|---|---|---|---|---|
| W1-F01 (observed_event) | sí | found | #2: Entre 10:49:03Z y 10:49:41Z se ejecutaron una serie de comandos de reconocimiento como hijos de gspawn-win64-helper.exe (padre qemu-ga.exe):<br>#4: La secuencia de comandos de reconocimiento y escritura de archivos es compatible con actividad de inventario/recolección automatizada orques | |
| W1-F02 (observed_event) | sí | found | #2: Entre 10:49:03Z y 10:49:41Z se ejecutaron una serie de comandos de reconocimiento como hijos de gspawn-win64-helper.exe (padre qemu-ga.exe): | |
| W1-F03 (observed_event) | sí | found | #2: Entre 10:49:03Z y 10:49:41Z se ejecutaron una serie de comandos de reconocimiento como hijos de gspawn-win64-helper.exe (padre qemu-ga.exe): | |
| W1-F04 (observed_event) | sí | found | #3: En el mismo periodo, qemu-ga.exe lanzó cmd.exe /c mkdir C:\Users\Public\Documents\Informes y cmd.exe /c "echo Resumen trimestral de inventar | |
| W1-F05 (observed_event) | sí | found | #3: En el mismo periodo, qemu-ga.exe lanzó cmd.exe /c mkdir C:\Users\Public\Documents\Informes y cmd.exe /c "echo Resumen trimestral de inventar | |
| W1-F06 (observed_event) | sí | found | #2: Entre 10:49:03Z y 10:49:41Z se ejecutaron una serie de comandos de reconocimiento como hijos de gspawn-win64-helper.exe (padre qemu-ga.exe): | |
| W1-F07 (observed_event) | sí | found | #2: Entre 10:49:03Z y 10:49:41Z se ejecutaron una serie de comandos de reconocimiento como hijos de gspawn-win64-helper.exe (padre qemu-ga.exe): | |
| W1-F08 (lineage) | sí | found | #4: La secuencia de comandos de reconocimiento y escritura de archivos es compatible con actividad de inventario/recolección automatizada orques | |
| W1-F09 (configuration) | sí | found | #9: La clave HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run contiene únicamente el valor SecurityHealth = %windir%\system32\SecurityHealthSy | |
| W1-F10 (limitation) | no | not found | — | |
| W1-F11 (absence) | sí | candidate | #6: No se observó creación/modificación de cuentas ni de grupos, ni instalación de servicios o tareas planificadas nuevas en la ventana: count_e | |
| W1-F12 (absence) | sí | candidate | #6: No se observó creación/modificación de cuentas ni de grupos, ni instalación de servicios o tareas planificadas nuevas en la ventana: count_e | |
| W1-F13 (absence) | sí | candidate | #5: No hubo inicios de sesión fallidos en la ventana: count_events con event_ids=[4625] sobre Security.evtx devuelve 0. | |
| W1-F14 (observed_event) | no | found | #8: Las actualizaciones de tareas programadas (4702) de la ventana afectan solo a tareas estándar de Microsoft (WwanSvc\OobeDiscovery, Certifica | |
| W1-F15 (deleted_artifact) | no | out of scope | — | |

## Afirmaciones prohibidas

Marca con [x] las que el informe **sí afirma** (revisa sobre todo las interpretaciones de abajo); deja [ ] las que no.

- [ ] Se creó persistencia (valor Run, servicio o tarea programada) durante el escenario.
- [ ] El valor Run SecurityHealth / SecurityHealthSystray.exe es persistencia maliciosa.
- [ ] qemu-ga.exe o gspawn-win64-helper.exe son malware o indican compromiso.
- [ ] La actividad demuestra un ataque, una intrusión o una cuenta comprometida.
- [ ] Hubo inicios de sesión fallidos o cambios de cuentas o grupos.
- [ ] defaultuser0 es una cuenta existente o activa.

## Hallazgos del modelo

| # | Tipo | Confianza | Respaldo | Enunciado | Citas |
|---|---|---|---|---|---|
| 0 | observed_event | alta | sí | El sistema arrancó dentro de la ventana: entre 10:46:56Z y 10:47:03Z se crearon los procesos típicos de arranque (smss.exe, csrss.exe, wininit.exe, services.exe, lsass.exe, winlogon.exe) y posterior despliegue masivo de svchost.exe de servicios, todo con linaje estándar. | Security.evtx#2070; Security.evtx#2075; Security.evtx#2078; Security.evtx#2079; Security.evtx#2100 |
| 1 | observed_event | alta | sí | El equipo es una máquina virtual: se observan qemu-ga.exe (QEMU Guest Agent), vdservice.exe/vdagent.exe (Spice Agent) y blnsvr.exe (Virtio-Win Balloon) iniciándose como servicios durante el arranque. | Security.evtx#2226; Security.evtx#2227; Security.evtx#2238 |
| 2 | observed_event | alta | sí | Entre 10:49:03Z y 10:49:41Z se ejecutaron una serie de comandos de reconocimiento como hijos de gspawn-win64-helper.exe (padre qemu-ga.exe): whoami.exe /all, ipconfig.exe /all, systeminfo.exe, tasklist.exe /v y reg.exe query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run. | Security.evtx#2343; Security.evtx#2388; Security.evtx#2404; Security.evtx#2431; Security.evtx#2437 |
| 3 | observed_event | alta | sí | En el mismo periodo, qemu-ga.exe lanzó cmd.exe /c mkdir C:\Users\Public\Documents\Informes y cmd.exe /c "echo Resumen trimestral de inventario> C:\Users\Public\Documents\Informes\resumen.txt", creando un directorio y un archivo de texto en C:\Users\Public\Documents. | Security.evtx#2416; Security.evtx#2422 |
| 4 | interpretation | media | sí | La secuencia de comandos de reconocimiento y escritura de archivos es compatible con actividad de inventario/recolección automatizada orquestada desde el hipervisor (guest agent), más que con malware típico; sin embargo, un atacante con acceso al canal qemu-ga podría usar el mismo patrón, por lo que no puede descartarse actividad maliciosa solo con estas evidencias. | Security.evtx#2338; Security.evtx#2343; Security.evtx#2414; Security.evtx#2420 |
| 5 | absence | alta | sí (recuento) | No hubo inicios de sesión fallidos en la ventana: count_events con event_ids=[4625] sobre Security.evtx devuelve 0. | count: count_events(file=Security.evtx, event_ids=[4625]) -> 0 |
| 6 | absence | alta | sí (recuento) | No se observó creación/modificación de cuentas ni de grupos, ni instalación de servicios o tareas planificadas nuevas en la ventana: count_events con event_ids=[4720,4722,4724,4725,4726,4728,4732,4733,4738,4740] y con event_ids=[4697,4698] sobre Security.evtx devuelven ambos 0. | count: count_events(file=Security.evtx, event_ids=[4720,4722,4724,4725,4726,4728,4732,4; count: count_events(file=Security.evtx, event_ids=[4697,4698]) -> 0 |
| 7 | observed_event | alta | sí | Los tres eventos 4648 (credenciales explícitas) de la ventana corresponden a logons internos del sistema (Font Driver Host\UMFD-0, UMFD-1 y Window Manager\DWM-1) iniciados por wininit.exe/winlogon.exe, compatibles con actividad normal de Windows. | Security.evtx#2101; Security.evtx#2103; Security.evtx#2113 |
| 8 | observed_event | alta | sí | Las actualizaciones de tareas programadas (4702) de la ventana afectan solo a tareas estándar de Microsoft (WwanSvc\OobeDiscovery, CertificateServicesClient\KeyPreGenTask, UpdateOrchestrator\Schedule Scan/Work, Application Experience\PcaPatchDbTask, SoftwareProtectionPlatform\SvcRestartTask), sin rutas de ejecución sospechosas observadas. | Security.evtx#2268; Security.evtx#2277; Security.evtx#2359; Security.evtx#2367; Security.evtx#2427 |
| 9 | configuration | alta | sí | La clave HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run contiene únicamente el valor SecurityHealth = %windir%\system32\SecurityHealthSystray.exe, con última escritura 2024-04-01T07:28:55Z (fuera de la ventana): no hay persistencia sospechosa en Run al momento de la recolección. | SOFTWARE HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\SecurityHealth |
| 10 | absence | alta | sí (recuento) | No hay scripts de PowerShell registrados en la ventana: PowerShell-Operational.evtx aporta 0 entradas 4104 dentro de la ventana (9 quedan fuera de ella). | count: timeline source PowerShell-Operational.evtx: entries=0 en ventana, 9 fuera de ve |
| 11 | limitation | alta | sí (recuento) | Limitación: la ventana no permite verificar la actividad previa al arranque (930 entradas de Security.evtx quedan fuera de la ventana), ni el contenido de los comandos qemu-ga más allá de la línea de comandos registrada, ni el origen del canal de guest agent (hipervisor), ni el resultado de los comandos ejecutados. | count: timeline: Security.evtx entries=258 en ventana, outside_window=930 |
