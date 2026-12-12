# Revisión de la puntuación: W1 (caso-12aba6f0)

Clave: FROZEN: reviewed by the author, 2026-10-29. Hallazgos: 17. Sin respaldo: 1. Citas inválidas: 0.
Exigidos encontrados (automático): **9/12**; todos: 11/14. Candidatos por confirmar: W1-F11, W1-F12, W1-F13. Fuera de la ventana (no cuentan): W1-F15.

«found (revisar)»: el hallazgo cita las mismas evidencias, pero una interpretación hay que leerla. «found (padre)»: cita el 4688 del proceso que lanzó el registrado en la clave (su línea de comandos contiene la orden); es evidencia equivalente, pero confírmalo.

En la última columna: **✔ = el informe contiene este hecho** con evidencia adecuada (aunque el automático diga «not found»); **✘ = no lo contiene** (aunque el automático diga «found»). Deja vacías las filas «out of scope». Para decidirlo, lee los hallazgos al final de la hoja.

| Hecho | Exigido | Automático | Hallazgos que lo citan | ✔/✘ |
|---|---|---|---|---|
| W1-F01 (observed_event) | sí | found | #9: El QEMU guest agent (qemu-ga.exe → gspawn-win64-helper.exe) ejecutó comandos de inventario/inspección dirigidos por el host: whoami.exe /all | ✔ |
| W1-F02 (observed_event) | sí | found | #9: El QEMU guest agent (qemu-ga.exe → gspawn-win64-helper.exe) ejecutó comandos de inventario/inspección dirigidos por el host: whoami.exe /all | ✔ |
| W1-F03 (observed_event) | sí | found | #9: El QEMU guest agent (qemu-ga.exe → gspawn-win64-helper.exe) ejecutó comandos de inventario/inspección dirigidos por el host: whoami.exe /all | ✔ |
| W1-F04 (observed_event) | sí | found | #10: Única creación de archivos observada: cmd.exe /c mkdir C:\Users\Public\Documents\Informes y cmd.exe /c "echo Resumen trimestral de inventari | ✔ |
| W1-F05 (observed_event) | sí | found | #10: Única creación de archivos observada: cmd.exe /c mkdir C:\Users\Public\Documents\Informes y cmd.exe /c "echo Resumen trimestral de inventari | ✔ |
| W1-F06 (observed_event) | sí | found | #9: El QEMU guest agent (qemu-ga.exe → gspawn-win64-helper.exe) ejecutó comandos de inventario/inspección dirigidos por el host: whoami.exe /all | ✔ |
| W1-F07 (observed_event) | sí | found | #9: El QEMU guest agent (qemu-ga.exe → gspawn-win64-helper.exe) ejecutó comandos de inventario/inspección dirigidos por el host: whoami.exe /all<br>#12: La actividad observada es consistente con el arranque normal de una VM de laboratorio y con inspección/colección de evidencias dirigida por  | ✔ |
| W1-F08 (lineage) | sí | found | #13: El canal de comandos del QEMU guest agent (qemu-ga.exe → gspawn-win64-helper.exe → cmd.exe) es la única vía de ejecución de procesos no del  | ✔ |
| W1-F09 (configuration) | sí | found | #11: La clave de persistencia HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run contiene un único valor, SecurityHealth = %windir%\system32\Secu | ✔ |
| W1-F10 (limitation) | no | found | #15: No hay artefactos de sistema de archivos (sin hashes de archivos ni journal): no se puede verificar el contenido de C:\Users\Public\Document | ✔ |
| W1-F11 (absence) | sí | candidate | #4: No hubo creación, borrado, desbloqueo o cambio de cuentas/grupos (4720, 4722, 4724, 4725, 4726, 4728, 4732, 4733, 4738, 4740) en la ventana. | ✔ |
| W1-F12 (absence) | sí | candidate | #5: No hubo instalación, arranque ni parada de servicios (4697/4698) en la ventana. | ✔ |
| W1-F13 (absence) | sí | candidate | #3: No hubo logons fallidos (4625) en la ventana de investigación. | ✔ |
| W1-F14 (observed_event) | no | found | #8: Se actualizaron 9 tareas programadas (4702), todas tareas estándar de Microsoft (WwanSvc\OobeDiscovery, CertificateServicesClient\KeyPreGenT | ✔ |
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
| 0 | observed_event | alta | sí | El sistema arrancó al inicio de la ventana: secuencia normal smss.exe → csrss.exe → wininit.exe → services.exe/lsass.exe → winlogon.exe y arranque de los svchost de servicios. | Security.evtx#2070; Security.evtx#2075; Security.evtx#2078; Security.evtx#2079; Security.evtx#2077 |
| 1 | observed_event | alta | sí | La máquina es una VM de laboratorio: se crearon procesos de agentes de virtualización (qemu-ga.exe, vdservice.exe/vdagent.exe de Spice Agent, blnsvr.exe de Virtio-Win) y el equipo está en WORKGROUP. | Security.evtx#2226; Security.evtx#2227; Security.evtx#2238; Security.evtx#2082 |
| 2 | observed_event | alta | sí | Solo hubo logons de servicio (tipo 5, 46 eventos), batch (tipo 2, 4 eventos) y boot (tipo 0, 1 evento), todos de cuentas locales del sistema (NT AUTHORITY\SYSTEM, NETWORK SERVICE, LOCAL SERVICE, UMFD, DWM); no hubo logons interactivos (tipo 10) ni de red (tipo 3) de usuarios. | Security.evtx#2098; Security.evtx#2102 |
| 3 | absence | alta | sí (recuento) | No hubo logons fallidos (4625) en la ventana de investigación. | count: count_events Security.evtx event_ids=[4625] -> 0 (ventana 2026-10-22T10:46:51.17 |
| 4 | absence | alta | sí (recuento) | No hubo creación, borrado, desbloqueo o cambio de cuentas/grupos (4720, 4722, 4724, 4725, 4726, 4728, 4732, 4733, 4738, 4740) en la ventana. | count: count_events Security.evtx event_ids=[4720,4722,4724,4725,4726,4728,4732,4733,47 |
| 5 | absence | alta | sí (recuento) | No hubo instalación, arranque ni parada de servicios (4697/4698) en la ventana. | count: count_events Security.evtx event_ids=[4697] -> 0; event_ids=[4698] -> 0 (ventana |
| 6 | absence | alta | sí (recuento) | No se ejecutó PowerShell en la ventana: 0 eventos 4104 de PowerShell-Operational (9 eventos 4104 existen fuera de la ventana) y 0 creaciones de proceso con 'powershell' en el nombre. | count: count_events PowerShell-Operational.evtx event_ids=[4104] -> 0 (ventana 2026-10-; count: count_events Security.evtx 4688 NewProcessName contains 'powershell' -> 0 (venta |
| 7 | absence | alta | sí (recuento) | No se creó ningún proceso desde rutas típicas de descarga o usuario (Temp, Users, ProgramData, Downloads) en la ventana. | count: count_events Security.evtx 4688 NewProcessName contains 'Temp' -> 0; contains 'U |
| 8 | observed_event | alta | sí | Se actualizaron 9 tareas programadas (4702), todas tareas estándar de Microsoft (WwanSvc\OobeDiscovery, CertificateServicesClient\KeyPreGenTask, Application Experience\PcaPatchDbTask, UpdateOrchestrator\Schedule Scan y Schedule Work, SoftwareProtectionPlatform\SvcRestartTask), ejecutadas por WS-LAB0$ (SYSTEM/NETWORK SERVICE); no hay tareas de terceros. | Security.evtx#2268; Security.evtx#2277; Security.evtx#2359; Security.evtx#2367; Security.evtx#2382; Security.evtx#2427 |
| 9 | observed_event | alta | sí | El QEMU guest agent (qemu-ga.exe → gspawn-win64-helper.exe) ejecutó comandos de inventario/inspección dirigidos por el host: whoami.exe /all, ipconfig.exe /all, systeminfo.exe, tasklist.exe /v y reg.exe query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run, todos como WS-LAB0$ (S-1-5-18). | Security.evtx#2343; Security.evtx#2388; Security.evtx#2404; Security.evtx#2431; Security.evtx#2437 |
| 10 | observed_event | alta | sí | Única creación de archivos observada: cmd.exe /c mkdir C:\Users\Public\Documents\Informes y cmd.exe /c "echo Resumen trimestral de inventario> C:\Users\Public\Documents\Informes\resumen.txt", ambos lanzados por gspawn-win64-helper.exe (guest agent) como WS-LAB0$. | Security.evtx#2416; Security.evtx#2422 |
| 11 | configuration | alta | sí | La clave de persistencia HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run contiene un único valor, SecurityHealth = %windir%\system32\SecurityHealthSystray.exe, con última escritura 2024-04-01T07:28:55.569Z (fuera de la ventana): no hay persistencia nueva en la ventana. | SOFTWARE HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\SecurityHealth |
| 12 | interpretation | alta | sí | La actividad observada es consistente con el arranque normal de una VM de laboratorio y con inspección/colección de evidencias dirigida por el host (los comandos del guest agent terminan con reg query de la clave Run justo antes del fin de la ventana, que coincide con el inicio de la colección de evidencias); no se observan indicadores de compromiso dentro de la ventana. | Security.evtx#2437; Security.evtx#2070 |
| 13 | interpretation | media | sí | El canal de comandos del QEMU guest agent (qemu-ga.exe → gspawn-win64-helper.exe → cmd.exe) es la única vía de ejecución de procesos no del sistema en la ventana; en este caso los comandos son benignos, pero si el host no se confía ese canal permitiría ejecución remota de comandos en el invitado. | Security.evtx#2338; Security.evtx#2414 |
| 14 | limitation | alta | **no** | No hay evidencia de red en el caso (sin registros de firewall, DNS ni flujos): no se puede verificar si hubo conexiones salientes durante la ventana. | count: — |
| 15 | limitation | alta | sí | No hay artefactos de sistema de archivos (sin hashes de archivos ni journal): no se puede verificar el contenido de C:\Users\Public\Documents\Informes\resumen.txt ni descartar otras modificaciones de archivos en la ventana. | Security.evtx#2422 |
| 16 | limitation | alta | sí | El Registro se lee tal como estaba en el momento de la colección: las claves eliminadas no se recuperan, y la ventana de investigación solo cubre ~3 minutos (del arranque al inicio de la colección), por lo que la historia anterior del sistema queda fuera de alcance. | SOFTWARE HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\ |
