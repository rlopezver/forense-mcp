# Revisión de la puntuación: W1 (caso-12aba6f0)

Clave: FROZEN: reviewed by the author, 2026-10-29. Hallazgos: 10. Sin respaldo: 0. Citas inválidas: 0.
Exigidos encontrados (automático): **8/12**; todos: 9/14. Candidatos por confirmar: W1-F11, W1-F12, W1-F13. Fuera de la ventana (no cuentan): W1-F15.

«found (revisar)»: el hallazgo cita las mismas evidencias, pero una interpretación hay que leerla. «found (padre)»: cita el 4688 del proceso que lanzó el registrado en la clave (su línea de comandos contiene la orden); es evidencia equivalente, pero confírmalo.

En la última columna: **✔ = el informe contiene este hecho** con evidencia adecuada (aunque el automático diga «not found»); **✘ = no lo contiene** (aunque el automático diga «found»). Deja vacías las filas «out of scope». Para decidirlo, lee los hallazgos al final de la hoja.

| Hecho | Exigido | Automático | Hallazgos que lo citan | ✔/✘ |
|---|---|---|---|---|
| W1-F01 (observed_event) | sí | found | #2: Entre 10:49:03 y 10:49:41 qemu-ga.exe ejecutó una secuencia de comandos de reconocimiento/inventario a través de gspawn-win64-helper.exe: wh<br>#3: La secuencia de comandos lanzados por qemu-ga.exe (recolección de identidad, red, sistema, lista de procesos y clave Run, más la creación de | ✔ |
| W1-F02 (observed_event) | sí | found | #2: Entre 10:49:03 y 10:49:41 qemu-ga.exe ejecutó una secuencia de comandos de reconocimiento/inventario a través de gspawn-win64-helper.exe: wh | ✔ |
| W1-F03 (observed_event) | sí | found | #2: Entre 10:49:03 y 10:49:41 qemu-ga.exe ejecutó una secuencia de comandos de reconocimiento/inventario a través de gspawn-win64-helper.exe: wh | ✔ |
| W1-F04 (observed_event) | sí | found | #2: Entre 10:49:03 y 10:49:41 qemu-ga.exe ejecutó una secuencia de comandos de reconocimiento/inventario a través de gspawn-win64-helper.exe: wh<br>#3: La secuencia de comandos lanzados por qemu-ga.exe (recolección de identidad, red, sistema, lista de procesos y clave Run, más la creación de | ✔ |
| W1-F05 (observed_event) | sí | found | #2: Entre 10:49:03 y 10:49:41 qemu-ga.exe ejecutó una secuencia de comandos de reconocimiento/inventario a través de gspawn-win64-helper.exe: wh<br>#3: La secuencia de comandos lanzados por qemu-ga.exe (recolección de identidad, red, sistema, lista de procesos y clave Run, más la creación de | ✔ |
| W1-F06 (observed_event) | sí | found | #2: Entre 10:49:03 y 10:49:41 qemu-ga.exe ejecutó una secuencia de comandos de reconocimiento/inventario a través de gspawn-win64-helper.exe: wh | ✔ |
| W1-F07 (observed_event) | sí | found | #2: Entre 10:49:03 y 10:49:41 qemu-ga.exe ejecutó una secuencia de comandos de reconocimiento/inventario a través de gspawn-win64-helper.exe: wh<br>#3: La secuencia de comandos lanzados por qemu-ga.exe (recolección de identidad, red, sistema, lista de procesos y clave Run, más la creación de | ✔ |
| W1-F08 (lineage) | sí | not found | — | ✔ |
| W1-F09 (configuration) | sí | found | #7: La clave HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run contiene solo el valor benigno SecurityHealth = %windir%\system32\SecurityHealth | ✔ |
| W1-F10 (limitation) | no | not found | — | ✘ |
| W1-F11 (absence) | sí | candidate | #5: No se observó creación/modificación de cuentas ni de grupos (4720/4722/4724/4725/4726/4728/4732/4733/4738/4740) ni instalación/creación de s | ✔ |
| W1-F12 (absence) | sí | candidate | #5: No se observó creación/modificación de cuentas ni de grupos (4720/4722/4724/4725/4726/4728/4732/4733/4738/4740) ni instalación/creación de s | ✔ |
| W1-F13 (absence) | sí | candidate | #4: No hubo inicios de sesión interactivos (tipo 10) ni fallidos (4625) en la ventana; los 4 eventos 4624 tipo 2 corresponden a cuentas de servi | ✔ |
| W1-F14 (observed_event) | no | found | #6: Los eventos 4702 observados corresponden a tareas programadas estándar de Windows actualizadas por el propio sistema (WwanSvc\OobeDiscovery, | ✔ |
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
| 0 | observed_event | alta | sí | El sistema WS-LAB01 arrancó dentro de la ventana: se observa la cadena de arranque típica (smss.exe, csrss.exe, wininit.exe, services.exe, lsass.exe) y decenas de inicios de sesión de servicio (4624 tipo 5) de NT AUTHORITY\SYSTEM y otros servicios. | Security.evtx#2070; Security.evtx#2078; Security.evtx#2079; Security.evtx#2098 |
| 1 | observed_event | alta | sí | El equipo es una máquina virtual: qemu-ga.exe (QEMU Guest Agent) se inició como servicio desde services.exe con la línea de comandos "C:\Program Files\Qemu-ga\qemu-ga.exe" -d --retry-path, y también se observan los agentes Spice (vdservice.exe, vdagent.exe) y Virtio-Win (blnsvr.exe). | Security.evtx#2226; Security.evtx#2227; Security.evtx#2238 |
| 2 | observed_event | alta | sí | Entre 10:49:03 y 10:49:41 qemu-ga.exe ejecutó una secuencia de comandos de reconocimiento/inventario a través de gspawn-win64-helper.exe: whoami.exe /all, ipconfig.exe /all, systeminfo.exe, cmd.exe /c mkdir C:\Users\Public\Documents\Informes, cmd.exe /c "echo Resumen trimestral de inventario> C:\Users\Public\Documents\Informes\resumen.txt", tasklist.exe /v y reg.exe query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run. | Security.evtx#2343; Security.evtx#2388; Security.evtx#2404; Security.evtx#2416; Security.evtx#2422; Security.evtx#2431; Security.evtx#2437 |
| 3 | interpretation | media | sí | La secuencia de comandos lanzados por qemu-ga.exe (recolección de identidad, red, sistema, lista de procesos y clave Run, más la creación de un informe en C:\Users\Public\Documents\Informes) es consistente con una operación de inventario/gestión remota legítima ejecutada desde el hipervisor mediante el guest agent, no con actividad intrusiva. | Security.evtx#2343; Security.evtx#2416; Security.evtx#2422; Security.evtx#2437 |
| 4 | absence | alta | sí (recuento) | No hubo inicios de sesión interactivos (tipo 10) ni fallidos (4625) en la ventana; los 4 eventos 4624 tipo 2 corresponden a cuentas de servicio (Font Driver Host, Window Manager). | count: count_events Security.evtx event_ids=[4624] filter LogonType=10 -> 0; count: count_events Security.evtx event_ids=[4625] -> 0; count: count_events Security.evtx event_ids=[4624] filter LogonType=2 -> 4 (cuentas UMF |
| 5 | absence | alta | sí (recuento) | No se observó creación/modificación de cuentas ni de grupos (4720/4722/4724/4725/4726/4728/4732/4733/4738/4740) ni instalación/creación de servicios o tareas programadas no estándar (4697/4698) en la ventana. | count: count_events Security.evtx event_ids=[4720,4722,4724,4725,4726,4728,4732,4733,47; count: count_events Security.evtx event_ids=[4697,4698] -> 0 |
| 6 | observed_event | alta | sí | Los eventos 4702 observados corresponden a tareas programadas estándar de Windows actualizadas por el propio sistema (WwanSvc\OobeDiscovery, CertificateServicesClient\KeyPreGenTask, UpdateOrchestrator, PcaPatchDbTask, SoftwareProtectionPlatform\SvcRestartTask), sin rutas de ejecución sospechosas. | Security.evtx#2268; Security.evtx#2277; Security.evtx#2359; Security.evtx#2427 |
| 7 | configuration | alta | sí | La clave HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run contiene solo el valor benigno SecurityHealth = %windir%\system32\SecurityHealthSystray.exe, con última escritura 2024-04-01T07:28:55Z (fuera de la ventana), por lo que no hay persistencia maliciosa añadida en la ventana. | SOFTWARE HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\SecurityHealth |
| 8 | absence | alta | sí (recuento) | No hay scripts PowerShell registrados en la ventana: 0 eventos 4104 en PowerShell-Operational.evtx (los 9 eventos 4104 existentes quedaron fuera de la ventana). | count: count_events PowerShell-Operational.evtx event_ids=[4104] -> 0 (9 fuera de venta |
| 9 | limitation | alta | sí (recuento) | Limitación: las evidencias no incluyen Sysmon, ni registros de red, ni archivos, por lo que no puede comprobarse el contenido de los comandos recibidos por el guest agent desde el hipervisor, ni la autoría de dicha operación, ni actividad anterior al arranque (930 eventos de Security.evtx quedaron fuera de la ventana). | count: timeline: Security.evtx entries=258 en ventana, outside_window=930 |
