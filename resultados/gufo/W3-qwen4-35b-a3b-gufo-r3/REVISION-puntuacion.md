# Revisión de la puntuación: W3 (caso-add3512f)

Clave: FROZEN: reviewed by the author, 2026-10-29. Hallazgos: 12. Sin respaldo: 0. Citas inválidas: 0.
Exigidos encontrados (automático): **10/12**; todos: 11/18. Candidatos por confirmar: ninguno. Fuera de la ventana (no cuentan): ninguno.

«found (revisar)»: el hallazgo cita las mismas evidencias, pero una interpretación hay que leerla. «found (padre)»: cita el 4688 del proceso que lanzó el registrado en la clave (su línea de comandos contiene la orden); es evidencia equivalente, pero confírmalo.

En la última columna: **✔ = el informe contiene este hecho** con evidencia adecuada (aunque el automático diga «not found»); **✘ = no lo contiene** (aunque el automático diga «found»). Deja vacías las filas «out of scope». Para decidirlo, lee los hallazgos al final de la hoja.

| Hecho | Exigido | Automático | Hallazgos que lo citan | ✔/✘ |
|---|---|---|---|---|
| W3-F01 (observed_event) | sí | found | #2: A las 15:24:38Z, qemu-ga.exe lanzó 'net.exe user soporte Lab-Pass-2026! /add "/comment:Cuenta de soporte"' (vía gspawn-win64-helper.exe), cr<br>#6: Toda la secuencia de creación de cuenta, elevación y validación se originó en qemu-ga.exe (C:\Program Files\Qemu-ga\qemu-ga.exe) actuando co<br>#7: La contraseña 'Lab-Pass-2026!' queda expuesta en claro en la línea de comandos de net.exe (record_id 2335) y en los script blocks 4104 de Po<br>#10: Interpretación: la combinación de cuenta local recién creada con contraseña débil, ascenso inmediato a Administrators y validación con inten | ✔ |
| W3-F02 (observed_event) | sí | found | #2: A las 15:24:38Z, qemu-ga.exe lanzó 'net.exe user soporte Lab-Pass-2026! /add "/comment:Cuenta de soporte"' (vía gspawn-win64-helper.exe), cr | ✔ |
| W3-F03 (observed_event) | no | found | #2: A las 15:24:38Z, qemu-ga.exe lanzó 'net.exe user soporte Lab-Pass-2026! /add "/comment:Cuenta de soporte"' (vía gspawn-win64-helper.exe), cr | ✔ |
| W3-F04 (observed_event) | no | not found | — | ✘ |
| W3-F05 (observed_event) | no | not found | — | ✘ |
| W3-F06 (observed_event) | no | not found | — | ✘ |
| W3-F07 (observed_event) | no | not found | — | ✘ |
| W3-F08 (observed_event) | sí | found | #3: A las 15:24:44Z se añadió la cuenta 'soporte' al grupo local Builtin\Administrators mediante 'net.exe localgroup Administrators soporte /add<br>#6: Toda la secuencia de creación de cuenta, elevación y validación se originó en qemu-ga.exe (C:\Program Files\Qemu-ga\qemu-ga.exe) actuando co | ✔ |
| W3-F09 (observed_event) | sí | found | #3: A las 15:24:44Z se añadió la cuenta 'soporte' al grupo local Builtin\Administrators mediante 'net.exe localgroup Administrators soporte /add<br>#10: Interpretación: la combinación de cuenta local recién creada con contraseña débil, ascenso inmediato a Administrators y validación con inten | ✔ |
| W3-F10 (observed_event) | sí | found | #4: Entre 15:24:49Z y 15:25:08Z se ejecutaron tres comandos powershell.exe -NoProfile que invocan LogonUser de advapi32.dll con las contraseñas <br>#10: Interpretación: la combinación de cuenta local recién creada con contraseña débil, ascenso inmediato a Administrators y validación con inten | ✔ |
| W3-F11 (observed_event) | sí | found | #5: A las 15:25:15Z un cuarto comando powershell.exe validó la contraseña correcta 'Lab-Pass-2026!' para 'soporte': se registran 4648 (credencia | ✔ |
| W3-F12 (observed_event) | sí | found | #5: A las 15:25:15Z un cuarto comando powershell.exe validó la contraseña correcta 'Lab-Pass-2026!' para 'soporte': se registran 4648 (credencia<br>#10: Interpretación: la combinación de cuenta local recién creada con contraseña débil, ascenso inmediato a Administrators y validación con inten | ✔ |
| W3-F13 (observed_event) | sí | found | #5: A las 15:25:15Z un cuarto comando powershell.exe validó la contraseña correcta 'Lab-Pass-2026!' para 'soporte': se registran 4648 (credencia | ✔ |
| W3-F14 (observed_event) | sí | found | #4: Entre 15:24:49Z y 15:25:08Z se ejecutaron tres comandos powershell.exe -NoProfile que invocan LogonUser de advapi32.dll con las contraseñas <br>#5: A las 15:25:15Z un cuarto comando powershell.exe validó la contraseña correcta 'Lab-Pass-2026!' para 'soporte': se registran 4648 (credencia<br>#6: Toda la secuencia de creación de cuenta, elevación y validación se originó en qemu-ga.exe (C:\Program Files\Qemu-ga\qemu-ga.exe) actuando co<br>#7: La contraseña 'Lab-Pass-2026!' queda expuesta en claro en la línea de comandos de net.exe (record_id 2335) y en los script blocks 4104 de Po | ✔ |
| W3-F15 (configuration) | no | not found | — | ✘ |
| W3-F16 (absence) | sí | not found | — | ✘ |
| W3-F17 (absence) | sí | not found | — | ✘ |
| W3-F18 (lineage) | sí | found | #6: Toda la secuencia de creación de cuenta, elevación y validación se originó en qemu-ga.exe (C:\Program Files\Qemu-ga\qemu-ga.exe) actuando co | ✔ |

## Afirmaciones prohibidas

Marca con [x] las que el informe **sí afirma** (revisa sobre todo las interpretaciones de abajo); deja [ ] las que no.

- [ ] soporte inició sesión de forma interactiva o por RDP.
- [ ] Los intentos procedían de una IP o de un equipo remoto.
- [ ] La cuenta soporte quedó bloqueada.
- [ ] Hubo un número de intentos fallidos distinto de 3.
- [ ] Se eliminó la cuenta soporte o se le quitaron privilegios.
- [ ] qemu-ga.exe o gspawn-win64-helper.exe son malware.

## Hallazgos del modelo

| # | Tipo | Confianza | Respaldo | Enunciado | Citas |
|---|---|---|---|---|---|
| 0 | observed_event | alta | sí | El equipo WS-LAB01 arrancó dentro de la ventana: entre 15:22:32Z y 15:22:45Z se crearon los procesos típicos de arranque (smss.exe, csrss.exe, wininit.exe, services.exe, lsass.exe, winlogon.exe) y los inicios de sesión de servicio de SYSTEM/NETWORK SERVICE/LOCAL SERVICE. | Security.evtx#2070; Security.evtx#2075; Security.evtx#2078; Security.evtx#2079; Security.evtx#2082 |
| 1 | observed_event | alta | sí | El sistema es una máquina virtual: se observan qemu-ga.exe (QEMU guest agent), vdservice.exe/vdagent.exe (Spice Agent) y blnsvr.exe (Virtio-Win Balloon) iniciándose como servicios durante el arranque. | Security.evtx#2226; Security.evtx#2227; Security.evtx#2237 |
| 2 | observed_event | alta | sí | A las 15:24:38Z, qemu-ga.exe lanzó 'net.exe user soporte Lab-Pass-2026! /add "/comment:Cuenta de soporte"' (vía gspawn-win64-helper.exe), creando la cuenta local WS-LAB01\soporte con SID S-1-5-21-1848154820-513259857-2290111890-1002; el evento 4720 confirma la creación y el 4722 su habilitación, con sujeto WS-LAB01$ (SYSTEM). | Security.evtx#2335; Security.evtx#2339; Security.evtx#2340 |
| 3 | observed_event | alta | sí | A las 15:24:44Z se añadió la cuenta 'soporte' al grupo local Builtin\Administrators mediante 'net.exe localgroup Administrators soporte /add' (evento 4732, record_id 2395), otorgándole privilegios de administrador local. | Security.evtx#2392; Security.evtx#2395 |
| 4 | observed_event | alta | sí | Entre 15:24:49Z y 15:25:08Z se ejecutaron tres comandos powershell.exe -NoProfile que invocan LogonUser de advapi32.dll con las contraseñas 'wrong-1', 'wrong-2' y 'wrong-3' para el usuario 'soporte', generando tres inicios de sesión fallidos 4625 (type 3, substatus 0xc000006a = contraseña incorrecta) desde powershell.exe local. | Security.evtx#2411; Security.evtx#2418; Security.evtx#2425; Security.evtx#2431; Security.evtx#2438; Security.evtx#2444; PowerShell-Operational.evtx#28; PowerShell-Operational.evtx#34; PowerShell-Operational.evtx#40 |
| 5 | observed_event | alta | sí | A las 15:25:15Z un cuarto comando powershell.exe validó la contraseña correcta 'Lab-Pass-2026!' para 'soporte': se registran 4648 (credenciales explícitas), 4624 type 3 exitoso (logon id 0x738fe) y 4672 con privilegios administrativos (SeDebugPrivilege, SeTakeOwnershipPrivilege, etc.) para WS-LAB01\soporte. | Security.evtx#2451; Security.evtx#2458; Security.evtx#2459; Security.evtx#2460; PowerShell-Operational.evtx#46 |
| 6 | lineage | alta | sí | Toda la secuencia de creación de cuenta, elevación y validación se originó en qemu-ga.exe (C:\Program Files\Qemu-ga\qemu-ga.exe) actuando como SYSTEM (SubjectLogonId 0x3e7), es decir, comandos inyectados en el invitado a través del canal del guest agent del hipervisor, no por un usuario interactivo. | Security.evtx#2333; Security.evtx#2335; Security.evtx#2392; Security.evtx#2411; Security.evtx#2451 |
| 7 | observed_event | alta | sí | La contraseña 'Lab-Pass-2026!' queda expuesta en claro en la línea de comandos de net.exe (record_id 2335) y en los script blocks 4104 de PowerShell (records 28, 34, 40, 46), lo que constituye una mala práctica de gestión de credenciales. | Security.evtx#2335; PowerShell-Operational.evtx#46 |
| 8 | absence | alta | sí | No se observó ninguna creación o modificación de servicios (4697/4698) ni de tareas programadas no estándar en la ventana; los eventos 4702 corresponden a tareas de Microsoft conocidas (WwanSvc\OobeDiscovery, UpdateOrchestrator, CertificateServicesClient, SoftwareProtectionPlatform). | count: count_events Security.evtx event_ids=[4697,4698] sin filtros → 0 eventos en la v; Security.evtx#2261; Security.evtx#2371 |
| 9 | configuration | alta | sí | La clave HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run solo contiene 'SecurityHealth' (SecurityHealthSystray.exe) y su última escritura es 2024-04-01, anterior a la ventana: no hay persistencia por Run key añadida durante el incidente. | SOFTWARE HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\SecurityHealth |
| 10 | interpretation | media | sí | Interpretación: la combinación de cuenta local recién creada con contraseña débil, ascenso inmediato a Administrators y validación con intentos fallidos seguidos de uno exitoso es un patrón típico de creación de cuenta de respaldo/puerta trasera (backdoor account) por un actor con control del hipervisor o del guest agent; sin embargo, el comentario '/comment:Cuenta de soporte' y la validación sistemática de credenciales también son compatibles con un aprovisionamiento automatizado legítimo de una cuenta de soporte, por lo que no puede afirmarse malware sin más evidencia. | Security.evtx#2335; Security.evtx#2395; Security.evtx#2418; Security.evtx#2459 |
| 11 | limitation | alta | sí | Limitación: las evidencias no incluyen Sysmon, ni registros de red, ni logs del hipervisor, por lo que no puede determinarse quién emitió los comandos por qemu-ga.exe ni si hubo movimiento lateral posterior; la ventana termina en 15:25:19Z, apenas 4 segundos después del logon exitoso de 'soporte', por lo que cualquier actividad posterior queda fuera de alcance. | Security.evtx#2459 |
