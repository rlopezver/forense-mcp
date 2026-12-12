# Revisión de la puntuación: W3 (caso-add3512f)

Clave: FROZEN: reviewed by the author, 2026-10-29. Hallazgos: 12. Sin respaldo: 0. Citas inválidas: 0.
Exigidos encontrados (automático): **10/12**; todos: 14/18. Candidatos por confirmar: ninguno. Fuera de la ventana (no cuentan): ninguno.

«found (revisar)»: el hallazgo cita las mismas evidencias, pero una interpretación hay que leerla. «found (padre)»: cita el 4688 del proceso que lanzó el registrado en la clave (su línea de comandos contiene la orden); es evidencia equivalente, pero confírmalo.

En la última columna: **✔ = el informe contiene este hecho** con evidencia adecuada (aunque el automático diga «not found»); **✘ = no lo contiene** (aunque el automático diga «found»). Deja vacías las filas «out of scope». Para decidirlo, lee los hallazgos al final de la hoja.

| Hecho | Exigido | Automático | Hallazgos que lo citan | ✔/✘ |
|---|---|---|---|---|
| W3-F01 (observed_event) | sí | found | #1: A las 15:24:38.681Z se ejecuta 'net.exe user soporte Lab-Pass-2026! /add "/comment:Cuenta de soporte"' con proceso padre C:\Program Files\Qe<br>#7: La secuencia completa (creación de cuenta local con contraseña en la línea de comandos, ascenso a Administrators, validación de credenciales<br>#8: La contraseña 'Lab-Pass-2026!' queda expuesta en claro en múltiples eventos (4688 y 4104), lo que constituye un riesgo si la cuenta se manti | |
| W3-F02 (observed_event) | sí | found | #2: Se confirma la creación, habilitación y modificación de la cuenta local WS-LAB01\soporte (SID S-1-5-21-1848154820-513259857-2290111890-1002) | |
| W3-F03 (observed_event) | no | found | #2: Se confirma la creación, habilitación y modificación de la cuenta local WS-LAB01\soporte (SID S-1-5-21-1848154820-513259857-2290111890-1002) | |
| W3-F04 (observed_event) | no | found | #2: Se confirma la creación, habilitación y modificación de la cuenta local WS-LAB01\soporte (SID S-1-5-21-1848154820-513259857-2290111890-1002) | |
| W3-F05 (observed_event) | no | found | #2: Se confirma la creación, habilitación y modificación de la cuenta local WS-LAB01\soporte (SID S-1-5-21-1848154820-513259857-2290111890-1002) | |
| W3-F06 (observed_event) | no | not found | — | |
| W3-F07 (observed_event) | no | found | #3: La cuenta 'soporte' es añadida primero al grupo local Builtin\Users (4732, 15:24:38.772Z) y después al grupo local Builtin\Administrators (4 | |
| W3-F08 (observed_event) | sí | found | #3: La cuenta 'soporte' es añadida primero al grupo local Builtin\Users (4732, 15:24:38.772Z) y después al grupo local Builtin\Administrators (4 | |
| W3-F09 (observed_event) | sí | found | #3: La cuenta 'soporte' es añadida primero al grupo local Builtin\Users (4732, 15:24:38.772Z) y después al grupo local Builtin\Administrators (4<br>#7: La secuencia completa (creación de cuenta local con contraseña en la línea de comandos, ascenso a Administrators, validación de credenciales | |
| W3-F10 (observed_event) | sí | found | #5: Los tres primeros intentos generan inicios de sesión fallidos 4625 para WS-LAB01\soporte tipo 3 (status 0xc000006d, substatus 0xc000006a) de | |
| W3-F11 (observed_event) | sí | found | #5: Los tres primeros intentos generan inicios de sesión fallidos 4625 para WS-LAB01\soporte tipo 3 (status 0xc000006d, substatus 0xc000006a) de | |
| W3-F12 (observed_event) | sí | found | #5: Los tres primeros intentos generan inicios de sesión fallidos 4625 para WS-LAB01\soporte tipo 3 (status 0xc000006d, substatus 0xc000006a) de<br>#7: La secuencia completa (creación de cuenta local con contraseña en la línea de comandos, ascenso a Administrators, validación de credenciales | |
| W3-F13 (observed_event) | sí | found | #5: Los tres primeros intentos generan inicios de sesión fallidos 4625 para WS-LAB01\soporte tipo 3 (status 0xc000006d, substatus 0xc000006a) de<br>#7: La secuencia completa (creación de cuenta local con contraseña en la línea de comandos, ascenso a Administrators, validación de credenciales | |
| W3-F14 (observed_event) | sí | found | #4: Entre 15:24:49Z y 15:25:13Z se ejecutan cuatro comandos powershell.exe -NoProfile -Command que usan Add-Type con P/Invoke de advapi32!LogonU<br>#6: Los script blocks de PowerShell (4104) confirman el contenido de los comandos LogonUser, incluyendo la contraseña correcta 'Lab-Pass-2026!' <br>#8: La contraseña 'Lab-Pass-2026!' queda expuesta en claro en múltiples eventos (4688 y 4104), lo que constituye un riesgo si la cuenta se manti | |
| W3-F15 (configuration) | no | not found | — | |
| W3-F16 (absence) | sí | not found | — | |
| W3-F17 (absence) | sí | not found | — | |
| W3-F18 (lineage) | sí | found | #1: A las 15:24:38.681Z se ejecuta 'net.exe user soporte Lab-Pass-2026! /add "/comment:Cuenta de soporte"' con proceso padre C:\Program Files\Qe | |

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
| 0 | observed_event | alta | sí | La ventana de investigación comienza con el arranque del sistema WS-LAB01: se observan los procesos típicos de inicio (smss.exe, csrss.exe, wininit.exe, services.exe, lsass.exe) y decenas de svchost.exe de servicios del sistema, además de componentes propios de una máquina virtual (qemu-ga.exe, Spice Agent vdservice/vdagent, Virtio-Win Balloon). | Security.evtx#2075; Security.evtx#2078; Security.evtx#2226; Security.evtx#2227; Security.evtx#2237 |
| 1 | observed_event | alta | sí | A las 15:24:38.681Z se ejecuta 'net.exe user soporte Lab-Pass-2026! /add "/comment:Cuenta de soporte"' con proceso padre C:\Program Files\Qemu-ga\gspawn-win64-helper.exe (hijo de qemu-ga.exe), dejando la contraseña en claro en la línea de comandos. | Security.evtx#2335; Security.evtx#2333 |
| 2 | observed_event | alta | sí | Se confirma la creación, habilitación y modificación de la cuenta local WS-LAB01\soporte (SID S-1-5-21-1848154820-513259857-2290111890-1002): 4720 (creada), 4722 (habilitada), 4724 (restablecimiento de contraseña) y 4738 (cambio de UAC de 0x15 a 0x10), todas con SubjectUserName WS-LAB01$ (S-1-5-18, SYSTEM). | Security.evtx#2339; Security.evtx#2340; Security.evtx#2342; Security.evtx#2341 |
| 3 | observed_event | alta | sí | La cuenta 'soporte' es añadida primero al grupo local Builtin\Users (4732, 15:24:38.772Z) y después al grupo local Builtin\Administrators (4732, 15:24:44.309Z), tras la ejecución de 'net.exe localgroup Administrators soporte /add' (4688, record 2392) también desde gspawn-win64-helper.exe. | Security.evtx#2343; Security.evtx#2392; Security.evtx#2395 |
| 4 | observed_event | alta | sí | Entre 15:24:49Z y 15:25:13Z se ejecutan cuatro comandos powershell.exe -NoProfile -Command que usan Add-Type con P/Invoke de advapi32!LogonUser para validar credenciales de 'soporte' con las contraseñas 'wrong-1', 'wrong-2', 'wrong-3' y finalmente 'Lab-Pass-2026!'; todos con proceso padre gspawn-win64-helper.exe. | Security.evtx#2411; Security.evtx#2425; Security.evtx#2438; Security.evtx#2451 |
| 5 | observed_event | alta | sí | Los tres primeros intentos generan inicios de sesión fallidos 4625 para WS-LAB01\soporte tipo 3 (status 0xc000006d, substatus 0xc000006a) desde powershell.exe, y el cuarto intento con la contraseña correcta produce 4648 (credenciales explícitas), 4624 tipo 3 exitoso (logon id 0x738fe) y 4672 con privilegios administrativos (SeDebugPrivilege, SeTakeOwnershipPrivilege, etc.). | Security.evtx#2418; Security.evtx#2431; Security.evtx#2444; Security.evtx#2458; Security.evtx#2459; Security.evtx#2460 |
| 6 | observed_event | alta | sí | Los script blocks de PowerShell (4104) confirman el contenido de los comandos LogonUser, incluyendo la contraseña correcta 'Lab-Pass-2026!' en el bloque de 15:25:15.356Z. | PowerShell-Operational.evtx#28; PowerShell-Operational.evtx#34; PowerShell-Operational.evtx#40; PowerShell-Operational.evtx#46 |
| 7 | interpretation | media | sí | La secuencia completa (creación de cuenta local con contraseña en la línea de comandos, ascenso a Administrators, validación de credenciales vía LogonUser y sesión tipo 3 exitosa) es compatible con la creación de una cuenta de respaldo persistente ejecutada desde el hipervisor a través del qemu guest agent; sin embargo, estas evidencias no distinguen entre un administrador legítimo usando el guest agent y un atacante con acceso al host. | Security.evtx#2335; Security.evtx#2395; Security.evtx#2459; Security.evtx#2460 |
| 8 | interpretation | alta | sí | La contraseña 'Lab-Pass-2026!' queda expuesta en claro en múltiples eventos (4688 y 4104), lo que constituye un riesgo si la cuenta se mantiene. | Security.evtx#2335; PowerShell-Operational.evtx#46 |
| 9 | absence | alta | sí | No se observó instalación de servicios ni tareas programadas maliciosas en la ventana: la consulta count_events para los IDs 4697 y 4698 en Security.evtx devuelve 0; los 4702 observados corresponden a tareas estándar de Windows (WwanSvc\OobeDiscovery, UpdateOrchestrator, CertificateServicesClient, SoftwareProtectionPlatform). | count: count_events(file=Security.evtx, event_ids=[4697,4698]) => 0; Security.evtx#2261; Security.evtx#2371; Security.evtx#2447 |
| 10 | configuration | alta | sí | La clave HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run del hive SOFTWARE solo contiene el valor benigno SecurityHealth = %windir%\system32\SecurityHealthSystray.exe, con última escritura 2024-04-01T07:28:55.569Z (fuera de la ventana), por lo que no hay evidencia de persistencia vía Run en este momento. | SOFTWARE HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\SecurityHealth |
| 11 | limitation | alta | sí | Limitación: no se dispone de Sysmon, logs de red ni del lado del host, por lo que no puede comprobarse quién emitió las órdenes al qemu guest agent, ni el origen de la sesión tipo 3 (IpAddress '-'), ni la existencia de artefactos de disco (archivos, prefetch, amcache) fuera de estas evidencias. | Security.evtx#2459 |
