# Revisión de la puntuación: W3 (caso-add3512f)

Clave: FROZEN: reviewed by the author, 2026-10-29. Hallazgos: 8. Sin respaldo: 2. Citas inválidas: 2.
Exigidos encontrados (automático): **2/12**; todos: 6/18. Candidatos por confirmar: W3-F16. Fuera de la ventana (no cuentan): ninguno.

«found (revisar)»: el hallazgo cita las mismas evidencias, pero una interpretación hay que leerla. «found (padre)»: cita el 4688 del proceso que lanzó el registrado en la clave (su línea de comandos contiene la orden); es evidencia equivalente, pero confírmalo.

En la última columna: **✔ = el informe contiene este hecho** con evidencia adecuada (aunque el automático diga «not found»); **✘ = no lo contiene** (aunque el automático diga «found»). Deja vacías las filas «out of scope». Para decidirlo, lee los hallazgos al final de la hoja.

| Hecho | Exigido | Automático | Hallazgos que lo citan | ✔/✘ |
|---|---|---|---|---|
| W3-F01 (observed_event) | sí | found | #3: Se observa la ejecución de comandos 'net.exe' y 'net1.exe' para crear la cuenta 'soporte' con contraseña 'Lab-Pass-2026!' y comentario descr | ✔ |
| W3-F02 (observed_event) | sí | found | #2: Se detecta la creación de una cuenta de usuario local llamada 'soporte' (record_id 2338) dentro del grupo WS-LAB01\None (record_id 2339), su | ✔ |
| W3-F03 (observed_event) | no | found | #2: Se detecta la creación de una cuenta de usuario local llamada 'soporte' (record_id 2338) dentro del grupo WS-LAB01\None (record_id 2339), su | ✔ |
| W3-F04 (observed_event) | no | found | #2: Se detecta la creación de una cuenta de usuario local llamada 'soporte' (record_id 2338) dentro del grupo WS-LAB01\None (record_id 2339), su | ✔ |
| W3-F05 (observed_event) | no | not found | — | ✘ |
| W3-F06 (observed_event) | no | found | #2: Se detecta la creación de una cuenta de usuario local llamada 'soporte' (record_id 2338) dentro del grupo WS-LAB01\None (record_id 2339), su | ✔ |
| W3-F07 (observed_event) | no | found | #2: Se detecta la creación de una cuenta de usuario local llamada 'soporte' (record_id 2338) dentro del grupo WS-LAB01\None (record_id 2339), su | ✘ |
| W3-F08 (observed_event) | sí | not found | — | ✘ |
| W3-F09 (observed_event) | sí | not found | — | ✘ |
| W3-F10 (observed_event) | sí | not found | — | ✘ |
| W3-F11 (observed_event) | sí | not found | — | ✘ |
| W3-F12 (observed_event) | sí | not found | — | ✘ |
| W3-F13 (observed_event) | sí | not found | — | ✘ |
| W3-F14 (observed_event) | sí | not found | — | ✘ |
| W3-F15 (configuration) | no | not found | — | ✘ |
| W3-F16 (absence) | sí | candidate | #6: No se observan eventos de autenticación remota (4624 tipo 10) en la ventana de investigación. | ✘ |
| W3-F17 (absence) | sí | not found | — | ✘ |
| W3-F18 (lineage) | sí | not found | — | ✘ |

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
| 0 | observed_event | alta | sí | Se observan múltiples eventos de creación de procesos (4688) asociados a servicios legítimos de Windows, como Windows Defender, Spice Agent, QEMU Guest Agent y componentes del sistema (svchost.exe, services.exe, wininit.exe). | Security.evtx#2179; Security.evtx#2186; Security.evtx#2236; Security.evtx#2247 |
| 1 | observed_event | alta | sí | Se observan eventos de logon (4624) y asignación de privilegios especiales (4672) para cuentas del sistema (NT AUTHORITY\SYSTEM) y cuentas de servicio (Network Service, Local Service), consistentes con el arranque normal del sistema y la actividad de servicios legítimos. | Security.evtx#2100; Security.evtx#2101; Security.evtx#2107; Security.evtx#2110 |
| 2 | observed_event | alta | sí | Se detecta la creación de una cuenta de usuario local llamada 'soporte' (record_id 2338) dentro del grupo WS-LAB01\None (record_id 2339), su posterior habilitación (record_id 2340), cambio de contraseña (record_id 2342) y agregación a grupos locales y globales (record_id 2343). | Security.evtx#2338; Security.evtx#2339; Security.evtx#2340; Security.evtx#2342; Security.evtx#2343 |
| 3 | observed_event | alta | sí | Se observa la ejecución de comandos 'net.exe' y 'net1.exe' para crear la cuenta 'soporte' con contraseña 'Lab-Pass-2026!' y comentario descriptivo, realizados por el usuario WS-LAB01$ (record_id 2335, 2337). | Security.evtx#2335; Security.evtx#2337 |
| 4 | observed_event | media | sí | Se detecta el uso de argumentos '-ForceV1' en procesos 'conhost.exe' (record_id 2334, 2337), que podrían ser empleados para forzar la versión 1 de PowerShell y evitar el registro de scripts más complejos en versiones posteriores. | Security.evtx#2334; Security.evtx#2337 |
| 5 | configuration | alta | sí | La clave de registro 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' no contiene valores sospechosos o maliciosos en el momento de la recolección (last_write fuera de la ventana de investigación). | SOFTWARE HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\ |
| 6 | absence | alta | **no** | No se observan eventos de autenticación remota (4624 tipo 10) en la ventana de investigación. | Security.evtx HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\ ✘ registry key cited on an EVTX file |
| 7 | absence | alta | **no** | No se observan eventos de PowerShell malicioso (4103, 4104) en la ventana de investigación. | Security.evtx HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\ ✘ registry key cited on an EVTX file |
