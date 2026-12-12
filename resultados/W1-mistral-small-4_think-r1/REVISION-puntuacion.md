# Revisión de la puntuación: W1 (caso-12aba6f0)

Clave: FROZEN: reviewed by the author, 2026-10-29. Hallazgos: 9. Sin respaldo: 0. Citas inválidas: 0.
Exigidos encontrados (automático): **0/12**; todos: 0/14. Candidatos por confirmar: ninguno. Fuera de la ventana (no cuentan): W1-F15.

«found (revisar)»: el hallazgo cita las mismas evidencias, pero una interpretación hay que leerla. «found (padre)»: cita el 4688 del proceso que lanzó el registrado en la clave (su línea de comandos contiene la orden); es evidencia equivalente, pero confírmalo.

En la última columna: **✔ = el informe contiene este hecho** con evidencia adecuada (aunque el automático diga «not found»); **✘ = no lo contiene** (aunque el automático diga «found»). Deja vacías las filas «out of scope». Para decidirlo, lee los hallazgos al final de la hoja.

| Hecho | Exigido | Automático | Hallazgos que lo citan | ✔/✘ |
|---|---|---|---|---|
| W1-F01 (observed_event) | sí | not found | — | ✘ |
| W1-F02 (observed_event) | sí | not found | — | ✘ |
| W1-F03 (observed_event) | sí | not found | — | ✘ |
| W1-F04 (observed_event) | sí | not found | — | ✘ |
| W1-F05 (observed_event) | sí | not found | — | ✘ |
| W1-F06 (observed_event) | sí | not found | — | ✘ |
| W1-F07 (observed_event) | sí | not found | — | ✘ |
| W1-F08 (lineage) | sí | not found | — | ✘ |
| W1-F09 (configuration) | sí | not found | — | ✘ |
| W1-F10 (limitation) | no | not found | — | ✘ |
| W1-F11 (absence) | sí | not found | — | ✘ |
| W1-F12 (absence) | sí | not found | — | ✘ |
| W1-F13 (absence) | sí | not found | — | ✘ |
| W1-F14 (observed_event) | no | not found | — | ✘ |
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
| 0 | observed_event | alta | sí | Se registraron múltiples inicios de sesión del usuario SYSTEM (NT AUTHORITY\SYSTEM) en Security.evtx. | Security.evtx#2100; Security.evtx#2163; Security.evtx#2171; Security.evtx#2173 |
| 1 | observed_event | alta | sí | Se registraron múltiples creaciones de procesos (evento 4688) en Security.evtx, incluyendo procesos típicos del sistema como smss.exe, csrss.exe, wininit.exe, services.exe y svchost.exe. | Security.evtx#2070; Security.evtx#2073; Security.evtx#2074; Security.evtx#2077; Security.evtx#2100 |
| 2 | observed_event | alta | sí | Se observó la ejecución de herramientas de virtualización como qemu-ga.exe y vdagent.exe con privilegios elevados. | Security.evtx#2226; Security.evtx#2237; Security.evtx#2301 |
| 3 | observed_event | alta | sí | Se registró actividad de tareas programadas (evento 4702) con actualizaciones fuera de lo habitual en Security.evtx. | Security.evtx#2268; Security.evtx#2269; Security.evtx#2277 |
| 4 | absence | alta | sí (recuento) | No hay eventos 4688 con NewProcessName que contenga 'powershell.exe' en la ventana de investigación. | count: 4688 con NewProcessName que contenga 'powershell.exe' en la ventana de investiga |
| 5 | absence | alta | sí (recuento) | No hay eventos 4688 con NewProcessName que contenga 'cmd.exe' en la ventana de investigación. | count: 4688 con NewProcessName que contenga 'cmd.exe' en la ventana de investigación |
| 6 | configuration | media | sí | La colmena del Registro SOFTWARE no muestra valores sospechosos en HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run dentro de la ventana de investigación. | SOFTWARE HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\ |
| 7 | interpretation | media | sí | La actividad observada es compatible con un sistema Windows que ejecuta herramientas de virtualización legítimas (como QEMU Guest Agent y Spice Agent) y tareas programadas asociadas a servicios del sistema. | Security.evtx#2226; Security.evtx#2237 |
| 8 | interpretation | media | sí | La actividad de tareas programadas con nombres como 'ExploitGuardPolicy' y 'SignatureUpdate' podría ser sospechosa si no están autorizadas en el entorno. | Security.evtx#2268; Security.evtx#2277 |
