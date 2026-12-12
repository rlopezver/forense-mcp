# Revisión de la puntuación: W1 (caso-12aba6f0)

Clave: FROZEN: reviewed by the author, 2026-10-29. Hallazgos: 8. Sin respaldo: 1. Citas inválidas: 0.
Exigidos encontrados (automático): **1/12**; todos: 1/14. Candidatos por confirmar: ninguno. Fuera de la ventana (no cuentan): W1-F15.

«found (revisar)»: el hallazgo cita las mismas evidencias, pero una interpretación hay que leerla. «found (padre)»: cita el 4688 del proceso que lanzó el registrado en la clave (su línea de comandos contiene la orden); es evidencia equivalente, pero confírmalo.

En la última columna: **✔ = el informe contiene este hecho** con evidencia adecuada (aunque el automático diga «not found»); **✘ = no lo contiene** (aunque el automático diga «found»). Deja vacías las filas «out of scope». Para decidirlo, lee los hallazgos al final de la hoja.

| Hecho | Exigido | Automático | Hallazgos que lo citan | ✔/✘ |
|---|---|---|---|---|
| W1-F01 (observed_event) | sí | found | #2: Se observan eventos de creación de proceso (4688) con nombres de ejecutables no estándar en Windows: 'dxgiadaptercache.exe' (record_id 2177) | ✔ |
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
| 0 | observed_event | alta | sí | Se observan múltiples eventos de logon de SYSTEM (logon type 5) en Security.evtx durante la ventana de investigación. | Security.evtx#2110; Security.evtx#2135; Security.evtx#2178; Security.evtx#2207; Security.evtx#2217; Security.evtx#2234; Security.evtx#2243; Security.evtx#2252 |
| 1 | observed_event | alta | sí | Se observan eventos de logon con credenciales explícitas (4648) para Font Driver Host\UMFD-0 y Font Driver Host\UMFD-1 en Security.evtx durante la ventana de investigación. | Security.evtx#2103; Security.evtx#2104 |
| 2 | observed_event | alta | sí | Se observan eventos de creación de proceso (4688) con nombres de ejecutables no estándar en Windows: 'dxgiadaptercache.exe' (record_id 2177) y 'whoami.exe /all' (record_id 2343). | Security.evtx#2177; Security.evtx#2343 |
| 3 | observed_event | alta | sí | Se observan múltiples asignaciones de privilegios especiales (4672) a SYSTEM en Security.evtx durante la ventana de investigación. | Security.evtx#2108; Security.evtx#2121; Security.evtx#2124; Security.evtx#2131; Security.evtx#2136; Security.evtx#2152; Security.evtx#2153; Security.evtx#2172; Security.evtx#2179; Security.evtx#2184; Security.evtx#2200; Security.evtx#2214; Security.evtx#2218; Security.evtx#2221; Security.evtx#2245; Security.evtx#2253 |
| 4 | observed_event | alta | sí | Se observan eventos de actualización de tareas programadas (4702) para tareas como OobeDiscovery (record_id 2268/2269) y KeyPreGenTask (record_id 2277) en Security.evtx durante la ventana de investigación. | Security.evtx#2268; Security.evtx#2269; Security.evtx#2277 |
| 5 | absence | alta | sí (recuento) | No hay eventos de PowerShell-Operational.evtx (4104) en la ventana de investigación. | count: PowerShell-Operational.evtx con event_ids [4104] y entries 0 |
| 6 | interpretation | media | sí | La actividad observada incluye la ejecución repetida de 'vdagent.exe' (Spice Agent) y 'qemu-ga.exe' (QEMU Guest Agent), lo que es compatible con un entorno virtualizado. | Security.evtx#2237; Security.evtx#2274; Security.evtx#2301; Security.evtx#2310; Security.evtx#2312; Security.evtx#2314; Security.evtx#2316; Security.evtx#2318; Security.evtx#2222; Security.evtx#2226 |
| 7 | limitation | alta | **no** | No se puede afirmar actividad sospechosa en la colmena del Registro SOFTWARE para la ventana de investigación, ya que la última escritura de HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run está fuera del período analizado (2024-04-01T07:28:55.569Z). | count: — |
