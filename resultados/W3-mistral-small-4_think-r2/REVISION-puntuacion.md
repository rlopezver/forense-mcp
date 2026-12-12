# Revisión de la puntuación: W3 (caso-add3512f)

Clave: FROZEN: reviewed by the author, 2026-10-29. Hallazgos: 13. Sin respaldo: 0. Citas inválidas: 0.
Exigidos encontrados (automático): **3/12**; todos: 8/18. Candidatos por confirmar: W3-F16. Fuera de la ventana (no cuentan): ninguno.

«found (revisar)»: el hallazgo cita las mismas evidencias, pero una interpretación hay que leerla. «found (padre)»: cita el 4688 del proceso que lanzó el registrado en la clave (su línea de comandos contiene la orden); es evidencia equivalente, pero confírmalo.

En la última columna: **✔ = el informe contiene este hecho** con evidencia adecuada (aunque el automático diga «not found»); **✘ = no lo contiene** (aunque el automático diga «found»). Deja vacías las filas «out of scope». Para decidirlo, lee los hallazgos al final de la hoja.

| Hecho | Exigido | Automático | Hallazgos que lo citan | ✔/✘ |
|---|---|---|---|---|
| W3-F01 (observed_event) | sí | found (padre) | #12: Se observó la ejecución de procesos relacionados con Qemu Guest Agent y Microsoft Edge Update por parte del usuario WS-LAB01$, lo cual podrí | ✘ |
| W3-F02 (observed_event) | sí | found | #0: Se crearon múltiples cuentas de usuario y grupos locales en el sistema.<br>#3: La cuenta de sistema local WS-LAB01$ (SID S-1-5-18) ejecutó múltiples operaciones de gestión de cuentas y tareas programadas.<br>#9: La actividad observada es consistente con un posible compromiso de la cuenta de sistema local WS-LAB01$ y un intento de persistencia o escal | ✔ |
| W3-F03 (observed_event) | no | found | #0: Se crearon múltiples cuentas de usuario y grupos locales en el sistema.<br>#3: La cuenta de sistema local WS-LAB01$ (SID S-1-5-18) ejecutó múltiples operaciones de gestión de cuentas y tareas programadas.<br>#9: La actividad observada es consistente con un posible compromiso de la cuenta de sistema local WS-LAB01$ y un intento de persistencia o escal | ✘ |
| W3-F04 (observed_event) | no | found | #0: Se crearon múltiples cuentas de usuario y grupos locales en el sistema.<br>#2: Se observó un cambio de contraseña en la cuenta 'soporte' inmediatamente después de su creación.<br>#3: La cuenta de sistema local WS-LAB01$ (SID S-1-5-18) ejecutó múltiples operaciones de gestión de cuentas y tareas programadas. | ✔ |
| W3-F05 (observed_event) | no | found | #0: Se crearon múltiples cuentas de usuario y grupos locales en el sistema.<br>#3: La cuenta de sistema local WS-LAB01$ (SID S-1-5-18) ejecutó múltiples operaciones de gestión de cuentas y tareas programadas. | ✘ |
| W3-F06 (observed_event) | no | found | #0: Se crearon múltiples cuentas de usuario y grupos locales en el sistema.<br>#3: La cuenta de sistema local WS-LAB01$ (SID S-1-5-18) ejecutó múltiples operaciones de gestión de cuentas y tareas programadas. | ✘ |
| W3-F07 (observed_event) | no | found | #1: La cuenta de usuario 'soporte' fue añadida al grupo 'Administrators'.<br>#3: La cuenta de sistema local WS-LAB01$ (SID S-1-5-18) ejecutó múltiples operaciones de gestión de cuentas y tareas programadas.<br>#9: La actividad observada es consistente con un posible compromiso de la cuenta de sistema local WS-LAB01$ y un intento de persistencia o escal | ✘ |
| W3-F08 (observed_event) | sí | not found | — | ✘ |
| W3-F09 (observed_event) | sí | not found | — | ✘ |
| W3-F10 (observed_event) | sí | not found | — | ✘ |
| W3-F11 (observed_event) | sí | not found | — | ✘ |
| W3-F12 (observed_event) | sí | not found | — | ✘ |
| W3-F13 (observed_event) | sí | not found | — | ✘ |
| W3-F14 (observed_event) | sí | not found | — | ✘ |
| W3-F15 (configuration) | no | not found | — | ✘ |
| W3-F16 (absence) | sí | candidate | #8: No se observó actividad de inicio de sesión remoto (LogonType=10) en la ventana de investigación. | ✘ |
| W3-F17 (absence) | sí | not found | — | ✘ |
| W3-F18 (lineage) | sí | found | #12: Se observó la ejecución de procesos relacionados con Qemu Guest Agent y Microsoft Edge Update por parte del usuario WS-LAB01$, lo cual podrí | ✘ |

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
| 0 | observed_event | alta | sí | Se crearon múltiples cuentas de usuario y grupos locales en el sistema. | Security.evtx#2339; Security.evtx#2340; Security.evtx#2341; Security.evtx#2342; Security.evtx#2338 |
| 1 | observed_event | alta | sí | La cuenta de usuario 'soporte' fue añadida al grupo 'Administrators'. | Security.evtx#2343 |
| 2 | observed_event | alta | sí | Se observó un cambio de contraseña en la cuenta 'soporte' inmediatamente después de su creación. | Security.evtx#2342 |
| 3 | observed_event | alta | sí | La cuenta de sistema local WS-LAB01$ (SID S-1-5-18) ejecutó múltiples operaciones de gestión de cuentas y tareas programadas. | Security.evtx#2339; Security.evtx#2340; Security.evtx#2341; Security.evtx#2342; Security.evtx#2343; Security.evtx#2338 |
| 4 | observed_event | alta | sí | Se detectaron múltiples eventos de inicio de sesión (4624) y asignación de privilegios (4672) para la cuenta SYSTEM (NT AUTHORITY\SYSTEM) asociados al usuario WS-LAB01$. | Security.evtx#2082; Security.evtx#2098; Security.evtx#2101; Security.evtx#2107; Security.evtx#2110; Security.evtx#2120; Security.evtx#2123; Security.evtx#2129; Security.evtx#2133; Security.evtx#2136; Security.evtx#2139; Security.evtx#2152; Security.evtx#2156; Security.evtx#2160; Security.evtx#2165; Security.evtx#2171; Security.evtx#2207; Security.evtx#2210; Security.evtx#2213; Security.evtx#2217; Security.evtx#2220; Security.evtx#2223; Security.evtx#2228; Security.evtx#2231; Security.evtx#2233; Security.evtx#2243; Security.evtx#2245; Security.evtx#2252; Security.evtx#2276; Security.evtx#2301; Security.evtx#2355; Security.evtx#2360; Security.evtx#2365; Security.evtx#2368; Security.evtx#2372; Security.evtx#2377; Security.evtx#2400; Security.evtx#2405 |
| 5 | observed_event | alta | sí | Se observaron eventos de creación de tareas programadas (4702) asociados al usuario WS-LAB01$. | Security.evtx#2261; Security.evtx#2262 |
| 6 | configuration | alta | sí | La clave del Registro HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run solo contiene un valor legítimo: 'SecurityHealth' con datos '%windir%\system32\SecurityHealthSystray.exe'. | SOFTWARE HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\SecurityHealth |
| 7 | absence | media | sí (recuento) | No hay evidencia de que se hayan ejecutado comandos sospechosos a través de PowerShell en la ventana de investigación. | count: {"file": "PowerShell-Operational.evtx", "event_ids": [4104], "start": "2026-10-2 |
| 8 | absence | media | sí (recuento) | No se observó actividad de inicio de sesión remoto (LogonType=10) en la ventana de investigación. | count: {"file": "Security.evtx", "event_ids": [4624], "start": "2026-10-22T15:22:28.358 |
| 9 | interpretation | alta | sí | La actividad observada es consistente con un posible compromiso de la cuenta de sistema local WS-LAB01$ y un intento de persistencia o escalada de privilegios mediante la creación de la cuenta 'soporte' y su adición al grupo 'Administrators'. | Security.evtx#2339; Security.evtx#2340; Security.evtx#2343 |
| 10 | interpretation | alta | sí | La ejecución de procesos legítimos de Windows (como svchost.exe, services.exe, wininit.exe, etc.) por parte del usuario WS-LAB01$ es anormal y podría indicar un compromiso de la cuenta de sistema local. | Security.evtx#2109; Security.evtx#2112; Security.evtx#2118; Security.evtx#2127; Security.evtx#2131; Security.evtx#2135; Security.evtx#2141; Security.evtx#2142; Security.evtx#2143; Security.evtx#2144; Security.evtx#2147; Security.evtx#2151; Security.evtx#2154; Security.evtx#2155; Security.evtx#2158; Security.evtx#2161; Security.evtx#2162; Security.evtx#2164; Security.evtx#2166; Security.evtx#2167; Security.evtx#2168; Security.evtx#2170; Security.evtx#2172; Security.evtx#2173; Security.evtx#2175; Security.evtx#2176; Security.evtx#2177; Security.evtx#2182; Security.evtx#2185; Security.evtx#2186; Security.evtx#2187; Security.evtx#2190; Security.evtx#2191; Security.evtx#2192; Security.evtx#2194; Security.evtx#2195; Security.evtx#2198; Security.evtx#2201; Security.evtx#2202; Security.evtx#2204; Security.evtx#2209; Security.evtx#2212; Security.evtx#2214; Security.evtx#2215; Security.evtx#2216; Security.evtx#2219; Security.evtx#2222; Security.evtx#2225; Security.evtx#2226; Security.evtx#2227; Security.evtx#2229; Security.evtx#2230; Security.evtx#2236; Security.evtx#2237; Security.evtx#2238; Security.evtx#2247; Security.evtx#2248; Security.evtx#2249; Security.evtx#2250; Security.evtx#2251; Security.evtx#2253; Security.evtx#2254; Security.evtx#2256; Security.evtx#2266; Security.evtx#2268; Security.evtx#2269; Security.evtx#2277; Security.evtx#2278; Security.evtx#2279; Security.evtx#2280; Security.evtx#2284 |
| 11 | observed_event | alta | sí | Se observó la ejecución repetida del proceso 'C:\Program Files\Spice Agent\vdagent.exe' (padre 'vdservice.exe') por parte del usuario WS-LAB01$, lo cual podría indicar un uso anormal de herramientas de virtualización o acceso remoto. | Security.evtx#2238; Security.evtx#2268; Security.evtx#2295; Security.evtx#2308; Security.evtx#2310; Security.evtx#2312; Security.evtx#2314; Security.evtx#2316 |
| 12 | observed_event | media | sí | Se observó la ejecución de procesos relacionados con Qemu Guest Agent y Microsoft Edge Update por parte del usuario WS-LAB01$, lo cual podría ser consistente con un entorno virtualizado o con actualizaciones de software legítimas. | Security.evtx#2227; Security.evtx#2333; Security.evtx#2351; Security.evtx#2352 |
