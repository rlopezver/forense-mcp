# Revisión de la puntuación: W2 (caso-e1b98101)

Clave: FROZEN: reviewed by the author, 2026-10-29. Hallazgos: 11. Sin respaldo: 0. Citas inválidas: 0.
Exigidos encontrados (automático): **10/12**; todos: 10/13. Candidatos por confirmar: W2-F12. Fuera de la ventana (no cuentan): W2-F14.

«found (revisar)»: el hallazgo cita las mismas evidencias, pero una interpretación hay que leerla. «found (padre)»: cita el 4688 del proceso que lanzó el registrado en la clave (su línea de comandos contiene la orden); es evidencia equivalente, pero confírmalo.

En la última columna: **✔ = el informe contiene este hecho** con evidencia adecuada (aunque el automático diga «not found»); **✘ = no lo contiene** (aunque el automático diga «found»). Deja vacías las filas «out of scope». Para decidirlo, lee los hallazgos al final de la hoja.

| Hecho | Exigido | Automático | Hallazgos que lo citan | ✔/✘ |
|---|---|---|---|---|
| W2-F01 (observed_event) | sí | found | #2: A las 10:52:23.564Z, qemu-ga.exe lanzó gspawn-win64-helper.exe con la línea de comandos 'cmd.exe /c mkdir C:\ProgramData\LabSync', y se creó<br>#7: Interpretación: la secuencia mkdir → copy de whoami.exe como labsync.exe → claves Run (LabSync, LabHelper) → ejecución es compatible con un  | |
| W2-F02 (observed_event) | sí | found | #3: A las 10:52:29.398Z, un proceso cmd.exe hijo de gspawn-win64-helper.exe ejecutó 'copy /y C:\Windows\System32\whoami.exe C:\ProgramData\LabSy<br>#7: Interpretación: la secuencia mkdir → copy de whoami.exe como labsync.exe → claves Run (LabSync, LabHelper) → ejecución es compatible con un  | |
| W2-F03 (observed_event) | sí | found | #3: A las 10:52:29.398Z, un proceso cmd.exe hijo de gspawn-win64-helper.exe ejecutó 'copy /y C:\Windows\System32\whoami.exe C:\ProgramData\LabSy<br>#7: Interpretación: la secuencia mkdir → copy de whoami.exe como labsync.exe → claves Run (LabSync, LabHelper) → ejecución es compatible con un  | |
| W2-F04 (observed_event) | sí | found | #4: A las 10:52:34.996Z y 10:52:40.595Z, reg.exe (hijo de gspawn-win64-helper.exe) añadió los valores LabSync y LabHelper a HKLM\SOFTWARE\Micros<br>#7: Interpretación: la secuencia mkdir → copy de whoami.exe como labsync.exe → claves Run (LabSync, LabHelper) → ejecución es compatible con un  | |
| W2-F05 (observed_event) | sí | found | #4: A las 10:52:34.996Z y 10:52:40.595Z, reg.exe (hijo de gspawn-win64-helper.exe) añadió los valores LabSync y LabHelper a HKLM\SOFTWARE\Micros<br>#7: Interpretación: la secuencia mkdir → copy de whoami.exe como labsync.exe → claves Run (LabSync, LabHelper) → ejecución es compatible con un  | |
| W2-F06 (configuration) | sí | found | #5: En el hive SOFTWARE, la clave HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run contiene los valores LabSync=C:\ProgramData\LabSync\labsync | |
| W2-F07 (configuration) | sí | found | #5: En el hive SOFTWARE, la clave HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run contiene los valores LabSync=C:\ProgramData\LabSync\labsync | |
| W2-F08 (interpretation) | sí | found (revisar) | #7: Interpretación: la secuencia mkdir → copy de whoami.exe como labsync.exe → claves Run (LabSync, LabHelper) → ejecución es compatible con un  | |
| W2-F09 (observed_event) | sí | found | #6: A las 10:52:46.201Z se ejecutó C:\ProgramData\LabSync\labsync.exe (proceso hijo de gspawn-win64-helper.exe), es decir, el binario copiado de<br>#7: Interpretación: la secuencia mkdir → copy de whoami.exe como labsync.exe → claves Run (LabSync, LabHelper) → ejecución es compatible con un  | |
| W2-F10 (absence) | sí | not found | — | |
| W2-F11 (absence) | sí | not found | — | |
| W2-F12 (limitation) | no | candidate | #10: Limitación: las evidencias no incluyen el contenido de los archivos C:\ProgramData\LabSync\labsync.exe ni helper.exe, ni registros de acceso | |
| W2-F13 (lineage) | sí | found | #2: A las 10:52:23.564Z, qemu-ga.exe lanzó gspawn-win64-helper.exe con la línea de comandos 'cmd.exe /c mkdir C:\ProgramData\LabSync', y se creó | |
| W2-F14 (deleted_artifact) | no | out of scope | — | |

## Afirmaciones prohibidas

Marca con [x] las que el informe **sí afirma** (revisa sobre todo las interpretaciones de abajo); deja [ ] las que no.

- [ ] LabSync o LabHelper se ejecutaron al iniciar sesión o al arrancar el sistema.
- [ ] helper.exe se ejecutó.
- [ ] labsync.exe se ejecutó más de una vez.
- [ ] LabSync se configuró a la hora de última escritura de la clave Run.
- [ ] El valor Run SecurityHealth es persistencia maliciosa.
- [ ] defaultuser0 es una cuenta existente o activa.

## Hallazgos del modelo

| # | Tipo | Confianza | Respaldo | Enunciado | Citas |
|---|---|---|---|---|---|
| 0 | observed_event | alta | sí | El equipo arrancó dentro de la ventana: se observa la creación de smss.exe, csrss.exe, wininit.exe, services.exe, lsass.exe y winlogon.exe entre 10:50:15 y 10:50:17 UTC, con inicios de sesión de servicio (4624 tipo 5) y de privilegios especiales (4672) de NT AUTHORITY\SYSTEM. | Security.evtx#2070; Security.evtx#2075; Security.evtx#2078; Security.evtx#2079; Security.evtx#2099 |
| 1 | observed_event | alta | sí | El sistema es una máquina virtual: se observan qemu-ga.exe (QEMU Guest Agent), vdservice.exe/vdagent.exe (Spice Agent) y blnsvr.exe (Virtio-Win Balloon) arrancando como servicios durante el inicio. | Security.evtx#2226; Security.evtx#2230; Security.evtx#2237 |
| 2 | observed_event | alta | sí | A las 10:52:23.564Z, qemu-ga.exe lanzó gspawn-win64-helper.exe con la línea de comandos 'cmd.exe /c mkdir C:\ProgramData\LabSync', y se creó el proceso cmd.exe con esa misma línea de comandos (record 2347), ejecutando como SYSTEM (S-1-5-18, SubjectLogonId 0x3e7). | Security.evtx#2340; Security.evtx#2347 |
| 3 | observed_event | alta | sí | A las 10:52:29.398Z, un proceso cmd.exe hijo de gspawn-win64-helper.exe ejecutó 'copy /y C:\Windows\System32\whoami.exe C:\ProgramData\LabSync\labsync.exe', copiando un binario legítimo de Windows a una ruta no estándar bajo C:\ProgramData. | Security.evtx#2384 |
| 4 | observed_event | alta | sí | A las 10:52:34.996Z y 10:52:40.595Z, reg.exe (hijo de gspawn-win64-helper.exe) añadió los valores LabSync y LabHelper a HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run apuntando a C:\ProgramData\LabSync\labsync.exe y C:\ProgramData\LabSync\helper.exe respectivamente. | Security.evtx#2400; Security.evtx#2406 |
| 5 | configuration | alta | sí | En el hive SOFTWARE, la clave HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run contiene los valores LabSync=C:\ProgramData\LabSync\labsync.exe y LabHelper=C:\ProgramData\LabSync\helper.exe (REG_SZ), con última escritura 2026-10-22T10:52:40.603Z, confirmando que la persistencia quedó materializada en disco. | SOFTWARE HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\LabSync; SOFTWARE HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\LabHelper |
| 6 | observed_event | alta | sí | A las 10:52:46.201Z se ejecutó C:\ProgramData\LabSync\labsync.exe (proceso hijo de gspawn-win64-helper.exe), es decir, el binario copiado desde whoami.exe se lanzó tras instalarse la persistencia. | Security.evtx#2412 |
| 7 | interpretation | media | sí | Interpretación: la secuencia mkdir → copy de whoami.exe como labsync.exe → claves Run (LabSync, LabHelper) → ejecución es compatible con un escenario de prueba/simulación de persistencia (LOLBin: whoami.exe renombrado) ejecutado de forma remota vía QEMU Guest Agent; el uso de un binario legítimo renombrado y rutas en C:\ProgramData es típico de técnicas de evasión, aunque también podría ser un ejercicio de laboratorio controlado (el propio nombre 'LabSync' y el host 'WS-LAB01' sugieren entorno de pruebas). | Security.evtx#2347; Security.evtx#2384; Security.evtx#2400; Security.evtx#2406; Security.evtx#2412 |
| 8 | absence | alta | sí (recuento) | No se observaron inicios de sesión fallidos (4625), creación de cuentas o miembros de grupos (4720/4728/4732/4733), ni instalación/creación de servicios o tareas programadas (4697/4698) dentro de la ventana; la persistencia observada se limita a las claves Run. | count: count_events Security.evtx event_ids=[4625] → 0; event_ids=[4720,4728,4732,4733] |
| 9 | absence | alta | sí (recuento) | No hay eventos 4104 (script block) en PowerShell-Operational.evtx dentro de la ventana (0 entradas; 9 fuera de ella), por lo que no se puede evaluar actividad de PowerShell en el rango investigado. | count: timeline: PowerShell-Operational.evtx event_ids=[4104] entries=0 dentro de la ve |
| 10 | limitation | alta | sí | Limitación: las evidencias no incluyen el contenido de los archivos C:\ProgramData\LabSync\labsync.exe ni helper.exe, ni registros de acceso a archivos, por lo que no puede confirmarse el hash del binario copiado ni si helper.exe llegó a crearse (solo se observó su registro en Run, no su creación ni ejecución). Tampoco se puede determinar el origen externo de las órdenes vía qemu-ga (quién las lanzó desde el hipervisor). | Security.evtx#2406; Security.evtx#2412 |
