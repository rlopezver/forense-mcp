# Revisión de la puntuación: W2 (caso-e1b98101)

Clave: FROZEN: reviewed by the author, 2026-10-29. Hallazgos: 13. Sin respaldo: 0. Citas inválidas: 0.
Exigidos encontrados (automático): **10/12**; todos: 10/13. Candidatos por confirmar: W2-F10, W2-F12. Fuera de la ventana (no cuentan): W2-F14.

«found (revisar)»: el hallazgo cita las mismas evidencias, pero una interpretación hay que leerla. «found (padre)»: cita el 4688 del proceso que lanzó el registrado en la clave (su línea de comandos contiene la orden); es evidencia equivalente, pero confírmalo.

En la última columna: **✔ = el informe contiene este hecho** con evidencia adecuada (aunque el automático diga «not found»); **✘ = no lo contiene** (aunque el automático diga «found»). Deja vacías las filas «out of scope». Para decidirlo, lee los hallazgos al final de la hoja.

| Hecho | Exigido | Automático | Hallazgos que lo citan | ✔/✘ |
|---|---|---|---|---|
| W2-F01 (observed_event) | sí | found | #3: A las 10:52:23 qemu-ga.exe (SYSTEM, SubjectLogonId 0x3e7) lanzó vía gspawn-win64-helper.exe el comando 'cmd.exe /c mkdir C:\ProgramData\LabS<br>#8: Interpretación: la secuencia mkdir → copia de whoami.exe como labsync.exe → claves Run (LabSync, LabHelper) → ejecución es un patrón de impl | ✔ |
| W2-F02 (observed_event) | sí | found | #4: A las 10:52:29 el mismo origen copió un binario legítimo del sistema: 'cmd.exe /c copy /y C:\Windows\System32\whoami.exe C:\ProgramData\LabS<br>#8: Interpretación: la secuencia mkdir → copia de whoami.exe como labsync.exe → claves Run (LabSync, LabHelper) → ejecución es un patrón de impl | ✔ |
| W2-F03 (observed_event) | sí | found | #4: A las 10:52:29 el mismo origen copió un binario legítimo del sistema: 'cmd.exe /c copy /y C:\Windows\System32\whoami.exe C:\ProgramData\LabS<br>#8: Interpretación: la secuencia mkdir → copia de whoami.exe como labsync.exe → claves Run (LabSync, LabHelper) → ejecución es un patrón de impl | ✔ |
| W2-F04 (observed_event) | sí | found | #5: A las 10:52:34 y 10:52:40 se añadieron dos valores de persistencia mediante reg.exe: 'Run\LabSync = C:\ProgramData\LabSync\labsync.exe' y 'R<br>#8: Interpretación: la secuencia mkdir → copia de whoami.exe como labsync.exe → claves Run (LabSync, LabHelper) → ejecución es un patrón de impl | ✔ |
| W2-F05 (observed_event) | sí | found | #5: A las 10:52:34 y 10:52:40 se añadieron dos valores de persistencia mediante reg.exe: 'Run\LabSync = C:\ProgramData\LabSync\labsync.exe' y 'R<br>#8: Interpretación: la secuencia mkdir → copia de whoami.exe como labsync.exe → claves Run (LabSync, LabHelper) → ejecución es un patrón de impl | ✔ |
| W2-F06 (configuration) | sí | found | #6: La persistencia quedó confirmada en el Registro al momento de la recolección: HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run contiene La | ✔ |
| W2-F07 (configuration) | sí | found | #6: La persistencia quedó confirmada en el Registro al momento de la recolección: HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run contiene La | ✔ |
| W2-F08 (interpretation) | sí | found (revisar) | #8: Interpretación: la secuencia mkdir → copia de whoami.exe como labsync.exe → claves Run (LabSync, LabHelper) → ejecución es un patrón de impl | ✔ |
| W2-F09 (observed_event) | sí | found | #7: A las 10:52:46 se ejecutó C:\ProgramData\LabSync\labsync.exe (proceso hijo de gspawn-win64-helper.exe, SYSTEM), último evento relevante ante<br>#8: Interpretación: la secuencia mkdir → copia de whoami.exe como labsync.exe → claves Run (LabSync, LabHelper) → ejecución es un patrón de impl | ✔ |
| W2-F10 (absence) | sí | candidate | #11: helper.exe (C:\ProgramData\LabSync\helper.exe) nunca llegó a ejecutarse en la ventana pese a tener su clave de Run creada: count_events(4688 | ✔ |
| W2-F11 (absence) | sí | not found | — | ✘ |
| W2-F12 (limitation) | no | candidate | #12: Limitación: no se dispone de filesystem (no hay artefactos de C:\ProgramData\LabSync ni hashes de labsync.exe/helper.exe), por lo que no pue | ✔ |
| W2-F13 (lineage) | sí | found | #3: A las 10:52:23 qemu-ga.exe (SYSTEM, SubjectLogonId 0x3e7) lanzó vía gspawn-win64-helper.exe el comando 'cmd.exe /c mkdir C:\ProgramData\LabS<br>#4: A las 10:52:29 el mismo origen copió un binario legítimo del sistema: 'cmd.exe /c copy /y C:\Windows\System32\whoami.exe C:\ProgramData\LabS<br>#5: A las 10:52:34 y 10:52:40 se añadieron dos valores de persistencia mediante reg.exe: 'Run\LabSync = C:\ProgramData\LabSync\labsync.exe' y 'R<br>#7: A las 10:52:46 se ejecutó C:\ProgramData\LabSync\labsync.exe (proceso hijo de gspawn-win64-helper.exe, SYSTEM), último evento relevante ante | ✔ |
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
| 0 | observed_event | alta | sí | El sistema arrancó dentro de la ventana: entre 10:50:15 y 10:50:22 se crearon los procesos típicos de arranque (smss.exe, csrss.exe, wininit.exe, services.exe, lsass.exe, winlogon.exe) y los inicios de sesión de servicio de SYSTEM/LOCAL SERVICE/NETWORK SERVICE. | Security.evtx#2070; Security.evtx#2078; Security.evtx#2079; Security.evtx#2082; Security.evtx#2099 |
| 1 | observed_event | alta | sí | El equipo es una máquina virtual: qemu-ga.exe (QEMU Guest Agent) se inició como servicio desde services.exe a las 10:50:21, y también hay Spice Agent (vdservice.exe/vdagent.exe) y Virtio-Win Balloon. | Security.evtx#2226; Security.evtx#2230; Security.evtx#2237 |
| 2 | observed_event | alta | sí | Actividad benigna de fondo durante el arranque: Windows Defender (MsMpEng.exe, MpCmdRun.exe SignatureUpdate), MicrosoftEdgeUpdate.exe, tareas programadas estándar actualizadas (WwanSvc\OobeDiscovery, UpdateOrchestrator\Schedule Scan/Work, PcaPatchDbTask), SearchIndexer/SearchProtocolHost y sppsvc.exe. | Security.evtx#2236; Security.evtx#2276; Security.evtx#2338; Security.evtx#2263; Security.evtx#2363; Security.evtx#2375; Security.evtx#2356 |
| 3 | lineage | alta | sí | A las 10:52:23 qemu-ga.exe (SYSTEM, SubjectLogonId 0x3e7) lanzó vía gspawn-win64-helper.exe el comando 'cmd.exe /c mkdir C:\ProgramData\LabSync', creando un directorio en ProgramData. | Security.evtx#2340; Security.evtx#2347 |
| 4 | lineage | alta | sí | A las 10:52:29 el mismo origen copió un binario legítimo del sistema: 'cmd.exe /c copy /y C:\Windows\System32\whoami.exe C:\ProgramData\LabSync\labsync.exe' (whoami.exe renombrado/copiado como labsync.exe en ProgramData). | Security.evtx#2382; Security.evtx#2384 |
| 5 | lineage | alta | sí | A las 10:52:34 y 10:52:40 se añadieron dos valores de persistencia mediante reg.exe: 'Run\LabSync = C:\ProgramData\LabSync\labsync.exe' y 'Run\LabHelper = C:\ProgramData\LabSync\helper.exe', ambos con /f. | Security.evtx#2398; Security.evtx#2400; Security.evtx#2404; Security.evtx#2406 |
| 6 | configuration | alta | sí | La persistencia quedó confirmada en el Registro al momento de la recolección: HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run contiene LabSync=C:\ProgramData\LabSync\labsync.exe y LabHelper=C:\ProgramData\LabSync\helper.exe (además de SecurityHealth legítimo), con última escritura 2026-10-22T10:52:40.603Z. | SOFTWARE HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\LabSync; SOFTWARE HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\LabHelper |
| 7 | observed_event | alta | sí | A las 10:52:46 se ejecutó C:\ProgramData\LabSync\labsync.exe (proceso hijo de gspawn-win64-helper.exe, SYSTEM), último evento relevante antes del fin de la ventana. | Security.evtx#2410; Security.evtx#2412 |
| 8 | interpretation | media | sí | Interpretación: la secuencia mkdir → copia de whoami.exe como labsync.exe → claves Run (LabSync, LabHelper) → ejecución es un patrón de implantación con persistencia mediante Run key, ejecutado desde el agente del hipervisor (qemu-ga.exe) como SYSTEM. Es sospechoso por el uso de un binario legítimo renombrado (whoami.exe) en ProgramData y por la nomenclatura deliberada; sin embargo, también es compatible con un laboratorio/aprovisionamiento controlado vía hipervisor (el propio nombre 'LabSync' y el entorno de laboratorio WS-LAB01 lo sugieren). Las evidencias no permiten distinguir ataque real de prueba de laboratorio. | Security.evtx#2347; Security.evtx#2384; Security.evtx#2400; Security.evtx#2406; Security.evtx#2412 |
| 9 | absence | alta | sí (recuento) | No se observó actividad de PowerShell en la ventana: 0 eventos 4104 en PowerShell-Operational.evtx (count_events event_ids=[4104] → 0; la fuente indica 9 eventos 4104 fuera de la ventana). | count: count_events(PowerShell-Operational.evtx, event_ids=[4104]) = 0 en la ventana 20 |
| 10 | absence | alta | sí (recuento) | No hubo intentos de inicio de sesión fallidos (4625) ni creación de cuentas o adición a grupos privilegiados (4720/4728/4732) en la ventana. | count: count_events(Security.evtx, event_ids=[4625]) = 0; count: count_events(Security.evtx, event_ids=[4720,4728,4732]) = 0 |
| 11 | absence | alta | sí (recuento) | helper.exe (C:\ProgramData\LabSync\helper.exe) nunca llegó a ejecutarse en la ventana pese a tener su clave de Run creada: count_events(4688, NewProcessName contains 'LabSync\helper.exe') = 0. | count: count_events(Security.evtx, event_ids=[4688], filters=[NewProcessName contains ' |
| 12 | limitation | alta | sí | Limitación: no se dispone de filesystem (no hay artefactos de C:\ProgramData\LabSync ni hashes de labsync.exe/helper.exe), por lo que no puede verificarse el contenido real de labsync.exe (si es whoami.exe sin modificar) ni la existencia de helper.exe; tampoco se puede comprobar la actividad del hipervisor que originó las órdenes vía qemu-ga, ni hay eventos de red que muestren exfiltración o C2. | Security.evtx#2384 |
