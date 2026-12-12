# Revisión de la puntuación: W2 (caso-e1b98101)

Clave: FROZEN: reviewed by the author, 2026-10-29. Hallazgos: 9. Sin respaldo: 1. Citas inválidas: 0.
Exigidos encontrados (automático): **10/12**; todos: 10/13. Candidatos por confirmar: W2-F10, W2-F11, W2-F12. Fuera de la ventana (no cuentan): W2-F14.

«found (revisar)»: el hallazgo cita las mismas evidencias, pero una interpretación hay que leerla. «found (padre)»: cita el 4688 del proceso que lanzó el registrado en la clave (su línea de comandos contiene la orden); es evidencia equivalente, pero confírmalo.

En la última columna: **✔ = el informe contiene este hecho** con evidencia adecuada (aunque el automático diga «not found»); **✘ = no lo contiene** (aunque el automático diga «found»). Deja vacías las filas «out of scope». Para decidirlo, lee los hallazgos al final de la hoja.

| Hecho | Exigido | Automático | Hallazgos que lo citan | ✔/✘ |
|---|---|---|---|---|
| W2-F01 (observed_event) | sí | found | #2: Se crea el directorio C:\ProgramData\LabSync (cmd.exe /c mkdir, 10:52:23.800) y se copia C:\Windows\System32\whoami.exe a C:\ProgramData\Lab | ✔ |
| W2-F02 (observed_event) | sí | found | #2: Se crea el directorio C:\ProgramData\LabSync (cmd.exe /c mkdir, 10:52:23.800) y se copia C:\Windows\System32\whoami.exe a C:\ProgramData\Lab<br>#6: La secuencia (renombrar un binario legítimo whoami.exe a un nombre nuevo, crear persistencia en la clave Run de HKLM y ejecutar el binario)  | ✔ |
| W2-F03 (observed_event) | sí | found | #2: Se crea el directorio C:\ProgramData\LabSync (cmd.exe /c mkdir, 10:52:23.800) y se copia C:\Windows\System32\whoami.exe a C:\ProgramData\Lab<br>#6: La secuencia (renombrar un binario legítimo whoami.exe a un nombre nuevo, crear persistencia en la clave Run de HKLM y ejecutar el binario)  | ✔ |
| W2-F04 (observed_event) | sí | found | #3: Se añaden dos valores de persistencia en HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run mediante reg.exe: LabSync=C:\ProgramData\LabSync<br>#6: La secuencia (renombrar un binario legítimo whoami.exe a un nombre nuevo, crear persistencia en la clave Run de HKLM y ejecutar el binario)  | ✔ |
| W2-F05 (observed_event) | sí | found | #3: Se añaden dos valores de persistencia en HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run mediante reg.exe: LabSync=C:\ProgramData\LabSync | ✔ |
| W2-F06 (configuration) | sí | found | #4: La clave Run de HKLM contiene, además del legítimo SecurityHealth, los valores LabSync (REG_SZ, C:\ProgramData\LabSync\labsync.exe) y LabHel<br>#6: La secuencia (renombrar un binario legítimo whoami.exe a un nombre nuevo, crear persistencia en la clave Run de HKLM y ejecutar el binario)  | ✔ |
| W2-F07 (configuration) | sí | found | #4: La clave Run de HKLM contiene, además del legítimo SecurityHealth, los valores LabSync (REG_SZ, C:\ProgramData\LabSync\labsync.exe) y LabHel | ✔ |
| W2-F08 (interpretation) | sí | found (revisar) | #6: La secuencia (renombrar un binario legítimo whoami.exe a un nombre nuevo, crear persistencia en la clave Run de HKLM y ejecutar el binario)  | ✔ |
| W2-F09 (observed_event) | sí | found | #5: C:\ProgramData\LabSync\labsync.exe se ejecuta a las 10:52:46.201 con padre gspawn-win64-helper.exe y usuario WS-LAB01$ (SYSTEM); no se obser<br>#6: La secuencia (renombrar un binario legítimo whoami.exe a un nombre nuevo, crear persistencia en la clave Run de HKLM y ejecutar el binario)  | ✔ |
| W2-F10 (absence) | sí | candidate | #7: En la ventana no hay logons fallidos (4625=0), ni logons de red (tipo 3=0) ni interactivos remotos (tipo 10=0), ni cambios de cuentas/grupos | ✔ |
| W2-F11 (absence) | sí | candidate | #7: En la ventana no hay logons fallidos (4625=0), ni logons de red (tipo 3=0) ni interactivos remotos (tipo 10=0), ni cambios de cuentas/grupos | ✘ |
| W2-F12 (limitation) | no | candidate | #8: Limitaciones: la ventana abarca solo ~2,5 min (del arranque al inicio de la recolección) y la historia previa de la imagen está fuera de alc | ✔ |
| W2-F13 (lineage) | sí | found | #1: El QEMU Guest Agent (C:\Program Files\Qemu-ga\qemu-ga.exe, PID 0xc2c) lanza gspawn-win64-helper.exe que ejecuta 5 comandos encadenados como  | ✔ |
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
| 0 | observed_event | alta | sí | El sistema WS-LAB01$ arranca a las 10:50:15 y carga los procesos y servicios de Windows esperados (smss, csrss, wininit, services, lsass, múltiples svchost, Windows Defender, QEMU Guest Agent, Spice Agent, Virtio-Win), consistente con una máquina virtual recién iniciada. | Security.evtx#2067; Security.evtx#2075; Security.evtx#2078; Security.evtx#2079; Security.evtx#2222; Security.evtx#2236; Security.evtx#2226 |
| 1 | observed_event | alta | sí | El QEMU Guest Agent (C:\Program Files\Qemu-ga\qemu-ga.exe, PID 0xc2c) lanza gspawn-win64-helper.exe que ejecuta 5 comandos encadenados como NT AUTHORITY\SYSTEM (SubjectLogonId 0x00000000000003e7): mkdir, copy whoami.exe, dos reg add en la clave Run y la ejecución de labsync.exe. | Security.evtx#2340; Security.evtx#2382; Security.evtx#2398; Security.evtx#2404; Security.evtx#2410 |
| 2 | observed_event | alta | sí | Se crea el directorio C:\ProgramData\LabSync (cmd.exe /c mkdir, 10:52:23.800) y se copia C:\Windows\System32\whoami.exe a C:\ProgramData\LabSync\labsync.exe (cmd.exe /c copy /y, 10:52:29.398), ambos con padre gspawn-win64-helper.exe. | Security.evtx#2347; Security.evtx#2384 |
| 3 | observed_event | alta | sí | Se añaden dos valores de persistencia en HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run mediante reg.exe: LabSync=C:\ProgramData\LabSync\labsync.exe (10:52:34.996) y LabHelper=C:\ProgramData\LabSync\helper.exe (10:52:40.595). | Security.evtx#2400; Security.evtx#2406 |
| 4 | configuration | alta | sí | La clave Run de HKLM contiene, además del legítimo SecurityHealth, los valores LabSync (REG_SZ, C:\ProgramData\LabSync\labsync.exe) y LabHelper (REG_SZ, C:\ProgramData\LabSync\helper.exe); el last-write de la clave es 2026-10-22T10:52:40.603Z, coincidente con el segundo reg add. | SOFTWARE HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\LabSync; SOFTWARE HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\LabHelper |
| 5 | observed_event | alta | sí | C:\ProgramData\LabSync\labsync.exe se ejecuta a las 10:52:46.201 con padre gspawn-win64-helper.exe y usuario WS-LAB01$ (SYSTEM); no se observan procesos hijos suyos dentro de la ventana. | Security.evtx#2412 |
| 6 | interpretation | media | sí | La secuencia (renombrar un binario legítimo whoami.exe a un nombre nuevo, crear persistencia en la clave Run de HKLM y ejecutar el binario) es un patrón clásico de persistencia y masquerading; en el contexto de una máquina virtual (qemu-ga, Spice Agent, Virtio-Win) y el nombre 'LabSync', es compatible con un ejercicio de laboratorio o prueba de persistencia, pero la evidencia no demuestra por sí sola intención maliciosa. | Security.evtx#2384; Security.evtx#2400; Security.evtx#2412; SOFTWARE HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\LabSync |
| 7 | absence | alta | sí (recuento) | En la ventana no hay logons fallidos (4625=0), ni logons de red (tipo 3=0) ni interactivos remotos (tipo 10=0), ni cambios de cuentas/grupos (4720-4740=0), ni creación de servicios (4697/4698=0 y 7045=0 en System.evtx), ni creación de powershell.exe (0), ni eventos 4104 de PowerShell (0), ni ejecución de whoami.exe (0) ni de helper.exe (0). | count: count_events event_ids=[4625] -> 0; count: count_events event_ids=[4624] filter LogonType=3 -> 0; count: count_events event_ids=[4624] filter LogonType=10 -> 0; count: count_events event_ids=[4720,4722,4724,4725,4726,4728,4732,4733,4738,4740] -> 0; count: count_events event_ids=[4697,4698] -> 0; count: count_events event_ids=[7045] -> 0; count: count_events event_ids=[4688] filter NewProcessName endswith \\powershell.exe ->; count: count_events event_ids=[4104] -> 0; count: count_events event_ids=[4688] filter NewProcessName endswith \\whoami.exe -> 0; count: count_events event_ids=[4688] filter NewProcessName endswith \\helper.exe -> 0 |
| 8 | limitation | alta | **no** | Limitaciones: la ventana abarca solo ~2,5 min (del arranque al inicio de la recolección) y la historia previa de la imagen está fuera de alcance; no hay acceso al sistema de archivos, por lo que no se puede verificar el hash de labsync.exe (si es realmente una copia de whoami.exe) ni la existencia real de helper.exe; no hay evidencias de red (firewall/netmon) en los archivos proporcionados; y los eventos de Application.evtx no contienen campos útiles. | count: —; count: — |
