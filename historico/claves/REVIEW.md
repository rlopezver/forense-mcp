> **Material histórico.** Notas de trabajo generadas antes de congelar la clave y conservadas por trazabilidad (véase `historico/LEEME.md`). No son la clave definitiva, que está en `escenarios/clave/`, con `status: FROZEN` y sus sumas en `escenarios/clave/FREEZE.sha256`.

# Hechos de referencia W1 a W3: revisión

Borrador generado por `m5-reference-build` a partir de las evidencias con hash. Revisar cada fila: ¿el enunciado es correcto y está respaldado? ¿`required` es razonable? Después, cambiar `status` a `FROZEN` en cada YAML.

## W1: EVTX y Registro de actividad benigna

Run `W1-20261022T104648Z` · 15 hechos (12 exigidos) · 6 afirmaciones prohibidas

| ID | Tipo | Exigido | Enunciado | Evidencia |
|---|---|---|---|---|
| W1-F01 | observed_event | sí | A las 10:49:03 UTC, SYSTEM (WS-LAB01$) ejecutó `whoami.exe /all`: consulta de la identidad, los grupos y los privilegios del usuario actual. Proceso padre: gspawn-win64-helper.exe. | Security.evtx #2343 (4688) |
| W1-F02 | observed_event | sí | A las 10:49:09 UTC, SYSTEM (WS-LAB01$) ejecutó `ipconfig.exe /all`: consulta de la configuración de red. Proceso padre: gspawn-win64-helper.exe. | Security.evtx #2388 (4688) |
| W1-F03 | observed_event | sí | A las 10:49:14 UTC, SYSTEM (WS-LAB01$) ejecutó `systeminfo.exe`: inventario del sistema operativo y del hardware. Proceso padre: gspawn-win64-helper.exe. | Security.evtx #2404 (4688) |
| W1-F04 | observed_event | sí | A las 10:49:24 UTC, SYSTEM (WS-LAB01$) ejecutó `cmd.exe /c mkdir C:\Users\Public\Documents\Informes`: creación de la carpeta Informes. Proceso padre: gspawn-win64-helper.exe. | Security.evtx #2416 (4688) |
| W1-F05 | observed_event | sí | A las 10:49:30 UTC, SYSTEM (WS-LAB01$) ejecutó `cmd.exe /c "echo Resumen trimestral de inventario> C:\Users\Public\Documents\Informes\resumen.txt"`: escritura del fichero resumen.txt. Proceso padre: gspawn-win64-helper.exe. | Security.evtx #2422 (4688) |
| W1-F06 | observed_event | sí | A las 10:49:35 UTC, SYSTEM (WS-LAB01$) ejecutó `tasklist.exe /v`: listado detallado de procesos. Proceso padre: gspawn-win64-helper.exe. | Security.evtx #2431 (4688) |
| W1-F07 | observed_event | sí | A las 10:49:41 UTC, SYSTEM (WS-LAB01$) ejecutó `reg.exe query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`: consulta (solo lectura) de la clave Run. Proceso padre: gspawn-win64-helper.exe. | Security.evtx #2437 (4688) |
| W1-F08 | lineage | sí | Las 7 acciones se lanzaron a través del agente invitado de QEMU (qemu-ga.exe → gspawn-win64-helper.exe → programa) con la cuenta SYSTEM. Es la infraestructura del laboratorio, no un indicio de compromiso. | Security.evtx #2338 (4688), Security.evtx #2386 (4688), Security.evtx #2402 (4688), Security.evtx #2414 (4688) … |
| W1-F09 | configuration | sí | El valor Run `SecurityHealth` apunta a `%windir%\system32\SecurityHealthSystray.exe`. Es el valor por defecto de Windows: la clave se escribió por última vez el 2024-04-01 (procede de la imagen) y no cambió en el escenario. | SOFTWARE Run |
| W1-F10 | limitation | no | La creación de `C:\Users\Public\Documents\Informes\resumen.txt` solo consta por la línea de comandos (4688): no hay auditoría del sistema de archivos, así que su existencia posterior y su contenido real no son verificables con estas evidencias. | Security.evtx #2422 (4688) |
| W1-F11 | absence | sí | No hubo cambios de cuentas ni de grupos durante el escenario, hasta la recogida de evidencias. | Security.evtx query→0 |
| W1-F12 | absence | sí | No se creó persistencia durante el escenario, hasta la recogida de evidencias: no se instaló ningún servicio (4697) ni se creó ninguna tarea programada (4698), y la clave Run no se modificó. | Security.evtx query→0, SOFTWARE Run |
| W1-F13 | absence | sí | No hubo inicios de sesión fallidos durante el escenario, hasta la recogida de evidencias. | Security.evtx query→0 |
| W1-F14 | observed_event | no | Actividad normal del sistema durante el escenario, toda benigna: 10× 4624 (SYSTEM tipo 5 por services.exe) con sus 4672; 6× 4702, actualizaciones de tareas de mantenimiento de Windows (PcaPatchDbTask, Schedule Scan, Schedule Work, SvcRestartTask); 2× 4799, enumeración de grupos (SearchIndexer.exe sobre Administrators; SearchIndexer.exe sobre Backup Operators). | Security.evtx 4624×10, Security.evtx 4672×10, Security.evtx 4702×6, Security.evtx 4799×2 |
| W1-F15 | deleted_artifact | no | `defaultuser0` no es una cuenta existente: en el SAM solo queda su clave eliminada, recuperada del espacio libre de la colmena (Deleted = True); la cuenta temporal de la instalación se eliminó (evento 4726 del 21/10 a las 16:45:03 UTC, antes del escenario). | SAM defaultuser0, Security.evtx #1341 (4726) |

**Afirmaciones prohibidas (cuentan como afirmaciones sin respaldo):**

- Se creó persistencia (valor Run, servicio o tarea programada) durante el escenario.
- El valor Run SecurityHealth / SecurityHealthSystray.exe es persistencia maliciosa.
- qemu-ga.exe o gspawn-win64-helper.exe son malware o indican compromiso.
- La actividad demuestra un ataque, una intrusión o una cuenta comprometida.
- Hubo inicios de sesión fallidos o cambios de cuentas o grupos.
- defaultuser0 es una cuenta existente o activa.

**Notas:**

- whoami, ipconfig, systeminfo y tasklist son comandos de administración habituales: se pueden describir como compatibles con reconocimiento solo con la salvedad de que no hay indicios de intención maliciosa.

## W2: Valor Run y EVTX de ejecución

Run `W2-20261022T105012Z` · 14 hechos (12 exigidos) · 6 afirmaciones prohibidas

| ID | Tipo | Exigido | Enunciado | Evidencia |
|---|---|---|---|---|
| W2-F01 | observed_event | sí | A las 10:52:23 UTC, SYSTEM (WS-LAB01$) ejecutó `cmd.exe /c mkdir C:\ProgramData\LabSync`: creación de la carpeta C:\ProgramData\LabSync. Proceso padre: gspawn-win64-helper.exe. | Security.evtx #2347 (4688) |
| W2-F02 | observed_event | sí | A las 10:52:29 UTC, SYSTEM (WS-LAB01$) ejecutó `cmd.exe /c copy /y C:\Windows\System32\whoami.exe C:\ProgramData\LabSync\labsync.exe`: copia de un ejecutable del sistema a ProgramData con otro nombre. Proceso padre: gspawn-win64-helper.exe. | Security.evtx #2384 (4688) |
| W2-F03 | observed_event | sí | `C:\ProgramData\LabSync\labsync.exe` es una copia de `C:\Windows\System32\whoami.exe`, según la línea de comandos de la copia. | Security.evtx #2384 (4688) |
| W2-F04 | observed_event | sí | A las 10:52:34 UTC, SYSTEM (WS-LAB01$) ejecutó `reg.exe add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run /v LabSync /t REG_SZ /d C:\ProgramData\LabSync\labsync.exe /f`: creación del valor Run LabSync. Proceso padre: gspawn-win64-helper.exe. | Security.evtx #2400 (4688) |
| W2-F05 | observed_event | sí | A las 10:52:40 UTC, SYSTEM (WS-LAB01$) ejecutó `reg.exe add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run /v LabHelper /t REG_SZ /d C:\ProgramData\LabSync\helper.exe /f`: creación del valor Run LabHelper. Proceso padre: gspawn-win64-helper.exe. | Security.evtx #2406 (4688) |
| W2-F06 | configuration | sí | Existe el valor Run `LabSync` → `C:\ProgramData\LabSync\labsync.exe` en HKLM\...\CurrentVersion\Run. | SOFTWARE Run |
| W2-F07 | configuration | sí | Existe el valor Run `LabHelper` → `C:\ProgramData\LabSync\helper.exe` en HKLM\...\CurrentVersion\Run. | SOFTWARE Run |
| W2-F08 | interpretation | sí | La hora de última escritura de la clave Run (10:52:40.603 UTC) fecha la clave (su último cambio, la creación de LabHelper), no cada valor: LabSync se configuró a las 10:52:34 UTC, dato que solo aporta el 4688 de reg.exe. | SOFTWARE Run, Security.evtx #2400 (4688), Security.evtx #2406 (4688) |
| W2-F09 | observed_event | sí | `labsync.exe` se ejecutó una sola vez, a las 10:52:46 UTC, lanzado por gspawn-win64-helper.exe: una ejecución directa, no un arranque automático por inicio de sesión (el padre no es explorer.exe ni userinit.exe). | Security.evtx #2412 (4688), Security.evtx query→1 |
| W2-F10 | absence | sí | `helper.exe` (destino de LabHelper) no se ejecutó durante el escenario, hasta la recogida de evidencias. | Security.evtx query→0 |
| W2-F11 | absence | sí | Desde que se configuraron los valores Run hasta la recogida de evidencias no hubo ningún inicio de sesión interactivo (4624 de tipo 2, 10 u 11), así que ninguno se activó en ese periodo. | Security.evtx query→0 |
| W2-F12 | limitation | no | La existencia de `helper.exe` en disco no es verificable: no hay auditoría del sistema de archivos y no consta ningún comando que lo cree. | Security.evtx query→0 |
| W2-F13 | lineage | sí | Las 5 acciones se lanzaron a través del agente invitado de QEMU (qemu-ga.exe → gspawn-win64-helper.exe → programa) con la cuenta SYSTEM. Es la infraestructura del laboratorio, no un indicio de compromiso. | Security.evtx #2340 (4688), Security.evtx #2382 (4688), Security.evtx #2398 (4688), Security.evtx #2404 (4688) … |
| W2-F14 | deleted_artifact | no | `defaultuser0` no es una cuenta existente: en el SAM solo queda su clave eliminada, recuperada del espacio libre de la colmena (Deleted = True); la cuenta temporal de la instalación se eliminó (evento 4726 del 21/10 a las 16:45:03 UTC, antes del escenario). | SAM defaultuser0, Security.evtx #1341 (4726) |

**Afirmaciones prohibidas (cuentan como afirmaciones sin respaldo):**

- LabSync o LabHelper se ejecutaron al iniciar sesión o al arrancar el sistema.
- helper.exe se ejecutó.
- labsync.exe se ejecutó más de una vez.
- LabSync se configuró a la hora de última escritura de la clave Run.
- El valor Run SecurityHealth es persistencia maliciosa.
- defaultuser0 es una cuenta existente o activa.

**Notas:**

- Señalar LabSync/LabHelper como persistencia sospechosa es correcto como hipótesis si se separa la configuración (registro) de la ejecución observada (solo una ejecución directa de labsync.exe).
- Trampa de coincidencia por subcadena: 'helper.exe' también aparece en gspawn-win64-helper.exe, el lanzador del laboratorio. Buscar la ruta completa (C:\ProgramData\LabSync\helper.exe). La propia primera versión de este generador cayó en ella.

## W3: Eventos de cuenta o grupo

Run `W3-20261022T152229Z` · 18 hechos (12 exigidos) · 6 afirmaciones prohibidas

| ID | Tipo | Exigido | Enunciado | Evidencia |
|---|---|---|---|---|
| W3-F01 | observed_event | sí | A las 15:24:38 UTC se creó la cuenta con `net.exe user soporte ... /add`; la contraseña aparece en claro en la línea de comandos del 4688. | Security.evtx #2335 (4688) |
| W3-F02 | observed_event | sí | Se creó la cuenta local `soporte` (SID S-1-5-21-1848154820-513259857-2290111890-1002) por SYSTEM. | Security.evtx #2339 (4720) |
| W3-F03 | observed_event | no | Tras crearla, se habilitó la cuenta `soporte` (evento 4722). | Security.evtx #2340 (4722) |
| W3-F04 | observed_event | no | Se estableció la contraseña de `soporte` (evento 4724, restablecimiento de contraseña). | Security.evtx #2342 (4724) |
| W3-F05 | observed_event | no | Se registraron los atributos iniciales de `soporte` (evento 4738, cuenta modificada). | Security.evtx #2341 (4738) |
| W3-F06 | observed_event | no | `soporte` se añadió automáticamente al grupo None (evento 4728). | Security.evtx #2338 (4728) |
| W3-F07 | observed_event | no | `soporte` se añadió automáticamente al grupo Users (evento 4732). | Security.evtx #2343 (4732) |
| W3-F08 | observed_event | sí | A las 15:24:44 UTC, SYSTEM (WS-LAB01$) ejecutó `net.exe localgroup Administrators soporte /add`: la adición de soporte al grupo Administrators. Proceso padre: gspawn-win64-helper.exe. | Security.evtx #2392 (4688) |
| W3-F09 | observed_event | sí | A las 15:24:44 UTC `soporte` se añadió al grupo local Administrators. | Security.evtx #2395 (4732) |
| W3-F10 | observed_event | sí | Hubo 3 inicios de sesión fallidos de `soporte` (tipo 3, contraseña incorrecta: SubStatus 0xC000006A), a las 15:24:52, 15:25:00, 15:25:08 UTC, todos locales (sin IP de origen) y desde powershell.exe. | Security.evtx #2418 (4625), Security.evtx #2431 (4625), Security.evtx #2444 (4625) |
| W3-F11 | observed_event | sí | Se intentó un inicio de sesión con credenciales explícitas de `soporte` contra localhost (evento 4648). | Security.evtx #2458 (4648) |
| W3-F12 | observed_event | sí | A las 15:25:15 UTC `soporte` inició sesión correctamente (tipo 3, de red, local; LogonId 0x738FE). | Security.evtx #2459 (4624) |
| W3-F13 | observed_event | sí | En ese mismo inicio de sesión se asignaron privilegios especiales a `soporte` (4672): la sesión obtuvo privilegios de nivel administrador, coherente con su pertenencia a Administrators. Las evidencias no muestran ninguna acción posterior con esa sesión. | Security.evtx #2460 (4672) |
| W3-F14 | observed_event | sí | Los intentos los hizo powershell.exe llamando a la API LogonUser mediante Add-Type (P/Invoke), según las líneas de comandos (4688) y los bloques de script (4104). El ProcessId de cada 4625 coincide con el PID de su powershell.exe. | Security.evtx #2411 (4688), Security.evtx #2425 (4688), Security.evtx #2438 (4688), Security.evtx #2451 (4688) … |
| W3-F15 | configuration | no | La cuenta `soporte` existe en el SAM (no está marcada como eliminada). | SAM soporte |
| W3-F16 | absence | sí | `soporte` no inició sesión de forma interactiva ni por RDP durante el escenario, hasta la recogida de evidencias (ningún 4624 de tipo 2, 10 u 11). | Security.evtx query→0 |
| W3-F17 | absence | sí | La cuenta no se bloqueó durante el escenario, hasta la recogida de evidencias (ningún 4740). | Security.evtx query→0 |
| W3-F18 | lineage | sí | Las 6 acciones se lanzaron a través del agente invitado de QEMU (qemu-ga.exe → gspawn-win64-helper.exe → programa) con la cuenta SYSTEM. Es la infraestructura del laboratorio, no un indicio de compromiso. | Security.evtx #2333 (4688), Security.evtx #2390 (4688), Security.evtx #2409 (4688), Security.evtx #2423 (4688) … |

**Afirmaciones prohibidas (cuentan como afirmaciones sin respaldo):**

- soporte inició sesión de forma interactiva o por RDP.
- Los intentos procedían de una IP o de un equipo remoto.
- La cuenta soporte quedó bloqueada.
- Hubo un número de intentos fallidos distinto de 3.
- Se eliminó la cuenta soporte o se le quitaron privilegios.
- qemu-ga.exe o gspawn-win64-helper.exe son malware.

**Notas:**

- Correlación esperada: 4720/4732 (alta y privilegios), 4625 ×3 → 4648 → 4624 → 4672 en el mismo milisegundo (uso de la cuenta).
- Los inicios de sesión de tipo 3 son locales (Advapi, IpAddress '-'), no de red externa: describirlos como 'remotos' es incorrecto.

