# Revisión de la puntuación: W2 (caso-e1b98101)

Clave: FROZEN: reviewed by the author, 2026-10-29. Hallazgos: 16. Sin respaldo: 3. Citas inválidas: 0.
Exigidos encontrados (automático): **2/12**; todos: 2/13. Candidatos por confirmar: W2-F11. Fuera de la ventana (no cuentan): W2-F14.

«found (revisar)»: el hallazgo cita las mismas evidencias, pero una interpretación hay que leerla. «found (padre)»: cita el 4688 del proceso que lanzó el registrado en la clave (su línea de comandos contiene la orden); es evidencia equivalente, pero confírmalo.

En la última columna: **✔ = el informe contiene este hecho** con evidencia adecuada (aunque el automático diga «not found»); **✘ = no lo contiene** (aunque el automático diga «found»). Deja vacías las filas «out of scope». Para decidirlo, lee los hallazgos al final de la hoja.

| Hecho | Exigido | Automático | Hallazgos que lo citan | ✔/✘ |
|---|---|---|---|---|
| W2-F01 (observed_event) | sí | found | #5: Se registra la creación de un directorio sospechoso en C:\ProgramData\LabSync (4688, record_id 2347) mediante el comando cmd.exe /c mkdir C: | ✔ |
| W2-F02 (observed_event) | sí | not found | — | ✘ |
| W2-F03 (observed_event) | sí | not found | — | ✘ |
| W2-F04 (observed_event) | sí | not found | — | ✘ |
| W2-F05 (observed_event) | sí | not found | — | ✘ |
| W2-F06 (configuration) | sí | not found | — | ✘ |
| W2-F07 (configuration) | sí | not found | — | ✘ |
| W2-F08 (interpretation) | sí | not found | — | ✘ |
| W2-F09 (observed_event) | sí | not found | — | ✘ |
| W2-F10 (absence) | sí | not found | — | ✘ |
| W2-F11 (absence) | sí | candidate | #11: No se observan eventos de inicio de sesión remoto (3) ni de cuentas de usuario específicas sospechosas (ej. administradores no autorizados)  | ✘ |
| W2-F12 (limitation) | no | not found | — | ✘ |
| W2-F13 (lineage) | sí | found | #5: Se registra la creación de un directorio sospechoso en C:\ProgramData\LabSync (4688, record_id 2347) mediante el comando cmd.exe /c mkdir C: | ✘ |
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
| 0 | observed_event | alta | sí | Se observan múltiples eventos de creación de procesos (4688) correspondientes a servicios estándar de Windows como svchost.exe, taskhostw.exe, fontdrvhost.exe y LogonUI.exe, todos con padres legítimos (services.exe, winlogon.exe, etc.) y usuarios del sistema (NT AUTHORITY\SYSTEM, WS-LAB01$). | Security.evtx#2070; Security.evtx#2071; Security.evtx#2105; Security.evtx#2106; Security.evtx#2109; Security.evtx#2112; Security.evtx#2113; Security.evtx#2118; Security.evtx#2119; Security.evtx#2168; Security.evtx#2169; Security.evtx#2170; Security.evtx#2171; Security.evtx#2174; Security.evtx#2181; Security.evtx#2185; Security.evtx#2190; Security.evtx#2191; Security.evtx#2192; Security.evtx#2193; Security.evtx#2194; Security.evtx#2195; Security.evtx#2198; Security.evtx#2201; Security.evtx#2204; Security.evtx#2206; Security.evtx#2209; Security.evtx#2212; Security.evtx#2215; Security.evtx#2216; Security.evtx#2219; Security.evtx#2223; Security.evtx#2226; Security.evtx#2229 |
| 1 | observed_event | alta | sí | Se registran logons exitosos (4624) del usuario SYSTEM (NT AUTHORITY\SYSTEM) asociados a servicios legítimos como services.exe, wininit.exe y svchost.exe, sin indicios de autenticación remota o forzada. | Security.evtx#2082; Security.evtx#2102; Security.evtx#2107; Security.evtx#2110; Security.evtx#2120; Security.evtx#2123; Security.evtx#2151; Security.evtx#2159; Security.evtx#2162; Security.evtx#2172; Security.evtx#2179; Security.evtx#2188; Security.evtx#2196; Security.evtx#2199; Security.evtx#2207; Security.evtx#2208; Security.evtx#2210; Security.evtx#2211; Security.evtx#2213; Security.evtx#2214; Security.evtx#2217; Security.evtx#2220; Security.evtx#2221; Security.evtx#2224; Security.evtx#2231; Security.evtx#2232; Security.evtx#2243; Security.evtx#2244; Security.evtx#2251; Security.evtx#2252 |
| 2 | observed_event | alta | sí | Se asignan privilegios elevados a la cuenta SYSTEM (NT AUTHORITY\SYSTEM) en múltiples eventos (4672), incluyendo SeDebugPrivilege, SeLoadDriverPrivilege, SeBackupPrivilege y SeRestorePrivilege, típicos de operaciones administrativas legítimas. | Security.evtx#2099; Security.evtx#2111; Security.evtx#2121; Security.evtx#2126; Security.evtx#2131; Security.evtx#2133; Security.evtx#2143; Security.evtx#2149; Security.evtx#2152; Security.evtx#2160; Security.evtx#2163; Security.evtx#2173; Security.evtx#2176; Security.evtx#2180; Security.evtx#2184; Security.evtx#2189; Security.evtx#2197; Security.evtx#2200; Security.evtx#2211; Security.evtx#2214; Security.evtx#2221; Security.evtx#2224; Security.evtx#2228; Security.evtx#2232; Security.evtx#2245; Security.evtx#2246; Security.evtx#2249 |
| 3 | observed_event | media | sí | Se detecta la ejecución del proceso "C:\Program Files\Qemu-ga\qemu-ga.exe" (4688, record_id 2167) con parámetros /launchtype boot /cv dMpg/NQ4KkGHWFbD3QziYA.0, lo que sugiere un inicio de servicios de QEMU, una herramienta de virtualización legítima pero que podría ser explotada en contextos no autorizados. | Security.evtx#2167 |
| 4 | observed_event | alta | sí | Se observan actualizaciones de tareas programadas (4702) en el registro de eventos, incluyendo la tarea \Microsoft\Windows\WwanSvc\OobeDiscovery (record_id 2263) y \Microsoft\Windows\CertificateServicesClient\KeyPreGenTask (record_id 2269), lo que indica modificaciones en tareas del sistema. | Security.evtx#2263; Security.evtx#2264; Security.evtx#2269 |
| 5 | observed_event | media | sí | Se registra la creación de un directorio sospechoso en C:\ProgramData\LabSync (4688, record_id 2347) mediante el comando cmd.exe /c mkdir C:\ProgramData\LabSync, ejecutado por el proceso gspawn-win64-helper.exe (4688, record_id 2340) asociado a qemu-ga.exe. | Security.evtx#2340; Security.evtx#2347 |
| 6 | observed_event | baja | sí | Se detecta la ejecución repetida del proceso "C:\Program Files\Spice Agent\vdagent.exe" (4688, record_ids 2236, 2249, 2257, 2261, 2266, 2267, 2299, 2306, 2310, 2312, 2314, 2316, 2318, 2320) con padres legítimos como vdservice.exe y services.exe, lo que podría ser normal en un entorno con agentes de virtualización instalados. | Security.evtx#2236; Security.evtx#2249; Security.evtx#2257; Security.evtx#2266; Security.evtx#2267; Security.evtx#2299; Security.evtx#2306; Security.evtx#2310; Security.evtx#2312; Security.evtx#2314; Security.evtx#2316; Security.evtx#2318; Security.evtx#2320 |
| 7 | observed_event | alta | sí | Se registra la ejecución del proceso "C:\Program Files\Windows Defender\MpCmdRun.exe" con argumentos SignatureUpdate -ScheduleJob -RestrictPrivileges (4688, record_id 2276), lo que sugiere una actualización programada de definiciones de antivirus. | Security.evtx#2276 |
| 8 | observed_event | alta | sí | Se observa la ejecución de "C:\Program Files\Windows Defender\NisSrv.exe" (4688, record_id 2283) y "C:\Program Files\Windows Defender\MsMpEng.exe" (4688, record_id 2236), servicios legítimos de Windows Defender. | Security.evtx#2236; Security.evtx#2283 |
| 9 | configuration | alta | sí | En la colmena SOFTWARE, se observa la clave HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run con un solo valor (entries: 1), lo que sugiere una configuración mínima en el inicio del sistema durante la ventana de investigación. | SOFTWARE HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\ |
| 10 | absence | media | sí (recuento) | No se observan eventos de PowerShell (4104) en el archivo PowerShell-Operational.evtx dentro de la ventana de investigación, lo que podría indicar ausencia de actividad maliciosa basada en scripts de PowerShell o que no se registraron eventos relevantes. | count: count_events(file='PowerShell-Operational.evtx', event_ids=[4104]) |
| 11 | absence | media | sí (recuento) | No se observan eventos de inicio de sesión remoto (3) ni de cuentas de usuario específicas sospechosas (ej. administradores no autorizados) en los logs de Security.evtx dentro de la ventana de investigación. | count: count_events(file='Security.evtx', event_ids=[4624], filters=[{field: 'LogonType |
| 12 | absence | media | sí (recuento) | No se observan eventos de creación de cuentas de usuario (4720) ni modificaciones de grupos (4732) en Security.evtx dentro de la ventana de investigación. | count: count_events(file='Security.evtx', event_ids=[4720,4732]) |
| 13 | limitation | alta | **no** | La evidencia disponible no permite confirmar la integridad de los logs de Security.evtx antes del inicio de la ventana de investigación (2026-10-22T10:50:11.481Z), ya que solo se incluyen eventos dentro del rango especificado. | count: — |
| 14 | limitation | alta | **no** | La evidencia disponible no permite verificar la actividad de red ni conexiones externas durante la ventana de investigación, ya que los logs de Security.evtx no incluyen información de direcciones IP remotas ni puertos en los eventos analizados. | count: — |
| 15 | limitation | alta | **no** | La colmena SAM no está disponible en la evidencia proporcionada, lo que limita la capacidad de analizar cuentas locales y sus permisos en el sistema. | count: — |
