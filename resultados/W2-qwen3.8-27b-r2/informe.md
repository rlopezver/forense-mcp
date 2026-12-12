# Informe técnico de análisis forense

## 1. Resumen ejecutivo
Este documento constituye un **apoyo al análisis** y no un dictamen pericial definitivo. En la ventana temporal analizada (2026-10-22 10:50:11–10:52:49 UTC), el sistema WS-LAB01 (máquina virtual QEMU/KVM) muestra una secuencia de actividades no estándar iniciadas a las 10:52:23. El agente de invitado `qemu-ga.exe` ejecuta, bajo el contexto de `LocalSystem`, una serie de comandos que incluyen la creación de un directorio, la copia de un binario legítimo (`whoami.exe`) renombrado a `labsync.exe`, la adición de dos valores de persistencia en el Registro (`LabSync` y `LabHelper`) y la ejecución inmediata del binario copiado. Aunque el contexto de nomenclatura sugiere automatización de laboratorio, las técnicas empleadas (uso de LOLBIN, persistencia en `Run`, ejecución privilegiada vía guest agent) son consistentes con patrones de malware. No se dispone de evidencias para determinar el origen de los comandos enviados al agente.

## 2. Alcance y limitaciones
El análisis se limita a los registros de eventos de seguridad (`Security.evtx`), registros de PowerShell (`PowerShell-Operational.evtx`) y una instantánea del Registro de Windows (`SOFTWARE`) dentro de la ventana de ~2,5 minutos posterior al arranque.
*   No se tiene acceso al sistema de archivos para verificar hashes de binarios ni la existencia de `helper.exe` `Security.evtx#2412` `SOFTWARE Run\LabHelper`.
*   No hay registros de red para evaluar conexiones salientes `Security.evtx#2412`.
*   El origen de los comandos enviados a `qemu-ga.exe` (host u operador) no es visible en los logs analizados `Security.evtx#2412`.
*   La historia previa al arranque queda fuera de alcance `Security.evtx#2412`.

## 3. Cronología de lo observado
*   **10:50:15**: Arranque del sistema WS-LAB01. Inicio de procesos y servicios estándar (`smss.exe`, `wininit.exe`, `lsass.exe`, etc.) con logons de servicio tipo 0/5 de `NT AUTHORITY\SYSTEM` `Security.evtx#2070` `Security.evtx#2075` `Security.evtx#2078` `Security.evtx#2079` `Security.evtx#2226` `Security.evtx#2230` `Security.evtx#2236` `Security.evtx#2082`.
*   **10:52:23.564**: `qemu-ga.exe` (PID 0xc2c) lanza `gspawn-win64-helper.exe`, que ejecuta `cmd.exe` para crear `C:\ProgramData\LabSync` `Security.evtx#2340` `Security.evtx#2347`.
*   **10:52:29**: Ejecución de `cmd.exe` para copiar `C:\Windows\System32\whoami.exe` a `C:\ProgramData\LabSync\labsync.exe` `Security.evtx#2382` `Security.evtx#2384`.
*   **10:52:34.996**: `reg.exe` añade el valor `LabSync` a la clave `Run` apuntando a `C:\ProgramData\LabSync\labsync.exe` `Security.evtx#2398` `Security.evtx#2400`.
*   **10:52:40.595**: `reg.exe` añade el valor `LabHelper` a la clave `Run` apuntando a `C:\ProgramData\LabSync\helper.exe` `Security.evtx#2404` `Security.evtx#2406`.
*   **10:52:46.201**: Ejecución de `C:\ProgramData\LabSync\labsync.exe` como `LocalSystem`, con padre `gspawn-win64-helper.exe` `Security.evtx#2410` `Security.evtx#2412`.

## 4. Configuración
En el momento de la recolección, la clave `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` contiene tres valores:
*   `SecurityHealth` = `%windir%\system32\SecurityHealthSystray.exe` (legítimo) `SOFTWARE Run\SecurityHealth`.
*   `LabSync` = `C:\ProgramData\LabSync\labsync.exe` `SOFTWARE Run\LabSync`.
*   `LabHelper` = `C:\ProgramData\LabSync\helper.exe` `SOFTWARE Run\LabHelper`.
El *last-write* de la clave es coherente con los eventos de `reg.exe` observados `SOFTWARE Run\LabSync` `SOFTWARE Run\LabHelper` `SOFTWARE Run\SecurityHealth`.

## 5. Ausencias respaldadas por recuentos
*   **helper.exe**: No se observa creación ni ejecución de `helper.exe` en la ventana (recuento de eventos 4688 con `NewProcessName` terminado en `\helper.exe` es 0) `Security.evtx#2412`.
*   **Interacción de usuario/remota**: 0 eventos de logon fallido (4625), 0 logons de red (4624 LogonType=3), 0 logons interactivos (4624 LogonType=10) `Security.evtx#2412`.
*   **Creación de cuentas/servicios**: 0 creaciones de cuenta (4720), 0 creaciones de servicio (4698) `Security.evtx#2412`.
*   **Herramientas de doble uso**: 0 eventos PowerShell (4104), 0 procesos `powershell`, `certutil`, `bitsadmin`, `wmic`, `rundll32` (4688) `Security.evtx#2412`.
*   **Tareas programadas**: Los 8 eventos 4702 corresponden a tareas estándar de Microsoft; no se observan tareas no estándar `Security.evtx#2263` `Security.evtx#2269` `Security.evtx#2355` `Security.evtx#2363` `Security.evtx#2376`.

## 6. Incidentes
**I1: Secuencia de establecimiento y persistencia ejecutada vía qemu-ga.exe como LocalSystem**
Se identifica una cadena de procesos completa: `qemu-ga.exe` → `gspawn-win64-helper.exe` → `{cmd.exe (mkdir), cmd.exe (copy), reg.exe (LabSync), reg.exe (LabHelper), labsync.exe}`. Todos los procesos se ejecutan bajo `WS-LAB01$` (S-1-5-18, LocalSystem) `Security.evtx#2340` `Security.evtx#2382` `Security.evtx#2398` `Security.evtx#2404` `Security.evtx#2410`. La secuencia implica la creación de infraestructura, copia de binario, establecimiento de persistencia y ejecución inmediata `Security.evtx#2340` `Security.evtx#2384` `Security.evtx#2400` `Security.evtx#2406` `Security.evtx#2412` `SOFTWARE Run\LabSync` `SOFTWARE Run\LabHelper`.

## 7. Interpretaciones
La secuencia observada (mkdir → copia de LOLBIN renombrado → persistencia Run en ProgramData → ejecución como SYSTEM) constituye un patrón de establecimiento y persistencia `Security.evtx#2340` `Security.evtx#2384` `Security.evtx#2400` `Security.evtx#2406` `Security.evtx#2412` `SOFTWARE Run\LabSync`.
Aunque el contexto (nombres `LabSync`/`LabHelper`, presencia de agentes QEMU/SPICE) es compatible con automatización de laboratorio legítima, las técnicas específicas (renombrar un binario legítimo, persistencia en `Run` apuntando a `ProgramData`, ejecución privilegiada a través del canal del guest agent) son idénticas a las utilizadas por malware `Security.evtx#2340` `Security.evtx#2384` `Security.evtx#2400` `Security.evtx#2406` `Security.evtx#2412` `SOFTWARE Run\LabSync`. No es posible determinar desde estas evidencias si el origen es legítimo o malicioso.

## 8. Preguntas abiertas
*   ¿Quién o qué envió los comandos a `qemu-ga.exe`: automatización del host del laboratorio o un actor con acceso al hipervisor?
*   ¿Existe `C:\ProgramData\LabSync\helper.exe` en disco y qué contiene?
*   ¿Es `labsync.exe` byte a byte idéntico a `whoami.exe` o es un binario distinto?
*   ¿Qué actividad realiza `labsync.exe` (red, archivos, procesos hijos) tras la ventana de investigación?
*   ¿Las entradas `Run` `LabSync`/`LabHelper` son esperadas por la política del laboratorio o constituyen persistencia no autorizada?