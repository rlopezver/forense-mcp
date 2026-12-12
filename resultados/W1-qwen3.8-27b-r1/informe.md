# Informe técnico de análisis forense

## 1. Resumen ejecutivo
El presente documento constituye un apoyo al análisis técnico y **no es un dictamen pericial**. La investigación se centra en la ventana temporal comprendida entre el 2026-10-22T10:46:51Z y el 10:49:44Z en la máquina virtual WS-LAB01. Durante este periodo, se observó el arranque estándar del sistema operativo y la ejecución de comandos de inventario dirigidos por el host a través del agente de virtualización QEMU. No se detectaron indicadores de compromiso, como logons fallidos, creación de cuentas, ejecución de PowerShell o persistencia maliciosa en el Registro. Las principales limitaciones del análisis radican en la ausencia de evidencia de red y de artefactos del sistema de archivos.

## 2. Alcance y limitaciones
El análisis se limita a los registros de eventos de seguridad (`Security.evtx`), registros de PowerShell (`PowerShell-Operational.evtx`) y una consulta puntual al Registro de Windows (`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`).

Se identifican las siguientes limitaciones críticas:
*   **Ausencia de evidencia de red:** No se dispone de registros de firewall, DNS ni flujos de red, por lo que no es posible verificar conexiones salientes durante la ventana de investigación `Security.evtx#null` `valid: null`.
*   **Ausencia de artefactos de sistema de archivos:** No se cuenta con hashes de archivos ni journal (USN), impidiendo verificar el contenido real de los archivos creados ni descartar otras modificaciones `Security.evtx#2422` `valid: true`.
*   **Limitación temporal y de estado:** El Registro se analiza en su estado al momento de la colección; las claves eliminadas no se recuperan. La ventana de investigación cubre aproximadamente 3 minutos, dejando fuera de alcance la historia anterior del sistema `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` `valid: true`.

## 3. Cronología de lo observado
La secuencia de eventos observados dentro de la ventana es la siguiente:

1.  **Arranque del sistema:** Se registra la secuencia normal de inicio: `smss.exe` → `csrss.exe` → `wininit.exe` → `services.exe`/`lsass.exe` → `winlogon.exe` y arranque de servicios `Security.evtx#2070` `valid: true`, `Security.evtx#2075` `valid: true`, `Security.evtx#2078` `valid: true`, `Security.evtx#2079` `valid: true`, `Security.evtx#2077` `valid: true`.
2.  **Inicialización de agentes de virtualización:** Se crean procesos asociados a la infraestructura de la VM: `qemu-ga.exe`, `vdservice.exe`/`vdagent.exe` (Spice Agent) y `blnsvr.exe` (Virtio-Win) `Security.evtx#2226` `valid: true`, `Security.evtx#2227` `valid: true`, `Security.evtx#2238` `valid: true`.
3.  **Logons de servicio:** Se registran logons de tipo servicio (5), batch (2) y boot (0) asociados a cuentas locales del sistema (`NT AUTHORITY\SYSTEM`, `NETWORK SERVICE`, etc.) `Security.evtx#2098` `valid: true`, `Security.evtx#2102` `valid: true`.
4.  **Ejecución de tareas programadas:** Se actualizan 9 tareas programadas estándar de Microsoft (ej. `WwanSvc\OobeDiscovery`, `UpdateOrchestrator`) ejecutadas por `WS-LAB0$` `Security.evtx#2268` `valid: true`, `Security.evtx#2277` `valid: true`, `Security.evtx#2359` `valid: true`, `Security.evtx#2367` `valid: true`, `Security.evtx#2382` `valid: true`, `Security.evtx#2427` `valid: true`.
5.  **Comandos del Guest Agent:** El proceso `qemu-ga.exe` lanza `gspawn-win64-helper.exe` para ejecutar comandos de inspección: `whoami.exe /all`, `ipconfig.exe /all`, `systeminfo.exe`, `tasklist.exe /v` y `reg.exe query` de la clave Run `Security.evtx#2343` `valid: true`, `Security.evtx#2388` `valid: true`, `Security.evtx#2404` `valid: true`, `Security.evtx#2431` `valid: true`, `Security.evtx#2437` `valid: true`.
6.  **Creación de archivos:** Se ejecutan comandos `cmd.exe` para crear el directorio `C:\Users\Public\Documents\Informes` y el archivo `resumen.txt` con contenido "Resumen trimestral de inventario" `Security.evtx#2416` `valid: true`, `Security.evtx#2422` `valid: true`.

## 4. Configuración
Se verificó la clave de persistencia `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`. Esta clave contiene un único valor:
*   **Valor:** `SecurityHealth`
*   **Dato:** `%windir%\system32\SecurityHealthSystray.exe`
*   **Última escritura:** 2024-04-01T07:28:55.569Z (fuera de la ventana de investigación) `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Software Run\SecurityHealth` `valid: true`.

No se observan valores nuevos o modificados dentro de la ventana de análisis.

## 5. Ausencias respaldadas por recuentos
Se realizaron consultas de recuento para confirmar la ausencia de actividades sospechosas:

*   **Logons fallidos:** 0 eventos de ID 4625 `Security.evtx#null` `valid: null`.
*   **Cambios de cuentas/grupos:** 0 eventos de IDs 4720, 4722, 4724, 4725, 4726, 4728, 4732, 4733, 4738, 4740 `Security.evtx#null` `valid: null`.
*   **Gestión de servicios:** 0 eventos de instalación/arranque/parada de servicios (IDs 4697, 4698) `Security.evtx#null` `valid: null`.
*   **Ejecución de PowerShell:** 0 eventos de ID 4104 en `PowerShell-Operational.evtx` y 0 creaciones de proceso con "powershell" en el nombre en `Security.evtx` `PowerShell-Operational.evtx#null` `valid: null`, `Security.evtx#null` `valid: null`.
*   **Procesos desde rutas de usuario:** 0 creaciones de proceso desde rutas conteniendo "Temp", "Users", "ProgramData" o "Downloads" `Security.evtx#null` `valid: null`.
*   **Logons interactivos/red:** 0 logons de tipo 10 (interactivo) y 0 de tipo 3 (red) `Security.evtx#2098` `valid: true`.

## 6. Incidentes
No se han identificado incidentes de seguridad dentro de la ventana de investigación. La correlación de hallazgos no ha vinculado ningún evento a una actividad maliciosa o anómala.

## 7. Interpretaciones
*   **Actividad benigna:** La actividad observada es consistente con el arranque normal de una VM de laboratorio y con una inspección/colección de evidencias dirigida por el host. Los comandos del guest agent terminan con una consulta al Registro justo antes del fin de la ventana, lo que sugiere el inicio de un proceso de documentación o auditoría `Security.evtx#2437` `valid: true`, `Security.evtx#2070` `valid: true`.
*   **Canal de ejecución:** El canal `qemu-ga.exe` → `gspawn-win64-helper.exe` → `cmd.exe` es la única vía de ejecución de procesos no del sistema en la ventana. Aunque los comandos ejecutados son benignos, este canal permite la ejecución remota de comandos en el invitado si el host no se confía `Security.evtx#2338` `valid: true`, `Security.evtx#2414` `valid: true`.

## 8. Preguntas abiertas
*   ¿Quién dirigió los comandos del QEMU guest agent (host de virtualización, automatización de laboratorio o proceso de colección de evidencias) y se puede correlacionar con el registro del hipervisor?
*   ¿Qué contiene `C:\Users\Public\Documents\Informes\resumen.txt` y se crearon otros archivos en esa carpeta (requiere imagen de disco o USN journal)?
*   ¿Qué actividad de red realizó la máquina durante la ventana (requiere logs de firewall/DNS o captura de red)?
*   ¿Qué son los 9 eventos 4104 de PowerShell-Operational fuera de la ventana y están relacionados con esta sesión?