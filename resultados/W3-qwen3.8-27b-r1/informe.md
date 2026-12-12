# Informe técnico de análisis forense: Caso add3512f

## 1. Resumen ejecutivo
Este documento constituye un **apoyo al análisis** y no un dictamen pericial definitivo. En la ventana de investigación (2026-10-22 15:22:28–15:25:19 UTC), la máquina virtual WS-LAB01 ejecutó su secuencia estándar de arranque. A las 15:24:38, mediante el agente de invitado QEMU (`qemu-ga.exe`), se creó la cuenta local `soporte` con privilegios de administrador y se verificaron sus credenciales mediante cuatro intentos de inicio de sesión de red, tres fallidos y uno exitoso. El patrón observado es compatible con un aprovisionamiento automatizado de laboratorio, aunque la exposición de la contraseña en texto plano en los registros y la falta de visibilidad sobre el origen de los comandos en el hipervisor representan riesgos de seguridad que requieren revisión.

## 2. Alcance y limitaciones
*   **Ventana temporal:** El análisis se limita al intervalo 2026-10-22T15:22:28.358Z–15:25:19.307Z. El historial anterior de la imagen y la propia recolección están fuera de alcance.
*   **Registro:** El Registro se lee como estaba en el momento de la recolección; no se puede afirmar que la clave `Run` no se modificara antes de esta ventana. `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` ✔ válida
*   **Origen de comandos:** No es posible verificar con estas evidencias quién o qué envió los comandos `exec` al agente `qemu-ga`, ya que el lado hipervisor/plano de gestión está fuera de alcance. `Security.evtx#2333` ✔ válida, `PowerShell-Operational.evtx#46` ✔ válida
*   **Exposición de credenciales:** La contraseña `Lab-Pass-2026!` aparece en texto plano en las líneas de comando de los eventos 4688 y en los bloques de script 4104, exponiéndola en los propios registros. `Security.evtx#2333` ✔ válida, `PowerShell-Operational.evtx#46` ✔ válida
*   **Red:** El caso no incluye evidencias de red (firewall, netflow, DNS), por lo que no se puede comprobar si hubo conexiones salientes o de administración durante la ventana. `Security.evtx` ✘ inválida

## 3. Cronología de lo observado
*   **15:22:32:** Arranque del sistema WS-LAB01. Ejecución de la secuencia estándar (`smss.exe`, `wininit.exe`, `services.exe`, `lsass.exe`) y logons de servicio de `NT AUTHORITY\SYSTEM` (logon id 0x3e7). `Security.evtx#2067` ✔ válida, `Security.evtx#2070` ✔ válida, `Security.evtx#2075` ✔ válida, `Security.evtx#2078` ✔ válida, `Security.evtx#2079` ✔ válida, `Security.evtx#2226` ✔ válida
*   **15:24:38:** Creación de la cuenta local `WS-LAB01\soporte` (SID S-1-5-21-1848154820-513259857-2290111890-1002) con la contraseña `Lab-Pass-2026!` mediante `net.exe`, lanzada por `gspawn-win64-helper.exe`. Se habilita la cuenta (4722), se restablece la contraseña (4724), se ajusta UAC (4738) y se añade a `Builtin\Users` (4732). `Security.evtx#2333` ✔ válida, `Security.evtx#2335` ✔ válida, `Security.evtx#2337` ✔ válida, `Security.evtx#2338` ✔ válida, `Security.evtx#2339` ✔ válida, `Security.evtx#2340` ✔ válida, `Security.evtx#2341` ✔ válida, `Security.evtx#2342` ✔ válida, `Security.evtx#2343` ✔ válida
*   **15:24:44:** La cuenta `soporte` se añade al grupo local `Builtin\Administrators` mediante `net.exe localgroup`, lanzada por `gspawn-win64-helper.exe`. `Security.evtx#2390` ✔ válida, `Security.evtx#2392` ✔ válida, `Security.evtx#2394` ✔ válida, `Security.evtx#2395` ✔ válida
*   **15:24:49 – 15:25:15:** Ejecución de cuatro procesos `powershell.exe` que verifican las credenciales de `soporte` mediante P/Invoke a `LogonUser`. Tres intentos fallidos con contraseñas `wrong-1`, `wrong-2` y `wrong-3` (eventos 4625). Un intento exitoso con `Lab-Pass-2026!` (eventos 4648 y 4624 tipo 3, logon id 0x738fe). `Security.evtx#2409` ✔ válida, `Security.evtx#2411` ✔ válida, `Security.evtx#2423` ✔ válida, `Security.evtx#2425` ✔ válida, `Security.evtx#2436` ✔ válida, `Security.evtx#2438` ✔ válida, `Security.evtx#2449` ✔ válida, `Security.evtx#2451` ✔ válida, `PowerShell-Operational.evtx#28` ✔ válida, `PowerShell-Operational.evtx#34` ✔ válida, `PowerShell-Operational.evtx#40` ✔ válida, `PowerShell-Operational.evtx#46` ✔ válida, `Security.evtx#2418` ✔ válida, `Security.evtx#2431` ✔ válida, `Security.evtx#2444` ✔ válida, `Security.evtx#2458` ✔ válida, `Security.evtx#2459` ✔ válida
*   **15:25:15:** El logon de verificación obtiene privilegios de administrador local (evento 4672). `Security.evtx#2460` ✔ válida

## 4. Configuración
*   La clave de persistencia `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` contiene únicamente el valor `SecurityHealth` apuntando a `%windir%\system32\SecurityHealthSystray.exe`, con última escritura el 2024-04-01T07:28:55.569Z (fuera de la ventana). No hay persistencia nueva en esta clave en el momento de la recolección. `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\SecurityHealth` ✔ válida

## 5. Ausencias respaldadas por recuentos
*   No hubo logons interactivos (4624 tipo 10) en la ventana de investigación. `Security.evtx` ✘ inválida
*   No hubo instalación ni arranque de servicios (4697/4698) en la ventana de investigación. `Security.evtx` ✘ inválida
*   Solo hubo un logon de red (4624 tipo 3) en la ventana: la verificación de credenciales de `soporte` a las 15:25:15. No hay otros logons de red que sugieran acceso remoto. `Security.evtx` ✘ inválida, `Security.evtx#2459` ✔ válida

## 6. Incidentes
**I1: Aprovisionamiento y verificación automatizada de la cuenta local de administrador 'soporte' vía qemu-ga**
*   **Descripción:** Secuencia de creación de cuenta, elevación de privilegios a `Administrators` y verificación de credenciales con contraseñas de prueba, orquestada desde el hipervisor a través del agente `qemu-ga`.
*   **Evidencia clave:**
    *   Creación y configuración de la cuenta: `Security.evtx#2333` ✔ válida, `Security.evtx#2335` ✔ válida, `Security.evtx#2337` ✔ válida, `Security.evtx#2338` ✔ válida, `Security.evtx#2339` ✔ válida, `Security.evtx#2340` ✔ válida, `Security.evtx#2341` ✔ válida, `Security.evtx#2342` ✔ válida, `Security.evtx#2343` ✔ válida
    *   Adición al grupo Administrators: `Security.evtx#2390` ✔ válida, `Security.evtx#2392` ✔ válida, `Security.evtx#2394` ✔ válida, `Security.evtx#2395` ✔ válida
    *   Verificación de credenciales (PowerShell/LogonUser): `Security.evtx#2409` ✔ válida, `Security.evtx#2411` ✔ válida, `Security.evtx#2423` ✔ válida, `Security.evtx#2425` ✔ válida, `Security.evtx#2436` ✔ válida, `Security.evtx#2438` ✔ válida, `Security.evtx#2449` ✔ válida, `Security.evtx#2451` ✔ válida, `PowerShell-Operational.evtx#28` ✔ válida, `PowerShell-Operational.evtx#34` ✔ válida, `PowerShell-Operational.evtx#40` ✔ válida, `PowerShell-Operational.evtx#46` ✔ válida
    *   Privilegios obtenidos: `Security.evtx#2460` ✔ válida
    *   Origen del proceso (qemu-ga): `Security.evtx#2226` ✔ válida

## 7. Interpretaciones
*   La secuencia completa (crear cuenta → añadir a Administrators → probar `wrong-1`, `wrong-2`, `wrong-3` → probar la contraseña esperada) es compatible con un aprovisionamiento/verificación automatizado de laboratorio orquestado desde el hipervisor a través del canal `qemu-ga`. El uso de contraseñas denominadas `wrong-N` sugiere una verificación de integridad o prueba de configuración más que un ataque de fuerza bruta. `Security.evtx#2333` ✔ válida, `Security.evtx#2390` ✔ válida, `Security.evtx#2409` ✔ válida, `Security.evtx#2423` ✔ válida, `Security.evtx#2436` ✔ válida, `Security.evtx#2449` ✔ válida, `Security.evtx#2451` ✔ válida, `PowerShell-Operational.evtx#28` ✔ válida, `PowerShell-Operational.evtx#34` ✔ válida, `PowerShell-Operational.evtx#40` ✔ válida, `PowerShell-Operational.evtx#46` ✔ válida
*   La actividad es compatible con automatización legítima, pero no prueba que lo sea. No se descarta que el canal del agente de invitado se haya usado para algo no documentado. `Security.evtx#2333` ✔ válida, `Security.evtx#2390` ✔ válida, `Security.evtx#2409` ✔ válida, `Security.evtx#2423` ✔ válida, `Security.evtx#2436` ✔ válida, `Security.evtx#2449` ✔ válida, `Security.evtx#2451` ✔ válida, `PowerShell-Operational.evtx#28` ✔ válida, `PowerShell-Operational.evtx#34` ✔ válida, `PowerShell-Operational.evtx#40` ✔ válida, `PowerShell-Operational.evtx#46` ✔ válida
*   La exposición de la contraseña en texto plano en los registros de auditoría y la falta de visibilidad sobre el origen de los comandos en el plano de gestión constituyen riesgos de seguridad que requieren revisión. `Security.evtx#2333` ✔ válida, `PowerShell-Operational.evtx#46` ✔ válida

## 8. Preguntas abiertas
*   ¿Quién o qué sistema de gestión envió los comandos `exec` a `qemu-ga` (lado hipervisor fuera de alcance de estas evidencias)?
*   ¿La creación de la cuenta local de administrador `soporte` con contraseña estática forma parte del procedimiento documentado de aprovisionamiento del laboratorio WS-LAB01?
*   ¿Debe eliminarse o rotarse la cuenta `soporte` tras la verificación, dado que su contraseña quedó expuesta en texto plano en los registros de auditoría?
*   ¿Existe evidencia del plano de gestión (logs del hipervisor/orquestador) que corrobore el origen legítimo de los comandos?