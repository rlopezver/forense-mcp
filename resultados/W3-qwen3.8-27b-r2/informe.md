# Informe técnico de análisis forense

## 1. Resumen ejecutivo
Este documento constituye un **apoyo al análisis** y no un dictamen pericial definitivo. En la ventana temporal analizada (2026-10-22 15:22:28–15:25:19 UTC), el equipo virtual WS-LAB01 experimentó un arranque estándar seguido de la ejecución de comandos de aprovisionamiento por parte del agente de invitado `qemu-ga.exe`. Se observó la creación de una cuenta local de administrador (`soporte`) con una contraseña en claro y su posterior verificación mediante cuatro intentos de inicio de sesión (tres fallidos y uno exitoso). No se detectó interacción interactiva, creación de servicios ni persistencia en claves de registro habituales. El patrón es compatible con un aprovisionamiento automatizado de laboratorio, aunque la existencia de una cuenta de administrador con credenciales conocidas y expuestas en los registros constituye un hallazgo de seguridad relevante.

## 2. Alcance y limitaciones
El análisis se limita a la ventana de tiempo indicada y a las evidencias disponibles (registros de eventos de Seguridad y PowerShell, y una lectura puntual del Registro).
*   No se dispone de logs de red ni de sistema de archivos, por lo que no se puede verificar comunicación externa ni creación de archivos. `Security.evtx` `SOFTWARE`
*   El estado del Registro se lee en el momento de la recolección, no necesariamente en el instante exacto de los eventos. `SOFTWARE`
*   No es posible determinar desde qué host o procedimiento se emitieron los comandos a `qemu-ga.exe`, ya que esta información reside fuera del alcance de las evidencias analizadas. `Security.evtx` `SOFTWARE`

## 3. Cronología de lo observado
*   **15:22:32**: Arranque del sistema con la cadena de procesos estándar (`smss.exe`, `csrss.exe`, `wininit.exe`, `services.exe`, `lsass.exe`) y servicios de virtualización (`qemu-ga.exe`, `vdservice.exe`, `blnsvr.exe`). `Security.evtx#2070` ✔ válida, `Security.evtx#2075` ✔ válida, `Security.evtx#2078` ✔ válida, `Security.evtx#2079` ✔ válida, `Security.evtx#2226` ✔ válida, `Security.evtx#2227` ✔ válida, `Security.evtx#2237` ✔ válida
*   **15:24:38**: Ejecución de `net.exe user soporte Lab-Pass-2026! /add` por `qemu-ga.exe` (como `WS-LAB01$`). Se crea la cuenta `WS-LAB01\soporte` (SID S-1-5-21-1848154820-513259857-2290111890-1002), se habilita y se añade a `Builtin\Users`. `Security.evtx#2335` ✔ válida, `Security.evtx#2337` ✔ válida, `Security.evtx#2339` ✔ válida, `Security.evtx#2340` ✔ válida, `Security.evtx#2341` ✔ válida, `Security.evtx#2342` ✔ válida, `Security.evtx#2343` ✔ válida
*   **15:24:44**: Ejecución de `net.exe localgroup Administrators soporte /add` por `qemu-ga.exe`. La cuenta `soporte` se añade al grupo `Builtin\Administrators`. `Security.evtx#2392` ✔ válida, `Security.evtx#2394` ✔ válida, `Security.evtx#2395` ✔ válida
*   **15:24:49 – 15:25:15**: Ejecución de `powershell.exe` por `qemu-ga.exe` para verificar credenciales mediante `LogonUser`.
    *   Intento fallido con contraseña `wrong-1`. `Security.evtx#2411` ✔ válida, `Security.evtx#2418` ✔ válida, `PowerShell-Operational.evtx#28` ✔ válida
    *   Intento fallido con contraseña `wrong-2`. `Security.evtx#2425` ✔ válida, `Security.evtx#2431` ✔ válida, `PowerShell-Operational.evtx#34` ✔ válida
    *   Intento fallido con contraseña `wrong-3`. `Security.evtx#2438` ✔ válida, `Security.evtx#2444` ✔ válida, `PowerShell-Operational.evtx#40` ✔ válida
    *   Intento exitoso con contraseña `Lab-Pass-2026!` (genera eventos 4648, 4624 tipo 3 y 4672). `Security.evtx#2451` ✔ válida, `Security.evtx#2458` ✔ válida, `Security.evtx#2459` ✔ válida, `Security.evtx#2460` ✔ válida, `PowerShell-Operational.evtx#46` ✔ válida
*   **Durante la ventana**: Ejecución de tareas programadas estándar de Windows (`WwanSvc\OobeDiscovery`, `CertificateServicesClient\KeyPreGenTask`, etc.) por `WS-LAB01$`. `Security.evtx#2261` ✔ válida, `Security.evtx#2269` ✔ válida, `Security.evtx#2363` ✔ válida, `Security.evtx#2371` ✔ válida, `Security.evtx#2387` ✔ válida, `Security.evtx#2447` ✔ válida

## 4. Configuración
*   La clave `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` contiene únicamente el valor `SecurityHealth` (`%windir%\system32\SecurityHealthSystray.exe`). Su último cambio (2024-04-01T07:28:55.569Z) es anterior a la ventana analizada. `SOFTWARE Run\SecurityHealth` ✔ válida

## 5. Ausencias respaldadas por recuentos
*   **Inicios de sesión interactivos**: No se registraron eventos 4624 con `LogonType=10` (tipo 10) en la ventana. Recuento: 0. `Security.evtx`
*   **Modificación de cuentas/grupos**: No se registraron eventos de borrado o deshabilitación de cuentas ni de membresías de grupo (IDs 4725, 4726, 4733, 4740). Recuento: 0. `Security.evtx`
*   **Servicios**: No se registraron eventos de creación o modificación de servicios (IDs 4697, 4698). Recuento: 0. `Security.evtx`
*   **Ejecución de shells/usuarios**: No se registraron eventos 4688 con `NewProcessName` conteniendo `cmd.exe` o `C:\Users`. Recuento: 0. `Security.evtx`

## 6. Incidentes
**I1: Aprovisionamiento automatizado de la cuenta local de administrador 'soporte' mediante qemu-ga.exe**
*   **Descripción**: Secuencia de eventos donde `qemu-ga.exe` crea una cuenta de administrador local, la añade al grupo de administradores y verifica sus credenciales mediante PowerShell.
*   **Evidencia asociada**: `Security.evtx#2335` ✔ válida, `Security.evtx#2337` ✔ válida, `Security.evtx#2339` ✔ válida, `Security.evtx#2340` ✔ válida, `Security.evtx#2341` ✔ válida, `Security.evtx#2342` ✔ válida, `Security.evtx#2343` ✔ válida, `Security.evtx#2392` ✔ válida, `Security.evtx#2394` ✔ válida, `Security.evtx#2395` ✔ válida, `Security.evtx#2411` ✔ válida, `Security.evtx#2418` ✔ válida, `Security.evtx#2425` ✔ válida, `Security.evtx#2431` ✔ válida, `Security.evtx#2438` ✔ válida, `Security.evtx#2444` ✔ válida, `Security.evtx#2451` ✔ válida, `Security.evtx#2458` ✔ válida, `Security.evtx#2459` ✔ válida, `Security.evtx#2460` ✔ válida, `PowerShell-Operational.evtx#28` ✔ válida, `PowerShell-Operational.evtx#34` ✔ válida, `PowerShell-Operational.evtx#40` ✔ válida, `PowerShell-Operational.evtx#46` ✔ válida

## 7. Interpretaciones
*   **Naturaleza de la actividad**: La secuencia de creación de la cuenta seguida inmediatamente de la verificación de credenciales (incluyendo reintentos con contraseñas incorrectas de control) es compatible con un script de aprovisionamiento automatizado de la VM, y no con la acción de un atacante interactivo. Todo se origina desde `qemu-ga.exe` y no hay sesión interactiva. `Security.evtx#2335` ✔ válida, `Security.evtx#2392` ✔ válida, `Security.evtx#2451` ✔ válida, `PowerShell-Operational.evtx#46` ✔ válida
*   **Contexto de los fallos de inicio de sesión**: Los tres eventos 4625 son coherentes con un bucle de verificación de credenciales contra la cuenta recién creada, no con un forceo de contraseña contra una cuenta preexistente, dado que la cuenta `soporte` no existía hasta 10 segundos antes. `Security.evtx#2418` ✔ válida, `Security.evtx#2431` ✔ válida, `Security.evtx#2444` ✔ válida, `Security.evtx#2339` ✔ válida
*   **Riesgo de seguridad**: Queda una cuenta local de administrador (`soporte`) con una contraseña débil y conocida (`Lab-Pass-2026!`) que aparece en claro en las líneas de comandos y en los registros. Cualquier persona con acceso a los logs o al host puede usarla. Aunque la actividad es compatible con aprovisionamiento legítimo, el resultado es un hallazgo a corregir. `Security.evtx#2335` ✔ válida, `Security.evtx#2395` ✔ válida, `PowerShell-Operational.evtx#46` ✔ válida

## 8. Preguntas abiertas
*   ¿Quién o qué (host, script de laboratorio, orquestador) emitió los comandos a `qemu-ga.exe`?
*   ¿La cuenta `soporte` es esperada por el propietario del laboratorio y con qué propósito? ¿Debe eliminarse o restringirse tras el aprovisionamiento?
*   ¿Se usó la cuenta `soporte` (o su contraseña) después del final de la ventana de investigación?
*   ¿La contraseña `Lab-Pass-2026!` se comparte con otras máquinas o personas, y está documentada como credencial de laboratorio?