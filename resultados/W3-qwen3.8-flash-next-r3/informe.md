# 1. Resumen ejecutivo

En la máquina virtual WS-LAB01, durante la ventana de investigación (22/10/2026 15:22:28 – 15:25:19 UTC), se ha observado la creación y elevación de privilegios de una cuenta local denominada «soporte» mediante el abuso del canal de ejecución remota del servicio QEMU Guest Agent. Un actor con acceso al hipervisor o a la API del agente aprovechó la identidad SYSTEM del servicio para ejecutar comandos que crearon la cuenta, la añadieron al grupo de Administradores locales y validaron su funcionalidad mediante llamadas a la API nativa `LogonUser` desde PowerShell.

No se han detectado mecanismos de persistencia adicionales (Run, servicios, tareas) ni manipulación de logs dentro de la ventana analizada. El patrón es altamente compatible con un establecimiento de acceso privilegiado post-compromiso o un ejercicio de laboratorio simulado. Este informe es un apoyo técnico al análisis y no constituye un dictamen legal ni una conclusión definitiva sobre la autoría humana o la intención maliciosa, dado que no se dispone de trazabilidad del lado del hipervisor.

# 2. Alcance y limitaciones

El análisis se limita a los artefactos proporcionados: registros de eventos de Windows (`Security.evtx`, `System.evtx`, `PowerShell-Operational.evtx`) y claves del Registro (`SYSTEM`, `SOFTWARE`, `SAM`) para la ventana temporal especificada.

*   **Ausencia de trazabilidad del hipervisor:** No se dispone de logs de QEMU, libvirt o del panel de gestión, por lo que es imposible identificar quién emitió las órdenes `guest-exec` `Security.evtx#2226` ✔.
*   **Integridad de binarios:** No se han aportado los archivos `qemu-ga.exe` ni `gspawn-win64-helper.exe`, impidiendo la verificación de firma o hash para descartar sustitución del agente `Security.evtx#2333` ✔.
*   **Ventana temporal corta:** La recolección finaliza a las 15:25:19, solo 3 segundos después del inicio de sesión exitoso de la cuenta comprometida, lo que impide conocer la actividad posterior de la sesión `Security.evtx#2459` ✔.
*   **Historial previo:** Los 930 eventos de seguridad anteriores a la ventana no están disponibles, por lo que no se puede determinar si la cuenta «soporte» existía previamente o si hubo intentos anteriores `Security.evtx#2067` ✔.
*   **Artefactos de memoria y disco:** No se dispone de Sysmon, Prefetch, USN Journal ni volcado de memoria, limitando la reconstrucción de actividad anterior al arranque o artefactos borrados `PowerShell-Operational.evtx#28` ✔.

# 3. Cronología de lo observado

*   **15:22:28 – 15:22:37:** Arranque del sistema operativo Windows 10/11 (build 26100) con SecureBoot activo. Inicio de servicios legítimos incluyendo QEMU Guest Agent `System.evtx#474` ✔.
*   **15:22:37.405:** El servicio QEMU Guest Agent (`qemu-ga.exe`) se inicia como hijo de `services.exe` bajo identidad SYSTEM (PID 0x0000000000000bec) `Security.evtx#2226` ✔.
*   **15:24:38:** `qemu-ga.exe` lanza `gspawn-win64-helper.exe` que ejecuta `net.exe user soporte Lab-Pass-2026! /add`. La contraseña queda expuesta en la línea de comandos `Security.evtx#2333` ✔.
*   **15:24:38:** Se registran eventos de creación de cuenta (4720), habilitación (4722), cambio de atributos (4738) y restablecimiento de contraseña (4724) para `WS-LAB01\soporte` `Security.evtx#2339` ✔.
*   **15:24:44:** El mismo canal ejecuta `net.exe localgroup Administrators soporte /add`, añadiendo la cuenta al grupo de administradores locales (evento 4732) `Security.evtx#2390` ✔.
*   **15:24:49 – 15:25:08:** Tres procesos PowerShell compilan código P/Invoke para llamar a `LogonUser` con contraseñas incorrectas ('wrong-1', 'wrong-2', 'wrong-3'), generando fallos de autenticación (4625) `Security.evtx#2411` ✔.
*   **15:25:13:** Se repite la operación PowerShell con la contraseña correcta 'Lab-Pass-2026!' `Security.evtx#2451` ✔.
*   **15:25:15.973:** Se materializa un inicio de sesión de red (LogonType 3) para `WS-LAB01\soporte` con token elevado y privilegios administrativos completos (incluyendo SeDebugPrivilege) `Security.evtx#2459` ✔.
*   **15:25:19:** Fin de la ventana de investigación y recolección de datos.

# 4. Configuración

*   **Servicio QEMU Guest Agent:** Instalado como servicio legítimo con inicio automático (`Start=2`) y cuenta `LocalSystem`. La imagen es `C:\Program Files\Qemu-ga\qemu-ga.exe` `SYSTEM\HKLM\SYSTEM\ControlSet001\Services\QEMU-GA` ✔.
*   **Clave de Autoarranque (Run):** La clave `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` contiene únicamente el valor legítimo `SecurityHealth`. No hay entradas nuevas asociadas a la cuenta «soporte» `SOFTWARE\HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` ✔.
*   **Image File Execution Options (IFEO):** Las claves revisadas para LSASS, svchost y MsMpEng no muestran secuestros por Debugger. La última escritura es anterior a la ventana `SOFTWARE\HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\LSASS.exe` ✔.
*   **Estado del SAM:** La cuenta «soporte» existe en el SAM con la última escritura coincidente con el evento de creación (15:24:38.719) `SAM\SAM\Domains\Account\Users\Names\soporte` ✔.

# 5. Ausencias respaldadas por recuentos

*   **Persistencia:** No se crearon servicios (4697), tareas programadas (4698), ni se modificaron grupos de forma restrictiva (4733). Recuento total de estos eventos en la ventana: 0 `Security.evtx#count_events(Security.evtx, event_ids=[4697,4698,4699,4726,4740,4733,4725]) = 0 en la ventana 2026-10-22T15:22:28.358Z–15:25:19.307Z` ✘.
*   **Borrado de Logs:** No existen eventos de limpieza de registros (1102, 1100, 1104, 1105) ni ejecuciones de `wevtutil` o `schtasks` para borrar logs `Security.evtx#count_events(Security.evtx, event_ids=[1102,1100,1104,1105]) = 0; count_events(Security.evtx, 4688, CommandLine contains 'wevtutil') = 0; count_events(Security.evtx, 4688, CommandLine contains 'schtasks') = 0` ✘.
*   **Acceso Remoto Legítimo:** No hay inicios de sesión RDP (LogonType 10) ni interactivos locales (LogonType 2) de usuarios humanos. Solo hay 1 inicio de sesión de red (LogonType 3) correspondiente a la cuenta «soporte» `Security.evtx#count_events(Security.evtx, event_ids=[4624], LogonType=10) = 0; count_events(Security.evtx, event_ids=[4624], LogonType=2) = 4; count_events(Security.evtx, event_ids=[4624], LogonType=3) = 1; count_events(Security.evtx, event_ids=[4624,4625], IpAddress='-') = 54` ✘.
*   **Binarios Sospechosos:** No se ejecutaron binarios desde perfiles de usuario (`\Users\`), ni utilidades de descarga como `certutil`, ni `cmd.exe` `Security.evtx#count_events(Security.evtx, 4688, NewProcessName contains '\Users\') = 0; (CommandLine contains 'certutil') = 0; (NewProcessName contains 'cmd.exe') = 0; (NewProcessName endswith 'csc.exe') = 4` ✘.

# 6. Incidentes

## I1: Creación y elevación de la cuenta local 'soporte' mediante el canal guest-exec de QEMU

**Descripción:** El vector de ataque es el canal de ejecución remota del hipervisor a través del servicio QEMU Guest Agent legítimo. Un actor con acceso al host aprovechó esta vía para crear una cuenta local con contraseña en claro y elevarla a Administradores bajo la identidad SYSTEM del servicio, sin necesidad de credenciales de Windows previas dentro del invitado.

**Evidencia Clave:**
*   Inicio del servicio QEMU-GA como SYSTEM `Security.evtx#2226` ✔.
*   Ejecución de `net user soporte Lab-Pass-2026! /add` por `gspawn-win64-helper.exe` `Security.evtx#2333` ✔.
*   Eventos de creación y modificación de cuenta (4720, 4722, 4738, 4724) `Security.evtx#2339` ✔.
*   Adición al grupo Administradores (4732) `Security.evtx#2390` ✔.
*   Confirmación en el SAM de la existencia de la cuenta `SAM\SAM\Domains\Account\Users\Names\soporte` ✔.

## I2: Validación de credenciales y obtención de token privilegiado mediante PowerShell

**Descripción:** Tras la creación de la cuenta, el atacante utilizó PowerShell para validar la funcionalidad de la credencial recién creada. Mediante la compilación en tiempo real de una llamada a la API nativa `LogonUser`, probó contraseñas erróneas y luego la correcta, confirmando que la cuenta «soporte» estaba operativa y permitía la obtención de un token de acceso con privilegios elevados.

**Evidencia Clave:**
*   Ejecuciones de PowerShell con `Add-Type` y `LogonUser` con contraseñas incorrectas `Security.evtx#2411` ✔.
*   Eventos de fallo de autenticación (4625) con substatus 0xc000006a `Security.evtx#2418` ✔.
*   Script blocks registrados en PowerShell Operational `PowerShell-Operational.evtx#28` ✔.
*   Inicio de sesión exitoso (4624) con LogonType 3 y token elevado `Security.evtx#2459` ✔.
*   Asignación de privilegios administrativos (4672) incluyendo SeDebugPrivilege `Security.evtx#2460` ✔.

# 7. Interpretaciones

*   **Abuso del Canal de Virtualización:** La interpretación más probable es el uso abusivo del canal de comandos del QEMU Guest Agent para aprovisionar una cuenta administrativa local. Este patrón es típico de establecimiento de acceso persistente/privilegiado post-compromiso del hipervisor o de un ejercicio de laboratorio que lo simula `Security.evtx#2335` ✔.
*   **Contexto de Ejecución:** Es relevante que el host sea una VM con servicios de agente (QEMU-GA, Spice) corriendo como LocalSystem. Cualquier entidad con acceso al hipervisor puede ejecutar código como SYSTEM dentro del invitado sin credenciales de Windows, lo que explica la ausencia de inicios de sesión previos legítimos asociados a las órdenes `SYSTEM\HKLM\SYSTEM\ControlSet001\Services\QEMU-GA` ✔.
*   **Propósito de la Cuenta:** La cuenta «soporte» se creó como respaldo de acceso y no como contexto de ejecución de las órdenes de creación, ya que toda la cadena de acciones se ejecutó bajo la identidad SYSTEM del servicio, no bajo la cuenta nueva `Security.evtx#2333` ✔.

# 8. Preguntas abiertas

*   ¿Quién o qué emitió las órdenes guest-exec hacia qemu-ga.exe? Hace falta la trazabilidad del lado del hipervisor (logs de QEMU/libvirt/proxy del panel de virtualización) y la autenticación del canal del agente.
*   ¿La cuenta 'soporte' ya existía antes del arranque analizado o es completamente nueva? Los 930 eventos fuera de ventana y el historial del SAM anterior a 22/10 no están disponibles.
*   ¿Qué hizo la sesión de 'soporte' (LogonId 0x00000000000738fe) después de las 15:25:19? La recolección termina 3 segundos después del inicio de sesión correcto.
*   ¿Son íntegros qemu-ga.exe y gspawn-win64-helper.exe (firma/hash) o el propio agente fue sustituido? No se aportaron los binarios ni Sysmon con hashes.
*   ¿Por qué el 4738 muestra el cambio de UAC 0x15 -> 0x10 junto al 4722/4724? Conviene confirmar con el SAM descifrado (F/C values) los atributos finales de la cuenta (password never expires, deshabilitación, etc.).
*   ¿Existe exposición lateral de la credencial 'Lab-Pass-2026!'? Aparece en claro en la línea de comandos y en los logs; hay que valorar su reutilización en otras cuentas/equipos.