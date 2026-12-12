# 1. Resumen ejecutivo

Este informe técnico analiza la actividad registrada en el equipo virtual WS-LAB01 durante la ventana de investigación comprendida entre las 15:22:28 y las 15:25:19 UTC del 22 de octubre de 2026. El documento sirve como apoyo al análisis forense y no constituye un dictamen definitivo.

Durante el arranque normal del sistema, se observó una secuencia de acciones críticas iniciadas por el servicio QEMU Guest Agent (`qemu-ga.exe`). Este servicio, ejecutándose con privilegios de `LocalSystem`, lanzó el helper `gspawn-win64-helper.exe` para ejecutar comandos inyectados desde el hipervisor (mecanismo *guest-exec*). Las acciones consistieron en la creación de una cuenta local denominada «soporte» con la contraseña «Lab-Pass-2026!», su elevación inmediata al grupo de Administradores locales y la posterior validación de dichas credenciales mediante cuatro ejecuciones de PowerShell que compilaban *in-memory* una llamada a la API `LogonUser`.

El patrón observado (tres intentos fallidos seguidos de uno exitoso con la contraseña recién creada) sugiere una prueba de validación de credenciales o detección más que un ataque de fuerza bruta. No se detectaron mecanismos de persistencia nuevos ni actividad posterior bajo la sesión creada antes del cierre de la evidencia. La integridad de los binarios del agente y la identidad del emisor de las órdenes desde el host no pueden determinarse con las fuentes actuales.

# 2. Alcance y limitaciones

El análisis se limita a los registros de eventos de Windows (`Security.evtx`, `System.evtx`, `PowerShell-Operational.evtx`) y a las colmenas del Registro (`SYSTEM`, `SOFTWARE`, `SAM`) proporcionados para la ventana temporal indicada.

*   **Ausencia de registros del Host:** No se dispone de logs del hipervisor (QEMU/KVM/libvirt), lo que impide identificar quién o qué componente externo lanzó las órdenes de *guest-exec* `System.evtx#474` ✔ válida.
*   **Integridad de Binarios:** No se incluyen hashes ni firmas digitales de `qemu-ga.exe` ni `gspawn-win64-helper.exe`, por lo que se asume su benignidad basada en la ruta de instalación estándar y la configuración del servicio `SYSTEM\ControlSet001\Services\qemu-ga` ✔ válida.
*   **Fin de la Ventana:** La evidencia termina a las 15:25:19 UTC. Cualquier actividad realizada por la cuenta «soporte» después de este momento es invisible para este análisis `SAM\SAM\Domains\Account\Users\Names\soporte` ✔ válida.
*   **Historial Previo:** No se dispone de eventos anteriores al arranque de la ventana, limitando el contexto de la configuración inicial del sistema `Security.evtx#2070` ✔ válida.

# 3. Cronología de lo observado

*   **15:22:31 UTC:** Arranque en frío del sistema operativo Windows 11 (build 26100) con Secure Boot activo `System.evtx#474` ✔ válida.
*   **15:22:31 – 15:24:38 UTC:** Carga normal de servicios del sistema, incluyendo Windows Defender, QEMU Guest Agent y drivers virtio, sin anomalías en la jerarquía de procesos `Security.evtx#2222` ✔ válida.
*   **15:24:38.470 – 15:24:38.719 UTC:** `qemu-ga.exe` lanza `gspawn-win64-helper.exe`, que ejecuta `net.exe` para crear la cuenta local «soporte» con la contraseña «Lab-Pass-2026!» `Security.evtx#2333` ✔ válida.
*   **15:24:38 UTC:** Registro de eventos de creación de cuenta (4720), habilitación (4722) y establecimiento de contraseña (4724) `Security.evtx#2339` ✔ válida.
*   **15:24:44 UTC:** Ejecución de `net localgroup Administrators soporte /add` vía el mismo vector, confirmando la elevación de privilegios `Security.evtx#2390` ✔ válida.
*   **15:24:49 – 15:25:13 UTC:** Ejecución de cuatro procesos `powershell.exe` hijos de `gspawn-win64-helper.exe`. Estos scripts compilan *in-memory* código P/Invoke para llamar a `advapi32!LogonUser` `Security.evtx#2411` ✔ válida.
*   **15:24:49 – 15:25:13 UTC:** Tres intentos de inicio de sesión fallidos (4625) con contraseñas erróneas ('wrong-1', 'wrong-2', 'wrong-3') `Security.evtx#2418` ✔ válida.
*   **15:25:13 UTC:** Intento de inicio de sesión exitoso (4624 tipo 3) con la contraseña correcta «Lab-Pass-2026!», generando una sesión con token elevado y `SeDebugPrivilege` `Security.evtx#2458` ✔ válida.
*   **15:25:15.999 UTC:** Cierre inmediato de la sesión de «soporte» (4634) sin ejecución de procesos adicionales bajo esa identidad `Security.evtx#2462` ✔ válida.
*   **15:25:19 UTC:** Fin de la ventana de investigación y cierre de la recogida de evidencia.

# 4. Configuración

*   **Servicio QEMU Guest Agent:** Instalado como servicio automático con privilegios `LocalSystem`. La ruta del ejecutable es `C:\Program Files\Qemu-ga\qemu-ga.exe`. La última escritura de su clave de registro fue el 2026-10-21, antes de la ventana de hechos, indicando que no fue instalado durante el incidente `SYSTEM\ControlSet001\Services\qemu-ga` ✔ válida.
*   **Persistencia en Registro:** La clave `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` solo contiene la entrada estándar `SecurityHealth`. `RunOnce` está vacío. `Winlogon` mantiene configuraciones por defecto (`Userinit`, `Shell`) y `AutoAdminLogon` deshabilitado `SOFTWARE\Microsoft\Windows\CurrentVersion\Run` ✔ válida.
*   **Cuentas Locales:** La colmena SAM confirma la existencia de la cuenta «soporte» junto con las cuentas estándar (Administrator, Guest, labadmin, etc.). La subclave de nombres muestra una última escritura coincidente con el evento de creación `SAM\SAM\Domains\Account\Users\Names` ✔ válida.
*   **Seguridad del Sistema:** Secure Boot activo. Windows Defender y sus componentes (MsMpEng, NisSrv) iniciaron correctamente durante el arranque `System.evtx#477` ✔ válida.

# 5. Ausencias respaldadas por recuentos

*   **Persistencia Nueva:** No se detectaron instalaciones de servicios nuevos (0 eventos 4697) ni creación de tareas programadas nuevas (0 eventos 4698) `Security.evtx#2261` ✔ válida.
*   **Ejecución Secundaria:** No se observaron procesos `cmd.exe` ni ejecutables desde rutas de usuario (`\Users\`) o temporales (`\Temp`) fuera de la compilación legítima de PowerShell en `SystemTemp` `Security.evtx#2414` ✔ válida.
*   **Actividad Post-Sesión:** No se registró ninguna creación de procesos con el `SubjectLogonId` de la sesión de «soporte» (0x738fe) después de su cierre `Security.evtx#2462` ✔ válida.
*   **Bloqueo de Cuenta:** No se registraron eventos de bloqueo de cuenta (4740) a pesar de los tres intentos fallidos de contraseña `Security.evtx#2418` ✔ válida.
*   **Sesiones Interactivas:** No hubo inicios de sesión interactivos (LogonType 10) ni de usuario humano previo a la actividad sospechosa `Security.evtx#2333` ✔ válida.

# 6. Incidentes

**I1: Creación y elevación de la cuenta local 'soporte' mediante QEMU Guest Agent**
Se creó la cuenta «soporte» con contraseña conocida y se añadió al grupo Administradores locales en un intervalo de 6 segundos. La operación fue iniciada por `qemu-ga.exe` (SYSTEM) a través de `gspawn-win64-helper.exe`, indicando una inyección de comandos desde el host. La cuenta quedó activa y con privilegios elevados al cierre de la evidencia `Security.evtx#2395` ✔ válida.

**I2: Validación de credenciales mediante PowerShell in-memory y LogonUser**
Tras la creación de la cuenta, se ejecutaron scripts PowerShell que compilaban en memoria una llamada a `LogonUser`. El patrón de tres fallos seguidos de un éxito con la contraseña recién creada sugiere una prueba de validación de credenciales. La sesión resultante fue efímera (26 ms) y no se observó actividad posterior bajo esa identidad, aunque la contraseña quedó expuesta en texto plano en los logs `PowerShell-Operational.evtx#46` ✔ válida.

**I3: Vector de ataque: Inyección de comandos vía QEMU Guest Agent (guest-exec)**
La totalidad de la actividad sospechosa proviene del servicio QEMU Guest Agent ejecutando comandos inyectados desde el host. No hay evidencia de compromiso previo del SO invitado ni de sesiones humanas. Esto implica que el control de la VM reside en el hipervisor/host, o que el agente fue manipulado `Security.evtx#2226` ✔ válida.

# 7. Interpretaciones

*   **Mecanismo de Ejecución:** La cadena `qemu-ga.exe` → `gspawn-win64-helper.exe` → (`net.exe` | `powershell.exe`) es la firma característica del mecanismo *guest-exec* de QEMU, que permite al host ejecutar comandos en la invitada con privilegios de SYSTEM `Security.evtx#2333` ✔ válida.
*   **Naturaleza de los Intentos de Login:** El uso de tres contraseñas deliberadamente erróneas seguidas de la correcta (la misma usada para crear la cuenta) es coherente con una prueba de detección o validación de credenciales controlada, no con un ataque de fuerza bruta real `Security.evtx#2451` ✔ válida.
*   **Compilación In-Memory:** Los procesos `csc.exe` y `cvtres.exe` observados son artefactos esperados de la compilación *in-memory* de PowerShell (`Add-Type`) y no indican la presencia de un compilador malicioso externo `Security.evtx#2415` ✔ válida.
*   **Exposición de Credenciales:** La contraseña «Lab-Pass-2026!» quedó registrada en texto plano en las líneas de comando de los eventos 4688 y en los bloques de script de PowerShell, siendo accesible para cualquier lector de eventos `Security.evtx#2335` ✔ válida.
*   **Ruido Benigno:** El resto de la actividad en la ventana corresponde a procesos normales de arranque de Windows, actualizaciones de Defender y servicios de virtualización estándar `Security.evtx#2098` ✔ válida.

# 8. Preguntas abiertas

*   ¿Quién o qué componente del host lanzó las cuatro operaciones guest-exec de qemu-ga (creación de usuario, alta en Administradores y las 4 validaciones de credencial)? Se necesitan los registros del hipervisor/libvirt/qemu y las credenciales de acceso al host.
*   ¿La cuenta «soporte» y su pertenencia a Administradores responden a un procedimiento autorizado de laboratorio? Requiere confirmación con el cambio/ticket correspondiente; mientras tanto debe considerarse una cuenta no autorizada con privilegios elevados.
*   ¿Qué se hizo con la sesión de «soporte» después de las 15:25:19 UTC? La ventana termina justo tras el cierre de la sesión 0x738fe; hay que revisar la actividad posterior al arranque y la recogida completa del sistema.
*   ¿Por qué el host conocía la contraseña «Lab-Pass-2026!» antes de crear la cuenta y la revalidó con LogonUser? Podría indicar una prueba de detección, pero también una validación previa de credenciales robadas/reutilizadas.
*   ¿Está justificado que el QEMU Guest Agent (LocalSystem, guest-exec habilitado) siga activo en WS-LAB01? Evaluar deshabilitar guest-exec o restringirlo, y rotar la contraseña «Lab-Pass-2026!», que quedó en texto plano en Security.evtx y PowerShell-Operational.evtx.
*   ¿Existen otros equipos del laboratorio con el mismo patrón (qemu-ga → gspawn-win64-helper → net.exe/powershell.exe) en el mismo intervalo?