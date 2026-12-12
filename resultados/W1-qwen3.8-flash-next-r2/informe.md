# 1. Resumen ejecutivo

El análisis forense de la ventana temporal comprendida entre el 22 de octubre de 2026 a las 10:46:51Z y las 10:49:44Z en el host WS-LAB01 (Windows 11, build 26100) revela una secuencia de ejecución de comandos de reconocimiento y preparación de archivos iniciada exclusivamente a través del canal de control del QEMU Guest Agent. Durante este periodo, el servicio `qemu-ga.exe`, ejecutándose con privilegios de SYSTEM, lanzó siete comandos específicos (`whoami`, `ipconfig`, `systeminfo`, `mkdir`, `echo`, `tasklist`, `reg query`) sin intervención de ninguna sesión de usuario interactiva.

No se detectaron mecanismos de persistencia creados durante la ventana, ni cambios en cuentas de usuario, ni fallos de autenticación, ni actividad de PowerShell. La actividad es consistente con una fase de descubrimiento de host y *staging* de datos en una carpeta pública, originada desde el hipervisor o un orquestador externo. Este informe es un apoyo técnico al análisis y no constituye un dictamen legal definitivo.

# 2. Alcance y limitaciones

El análisis se limita a los registros de eventos (`Security.evtx`, `System.evtx`, `PowerShell-Operational.evtx`) y a las colmenas del Registro (`SYSTEM`, `SOFTWARE`, `SAM`) proporcionados para la ventana temporal indicada.

*   **Ausencia de logs de red y host:** No es posible identificar quién emitió las órdenes al QEMU Guest Agent (usuario del host, orquestador o atacante externo) ni el contenido devuelto, ya que los logs del hipervisor y la red no están disponibles `Security.evtx#2338` ✔.
*   **Verificación de archivos:** No se puede confirmar la creación real del archivo `C:\Users\Public\Documents\Informes\resumen.txt` ni su contenido, debido a la falta de eventos de acceso a objetos (4656/4657/4663) y de recolección del sistema de archivos `Security.evtx#null` ✘.
*   **Integridad de binarios:** No se dispone del sistema de archivos para verificar la firma digital o el hash de `qemu-ga.exe` o `gspawn-win64-helper.exe`; la coincidencia de rutas y parámetros no prueba la autenticidad del binario `SYSTEM#HKLM\SYSTEM\ControlSet001\Services\qemu-ga` ✔.
*   **Ventana temporal estrecha:** El alcance es de solo 2 minutos y 53 segundos. Hay 930 eventos de seguridad y 9 de PowerShell fuera de esta ventana que podrían contener el origen previo o la continuidad posterior de la actividad `Security.evtx#null` ✘.

# 3. Cronología de lo observado

*   **10:46:55.5Z:** Inicio del kernel de Windows (Build 26100, LastBootId=3, Secure Boot activo) `System.evtx#474` ✔.
*   **10:47:01.781Z:** Inicio del servicio QEMU Guest Agent (`qemu-ga.exe`, PID 0x948) como LocalSystem, hijo de `services.exe` `Security.evtx#2226` ✔.
*   **10:47:02Z – 10:47:32Z:** Relanzamientos periódicos de `vdagent.exe` por parte de `vdservice.exe` (Spice Agent), patrón normal de arranque `Security.evtx#2237` ✔.
*   **10:49:03.281Z:** Primera ejecución de comando vía QEMU Guest Agent: `whoami.exe /all` `Security.evtx#2338` ✔.
*   **10:49:03.281Z – 10:49:41.233Z:** Secuencia de 7 comandos ejecutados por `gspawn-win64-helper.exe` (hijo de `qemu-ga.exe`) con identidad SYSTEM (S-1-5-18):
    1.  `whoami.exe /all` `Security.evtx#2338` ✔
    2.  `ipconfig.exe /all` `Security.evtx#2386` ✔
    3.  `systeminfo.exe` `Security.evtx#2402` ✔
    4.  `cmd.exe /c mkdir C:\Users\Public\Documents\Informes` `Security.evtx#2414` ✔
    5.  `cmd.exe /c "echo Resumen trimestral de inventario> C:\Users\Public\Documents\Informes\resumen.txt"` `Security.evtx#2420` ✔
    6.  `tasklist.exe /v` `Security.evtx#2429` ✔
    7.  `reg.exe query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` `Security.evtx#2435` ✔
*   **10:49:44Z:** Fin de la ventana de análisis.

# 4. Configuración

*   **Servicio QEMU Guest Agent:** Instalado y configurado para arranque automático (`Start=2`) como `LocalSystem`. La ruta del ejecutable es `C:\Program Files\Qemu-ga\qemu-ga.exe` `SYSTEM#HKLM\SYSTEM\ControlSet001\Services\qemu-ga` ✔.
*   **Escritorio Remoto (RDP):** El servicio RDP-Tcp está habilitado (`fEnableWinStation=1`) en el puerto 3389 con autenticación de nivel de red (`UserAuthentication=1`) `SYSTEM#HKLM\SYSTEM\ControlSet001\Control\Terminal Server\WinStations\RDP-Tcp` ✔.
*   **Cuentas Locales:** El SAM contiene las cuentas estándar: Administrator, labadmin, DefaultAccount, Guest y WDAGUtilityAccount `SAM#SAM\SAM\Domains\Account\Users\Names` ✔.
*   **Winlogon:** Configurado para el usuario `labadmin` pero sin autologón activo (`AutoAdminLogon=0`) `SOFTWARE#HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` ✔.
*   **Persistencia (Run):** La clave `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` solo contiene `SecurityHealth` (última escritura 2024-04-01) `SOFTWARE#HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` ✔. Las claves `RunOnce` y `WOW6432Node\...\Run` están vacías `SOFTWARE#HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce` ✔.
*   **Image File Execution Options (IFEO):** Las subclaves revisadas (LSASS, svchost, etc.) contienen solo valores de mitigación estándar, sin valores `Debugger` sospechosos `SOFTWARE#HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\LSASS.exe` ✔.

# 5. Ausencias respaldadas por recuentos

*   **Ejecuciones sospechosas:** 0 procesos de `powershell`, `rundll32`, `certutil`, `mshta`, `wmic` o `net1` `Security.evtx#null` ✘.
*   **Comandos ofuscados:** 0 líneas de mando con el parámetro `-enc` (encoded command) `Security.evtx#null` ✘.
*   **Rutas de usuario/Temp:** 0 procesos creados desde rutas de `AppData`, `Temp`, `ProgramData` o `Users` `Security.evtx#null` ✘.
*   **Sesiones interactivas:** 0 logones de tipo 10 (RDP) o tipo 3 (Red) en la ventana `Security.evtx#null` ✘.
*   **Cambios de cuentas:** 0 eventos de creación, modificación o eliminación de cuentas (4720, 4726, etc.) `Security.evtx#null` ✘.
*   **Creación de servicios/tareas:** 0 eventos de creación de servicios (4697) o tareas programadas (4698) `Security.evtx#null` ✘.
*   **Fallos de autenticación:** 0 eventos 4625 (inicio de sesión fallido) `Security.evtx#null` ✘.
*   **Borrado de logs:** 0 eventos 1102 o 104 (borrado de registro de seguridad) `Security.evtx#null` ✘.
*   **Actividad PowerShell:** 0 eventos 4104 en el log PowerShell-Operational dentro de la ventana `PowerShell-Operational.evtx#null` ✘.

# 6. Incidentes

**I1: Ejecución de comandos de reconocimiento y escritura de archivos vía canal QEMU Guest Agent**

*   **Descripción:** Entre las 10:49:03Z y las 10:49:41Z, el servicio `qemu-ga.exe` ejecutó una secuencia de 7 comandos de línea de comandos. Estos comandos recopilaron información de identidad (`whoami`), red (`ipconfig`), sistema (`systeminfo`), procesos (`tasklist`) y configuración de persistencia (`reg query Run`), además de crear un directorio y escribir un archivo de texto en `C:\Users\Public\Documents\Informes`.
*   **Vector:** Canal de control hipervisor-huésped (QEMU Guest Agent). Los comandos fueron inyectados desde el host hacia la VM.
*   **Privilegios:** SYSTEM (S-1-5-18).
*   **Evidencia clave:**
    *   Inicio del servicio: `Security.evtx#2226` ✔
    *   Ejecución de `whoami`: `Security.evtx#2338` ✔
    *   Ejecución de `ipconfig`: `Security.evtx#2386` ✔
    *   Ejecución de `systeminfo`: `Security.evtx#2402` ✔
    *   Creación de directorio: `Security.evtx#2414` ✔
    *   Escritura de archivo: `Security.evtx#2420` ✔
    *   Listado de procesos: `Security.evtx#2429` ✔
    *   Consulta de registro: `Security.evtx#2435` ✔
*   **Confianza:** Alta.

# 7. Interpretaciones

*   **Naturaleza de la actividad:** La secuencia de comandos es coherente con técnicas de descubrimiento de host (MITRE ATT&CK T1033, T1016, T1082, T1057, T1012) y preparación de salida (*staging*) en una carpeta pública accesible. `Security.evtx#2338` ✔
*   **Origen de la ejecución:** Dado que no hubo sesiones de usuario (RDP, consola) y los procesos hijos de `qemu-ga.exe` son los únicos responsables, la actividad proviene del lado del hipervisor o de un orquestador que controla la cola de comandos del agente. `Security.evtx#2226` ✔
*   **Legitimidad del binario:** Los parámetros de `gspawn-win64-helper.exe` y la ruta de `qemu-ga.exe` coinciden con el comportamiento estándar del QEMU Guest Agent, lo que sugiere que no se trata de un binario suplantado con ese nombre, sino del uso legítimo del mecanismo de ejecución remota del agente para fines potencialmente maliciosos o de auditoría agresiva. `SYSTEM#HKLM\SYSTEM\ControlSet001\Services\qemu-ga` ✔
*   **Ausencia de persistencia:** La consulta a la clave `Run` fue solo de lectura. No se modificaron claves de registro, servicios ni tareas para asegurar la persistencia durante esta ventana. `SOFTWARE#HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` ✔

# 8. Preguntas abiertas

*   ¿Quién o qué lanzó las órdenes por el canal QEMU Guest Agent (hypervisor/host, orquestador de laboratorio o un actor externo)? Se necesitan los logs del host/hypervisor y la configuración de acceso a la consola de la VM.
*   ¿Es qemu-ga.exe un binario legítimo y firmado de QEMU Guest Agent o un agente sustituto? Requiere hash/firma del archivo en C:\Program Files\Qemu-ga\.
*   ¿Se creó realmente C:\Users\Public\Documents\Informes\resumen.txt y con qué contenido? Hacen falta MFT/$MFT, USN Journal o recolección del sistema de archivos.
*   ¿Qué ocurrió antes de 10:46:51Z (930 eventos fuera de ventana) y después de 10:49:44Z, especialmente los 9 eventos 4104 de PowerShell fuera de la ventana?
*   ¿Por qué vdagent.exe deja de relanzarse tras 10:47:32Z: fin del ciclo de sondeo normal del Spice Agent o cambio de estado?
*   ¿Hay conexiones de red salientes asociadas a la fase de reconocimiento (sin logs de red/Firewall no se puede comprobar)?