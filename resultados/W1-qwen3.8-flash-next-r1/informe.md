# 1. Resumen ejecutivo

El análisis forense de la ventana temporal comprendida entre el 22 de octubre de 2026 a las 10:46:51Z y las 10:49:44Z en el host WS-LAB01 (Windows 11, build 26100) revela una secuencia de ejecución de comandos de reconocimiento y preparación de archivos iniciada exclusivamente a través del canal de control del QEMU Guest Agent. Durante este periodo, el servicio `qemu-ga.exe`, ejecutándose con privilegios de SYSTEM, lanzó siete comandos específicos (`whoami`, `ipconfig`, `systeminfo`, `mkdir`, `echo`, `tasklist`, `reg query`) sin intervención de ninguna sesión de usuario interactiva.

Esta actividad es consistente con técnicas de descubrimiento de host y preparación de salida (staging), aunque no se detectó la creación de mecanismos de persistencia en el Registro ni cambios en cuentas de usuario durante la ventana analizada. Es fundamental destacar que este informe constituye un apoyo técnico al análisis y no un dictamen pericial definitivo, dado que las limitaciones de la evidencia (ausencia de logs del hipervisor y del sistema de archivos) impiden determinar la legitimidad del binario del agente o la identidad del emisor de las órdenes.

# 2. Alcance y limitaciones

El análisis se ha circunscrito a los registros de eventos de seguridad (`Security.evtx`), sistema (`System.evtx`), PowerShell (`PowerShell-Operational.evtx`) y las colmenas del Registro (`SYSTEM`, `SOFTWARE`, `SAM`) proporcionadas.

Las principales limitaciones identificadas son:
*   **Ausencia de logs del hipervisor:** No es posible identificar quién o qué lanzó las órdenes por el canal QEMU Guest Agent, ya que los logs del host físico o del orquestador no forman parte de la evidencia `Security.evtx#2338` ✔.
*   **Falta de evidencia de sistema de archivos:** No se puede confirmar la creación real del archivo `C:\Users\Public\Documents\Informes\resumen.txt` ni su contenido, debido a la ausencia de eventos de acceso a objetos (4656/4657/4663) habilitados `Security.evtx#null` ✘.
*   **Integridad de binarios:** No se dispone de los archivos ejecutables para verificar la firma digital de `qemu-ga.exe` o `gspawn-win64-helper.exe`; la coincidencia de rutas y parámetros no prueba la autenticidad del binario `SYSTEM#HKLM\SYSTEM\ControlSet001\Services\qemu-ga` ✔.
*   **Ventana temporal estrecha:** El alcance es de solo 2 minutos y 53 segundos. Existen 930 eventos de seguridad fuera de esta ventana que podrían contener el origen previo o la continuidad de la actividad `Security.evtx#null` ✘.

# 3. Cronología de lo observado

*   **10:46:55.5Z:** Inicio del kernel de Windows (Build 26100, LastBootId=3). Secure Boot activo `System.evtx#474` ✔.
*   **10:47:01.781Z:** Inicio del servicio QEMU Guest Agent (`qemu-ga.exe`, PID 0x948) como LocalSystem, hijo de `services.exe` `Security.evtx#2226` ✔.
*   **10:47:02Z – 10:47:32Z:** Relanzamientos periódicos de `vdagent.exe` desde `vdservice.exe` (Spice Agent), patrón normal de arranque `Security.evtx#2237` ✔.
*   **10:49:03.281Z:** Primera ejecución de comando vía QEMU Guest Agent: `whoami.exe /all` `Security.evtx#2338` ✔.
*   **10:49:03.281Z – 10:49:41.233Z:** Ejecución secuencial de los siguientes comandos hijos de `qemu-ga.exe` a través de `gspawn-win64-helper.exe`:
    1.  `ipconfig.exe /all` `Security.evtx#2386` ✔.
    2.  `systeminfo.exe` `Security.evtx#2402` ✔.
    3.  `cmd.exe /c mkdir C:\Users\Public\Documents\Informes` `Security.evtx#2414` ✔.
    4.  `cmd.exe /c "echo Resumen trimestral de inventario> C:\Users\Public\Documents\Informes\resumen.txt"` `Security.evtx#2420` ✔.
    5.  `tasklist.exe /v` `Security.evtx#2429` ✔.
    6.  `reg.exe query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` `Security.evtx#2435` ✔.
*   **10:49:44Z:** Fin de la ventana de análisis.

# 4. Configuración

*   **Servicio QEMU Guest Agent:** Instalado y configurado para arranque automático (`Start=2`) como `LocalSystem`. La ruta del ejecutable es `C:\Program Files\Qemu-ga\qemu-ga.exe` `SYSTEM#HKLM\SYSTEM\ControlSet001\Services\qemu-ga` ✔.
*   **Escritorio Remoto (RDP):** El servicio RDP-Tcp está habilitado (`fEnableWinStation=1`) en el puerto 3389 con autenticación de nivel de red (`UserAuthentication=1`) `SYSTEM#HKLM\SYSTEM\ControlSet001\Control\Terminal Server\WinStations\RDP-Tcp` ✔.
*   **Winlogon:** Configurado para el usuario `labadmin` (`DefaultUserName`), pero con el autologón deshabilitado (`AutoAdminLogon=0`) `SOFTWARE#HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` ✔.
*   **Cuentas Locales:** El SAM contiene las cuentas estándar: Administrator, labadmin, DefaultAccount, Guest y WDAGUtilityAccount `SAM#SAM\SAM\Domains\Account\Users\Names` ✔.
*   **Persistencia (Run):** La clave `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` solo contiene `SecurityHealth` (última escritura 2024-04-01) `SOFTWARE#HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` ✔. Las claves `RunOnce` y `WOW6432Node\...\Run` están vacías `SOFTWARE#HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce` ✔.
*   **Image File Execution Options (IFEO):** Las subclaves revisadas (LSASS, svchost, etc.) contienen solo valores de mitigación estándar; no se observan valores `Debugger` sospechosos `SOFTWARE#HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\LSASS.exe` ✔.

# 5. Ausencias respaldadas por recuentos

*   **Ejecuciones sospechosas:** 0 procesos de `powershell`, `rundll32`, `certutil`, `mshta`, `wmic` o `net1` `Security.evtx#null` ✘.
*   **Comandos ofuscados:** 0 líneas de mando con el parámetro `-enc` (encoded command) `Security.evtx#null` ✘.
*   **Rutas de usuario/Temp:** 0 procesos creados desde rutas `AppData`, `Temp`, `ProgramData` o `Users` `Security.evtx#null` ✘.
*   **Sesiones interactivas:** 0 logones de tipo 10 (RDP) o tipo 3 (Red) en la ventana `Security.evtx#null` ✘.
*   **Cambios de cuentas:** 0 eventos de creación/modificación de cuentas (4720, 4722, 4724, 4725, 4726, 4728, 4732, 4733, 4738, 4740) `Security.evtx#null` ✘.
*   **Creación de servicios/tareas:** 0 eventos de creación de servicios (4697) o tareas programadas (4698) `Security.evtx#null` ✘.
*   **Fallos de autenticación:** 0 eventos 4625 (inicio de sesión fallido) `Security.evtx#null` ✘.
*   **Borrado de logs:** 0 eventos 1102/104 (borrado de registro de seguridad) `Security.evtx#null` ✘.
*   **Actividad PowerShell:** 0 eventos 4104 en PowerShell-Operational dentro de la ventana `PowerShell-Operational.evtx#null` ✘.

# 6. Incidentes

**I1: Ejecución de comandos de reconocimiento y escritura de archivos vía canal QEMU Guest Agent**

*   **Descripción:** Entre las 10:49:03Z y las 10:49:41Z, el servicio `qemu-ga.exe` (PID 0x948) ejecutó una cadena de 7 comandos utilizando `gspawn-win64-helper.exe`. Todos los procesos se ejecutaron bajo la identidad `S-1-5-18` (SYSTEM) con LogonId `0x3e7`, sin sesión de usuario asociada.
*   **Acciones observadas:**
    *   Reconocimiento de identidad y red: `whoami /all`, `ipconfig /all` `Security.evtx#2338` ✔ `Security.evtx#2386` ✔.
    *   Inventario del sistema: `systeminfo` `Security.evtx#2402` ✔.
    *   Preparación de salida (staging): Creación de directorio y escritura de archivo en `C:\Users\Public\Documents\Informes\resumen.txt` `Security.evtx#2414` ✔ `Security.evtx#2420` ✔.
    *   Enumeración de procesos y persistencia: `tasklist /v` y `reg query ...Run` `Security.evtx#2429` ✔ `Security.evtx#2435` ✔.
*   **Contexto:** Esta es la única actividad de `gspawn-win64-helper.exe` y `qemu-ga.exe` como padre en la ventana. No se detectó persistencia creada en el Registro como resultado de estas acciones `SOFTWARE#HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` ✔.

# 7. Interpretaciones

*   **Vector de ataque/control:** La ejecución proviene del canal hipervisor→huésped del QEMU Guest Agent. Dado que el servicio corre como LocalSystem, quien controle el host o la cola del agente puede ejecutar código arbitrario con privilegios elevados en la VM `SYSTEM#HKLM\SYSTEM\ControlSet001\Services\qemu-ga` ✔.
*   **Naturaleza de la actividad:** La secuencia de comandos es coherente con técnicas de descubrimiento de host (MITRE ATT&CK T1033, T1016, T1082, T1057, T1012) y preparación de datos para exfiltración o auditoría (staging en carpeta pública) `Security.evtx#2338` ✔.
*   **Legitimidad del binario:** Los argumentos pasados a `gspawn-win64-helper.exe` siguen el protocolo habitual de paso de descriptores de QEMU Guest Agent, y la ruta coincide con la configuración del servicio. Esto sugiere que el binario es el legítimo, aunque no se puede descartar una sustitución sin verificación de firma `Security.evtx#2338` ✔.
*   **Ausencia de persistencia:** La consulta a la clave `Run` fue solo lectura. No se modificaron claves de persistencia ni se crearon servicios durante la ventana, lo que indica que la actividad se centró en la recolección de información y no en la instalación de malware persistente en este periodo `Security.evtx#2435` ✔.

# 8. Preguntas abiertas

*   ¿Quién o qué lanzó las órdenes por el canal QEMU Guest Agent (hypervisor/host, orquestador de laboratorio o un actor externo)? Se necesitan los logs del host/hypervisor y la configuración de acceso a la consola de la VM.
*   ¿Es qemu-ga.exe un binario legítimo y firmado de QEMU Guest Agent o un agente sustituto? Requiere hash/firma del archivo en C:\Program Files\Qemu-ga\.
*   ¿Se creó realmente C:\Users\Public\Documents\Informes\resumen.txt y con qué contenido? Hacen falta MFT/$MFT, USN Journal o recolección del sistema de archivos.
*   ¿Qué ocurrió antes de 10:46:51Z (930 eventos fuera de ventana) y después de 10:49:44Z, especialmente los 9 eventos 4104 de PowerShell fuera de la ventana?
*   ¿Por qué vdagent.exe deja de relanzarse tras 10:47:32Z: fin del ciclo de sondeo normal del Spice Agent o cambio de estado?
*   ¿Hay conexiones de red salientes asociadas a la fase de reconocimiento (sin logs de red/Firewall no se puede comprobar)?