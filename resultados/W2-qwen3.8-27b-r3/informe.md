# Informe técnico de análisis forense

## 1. Resumen ejecutivo
Este documento constituye un apoyo al análisis técnico y **no es un dictamen pericial**. En la ventana de observación (aproximadamente 2,5 minutos, desde el arranque de `WS-LAB01$` hasta el inicio de la recolección), se ha identificado una secuencia de eventos iniciada por el QEMU Guest Agent (`qemu-ga.exe`) ejecutándose como `NT AUTHORITY\SYSTEM`. La secuencia incluye la creación de un directorio, la copia de un binario legítimo (`whoami.exe`) bajo un nuevo nombre (`labsync.exe`), la adición de dos valores de persistencia en la clave `Run` del Registro y la ejecución del binario renombrado. Aunque el contexto de máquina virtual y la nomenclatura sugieren un ejercicio de laboratorio, el patrón técnico es consistente con técnicas de persistencia y masquerading. No se han observado logons fallidos, actividad de red remota, creación de servicios ni uso de PowerShell en la ventana analizada.

## 2. Alcance y limitaciones
El análisis se limita a la ventana temporal de ~2,5 minutos correspondiente al arranque del sistema. La historia previa de la imagen está fuera de alcance. No se dispone de acceso al sistema de archivos, por lo que no es posible verificar los hashes de los binarios ni la existencia real de `helper.exe` en el disco. No se han proporcionado evidencias de red (firewall/netmon). Los eventos de `Application.evtx` no contienen campos útiles para el análisis.

## 3. Cronología de lo observado
*   **10:50:15**: Arranque del sistema `WS-LAB01$` y carga de procesos y servicios de Windows esperados (smss, csrss, wininit, services, lsass, svchost, Windows Defender, QEMU Guest Agent, Spice Agent, Virtio-Win) `Security.evtx#2067` ✔ válida, `Security.evtx#2075` ✔ válida, `Security.evtx#2078` ✔ válida, `Security.evtx#2079` ✔ válida, `Security.evtx#2222` ✔ válida, `Security.evtx#2236` ✔ válida, `Security.evtx#2226` ✔ válida.
*   **10:52:23.800**: Creación del directorio `C:\ProgramData\LabSync` mediante `cmd.exe /c mkdir`, con padre `gspawn-win64-helper.exe` `Security.evtx#2347` ✔ válida.
*   **10:52:29.398**: Copia de `C:\Windows\System32\whoami.exe` a `C:\ProgramData\LabSync\labsync.exe` mediante `cmd.exe /c copy /y`, con padre `gspawn-win64-helper.exe` `Security.evtx#2384` ✔ válida.
*   **10:52:34.996**: Adición del valor de registro `LabSync` (`C:\ProgramData\LabSync\labsync.exe`) en `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` mediante `reg.exe` `Security.evtx#2400` ✔ válida.
*   **10:52:40.595**: Adición del valor de registro `LabHelper` (`C:\ProgramData\LabSync\helper.exe`) en `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` mediante `reg.exe` `Security.evtx#2406` ✔ válida.
*   **10:52:46.201**: Ejecución de `C:\ProgramData\LabSync\labsync.exe` con padre `gspawn-win64-helper.exe` y usuario `NT AUTHORITY\SYSTEM` `Security.evtx#2412` ✔ válida.

## 4. Configuración
La clave `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` contiene, además del valor legítimo `SecurityHealth`, los siguientes valores añadidos durante la ventana de observación:
*   `LabSync` (REG_SZ): `C:\ProgramData\LabSync\labsync.exe` `SOFTWARE Run\LabSync` ✔ válida.
*   `LabHelper` (REG_SZ): `C:\ProgramData\LabSync\helper.exe` `SOFTWARE Run\LabHelper` ✔ válida.

El last-write de la clave es 2026-10-22T10:52:40.603Z, coincidente con el segundo `reg add` observado.

## 5. Ausencias respaldadas por recuentos
En la ventana analizada no se han detectado los siguientes eventos:
*   Logons fallidos (ID 4625): 0 `Security.evtx` ✔ válida.
*   Logons de red (ID 4624, tipo 3): 0 `Security.evtx` ✔ válida.
*   Logons interactivos remotos (ID 4624, tipo 10): 0 `Security.evtx` ✔ válida.
*   Cambios de cuentas/grupos (IDs 4720-4740): 0 `Security.evtx` ✔ válida.
*   Creación de servicios (IDs 4697/4698 en Security, ID 7045 en System): 0 `Security.evtx` ✔ válida, `System.evtx` ✔ válida.
*   Creación de procesos `powershell.exe` (ID 4688): 0 `Security.evtx` ✔ válida.
*   Eventos de PowerShell (ID 4104): 0 `PowerShell-Operational.evtx` ✔ válida.
*   Ejecución de `whoami.exe` (ID 4688): 0 `Security.evtx` ✔ válida.
*   Ejecución de `helper.exe` (ID 4688): 0 `Security.evtx` ✔ válida.

## 6. Incidentes
**I1: Secuencia de persistencia y ejecución de binario renombrado (LabSync) iniciada por QEMU Guest Agent**
*   **Descripción**: El QEMU Guest Agent (`qemu-ga.exe`, PID 0xc2c) lanza `gspawn-win64-helper.exe` que ejecuta 5 comandos encadenados como `NT AUTHORITY\SYSTEM` (SubjectLogonId 0x00000000000003e7): creación de directorio, copia de binario, dos adiciones al Registro y ejecución del binario `Security.evtx#2340` ✔ válida, `Security.evtx#2382` ✔ válida, `Security.evtx#2398` ✔ válida, `Security.evtx#2404` ✔ válida, `Security.evtx#2410` ✔ válida.
*   **Acciones específicas**:
    *   Creación de `C:\ProgramData\LabSync` `Security.evtx#2347` ✔ válida.
    *   Copia de `whoami.exe` a `labsync.exe` `Security.evtx#2384` ✔ válida.
    *   Persistencia `LabSync` en Registro `Security.evtx#2400` ✔ válida, `SOFTWARE Run\LabSync` ✔ válida.
    *   Persistencia `LabHelper` en Registro `Security.evtx#2406` ✔ válida, `SOFTWARE Run\LabHelper` ✔ válida.
    *   Ejecución de `labsync.exe` `Security.evtx#2412` ✔ válida.

## 7. Interpretaciones
La secuencia observada (renombrar un binario legítimo `whoami.exe` a un nombre nuevo, crear persistencia en la clave `Run` de `HKLM` y ejecutar el binario) es un patrón clásico de persistencia y masquerading `Security.evtx#2384` ✔ válida, `Security.evtx#2400` ✔ válida, `Security.evtx#2412` ✔ válida, `SOFTWARE Run\LabSync` ✔ válida. El origen de la acción es el QEMU Guest Agent, lo que sugiere que la instrucción provino del hipervisor. Dado el contexto de máquina virtual (presencia de qemu-ga, Spice Agent, Virtio-Win) y la nomenclatura 'LabSync', es compatible con un ejercicio de laboratorio o prueba de persistencia. Sin embargo, la evidencia técnica por sí sola no demuestra intención maliciosa ni la descarta completamente si el canal de gestión no es de confianza.

## 8. Preguntas abiertas
*   ¿De dónde proviene `C:\ProgramData\LabSync\helper.exe`? Está referenciado en la clave Run (LabHelper) pero no se observa su creación ni su ejecución dentro de la ventana.
*   ¿Qué hace `labsync.exe` en ejecución? No se observan procesos hijos ni actividad asociada dentro de la ventana; se necesitaría análisis del binario y de red.
*   ¿Quién controla el canal QEMU Guest Agent (`qemu-ga.exe`)? Determinar si el operador de la hipervisor es de confianza es clave para clasificar la secuencia como benigna (laboratorio) o maliciosa.
*   ¿Se produjo actividad similar en arranques anteriores? La ventana solo cubre este arranque; la historia previa está fuera de alcance.