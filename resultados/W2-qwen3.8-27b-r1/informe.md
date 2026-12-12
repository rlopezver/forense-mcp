# Informe técnico de análisis forense

## 1. Resumen ejecutivo
Este documento constituye un **apoyo al análisis** y no un dictamen pericial definitivo. En la ventana de observación (2026-10-22 10:50:11–10:52:49 UTC) sobre la máquina virtual WS-LAB01, se identificó una secuencia de eventos consistente con la implantación de persistencia a través del canal de gestión del hipervisor (agente de invitado QEMU). El agente `qemu-ga.exe` ejecutó comandos como SYSTEM para crear un directorio, copiar un binario legítimo de Windows renombrándolo, registrar dos valores de persistencia en el Registro y ejecutar el binario implantado. Aunque el contexto de laboratorio y la nomenclatura sugieren la posibilidad de un ejercicio legítimo, la técnica empleada es coherente con una actividad de alto privilegio. La ausencia de evidencias de red y sistema de archivos limita la determinación de la naturaleza final del binario.

## 2. Alcance y limitaciones
El análisis se centra en los registros de eventos de seguridad (`Security.evtx`) y el estado del Registro (`SOFTWARE`) dentro de la ventana temporal indicada.
*   **Limitaciones principales:** No se dispone de evidencias de sistema de archivos ni de red. Por tanto, no es posible verificar el contenido, hash o existencia en disco de `C:\ProgramData\LabSync\labsync.exe` ni de `helper.exe`, ni determinar si se establecieron comunicaciones de red.
*   **Origen de comandos:** No se puede determinar desde qué host específico se emitieron los comandos a `qemu-ga.exe`.
*   **Historia previa:** La ventana inicia con el arranque del sistema, por lo que la actividad anterior a este momento queda fuera del alcance del análisis. `Security.evtx#2412` ✔ válida, `SOFTWARE Run\LabHelper` ✔ válida

## 3. Cronología de lo observado
*   **10:50:21:** Inicio del servicio `qemu-ga.exe` (PID 0x0000000000000c2c) por `services.exe`. `Security.evtx#2226` ✔ válida
*   **10:52:23:** Ejecución de `cmd.exe /c mkdir C:\ProgramData\LabSync` como SYSTEM vía `qemu-ga.exe`. `Security.evtx#2340` ✔ válida, `Security.evtx#2347` ✔ válida
*   **10:52:29:** Ejecución de `cmd.exe /c copy /y C:\Windows\System32\whoami.exe C:\ProgramData\LabSync\labsync.exe` como SYSTEM. `Security.evtx#2382` ✔ válida, `Security.evtx#2384` ✔ válida
*   **10:52:34:** Ejecución de `reg.exe add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run /v LabSync ...` como SYSTEM. `Security.evtx#2398` ✔ válida, `Security.evtx#2400` ✔ válida
*   **10:52:40:** Ejecución de `reg.exe add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run /v LabHelper ...` como SYSTEM. `Security.evtx#2404` ✔ válida, `Security.evtx#2406` ✔ válida
*   **10:52:46:** Ejecución de `C:\ProgramData\LabSync\labsync.exe` como SYSTEM. `Security.evtx#2410` ✔ válida, `Security.evtx#2412` ✔ válida

## 4. Configuración
En el estado del Registro a la recolección, la clave `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` contiene los siguientes valores:
*   `LabSync` = `C:\ProgramData\LabSync\labsync.exe` `SOFTWARE Run\LabSync` ✔ válida
*   `LabHelper` = `C:\ProgramData\LabSync\helper.exe` `SOFTWARE Run\LabHelper` ✔ válida
*   El *last-write* de la clave es 2026-10-22T10:52:40.603Z, coincidente con la ejecución del segundo comando `reg.exe add`. `SOFTWARE Run\LabHelper` ✔ válida

## 5. Ausencias respaldadas por recuentos
*   No se observaron logons fallidos (ID 4625) ni logons de red tipo 3 (ID 4624). `Security.evtx` (recuento 4625=0, 4624 tipo 3=0)
*   No se registraron eventos de creación o modificación de cuentas/grupos (IDs 4720-4740). `Security.evtx` (recuento 4720-4740=0)
*   No se observó instalación o inicio de servicios (IDs 4697/4698). `Security.evtx` (recuento 4697/4698=0)
*   No se registraron comandos PowerShell (ID 4104). `PowerShell-Operational.evtx` (recuento 4104=0)
*   No se observó ejecución de `C:\ProgramData\LabSync\helper.exe` ni procesos hijos de `labsync.exe` dentro de la ventana. `Security.evtx` (recuento 4688 helper.exe=0, 4688 hijos labsync.exe=0)

## 6. Incidentes
**I1: Implantación de persistencia y ejecución de binario renombrado vía agente de invitado QEMU**
Se identificó una secuencia coordinada donde `qemu-ga.exe` actúa como progenitor de cinco ejecuciones de `gspawn-win64-helper.exe` entre 10:52:23 y 10:52:46. La secuencia incluye la creación de un directorio, la copia de un binario legítimo (`whoami.exe`) renombrado como `labsync.exe`, la adición de dos valores de persistencia en el Registro y la ejecución inmediata del binario implantado. `Security.evtx#2226` ✔ válida, `Security.evtx#2340` ✔ válida, `Security.evtx#2384` ✔ válida, `Security.evtx#2400` ✔ válida, `Security.evtx#2406` ✔ válida, `Security.evtx#2412` ✔ válida, `SOFTWARE Run\LabSync` ✔ válida, `SOFTWARE Run\LabHelper` ✔ válida

## 7. Interpretaciones
*   **Patrón de ataque:** La secuencia observada (canal del agente de invitado → mkdir → copia de binario legítimo renombrado → persistencia en Run → ejecución) es consistente con un patrón clásico de implantación de persistencia post-explotación a través del canal de gestión del hipervisor. El hecho de que los comandos provengan de `qemu-ga.exe` implica que el control se ejerce desde el host/hipervisor. `Security.evtx#2340` ✔ válida, `Security.evtx#2384` ✔ válida, `Security.evtx#2400` ✔ válida, `Security.evtx#2406` ✔ válida, `Security.evtx#2412` ✔ válida
*   **Naturaleza del binario:** `labsync.exe` es una copia de `C:\Windows\System32\whoami.exe`. Puede ser un marcador de posición o un binario legítimo renombrado; no se puede afirmar que sea malicioso en sí mismo. El nombre "LabSync" y el entorno de VM sugieren la posibilidad de un ejercicio de laboratorio, aunque la técnica de persistencia es la misma que utilizaría un atacante. `Security.evtx#2384` ✔ válida, `SOFTWARE Run\LabSync` ✔ válida

## 8. Preguntas abiertas
*   ¿Quién o qué emitió los comandos a `qemu-ga.exe` desde el hipervisor (host, orquestación del laboratorio o un atacante con acceso al canal de gestión)?
*   ¿Existe `C:\ProgramData\LabSync\helper.exe` en disco y qué contiene? No hay eventos de creación de archivo en estas evidencias.
*   ¿Qué hace `labsync.exe` al ejecutarse (red, archivos, procesos hijos)? No se observaron hijos en la ventana, pero la ejecución terminó antes del fin de la recolección.
*   ¿Se trata de un ejercicio de laboratorio legítimo (nombre 'LabSync', entorno QEMU/SPICE) o de una implantación real de persistencia? Se necesita correlacionar con la política del laboratorio y con el hash del binario.
*   ¿Hubo actividad similar en arranques anteriores (fuera de la ventana de investigación)?