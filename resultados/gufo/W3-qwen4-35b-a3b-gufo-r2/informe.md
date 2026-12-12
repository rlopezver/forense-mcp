# Informe forense técnico — Caso caso-add3512f

## 1. Resumen ejecutivo

Este informe constituye un **apoyo al análisis** y no un dictamen pericial. Documenta la actividad observada en el equipo WS-LAB01 durante la ventana de investigación comprendida entre el 2026-10-22T15:22:28Z y las 15:25:19Z. En dicha ventana se registró el arranque normal del equipo (máquina virtual QEMU) seguido de una secuencia en apenas 37 segundos que incluye la creación de una cuenta local denominada «soporte» con contraseña débil, su ascenso inmediato al grupo Builtin\Administrators y la validación funcional de sus credenciales mediante intentos de inicio de sesión fallidos y uno exitoso con privilegios administrativos. Toda la secuencia fue originada por qemu-ga.exe actuando como SYSTEM, lo que indica ejecución de comandos inyectados a través del canal del guest agent del hipervisor. El patrón es compatible tanto con una operación maliciosa de creación de cuenta de respaldo como con un aprovisionamiento automatizado legítimo; sin evidencia adicional no puede afirmarse malware.

---

## 2. Alcance y limitaciones

Las evidencias analizadas provienen exclusivamente de los registros Security.evtx, PowerShell-Operational.evtx y la colmena SOFTWARE del Registro de Windows. No se dispone de Sysmon, registros de red ni logs del hipervisor `Security.evtx#2459` ✔ válida. La ventana temporal termina en 15:25:19Z, apenas 4 segundos después del logon exitoso de la cuenta «soporte», por lo que cualquier actividad posterior queda fuera de alcance `Security.evtx#2459` ✔ válida. Tampoco se examinaron otras colmenas del Registro distintas de HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run, ni se evaluaron artefactos creados antes de la ventana de investigación.

---

## 3. Cronología de lo observado

| Hora (UTC) | Evento | Referencia |
|---|---|---|
| 15:22:32Z – 15:22:45Z | Arranque del equipo: creación de procesos típicos (smss.exe, csrss.exe, wininit.exe, services.exe, lsass.exe, winlogon.exe) e inicios de sesión de servicio de SYSTEM/NETWORK SERVICE/LOCAL SERVICE | `Security.evtx#2070` ✔ válida, `Security.evtx#2075` ✔ válida, `Security.evtx#2078` ✔ válida, `Security.evtx#2079` ✔ válida, `Security.evtx#2082` ✔ válida |
| Durante el arranque | Inicio de servicios propios de máquina virtual: qemu-ga.exe (QEMU Guest Agent), vdservice.exe/vdagent.exe (Spice Agent), blnsvr.exe (Virtio-Win Balloon) | `Security.evtx#2226` ✔ válida, `Security.evtx#2227` ✔ válida, `Security.evtx#2237` ✔ válida |
| 15:24:38Z | qemu-ga.exe (SYSTEM, SubjectLogonId 0x3e7) lanza vía gspawn-win64-helper.exe el comando `net.exe user soporte Lab-Pass-2026! /add "/comment:Cuenta de soporte"`. Se crea la cuenta local WS-LAB01\soporte (SID S-1-5-21-1848154820-513259857-2290111890-1002). Eventos 4720 (creación) y 4722 (habilitación) | `Security.evtx#2333` ✔ válida, `Security.evtx#2335` ✔ válida, `Security.evtx#2339` ✔ válida, `Security.evtx#2340` ✔ válida |
| 15:24:44Z | Se añade la cuenta «soporte» al grupo local Builtin\Administrators mediante `net.exe localgroup Administrators soporte /add`. Evento 4732 | `Security.evtx#2392` ✔ válida, `Security.evtx#2395` ✔ válida |
| 15:24:49Z – 15:25:08Z | Tres comandos `powershell.exe -NoProfile` invocan LogonUser de advapi32.dll con contraseñas erróneas («wrong-1», «wrong-2», «wrong-3») para el usuario «soporte». Se registran tres eventos 4625 type 3 substatus 0xc000006a (contraseña incorrecta) | `Security.evtx#2411` ✔ válida, `Security.evtx#2418` ✔ válida, `Security.evtx#2425` ✔ válida, `Security.evtx#2431` ✔ válida, `Security.evtx#2438` ✔ válida, `Security.evtx#2444` ✔ válida, `PowerShell-Operational.evtx#28` ✔ válida, `PowerShell-Operational.evtx#34` ✔ válida, `PowerShell-Operational.evtx#40` ✔ válida |
| 15:25:15Z | Un cuarto comando powershell.exe valida la contraseña correcta «Lab-Pass-2026!» para «soporte»: evento 4648 (credenciales explícitas), 4624 type 3 exitoso (logon id 0x738fe) y 4672 con privilegios administrativos (SeDebugPrivilege, SeTakeOwnershipPrivilege, etc.) | `Security.evtx#2451` ✔ válida, `Security.evtx#2458` ✔ válida, `Security.evtx#2459` ✔ válida, `Security.evtx#2460` ✔ válida, `PowerShell-Operational.evtx#46` ✔ válida |

---

## 4. Configuración

La clave de Registro `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` solo contiene el valor «SecurityHealth» (SecurityHealthSystray.exe), cuya última escritura data del 2024-04-01, anterior a la ventana de investigación `SOFTWARE Run\SecurityHealth` ✔ válida. No se observó ninguna adición a esta clave durante el incidente.

---

## 5. Ausencias respaldadas por recuentos

- **Servicios nuevos:** el recuento de eventos 4697/4698 en Security.evtx dentro de la ventana arroja **0 eventos**. No se creó ni modificó ningún servicio.
- **Tareas programadas no estándar:** los únicos eventos 4702 observados corresponden a tareas conocidas de Microsoft (WwanSvc\OobeDiscovery, UpdateOrchestrator, CertificateServicesClient, SoftwareProtectionPlatform) `Security.evtx#2261` ✔ válida, `Security.evtx#2371` ✔ válida.
- **Persistencia por Run key:** no se añadió ningún valor nuevo a la clave Run durante la ventana `SOFTWARE Run\SecurityHealth` ✔ válida.

---

## 6. Incidentes

### I1 — Creación, elevación y validación de la cuenta local «soporte» con privilegios administrativos a través del QEMU Guest Agent

**Observado:** En apenas 37 segundos (15:24:38Z – 15:25:15Z) se ejecutó una secuencia completa compuesta por cuatro pasos:

1. **Creación de cuenta** (`Security.evtx#2335` ✔ válida): qemu-ga.exe, actuando como SYSTEM (SubjectLogonId 0x3e7), lanzó `net.exe user soporte Lab-Pass-2026! /add "/comment:Cuenta de soporte"` a través de gspawn-win64-helper.exe. La cuenta quedó habilitada inmediatamente (`Security.evtx#2339` ✔ válida, `Security.evtx#2340` ✔ válida).

2. **Elevación a administrador** (`Security.evtx#2395` ✔ válida): se añadió «soporte» al grupo Builtin\Administrators mediante `net.exe localgroup Administrators soporte /add` (`Security.evtx#2392` ✔ válida).

3. **Validación con credenciales erróneas** (`Security.evtx#2411` ✔ válida – `Security.evtx#2444` ✔ válida): tres invocaciones de `powershell.exe -NoProfile` llamaron a LogonUser con contraseñas deliberadamente incorrectas, generando tres eventos 4625 type 3 con substatus 0xc000006a (`PowerShell-Operational.evtx#28` ✔ válida, `PowerShell-Operational.evtx#34` ✔ válida, `PowerShell-Operational.evtx#40` ✔ válida).

4. **Validación con credencial correcta** (`Security.evtx#2451` ✔ válida – `Security.evtx#2460` ✔ válida): un cuarto comando powershell.exe autenticó a «soporte» con la contraseña real «Lab-Pass-2026!», produciendo un logon tipo 3 exitoso (logon id 0x738fe) con asignación de privilegios administrativos completos (`PowerShell-Operational.evtx#46` ✔ válida).

**Exposición de credenciales:** La contraseña «Lab-Pass-2026!» quedó expuesta en texto claro tanto en la línea de comandos de net.exe (`Security.evtx#2335` ✔ válida) como en los script blocks 4104 de PowerShell (`PowerShell-Operational.evtx#46` ✔ válida).

**Linaje:** Todos los comandos se originaron en qemu-ga.exe (`C:\Program Files\Qemu-ga\qemu-ga.exe`) operando como SYSTEM, lo que confirma que fueron inyectados desde el hipervisor a través del canal del guest agent, no por un usuario interactivo (`Security.evtx#2333` ✔ válida, `Security.evtx#2335` ✔ válida, `Security.evtx#2392` ✔ válida, `Security.evtx#2411` ✔ válida, `Security.evtx#2451` ✔ válida).

**Activos no encontrados:** No se detectaron mecanismos de persistencia adicionales (servicios, tareas programadas no estándar, Run keys) dentro de la ventana analizada.

---

## 7. Interpretaciones

> **Nota:** lo que sigue son interpretaciones del analista sobre lo observado, no hechos probados.

La combinación de cuenta local recién creada con contraseña débil, ascenso inmediato a Administrators y validación sistemática con intentos fallidos seguidos de uno exitoso es un patrón típico de creación de cuenta de respaldo o puerta trasera por un actor con control del hipervisor o del guest agent `Security.evtx#2335` ✔ válida, `Security.evtx#2395` ✔ válida, `Security.evtx#2418` ✔ válida, `Security.evtx#2459` ✔ válida.

Sin embargo, el comentario «/comment:Cuenta de soporte» y la metodología de validación paso a paso también son compatibles con un procedimiento de aprovisionamiento automatizado legítimo de una cuenta de soporte técnico. La contraseña «Lab-Pass-2026!» cumple requisitos de complejidad mínima pero es predecible y ha quedado expuesta en múltiples logs.

El uso de qemu-ga.exe como vector de ejecución sitúa el origen de las instrucciones fuera del sistema operativo invitado, en el nivel del hipervisor, lo que reduce la superficie de detección desde el propio invitado. Sin logs del hipervisor no puede determinarse si el acceso al guest agent fue legítimo o comprometido.

**Confianza global de la interpretación: media.** No puede afirmarse malware ni descartarse sin evidencia adicional.

---

## 8. Preguntas abiertas

- ¿Quién o qué sistema emitió los comandos a través de qemu-ga.exe (acceso al hipervisor/canal guest agent)?
- ¿La cuenta «soporte» fue creada por un procedimiento legítimo de aprovisionamiento o por un actor malicioso con acceso al hipervisor?
- ¿Se utilizó la cuenta «soporte» para actividad posterior a 15:25:19Z (fuera de la ventana de investigación)?
- ¿Existen artefactos de persistencia adicionales (tareas programadas, Run keys en otras colmenas, servicios) creados antes de la ventana?