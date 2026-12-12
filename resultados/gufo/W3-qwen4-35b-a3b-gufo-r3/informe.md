# Informe forense técnico — Caso `caso-add3512f`

## 1. Resumen ejecutivo

Este informe constituye **apoyo al análisis** y no un dictamen pericial. Documenta la actividad observada en el equipo WS-LAB01 durante la ventana de investigación comprendida entre el **2026-10-22T15:22:28Z y las 15:25:19Z**. Dentro de dicha ventana se registró el arranque normal del equipo (máquina virtual QEMU) seguido de una secuencia de creación de una cuenta local denominada `soporte`, su ascenso inmediato al grupo Builtin\Administrators y la validación funcional de sus credenciales mediante intentos de inicio de sesión fallidos y uno exitoso, todo originado a través del QEMU Guest Agent actuando como SYSTEM. No se detectaron mecanismos de persistencia adicionales dentro de la ventana analizada. La naturaleza legítima o maliciosa de la actividad no puede determinarse con la evidencia disponible.

---

## 2. Alcance y limitaciones

- **Ventana temporal**: 2026-10-22T15:22:28Z – 15:25:19Z (≈2 minutos 51 segundos).
- **Equipo analizado**: WS-LAB01, máquina virtual con QEMU guest agent y Spice Agent.
- **Fuentes de evidencia disponibles**: Security.evtx, PowerShell-Operational.evtx, colmena SOFTWARE del Registro.
- **Limitaciones identificadas**:
  - No se dispone de registros Sysmon, por lo que no existe telemetría detallada de procesos, conexiones de red ni creaciones de ficheros.
  - No se incluyen registros de red ni logs del hipervisor, impidiendo determinar quién emitió los comandos a través de qemu-ga.exe ni si hubo movimiento lateral posterior.
  - La ventana termina apenas 4 segundos después del logon exitoso de `soporte`, por lo que cualquier actividad posterior queda fuera de alcance. `Security.evtx#2459` ✔ válida

---

## 3. Cronología de lo observado

| Hora (UTC) | Evento | Evidencia | Validez |
|---|---|---|---|
| 15:22:32Z – 15:22:45Z | Arranque del equipo: creación de procesos típicos (smss.exe, csrss.exe, wininit.exe, services.exe, lsass.exe, winlogon.exe) e inicios de sesión de servicio de SYSTEM/NETWORK SERVICE/LOCAL SERVICE. | `Security.evtx#2070`, `Security.evtx#2075`, `Security.evtx#2078`, `Security.evtx#2079`, `Security.evtx#2082` | ✔ válida |
| Durante el arranque | Inicio de servicios propios de máquina virtual: qemu-ga.exe (QEMU guest agent), vdservice.exe/vdagent.exe (Spice Agent), blnsvr.exe (Virtio-Win Balloon). | `Security.evtx#2226`, `Security.evtx#2227`, `Security.evtx#2237` | ✔ válida |
| 15:24:38Z | qemu-ga.exe (SYSTEM, SubjectLogonId 0x3e7) lanza vía gspawn-win64-helper.exe el comando `net.exe user soporte Lab-Pass-2026! /add "/comment:Cuenta de soporte"`. Se crea la cuenta local WS-LAB01\soporte (SID S-1-5-21-1848154820-513259857-2290111890-1002). Eventos 4720 (creación) y 4722 (habilitación). Sujeto: WS-LAB01$ (SYSTEM). | `Security.evtx#2333`, `Security.evtx#2335`, `Security.evtx#2339`, `Security.evtx#2340` | ✔ válida |
| 15:24:44Z | Se añade la cuenta `soporte` al grupo local Builtin\Administrators mediante `net.exe localgroup Administrators soporte /add`. Evento 4732. | `Security.evtx#2392`, `Security.evtx#2395` | ✔ válida |
| 15:24:49Z – 15:25:08Z | Tres comandos `powershell.exe -NoProfile` invocan LogonUser de advapi32.dll con contraseñas erróneas (`wrong-1`, `wrong-2`, `wrong-3`) para el usuario `soporte`. Se registran tres inicios de sesión fallidos (evento 4625, type 3, substatus 0xc000006a = contraseña incorrecta). | `Security.evtx#2411`, `Security.evtx#2418`, `Security.evtx#2425`, `Security.evtx#2431`, `Security.evtx#2438`, `Security.evtx#2444`, `PowerShell-Operational.evtx#28`, `PowerShell-Operational.evtx#34`, `PowerShell-Operational.evtx#40` | ✔ válida |
| 15:25:15Z | Un cuarto comando powershell.exe valida la contraseña correcta `Lab-Pass-2026!` para `soporte`: se registran evento 4648 (credenciales explícitas), 4624 type 3 exitoso (logon id 0x738fe) y 4672 con asignación de privilegios administrativos (SeDebugPrivilege, SeTakeOwnershipPrivilege, etc.) para WS-LAB01\soporte. | `Security.evtx#2451`, `Security.evtx#2458`, `Security.evtx#2459`, `Security.evtx#2460`, `PowerShell-Operational.evtx#46` | ✔ válida |

---

## 4. Configuración

- **Run key HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run**: contiene únicamente el valor `SecurityHealth` (SecurityHealthSystray.exe). Su última escritura data del 2024-04-01, anterior a la ventana de investigación. No se añadió ninguna entrada de persistencia por Run key durante el incidente. `SOFTWARE Run\SecurityHealth` ✔ válida

---

## 5. Ausencias respaldadas por recuentos

- **Servicios nuevos**: el recuento de eventos 4697/4698 en Security.evtx sin filtros devuelve **0 eventos** dentro de la ventana. No se observó creación ni modificación de servicios. *(count_query: count_events Security.evtx event_ids=[4697,4698] → 0)*
- **Tareas programadas no estándar**: los eventos 4702 registrados corresponden exclusivamente a tareas conocidas de Microsoft (WwanSvc\OobeDiscovery, UpdateOrchestrator, CertificateServicesClient, SoftwareProtectionPlatform). `Security.evtx#2261`, `Security.evtx#2371` ✔ válida

---

## 6. Incidentes

### I1 — Creación, elevación y validación de la cuenta local `soporte` con privilegios administrativos a través del QEMU Guest Agent

**Hechos observados:**

En apenas 37 segundos (15:24:38Z – 15:25:15Z) se ejecutó la siguiente secuencia completa:

1. **Creación de cuenta**: qemu-ga.exe, actuando como SYSTEM (SubjectLogonId 0x3e7), lanzó `net.exe user soporte Lab-Pass-2026! /add "/comment:Cuenta de soporte"` a través de gspawn-win64-helper.exe. Se confirma la creación (evento 4720) y habilitación (evento 4722) de la cuenta local WS-LAB01\soporte. `Security.evtx#2333`, `Security.evtx#2335`, `Security.evtx#2339`, `Security.evtx#2340` ✔ válida

2. **Elevación de privilegios**: la cuenta fue añadida al grupo Builtin\Administrators mediante `net.exe localgroup Administrators soporte /add` (evento 4732). `Security.evtx#2392`, `Security.evtx#2395` ✔ válida

3. **Validación con credenciales erróneas**: tres invocaciones de `powershell.exe -NoProfile` llamaron a LogonUser con contraseñas deliberadamente incorrectas, generando tres eventos 4625 (type 3, substatus 0xc000006a). `Security.evtx#2411`, `Security.evtx#2418`, `Security.evtx#2425`, `Security.evtx#2431`, `Security.evtx#2438`, `Security.evtx#2444`, `PowerShell-Operational.evtx#28`, `PowerShell-Operational.evtx#34`, `PowerShell-Operational.evtx#40` ✔ válida

4. **Validación con credencial correcta**: un cuarto comando powershell.exe autenticó con la contraseña real `Lab-Pass-2026!`, produciendo evento 4648 (credenciales explícitas), 4624 type 3 exitoso (logon id 0x738fe) y 4672 con privilegios administrativos completos. `Security.evtx#2451`, `Security.evtx#2458`, `Security.evtx#2459`, `Security.evtx#2460`, `PowerShell-Operational.evtx#46` ✔ válida

5. **Exposición de credenciales**: la contraseña `Lab-Pass-2026!` quedó expuesta en texto claro tanto en la línea de comandos de net.exe como en los script blocks 4104 de PowerShell. `Security.evtx#2335`, `PowerShell-Operational.evtx#46` ✔ válida

6. **Linaje de origen**: toda la secuencia se originó en qemu-ga.exe (C:\Program Files\Qemu-ga\qemu-ga.exe) actuando como SYSTEM, es decir, comandos inyectados en el invitado a través del canal del guest agent del hipervisor, no por un usuario interactivo. `Security.evtx#2333`, `Security.evtx#2335`, `Security.evtx#2392`, `Security.evtx#2411`, `Security.evtx#2451` ✔ válida

7. **Ausencia de persistencia adicional**: no se detectaron servicios nuevos, tareas programadas no estándar ni entradas en Run keys creadas durante la ventana. *(count_query: 0 eventos 4697/4698; Run key sin modificaciones)*

**Confianza**: media.

---

## 7. Interpretaciones

> **Nota**: esta sección separa explícitamente la interpretación de los hechos observados en las secciones anteriores. Las afirmaciones de esta sección son inferencias del analista, no hechos probados.

- El patrón observado —cuenta local recién creada con contraseña débil, ascenso inmediato a Administrators y validación sistemática con intentos fallidos seguidos de uno exitoso— es consistente con un escenario de **creación de cuenta de respaldo/puerta trasera** por un actor con control del hipervisor o del canal del guest agent. `Security.evtx#2335`, `Security.evtx#2395`, `Security.evtx#2418`, `Security.evtx#2459` ✔ válida

- Sin embargo, el comentario `/comment:Cuenta de soporte` y la metodología de validación ordenada (tres fallos deliberados seguidos de éxito) también son compatibles con un **procedimiento automatizado legítimo de aprovisionamiento** de una cuenta de soporte. No puede afirmarse malware sin evidencia adicional. `Security.evtx#2335`, `Security.evtx#2395`, `Security.evtx#2418`, `Security.evtx#2459` ✔ válida

- La exposición de la contraseña en claro en la línea de comandos y en los script blocks de PowerShell constituye una mala práctica de gestión de credenciales independientemente del escenario. `Security.evtx#2335`, `PowerShell-Operational.evtx#46` ✔ válida

- El uso de qemu-ga.exe como vector de ejecución indica que quien originó la acción tenía acceso al canal de comunicación con el guest agent del hipervisor, lo que implica un nivel de control elevado sobre la infraestructura de virtualización. `Security.evtx#2333`, `Security.evtx#2335`, `Security.evtx#2392`, `Security.evtx#2411`, `Security.evtx#2451` ✔ válida

---

## 8. Preguntas abiertas

- ¿Quién o qué sistema emitió los comandos a través de qemu-ga.exe (acceso al hipervisor/canal guest agent)?
- ¿La cuenta `soporte` fue creada por un procedimiento legítimo de aprovisionamiento o por un actor malicioso con acceso al hipervisor?
- ¿Se utilizó la cuenta `soporte` para actividad posterior a las 15:25:19Z (fuera de la ventana de investigación)?
- ¿Existen artefactos de persistencia adicionales (tareas programadas, Run keys en otras colmenas, servicios) creados antes de la ventana?