# Informe forense técnico — Caso `caso-add3512f`

## 1. Resumen ejecutivo

Este informe documenta el análisis de la ventana temporal **2026-10-22T15:22:28Z–15:25:19Z** en el equipo **WS-LAB01**, una máquina virtual con QEMU guest agent y Spice Agent. Durante dicha ventana se observó un arranque normal del sistema seguido de una secuencia de creación, elevación y validación de una cuenta local denominada `soporte`, ejecutada a través del canal del QEMU Guest Agent (`qemu-ga.exe`) actuando como SYSTEM. La contraseña quedó expuesta en claro en múltiples registros. No se detectaron mecanismos de persistencia adicionales dentro de la ventana analizada.

**Este documento constituye apoyo al análisis forense y no un dictamen pericial.** Las conclusiones presentadas son interpretaciones sujetas a validación adicional con fuentes de evidencia no disponibles en este caso (Sysmon, logs de red, registros del hipervisor).

---

## 2. Alcance y limitaciones

### Alcance

- **Equipo analizado:** WS-LAB01 (máquina virtual QEMU) `Security.evtx#2226` ✔ válida
- **Ventana temporal:** 2026-10-22T15:22:28Z – 2026-10-22T15:25:19Z (aproximadamente 2 minutos 51 segundos)
- **Fuentes de evidencia:** Security.evtx, PowerShell-Operational.evtx, colmena SOFTWARE del Registro de Windows

### Limitaciones

- **Ausencia de Sysmon:** no se dispone de telemetría detallada de procesos, conexiones de red ni creaciones de fichero `Security.evtx#2459` ✔ válida
- **Ausencia de logs de red:** no puede determinarse si hubo movimiento lateral posterior al logon exitoso
- **Ausencia de registros del hipervisor:** no puede identificarse quién emitió los comandos a través del canal del guest agent `Security.evtx#2459` ✔ válida
- **Ventana truncada:** termina apenas 4 segundos después del logon exitoso de `soporte`; cualquier actividad posterior queda fuera de alcance `Security.evtx#2459` ✔ válida

---

## 3. Cronología de lo observado

| Hora (UTC) | Evento | Evidencia | Validez |
|---|---|---|---|
| 15:22:32Z–15:22:45Z | Arranque del equipo: creación de procesos del sistema (smss.exe, csrss.exe, wininit.exe, services.exe, lsass.exe, winlogon.exe) e inicios de sesión de servicio (SYSTEM/NETWORK SERVICE/LOCAL SERVICE) | `Security.evtx#2070` `Security.evtx#2075` `Security.evtx#2078` `Security.evtx#2079` `Security.evtx#2082` | ✔ válida |
| 15:22:xx Z | Inicio de servicios propios de máquina virtual: qemu-ga.exe, vdservice.exe/vdagent.exe (Spice Agent), blnsvr.exe (Virtio-Win Balloon) | `Security.evtx#2226` `Security.evtx#2227` `Security.evtx#2237` | ✔ válida |
| 15:24:38Z | `qemu-ga.exe` (SYSTEM, SubjectLogonId 0x3e7) lanza vía `gspawn-win64-helper.exe`: `net.exe user soporte Lab-Pass-2026! /add "/comment:Cuenta de soporte"`. Se crea la cuenta local WS-LAB01\soporte (SID S-1-5-21-1848154820-513259857-2290111890-1002). Eventos 4720 (creación) y 4722 (habilitación). Sujeto: WS-LAB01$ | `Security.evtx#2333` `Security.evtx#2335` `Security.evtx#2339` `Security.evtx#2340` | ✔ válida |
| 15:24:44Z | Se añade la cuenta `soporte` al grupo local Builtin\Administrators mediante `net.exe localgroup Administrators soporte /add`. Evento 4732. | `Security.evtx#2392` `Security.evtx#2395` | ✔ válida |
| 15:24:49Z–15:25:08Z | Tres comandos `powershell.exe -NoProfile` invocan LogonUser de advapi32.dll con contraseñas erróneas ('wrong-1', 'wrong-2', 'wrong-3') para el usuario `soporte`. Se registran tres eventos 4625 type 3 substatus 0xc000006a (contraseña incorrecta). Script blocks capturados en PowerShell-Operational. | `Security.evtx#2411` `Security.evtx#2418` `Security.evtx#2425` `Security.evtx#2431` `Security.evtx#2438` `Security.evtx#2444` `PowerShell-Operational.evtx#28` `PowerShell-Operational.evtx#34` `PowerShell-Operational.evtx#40` | ✔ válida |
| 15:25:15Z | Un cuarto comando `powershell.exe` valida la contraseña correcta `Lab-Pass-2026!` para `soporte`. Se registran: evento 4648 (credenciales explícitas), 4624 type 3 exitoso (logon id 0x738fe) y 4672 con asignación de privilegios administrativos (SeDebugPrivilege, SeTakeOwnershipPrivilege, etc.) para WS-LAB01\soporte. Script block capturado. | `Security.evtx#2451` `Security.evtx#2458` `Security.evtx#2459` `Security.evtx#2460` `PowerShell-Operational.evtx#46` | ✔ válida |

---

## 4. Configuración

### Run keys

La clave `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` solo contiene el valor `SecurityHealth` (SecurityHealthSystray.exe), con última escritura en 2024-04-01, anterior a la ventana de investigación. No se añadió ninguna entrada de persistencia por Run key durante el incidente. `SOFTWARE Run\SecurityHealth` ✔ válida

### Perfil del sistema

El equipo es una máquina virtual QEMU que ejecuta los siguientes agentes propios de la virtualización:
- **QEMU Guest Agent** (qemu-ga.exe): permite la comunicación con el hipervisor `Security.evtx#2226` ✔ válida
- **Spice Agent** (vdservice.exe / vdagent.exe): agente de protocolo SPICE para escritorio remoto `Security.evtx#2227` ✔ válida
- **Virtio-Win Balloon** (blnsvr.exe): servicio de gestión de memoria `Security.evtx#2237` ✔ válida

---

## 5. Ausencias respaldadas por recuentos

| Concepto buscado | Resultado | Método |
|---|---|---|
| Creación o modificación de servicios (eventos 4697/4698) | **0 eventos** en la ventana | `count_events Security.evtx event_ids=[4697,4698] sin filtros → 0 eventos en la ventana` |
| Tareas programadas no estándar | Los eventos 4702 corresponden exclusivamente a tareas de Microsoft conocidas (WwanSvc\OobeDiscovery, UpdateOrchestrator, CertificateServicesClient, SoftwareProtectionPlatform) | `Security.evtx#2261` ✔ válida `Security.evtx#2371` ✔ válida |
| Persistencia por Run key añadida durante el incidente | No se observó; única entrada es SecurityHealth con fecha 2024-04-01 | `SOFTWARE Run\SecurityHealth` ✔ válida |

---

## 6. Incidentes

### I1 — Creación, elevación y validación de la cuenta local `soporte` con privilegios administrativos a través del QEMU Guest Agent

**Confianza:** media

**Descripción observada:**

En apenas 37 segundos (15:24:38Z–15:25:15Z) se ejecutó una secuencia completa compuesta por cuatro fases:

1. **Creación de cuenta** (`Security.evtx#2335` ✔ válida): se creó la cuenta local `soporte` con contraseña `Lab-Pass-2026!` y comentario "Cuenta de soporte".
2. **Elevación de privilegios** (`Security.evtx#2395` ✔ válida): se añadió la cuenta al grupo Builtin\Administrators.
3. **Validación negativa** (`Security.evtx#2418` ✔ válida): tres intentos fallidos de autenticación con contraseñas deliberadamente erróneas.
4. **Validación positiva** (`Security.evtx#2459` ✔ válida): un intento exitoso con la contraseña correcta, generando logon tipo 3 con privilegios administrativos completos.

**Origen de la ejecución:** toda la secuencia fue originada por `qemu-ga.exe` (C:\Program Files\Qemu-ga\qemu-ga.exe) actuando como SYSTEM (SubjectLogonId 0x3e7), lo que indica que los comandos fueron inyectados en el invitado a través del canal del guest agent del hipervisor, no por un usuario interactivo. `Security.evtx#2333` ✔ válida `Security.evtx#2335` ✔ válida `Security.evtx#2392` ✔ válida `Security.evtx#2411` ✔ válida `Security.evtx#2451` ✔ válida

**Exposición de credenciales:** la contraseña `Lab-Pass-2026!` quedó expuesta en texto claro tanto en la línea de comandos de net.exe (`Security.evtx#2335` ✔ válida) como en los script blocks 4104 de PowerShell (`PowerShell-Operational.evtx#46` ✔ válida).

**Hallazgos negativos relevantes:** no se detectaron mecanismos de persistencia adicionales (servicios, tareas programadas no estándar, Run keys) dentro de la ventana. `Security.evtx#2261` ✔ válida `SOFTWARE Run\SecurityHealth` ✔ válida

---

## 7. Interpretaciones

> **Nota:** esta sección separa explícitamente las interpretaciones de los hechos observados. Lo aquí expresado no constituye un dictamen.

### 7.1 Patrón compatible con backdoor account

La combinación de cuenta local recién creada con contraseña débil, ascenso inmediato a Administrators y validación sistemática con intentos fallidos seguidos de uno exitoso es un patrón típico de creación de cuenta de respaldo/puerta trasera por un actor con control del hipervisor o del guest agent. `Security.evtx#2335` ✔ válida `Security.evtx#2395` ✔ válida `Security.evtx#2418` ✔ válida `Security.evtx#2459` ✔ válida

### 7.2 Compatibilidad con aprovisionamiento legítimo

Sin embargo, el comentario `/comment:Cuenta de soporte` y la validación sistemática de credenciales (primero fallida, luego exitosa) también son compatibles con un procedimiento automatizado legítimo de aprovisionamiento de una cuenta de soporte. No puede afirmarse malware sin más evidencia. `Security.evtx#2335` ✔ válida `Security.evtx#2395` ✔ válida `Security.evtx#2418` ✔ válida `Security.evtx#2459` ✔ válida

### 7.3 Mala práctica de gestión de credenciales

Independientemente del escenario, la exposición de la contraseña en claro en la línea de comandos y en los script blocks de PowerShell constituye una mala práctica de seguridad que debería corregirse en cualquier flujo de aprovisionamiento. `Security.evtx#2335` ✔ válida `PowerShell-Operational.evtx#46` ✔ válida

### 7.4 Vector de ataque hipervisor-guest

El hecho de que toda la operación se ejecute a través del canal del guest agent implica que el actor (legítimo o malicioso) tenía acceso al nivel del hipervisor. Esto amplía el alcance potencial del incidente más allá del invitado WS-LAB01. `Security.evtx#2333` ✔ válida

---

## 8. Preguntas abiertas

- ¿Quién o qué sistema emitió los comandos a través de qemu-ga.exe (acceso al hipervisor/canal guest agent)?
- ¿La cuenta `soporte` fue creada por un procedimiento legítimo de aprovisionamiento o por un actor malicioso con acceso al hipervisor?
- ¿Se utilizó la cuenta `soporte` para actividad posterior a 15:25:19Z (fuera de la ventana de investigación)?
- ¿Existen artefactos de persistencia adicionales (tareas programadas, Run keys en otras colmenas, servicios) creados antes de la ventana?