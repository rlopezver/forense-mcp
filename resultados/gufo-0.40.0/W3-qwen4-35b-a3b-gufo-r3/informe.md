# Informe forense técnico — Caso caso-add3512f

## 1. Resumen ejecutivo

Este informe constituye un apoyo al análisis forense y **no es un dictamen**. Documenta la actividad observada en el equipo WS-LAB01 (máquina virtual QEMU/KVM) durante la ventana de investigación comprendida entre las 15:22:28Z y las 15:25:19Z del 22 de octubre de 2026. En dicha ventana se observa la creación de una cuenta local denominada `soporte` con contraseña en claro, su ascenso inmediato al grupo Builtin\Administrators y la validación programática de credenciales mediante PowerShell, todo ello ejecutado a través del qemu guest agent (`gspawn-win64-helper.exe`, hijo de `qemu-ga.exe`). El patrón es compatible con la creación de una cuenta de respaldo (*backdoor*) con privilegios administrativos; sin embargo, las evidencias disponibles no permiten determinar si la orden fue emitida por un administrador legítimo desde el host o por un actor malicioso con acceso al hipervisor.

---

## 2. Alcance y limitaciones

- Las evidencias analizadas proceden exclusivamente de los registros `Security.evtx` y `PowerShell-Operational.evtx` del invitado Windows, así como del hive `SOFTWARE`.
- **No se dispone de Sysmon**, logs de red ni evidencias del lado del host (hipervisor), por lo que no puede determinarse quién emitió las órdenes al qemu guest agent ni el origen real de la sesión tipo 3 (el campo IpAddress figura como `-`) `Security.evtx#2459` ✔ válida.
- No se han examinado artefactos de disco adicionales (prefetch, amcache, archivos binados) fuera de las fuentes indicadas.
- La ventana temporal cubre únicamente el arranque y los primeros minutos posteriores del sistema.

---

## 3. Cronología de lo observado

| Hora (UTC) | Evento | Evidencia | Validez |
|---|---|---|---|
| ~15:22:28Z | Arranque del sistema WS-LAB01: procesos típicos de inicio (smss.exe, csrss.exe, wininit.exe, services.exe, lsass.exe) y componentes de VM (qemu-ga.exe, Spice Agent, Virtio-Win Balloon). | `Security.evtx#2075`, `Security.evtx#2078`, `Security.evtx#2226`, `Security.evtx#2227`, `Security.evtx#2237` | ✔ válida |
| 15:24:38.681Z | Ejecución de `net.exe user soporte Lab-Pass-2026! /add "/comment:Cuenta de soporte"` desde `gspawn-win64-helper.exe` (hijo de `qemu-ga.exe`). Contraseña expuesta en claro en línea de comandos. | `Security.evtx#2335`, `Security.evtx#2333` | ✔ válida |
| 15:24:38Z | Creación de la cuenta local WS-LAB01\soporte (SID S-1-5-21-…-1002): evento 4720 (creada), 4722 (habilitada), 4724 (restablecimiento de contraseña), 4738 (cambio UAC de 0x15 a 0x10). SubjectUserName: WS-LAB01$ (SYSTEM). | `Security.evtx#2339`, `Security.evtx#2340`, `Security.evtx#2342`, `Security.evtx#2341` | ✔ válida |
| 15:24:38.772Z | Cuenta `soporte` añadida al grupo local Builtin\Users (evento 4732). | `Security.evtx#2343` | ✔ válida |
| 15:24:44.309Z | Cuenta `soporte` añadida al grupo local Builtin\Administrators mediante `net.exe localgroup Administrators soporte /add` (eventos 4732 y 4688), también desde `gspawn-win64-helper.exe`. | `Security.evtx#2392`, `Security.evtx#2395` | ✔ válida |
| 15:24:49Z–15:25:13Z | Cuatro invocaciones de `powershell.exe -NoProfile -Command` con P/Invoke de `advapi32!LogonUser` para validar credenciales de `soporte`: tres fallidas (`wrong-1`, `wrong-2`, `wrong-3`) y una exitosa (`Lab-Pass-2026!`). Todas con proceso padre `gspawn-win64-helper.exe`. | `Security.evtx#2411`, `Security.evtx#2425`, `Security.evtx#2438`, `Security.evtx#2451` | ✔ válida |
| 15:24:49Z–15:25:13Z | Tres inicios de sesión fallidos (evento 4625, tipo 3, status 0xc000006d, substatus 0xc000006a) para WS-LAB01\soporte desde powershell.exe. | `Security.evtx#2418`, `Security.evtx#2431`, `Security.evtx#2444` | ✔ válida |
| 15:25:15Z | Inicio de sesión exitoso: evento 4648 (credenciales explícitas), 4624 tipo 3 (logon id 0x738fe) y 4672 con SeDebugPrivilege, SeTakeOwnershipPrivilege y otros privilegios administrativos. | `Security.evtx#2458`, `Security.evtx#2459`, `Security.evtx#2460` | ✔ válida |
| 15:25:15.356Z | Script block de PowerShell (evento 4104) confirma el contenido del comando LogonUser con la contraseña correcta `Lab-Pass-2026!`. | `PowerShell-Operational.evtx#28`, `PowerShell-Operational.evtx#34`, `PowerShell-Operational.evtx#40`, `PowerShell-Operational.evtx#46` | ✔ válida |

---

## 4. Configuración

- La clave `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` contiene únicamente el valor benigno `SecurityHealth = %windir%\system32\SecurityHealthSystray.exe`, con última escritura en 2024-04-01T07:28:55.569Z (fuera de la ventana de investigación). No se observa evidencia de persistencia vía Run key en este momento `SOFTWARE Run\SecurityHealth` ✔ válida.

---

## 5. Ausencias respaldadas por recuentos

- **Servicios maliciosos (4697) y tareas programadas maliciosas (4698):** la consulta de recuento sobre Security.evtx devuelve **0** eventos para ambos IDs. Los eventos 4702 observados corresponden a tareas estándar de Windows (WwanSvc\OobeDiscovery, UpdateOrchestrator, CertificateServicesClient, SoftwareProtectionPlatform) `Security.evtx#2261`, `Security.evtx#2371`, `Security.evtx#2447` ✔ válida.
- No se detectó instalación de servicios ni tareas programadas maliciosas dentro de la ventana analizada.

---

## 6. Incidentes

### I1 — Creación de cuenta local `soporte` con privilegios administrativos y validación de credenciales a través del qemu guest agent

**Observado:** A las 15:24:38.681Z se ejecuta `net.exe user soporte Lab-Pass-2026! /add` desde `gspawn-win64-helper.exe` (hijo de `qemu-ga.exe`), dejando la contraseña en claro en la línea de comandos `Security.evtx#2335` ✔ válida `Security.evtx#2333` ✔ válida. Se confirma la creación (4720), habilitación (4722), restablecimiento de contraseña (4724) y cambio de UAC (4738) de la cuenta WS-LAB01\soporte, todas atribuidas a SYSTEM `Security.evtx#2339` ✔ válida `Security.evtx#2340` ✔ válida `Security.evtx#2342` ✔ válida `Security.evtx#2341` ✔ válida. La cuenta se añade primero a Builtin\Users `Security.evtx#2343` ✔ válida y después a Builtin\Administrators mediante `net.exe localgroup Administrators soporte /add` `Security.evtx#2392` ✔ válida `Security.evtx#2395` ✔ válida. Entre 15:24:49Z y 15:25:13Z se ejecutan cuatro comandos PowerShell con P/Invoke de LogonUser para validar credenciales: tres fallidas y una exitosa `Security.evtx#2411` ✔ válida `Security.evtx#2425` ✔ válida `Security.evtx#2438` ✔ válida `Security.evtx#2451` ✔ válida. Los tres intentos fallidos generan eventos 4625 tipo 3 `Security.evtx#2418` ✔ válida `Security.evtx#2431` ✔ válida `Security.evtx#2444` ✔ válida; el cuarto produce 4648, 4624 tipo 3 exitoso (logon id 0x738fe) y 4672 con privilegios administrativos `Security.evtx#2458` ✔ válida `Security.evtx#2459` ✔ válida `Security.evtx#2460` ✔ válida. Los script blocks 4104 confirman el contenido de los comandos, incluida la contraseña correcta `PowerShell-Operational.evtx#28` ✔ válida `PowerShell-Operational.evtx#34` ✔ válida `PowerShell-Operational.evtx#40` ✔ válida `PowerShell-Operational.evtx#46` ✔ válida.

**Riesgo asociado:** La contraseña `Lab-Pass-2026!` queda expuesta en claro en múltiples eventos (4688 y 4104), lo que constituye un riesgo si la cuenta se mantiene activa `Security.evtx#2335` ✔ válida `PowerShell-Operational.evtx#46` ✔ válida.

---

## 7. Interpretaciones

> **Nota:** Lo siguiente son interpretaciones del analista a partir de lo observado; no constituyen hechos probados.

- La secuencia completa —creación de cuenta local con contraseña en la línea de comandos, ascenso inmediato a Administrators, validación programática de credenciales vía LogonUser con intentos fallidos previos que sugieren prueba sistemática, y sesión tipo 3 exitosa con privilegios administrativos— es **compatible con la creación de una cuenta de respaldo persistente** ejecutada a distancia desde el hipervisor a través del qemu guest agent `Security.evtx#2335` ✔ válida `Security.evtx#2395` ✔ válida `Security.evtx#2459` ✔ válida `Security.evtx#2460` ✔ válida. Confianza: media.
- Sin embargo, estas evidencias **no distinguen** entre un administrador legítimo utilizando el guest agent desde el host y un atacante que haya comprometido el hipervisor. La ausencia de logs del lado del host impide atribuir la acción a un actor u otro.
- La exposición de la contraseña en claro en los eventos 4688 y 4104 representa un riesgo adicional de seguridad si la cuenta permanece activa `Security.evtx#2335` ✔ válida `PowerShell-Operational.evtx#46` ✔ válida. Confianza: alta.

---

## 8. Preguntas abiertas

- ¿Quién o qué proceso en el host emitió los comandos al qemu guest agent (`gspawn-win64-helper.exe`) que crearon la cuenta `soporte`?
- ¿La cuenta `soporte` fue creada por un administrador legítimo o por un actor malicioso con acceso al hipervisor?
- ¿Se ha eliminado o deshabilitado la cuenta `soporte` y su contraseña tras la recolección de evidencias?
- ¿Existen inicios de sesión tipo 3 posteriores hacia otros sistemas usando la cuenta `soporte` (fuera de esta ventana)?
- ¿Cuál es el origen real de la sesión tipo 3 (IpAddress registrado como `-`)? ¿Corresponde a una conexión local o a una red que no quedó registrada?