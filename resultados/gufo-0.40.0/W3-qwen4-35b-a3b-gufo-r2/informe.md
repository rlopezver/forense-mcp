# Informe forense técnico — Caso caso-add3512f

## 1. Resumen ejecutivo

Este informe constituye un apoyo al análisis forense y **no es un dictamen**. Documenta la actividad observada en el equipo WS-LAB01 (máquina virtual QEMU/KVM) durante la ventana de investigación comprendida entre 2026-10-22T15:22:28Z y 15:25:19Z. En dicha ventana se observó la creación de una cuenta local denominada «soporte» con contraseña en claro, su ascenso al grupo Builtin\Administrators y la validación programática de credenciales mediante PowerShell, todo ello ejecutado a través del qemu guest agent (`gspawn-win64-helper.exe`, hijo de `qemu-ga.exe`). El patrón es compatible con la creación de una cuenta de respaldo (backdoor), aunque las evidencias disponibles no permiten determinar quién emitió la orden desde el host ni distinguir entre un administrador legítimo y un actor malicioso con acceso al hipervisor.

---

## 2. Alcance y limitaciones

**Alcance.** El análisis cubre los registros de eventos de seguridad (Security.evtx), operativos de PowerShell (PowerShell-Operational.evtx) y el hive del Registro SOFTWARE de WS-LAB01, restringidos a la ventana temporal indicada.

**Limitaciones.** No se dispone de Sysmon, logs de red ni del lado del host, por lo que no puede comprobarse quién emitió las órdenes al qemu guest agent, ni el origen real de la sesión tipo 3 (IpAddress registrado como «-»), ni la existencia de artefactos de disco (archivos, prefetch, amcache) fuera de estas evidencias `Security.evtx#2459` ✔ válida. Tampoco se ha analizado el tráfico de red posterior ni la actividad fuera de la ventana de investigación.

---

## 3. Cronología de lo observado

| Hora (UTC) | Evento | Evidencia |
|---|---|---|
| 15:22:28Z – 15:24:38Z | Arranque del sistema WS-LAB01: procesos típicos de inicio (smss.exe, csrss.exe, wininit.exe, services.exe, lsass.exe), decenas de svchost.exe y componentes de máquina virtual (qemu-ga.exe, Spice Agent vdservice/vdagent, Virtio-Win Balloon). | `Security.evtx#2075` ✔ válida, `Security.evtx#2078` ✔ válida, `Security.evtx#2226` ✔ válida, `Security.evtx#2227` ✔ válida, `Security.evtx#2237` ✔ válida |
| 15:24:38.681Z | Ejecución de `net.exe user soporte Lab-Pass-2026! /add "/comment:Cuenta de soporte"` desde `gspawn-win64-helper.exe` (hijo de `qemu-ga.exe`); contraseña en claro en línea de comandos. | `Security.evtx#2335` ✔ válida, `Security.evtx#2333` ✔ válida |
| 15:24:38Z | Creación de la cuenta WS-LAB01\soporte (SID S-1-5-21-…-1002): evento 4720 (creada), 4722 (habilitada), 4724 (restablecimiento de contraseña) y 4738 (cambio UAC de 0x15 a 0x10), todos con SubjectUserName WS-LAB01$ (SYSTEM). | `Security.evtx#2339` ✔ válida, `Security.evtx#2340` ✔ válida, `Security.evtx#2342` ✔ válida, `Security.evtx#2341` ✔ válida |
| 15:24:38.772Z | Cuenta «soporte» añadida al grupo local Builtin\Users (evento 4732). | `Security.evtx#2343` ✔ válida |
| 15:24:44.309Z | Cuenta «soporte» añadida al grupo local Builtin\Administrators mediante `net.exe localgroup Administrators soporte /add` (eventos 4732 y 4688), también desde `gspawn-win64-helper.exe`. | `Security.evtx#2395` ✔ válida, `Security.evtx#2392` ✔ válida |
| 15:24:49Z – 15:25:13Z | Cuatro invocaciones de `powershell.exe -NoProfile -Command` con P/Invoke de `advapi32!LogonUser` para validar credenciales de «soporte»: tres fallidas («wrong-1», «wrong-2», «wrong-3») y una exitosa («Lab-Pass-2026!»). Todas con proceso padre `gspawn-win64-helper.exe`. | `Security.evtx#2411` ✔ válida, `Security.evtx#2425` ✔ válida, `Security.evtx#2438` ✔ válida, `Security.evtx#2451` ✔ válida |
| 15:24:49Z – 15:25:13Z | Tres inicios de sesión fallidos (evento 4625, tipo 3, status 0xc000006d, substatus 0xc000006a) para WS-LAB01\soporte desde powershell.exe. | `Security.evtx#2418` ✔ válida, `Security.evtx#2431` ✔ válida, `Security.evtx#2444` ✔ válida |
| 15:25:15Z | Inicio de sesión exitoso: evento 4648 (credenciales explícitas), 4624 tipo 3 (logon id 0x738fe) y 4672 con SeDebugPrivilege, SeTakeOwnershipPrivilege y otros privilegios administrativos. | `Security.evtx#2458` ✔ válida, `Security.evtx#2459` ✔ válida, `Security.evtx#2460` ✔ válida |
| 15:25:15.356Z | Script block de PowerShell (evento 4104) confirma el contenido del comando LogonUser con la contraseña correcta «Lab-Pass-2026!». | `PowerShell-Operational.evtx#46` ✔ válida |

---

## 4. Configuración

La clave `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` del hive SOFTWARE solo contiene el valor benigno `SecurityHealth = %windir%\system32\SecurityHealthSystray.exe`, con última escritura 2024-04-01T07:28:55.569Z (fuera de la ventana de investigación). No hay evidencia de persistencia vía Run keys en este momento `SOFTWARE Run\SecurityHealth` ✔ válida.

---

## 5. Ausencias respaldadas por recuentos

- **Servicios maliciosos (4697) y tareas programadas maliciosas (4698):** la consulta `count_events(file=Security.evtx, event_ids=[4697,4698]) => 0` no devuelve ningún resultado dentro de la ventana. Los eventos 4702 observados corresponden a tareas estándar de Windows (WwanSvc\OobeDiscovery, UpdateOrchestrator, CertificateServicesClient, SoftwareProtectionPlatform) `Security.evtx#2261` ✔ válida, `Security.evtx#2371` ✔ válida, `Security.evtx#2447` ✔ válida.

---

## 6. Incidentes

### I1 — Creación de cuenta local «soporte» con privilegios administrativos y validación de credenciales a través del qemu guest agent

**Descripción observada.** A las 15:24:38.681Z se ejecutó `net.exe user soporte Lab-Pass-2026! /add "/comment:Cuenta de soporte"` desde `gspawn-win64-helper.exe` (hijo de `qemu-ga.exe`), dejando la contraseña en claro en la línea de comandos `Security.evtx#2335` ✔ válida, `Security.evtx#2333` ✔ válida. La cuenta fue creada (4720), habilitada (4722), se le restableció la contraseña (4724) y se modificó su nivel UAC de 0x15 a 0x10 (4738), todas las operaciones atribuidas a SYSTEM `Security.evtx#2339` ✔ válida, `Security.evtx#2340` ✔ válida, `Security.evtx#2342` ✔ válida, `Security.evtx#2341` ✔ válida. Inmediatamente se añadió al grupo Builtin\Users `Security.evtx#2343` ✔ válida y, aproximadamente seis segundos después, al grupo Builtin\Administrators mediante `net.exe localgroup Administrators soporte /add` `Security.evtx#2392` ✔ válida, `Security.evtx#2395` ✔ válida.

Entre 15:24:49Z y 15:25:13Z se ejecutaron cuatro comandos `powershell.exe -NoProfile -Command` que utilizan Add-Type con P/Invoke de `advapi32!LogonUser` para validar credenciales de «soporte» con las contraseñas «wrong-1», «wrong-2», «wrong-3» y finalmente «Lab-Pass-2026!»; todos con proceso padre `gspawn-win64-helper.exe` `Security.evtx#2411` ✔ válida, `Security.evtx#2425` ✔ válida, `Security.evtx#2438` ✔ válida, `Security.evtx#2451` ✔ válida. Los tres primeros intentos generaron inicios de sesión fallidos 4625 tipo 3 `Security.evtx#2418` ✔ válida, `Security.evtx#2431` ✔ válida, `Security.evtx#2444` ✔ válida; el cuarto produjo 4648 (credenciales explícitas), 4624 tipo 3 exitoso (logon id 0x738fe) y 4672 con privilegios administrativos `Security.evtx#2458` ✔ válida, `Security.evtx#2459` ✔ válida, `Security.evtx#2460` ✔ válida. Los script blocks de PowerShell (4104) confirman el contenido de los comandos, incluyendo la contraseña correcta `PowerShell-Operational.evtx#28` ✔ válida, `PowerShell-Operational.evtx#34` ✔ válida, `PowerShell-Operational.evtx#40` ✔ válida, `PowerShell-Operational.evtx#46` ✔ válida.

**Riesgo adicional observado.** La contraseña «Lab-Pass-2026!» queda expuesta en claro en múltiples eventos (4688 y 4104), lo que constituye un riesgo si la cuenta se mantiene activa `Security.evtx#2335` ✔ válida, `PowerShell-Operational.evtx#46` ✔ válida.

---

## 7. Interpretaciones

> **Nota:** lo que sigue son interpretaciones del analista sobre lo observado, no hechos adicionales.

- La secuencia completa (creación de cuenta local con contraseña en la línea de comandos, ascenso inmediato a Administrators, validación de credenciales vía LogonUser con intentos fallidos previos que sugieren prueba sistemática, y sesión tipo 3 exitosa con privilegios administrativos) es **compatible con la creación de una cuenta de respaldo persistente** ejecutada desde el hipervisor a través del qemu guest agent. Sin embargo, estas evidencias **no distinguen** entre un administrador legítimo usando el guest agent y un atacante con acceso al host `Security.evtx#2335` ✔ válida, `Security.evtx#2395` ✔ válida, `Security.evtx#2459` ✔ válida, `Security.evtx#2460` ✔ válida. Confianza: media.

- La exposición de la contraseña «Lab-Pass-2026!» en claro en los eventos 4688 y 4104 representa un **riesgo operativo** si la cuenta permanece activa o si los logs son accesibles por terceros no autorizados `Security.evtx#2335` ✔ válida, `PowerShell-Operational.evtx#46` ✔ válida. Confianza: alta.

---

## 8. Preguntas abiertas

- ¿Quién o qué proceso en el host emitió los comandos al qemu guest agent (`gspawn-win64-helper.exe`) que crearon la cuenta «soporte»?
- ¿La cuenta «soporte» fue creada por un administrador legítimo o por un actor malicioso con acceso al hipervisor?
- ¿Se ha eliminado o deshabilitado la cuenta «soporte» y su contraseña tras la recolección de evidencias?
- ¿Existen inicios de sesión tipo 3 posteriores hacia otros sistemas usando la cuenta «soporte» (fuera de esta ventana)?
- ¿Cuál es el origen real de la sesión tipo 3 (IpAddress registrado como «-»)? ¿Corresponde a una conexión local o a una red que no quedó registrada?