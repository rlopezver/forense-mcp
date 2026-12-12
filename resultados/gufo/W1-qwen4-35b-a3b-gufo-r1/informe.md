# Informe forense técnico — Caso cas-12aba6f0

## 1. Resumen ejecutivo

El presente informe constituye un **apoyo al análisis** y no un dictamen pericial. Documenta la actividad observada en el sistema WS-LAB01 durante la ventana de investigación comprendida entre **2026-10-22T10:46:51Z** y **2026-10-22T10:49:44Z**. En dicha ventana se observa el arranque completo del sistema operativo, la posterior inicialización de agentes propios de una máquina virtual QEMU (qemu-ga.exe, Spice Agent, Virtio-Win) y una secuencia de comandos de inventario/recolección de información ejecutados a través del guest agent. No se detectan indicios de compromiso dentro de la ventana analizada: ausencia de inicios de sesión interactivos o fallidos, sin creación o modificación de cuentas ni grupos, sin servicios o tareas programadas no estándar, sin scripts PowerShell y sin persistencia maliciosa en la clave Run del Registro. La confianza global de las conclusiones es **media-alta**, condicionada por las limitaciones expuestas en la sección correspondiente.

---

## 2. Alcance y limitaciones

Las evidencias analizadas provienen de los registros **Security.evtx** y **PowerShell-Operational.evtx**, así como del hive del Registro **SOFTWARE**. Se dispone de 258 eventos de Security.evtx dentro de la ventana; 930 eventos quedaron fuera de ella (`Security.evtx` timeline outside_window=930).

**Limitaciones identificadas:**

- No se incluyen registros de **Sysmon**, por lo que no puede verificarse actividad detallada de procesos, conexiones de red ni creaciones de ficheros a nivel de kernel.
- No se disponen de **registros de red** (firewall, NetFlow, etc.), imposibilitando comprobar el tráfico externo generado durante la ventana.
- No se han analizado **archivos** del disco, por lo que no puede inspeccionarse el contenido de los ficheros creados (p. ej., `resumen.txt`) ni la integridad de binarios.
- No puede determinarse la **autoría** de las órdenes enviadas al QEMU Guest Agent desde el hipervisor, ni el contenido exacto de los comandos recibidos vía hypercall.
- La actividad anterior al arranque observado (fuera de la ventana) no ha sido evaluada.

Estas limitaciones restringen el alcance de cualquier conclusión a lo estrictamente observable en los registros disponibles.

---

## 3. Cronología de lo observado

| Hora (UTC) | Evento | Referencia |
|---|---|---|
| ≈10:46:51 | Inicio de la ventana. Cadena de arranque típica: smss.exe → csrss.exe → wininit.exe → services.exe → lsass.exe. Inicios de sesión de servicio tipo 5 (NT AUTHORITY\SYSTEM y otros servicios). | `Security.evtx#2070` ✔ válida, `Security.evtx#2078` ✔ válida, `Security.evtx#2079` ✔ válida, `Security.evtx#2098` ✔ válida |
| Post-arranque | qemu-ga.exe se inicia como servicio desde services.exe con línea de comandos `"C:\Program Files\Qemu-ga\qemu-ga.exe" -d --retry-path`. Se observan Spice Agent (vdservice.exe, vdagent.exe) y Virtio-Win (blnsvr.exe). | `Security.evtx#2226` ✔ válida, `Security.evtx#2227` ✔ válida, `Security.evtx#2238` ✔ válida |
| Durante el arranque | Tareas programadas estándar actualizadas por el propio sistema: WwanSvc\OobeDiscovery, CertificateServicesClient\KeyPreGenTask, UpdateOrchestrator, PcaPatchDbTask, SoftwareProtectionPlatform\SvcRestartTask. Sin rutas de ejecución sospechosas. | `Security.evtx#2268` ✔ válida, `Security.evtx#2277` ✔ válida, `Security.evtx#2359` ✔ válida, `Security.evtx#2427` ✔ válida |
| 10:49:03 – 10:49:41 | qemu-ga.exe ejecuta a través de gspawn-win64-helper.exe una secuencia de reconocimiento/inventario: whoami /all, ipconfig /all, systeminfo, mkdir C:\Users\Public\Documents\Informes, echo resumen.txt, tasklist /v, reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run. | `Security.evtx#2343` ✔ válida, `Security.evtx#2388` ✔ válida, `Security.evtx#2404` ✔ válida, `Security.evtx#2416` ✔ válida, `Security.evtx#2422` ✔ válida, `Security.evtx#2431` ✔ válida, `Security.evtx#2437` ✔ válida |

---

## 4. Configuración

### Clave Run del Registro

La clave `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` contiene un único valor:

| Valor | Datos | Última escritura |
|---|---|---|
| SecurityHealth | %windir%\system32\SecurityHealthSystray.exe | 2024-04-01T07:28:55Z |

Referencia: `SOFTWARE Run\SecurityHealth` ✔ válida.

La fecha de última escritura (abril de 2024) es anterior a la ventana de investigación, por lo que no se añadió ninguna entrada de persistencia durante el período observado.

---

## 5. Ausencias respaldadas por recuentos

Las siguientes ausencias fueron verificadas mediante consultas de recuento sobre los registros disponibles:

| Búsqueda | Resultado | Interpretación |
|---|---|---|
| Eventos 4624 LogonType=10 (inicio interactivo remoto) | **0** | No hubo inicios de sesión RDP/interactivos remotos en la ventana. |
| Eventos 4625 (inicio de sesión fallido) | **0** | No se registraron intentos fallidos de autenticación. |
| Eventos 4624 LogonType=2 (interactivo local) | **4** (cuentas UMFD-0, UMFD-1, DWM-1; records 2102, 2104, 2114, 2115) | Corresponden a cuentas de servicio del sistema (Font Driver Host, Window Manager), no a usuarios interactivos. |
| Eventos 4720, 4722, 4724, 4725, 4726, 4728, 4732, 4733, 4738, 4740 (cuentas y grupos) | **0** | No hubo creación, modificación, habilitación/deshabilitación, restablecimiento de contraseñas ni cambios de membresía en grupos. |
| Eventos 4697, 4698 (instalación/creación de servicios y tareas) | **0** | No se instalaron ni crearon servicios ni tareas programadas no estándar. |
| Eventos 4104 en PowerShell-Operational.evtx (script block logging) | **0** en ventana (9 fuera de ventana) | No se ejecutó ningún script PowerShell registrado dentro de la ventana de investigación. |

---

## 6. Incidentes

### I1 — Arranque del sistema WS-LAB01 y posterior operación de inventario remoto vía QEMU Guest Agent

**Hallazgos correlacionados:** 0, 1, 2, 3, 4, 5, 6, 7, 8

**Descripción observada:** El sistema WS-LAB01 arrancó dentro de la ventana mostrando una cadena de arranque estándar (`Security.evtx#2070` ✔ válida, `Security.evtx#2078` ✔ válida, `Security.evtx#2079` ✔ válida, `Security.evtx#2098` ✔ válida). Tras el arranque, se iniciaron los agentes de virtualización QEMU: qemu-ga.exe (`Security.evtx#2226` ✔ válida, `Security.evtx#2227` ✔ válida), Spice Agent y Virtio-Win (`Security.evtx#2238` ✔ válida). Entre las 10:49:03 y 10:49:41 UTC, qemu-ga.exe lanzó vía gspawn-win64-helper.exe una secuencia de siete comandos de reconocimiento e inventario (`Security.evtx#2343` ✔ válida, `Security.evtx#2388` ✔ válida, `Security.evtx#2404` ✔ válida, `Security.evtx#2416` ✔ válida, `Security.evtx#2422` ✔ válida, `Security.evtx#2431` ✔ válida, `Security.evtx#2437` ✔ válida). Paralelamente, el sistema actualizó tareas programadas estándar (`Security.evtx#2268` ✔ válida, `Security.evtx#2277` ✔ válida, `Security.evtx#2359` ✔ válida, `Security.evtx#2427` ✔ válida). No se observaron inicios de sesión interactivos ni fallidos, ni creación de cuentas/grupos, ni servicios/tareas no estándar, ni scripts PowerShell, ni persistencia maliciosa en la clave Run (`SOFTWARE Run\SecurityHealth` ✔ válida).

**Evidencia asociada:** `Security.evtx#2070`, `Security.evtx#2078`, `Security.evtx#2079`, `Security.evtx#2098`, `Security.evtx#2226`, `Security.evtx#2227`, `Security.evtx#2238`, `Security.evtx#2268`, `Security.evtx#2277`, `Security.evtx#2343`, `Security.evtx#2359`, `Security.evtx#2388`, `Security.evtx#2404`, `Security.evtx#2416`, `Security.evtx#2422`, `Security.evtx#2427`, `Security.evtx#2431`, `Security.evtx#2437`, `SOFTWARE Run\SecurityHealth`.

**Confianza:** media.

---

## 7. Interpretaciones

> **Nota:** Esta sección contiene interpretaciones del analista, separadas de lo observado en las secciones anteriores. No constituyen hechos probados.

La secuencia de comandos lanzados por qemu-ga.exe (recolección de identidad, configuración de red, información del sistema, lista de procesos y consulta de la clave Run, más la creación de un directorio e informe en `C:\Users\Public\Documents\Informes`) es **consistente con una operación de inventario/gestión remota legítima** ejecutada desde el hipervisor mediante el guest agent, o bien con el propio proceso de adquisición de evidencias (`Security.evtx#2343` ✔ válida, `Security.evtx#2416` ✔ válida, `Security.evtx#2422` ✔ válida, `Security.evtx#2437` ✔ válida). Confianza: **media**.

Esta interpretación se apoya en:

- La naturaleza benigna de cada comando individual (whoami, ipconfig, systeminfo, tasklist, reg query son herramientas estándar de inventario).
- La ausencia total de indicadores de compromiso en la ventana (sin logons interactivos, sin persistencia, sin PowerShell malicioso).
- El contexto de máquina virtual bajo QEMU, donde el guest agent es el canal esperado de comunicación hipervisor-guest.

Sin embargo, esta interpretación **no descarta** que un atacante con acceso al hipervisor pudiera haber utilizado el mismo canal legítimo para ejecutar estos comandos como fase de reconocimiento previo a una intrusión más amplia. La imposibilidad de verificar la autoría de las órdenes (limitación expuesta en la sección 2) impide confirmar o descartar este escenario con las evidencias disponibles.

---

## 8. Preguntas abiertas

- ¿Quién operaba el hipervisor que envió las órdenes al QEMU Guest Agent (whoami/ipconfig/systeminfo/tasklist/reg query y la creación del informe)?
- ¿Qué causó los 9 eventos 4104 de PowerShell-Operational.evtx previos a la ventana de investigación?
- ¿Existe actividad previa al arranque (fuera de la ventana) que indique compromiso previo en la imagen del sistema?