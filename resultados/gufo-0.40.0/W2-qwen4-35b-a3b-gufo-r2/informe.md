# Informe forense técnico — Caso `caso-e1b98101`

## 1. Resumen ejecutivo

Este informe documenta el análisis forense de la ventana temporal comprendida entre **2026-10-22T10:50:11Z y 10:52:49Z** en el equipo **WS-LAB01**, una máquina virtual con QEMU Guest Agent y Spice Agent. Durante dicha ventana se observó un arranque normal del sistema seguido de una secuencia de acciones orquestadas a través de `qemu-ga.exe`: creación de un directorio, copia de un binario legítimo renombrado, registro de dos claves de persistencia en el Registro de Windows y ejecución del binario copiado. El resto de la actividad registrada corresponde a procesos estándar de arranque y servicios del sistema.

> **Este documento constituye apoyo al análisis forense y no un dictamen pericial.** Las interpretaciones presentadas son hipótesis fundamentadas en las evidencias disponibles y deben ser validadas por un analista humano con acceso completo al caso.

---

## 2. Alcance y limitaciones

### Alcance

- **Equipo analizado:** WS-LAB01 (máquina virtual).
- **Ventana temporal:** 2026-10-22T10:50:11Z – 2026-10-22T10:52:49Z.
- **Fuentes de evidencia:** `Security.evtx`, `PowerShell-Operational.evtx`, hive del Registro `SOFTWARE`.
- **Herramientas empleadas:** consulta de eventos (`query_events`), reconstrucción temporal (`timeline`), inspección de claves del Registro (`get_registry_key`) y recuento de eventos (`count_events`).

### Limitaciones

- No se dispone del contenido ni del hash de los archivos `C:\ProgramData\LabSync\labsync.exe` ni `helper.exe`, por lo que no puede confirmarse la integridad ni el origen exacto de los binarios `Security.evtx#2406` `Security.evtx#2412`.
- No se observaron registros de acceso a archivos que permitan verificar si `helper.exe` fue efectivamente creado en disco; solo se constata su referencia en una clave Run `Security.evtx#2406`.
- No es posible determinar el origen externo de las órdenes emitidas vía `qemu-ga.exe` (quién o qué entidad lanzó las instrucciones desde el hipervisor) `Security.evtx#2340`.
- Los 9 eventos 4104 (script block) registrados en `PowerShell-Operational.evtx` fuera de la ventana investigada no fueron analizados, al encontrarse fuera del rango temporal definido.
- Los 930 eventos de `Security.evtx` fuera de la ventana tampoco fueron evaluados.

---

## 3. Cronología de lo observado

| Hora (UTC) | Evento | Evidencia | Validez |
|---|---|---|---|
| 10:50:15 – 10:50:17 | Arranque del sistema: creación de `smss.exe`, `csrss.exe`, `wininit.exe`, `services.exe`, `lsass.exe`, `winlogon.exe`; inicios de sesión de servicio (4624 tipo 5) y privilegios especiales (4672) de `NT AUTHORITY\SYSTEM`. | `Security.evtx#2070` `Security.evtx#2075` `Security.evtx#2078` `Security.evtx#2079` `Security.evtx#2099` | ✔ válida |
| Durante el inicio | Servicios de virtualización arrancan: `qemu-ga.exe` (QEMU Guest Agent), `vdservice.exe`/`vdagent.exe` (Spice Agent), `blnsvr.exe` (Virtio-Win Balloon). | `Security.evtx#2226` `Security.evtx#2230` `Security.evtx#2237` | ✔ válida |
| 10:52:23.564Z | `qemu-ga.exe` lanza `gspawn-win64-helper.exe` con la línea de comandos `cmd.exe /c mkdir C:\ProgramData\LabSync`. Proceso ejecutado como SYSTEM (S-1-5-18, SubjectLogonId 0x3e7). | `Security.evtx#2340` `Security.evtx#2347` | ✔ válida |
| 10:52:29.398Z | Proceso `cmd.exe` hijo de `gspawn-win64-helper.exe` ejecuta `copy /y C:\Windows\System32\whoami.exe C:\ProgramData\LabSync\labsync.exe`, copiando un binario legítimo de Windows a una ruta no estándar. | `Security.evtx#2384` | ✔ válida |
| 10:52:34.996Z | `reg.exe` (hijo de `gspawn-win64-helper.exe`) añade el valor `LabSync=C:\ProgramData\LabSync\labsync.exe` en `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`. | `Security.evtx#2400` | ✔ válida |
| 10:52:40.595Z | `reg.exe` añade el valor `LabHelper=C:\ProgramData\LabSync\helper.exe` en la misma clave Run. | `Security.evtx#2406` | ✔ válida |
| 10:52:40.603Z | Última escritura confirmada en el hive SOFTWARE para ambos valores de Run. | `SOFTWARE Run\LabSync` `SOFTWARE Run\LabHelper` | ✔ válida |
| 10:52:46.201Z | Se ejecuta `C:\ProgramData\LabSync\labsync.exe` (proceso hijo de `gspawn-win64-helper.exe`), tras haberse instalado la persistencia. | `Security.evtx#2412` | ✔ válida |

---

## 4. Configuración

### Persistencia observada en el Registro

La clave `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` contiene dos valores añadidos durante la ventana investigada:

| Valor | Tipo | Datos | Estado |
|---|---|---|---|
| `LabSync` | REG_SZ | `C:\ProgramData\LabSync\labsync.exe` | ✔ válida `SOFTWARE Run\LabSync` |
| `LabHelper` | REG_SZ | `C:\ProgramData\LabSync\helper.exe` | ✔ válida `SOFTWARE Run\LabHelper` |

La última escritura registrada en el hive SOFTWARE data de **2026-10-22T10:52:40.603Z**, lo que confirma que ambas entradas quedaron materializadas en disco antes del cierre del sistema o de la ventana de análisis.

### Entorno de virtualización

El equipo opera como máquina virtual bajo QEMU, con los siguientes agentes confirmados mediante eventos de seguridad:

- **QEMU Guest Agent** (`qemu-ga.exe`) — permite la comunicación con el hipervisor `Security.evtx#2226` ✔ válida
- **Spice Agent** (`vdservice.exe`, `vdagent.exe`) — canal de presentación remota `Security.evtx#2230` ✔ válida
- **Virtio-Win Balloon** (`blnsvr.exe`) — gestión de memoria `Security.evtx#2237` ✔ válida

---

## 5. Ausencias respaldadas por recuentos

Las siguientes ausencias fueron verificadas mediante consultas de recuento sobre las fuentes disponibles dentro de la ventana de investigación:

| Categoría | Consulta | Resultado | Implicación |
|---|---|---|---|
| Inicios de sesión fallidos | `count_events Security.evtx event_ids=[4625]` | **0** | No se detectaron intentos de autenticación fallidos. |
| Creación de cuentas o modificación de grupos privilegiados | `count_events Security.evtx event_ids=[4720,4728,4732,4733]` | **0** | No se crearon cuentas nuevas ni se añadieron miembros a grupos sensibles. |
| Instalación o creación de servicios y tareas programadas | `count_events Security.evtx event_ids=[4697,4698]` | **0** | La persistencia observada se limita exclusivamente a las claves Run. |
| Actividad de PowerShell (script block logging) | `timeline: PowerShell-Operational.evtx event_ids=[4104]` dentro de la ventana | **0** (9 fuera de la ventana) | No se puede evaluar actividad de PowerShell en el rango investigado. |

Estas ausencias refuerzan que las claves Run constituyen el único mecanismo de persistencia observable en la ventana analizada.

---

## 6. Incidentes

### I1 — Persistencia mediante claves Run y ejecución de binario copiado (whoami.exe → labsync.exe) orquestada a través de QEMU Guest Agent en WS-LAB01

**Hallazgos correlacionados:** 2, 3, 4, 5, 6, 7, 8, 9, 10

**Secuencia reconstructiva:**

1. `qemu-ga.exe` lanza `gspawn-win64-helper.exe` con `cmd.exe /c mkdir C:\ProgramData\LabSync` como SYSTEM `Security.evtx#2340` `Security.evtx#2347` ✔ válida
2. `cmd.exe` copia `whoami.exe` como `labsync.exe` en `C:\ProgramData\LabSync\` `Security.evtx#2384` ✔ válida
3. `reg.exe` registra `LabSync` apuntando a `labsync.exe` en la clave Run `Security.evtx#2400` ✔ válida
4. `reg.exe` registra `LabHelper` apuntando a `helper.exe` en la misma clave Run `Security.evtx#2406` ✔ válida
5. Ambos valores quedan confirmados en el hive SOFTWARE `SOFTWARE Run\LabSync` `SOFTWARE Run\LabHelper` ✔ válida
6. Se ejecuta `labsync.exe` tras instalarse la persistencia `Security.evtx#2412` ✔ válida

**Evidencia excluyente:** No se observaron mecanismos alternativos de persistencia (servicios, tareas programadas, cuentas nuevas) `Security.evtx` (recuentos: 4625→0, 4720/4728/4732/4733→0, 4697/4698→0), ni actividad de PowerShell dentro de la ventana `PowerShell-Operational.evtx` (4104→0 dentro de la ventana).

**Confianza asignada:** Alta.

---

## 7. Interpretaciones

> **Nota:** Esta sección separa explícitamente lo observado (Secciones 3–6) de las inferencias analíticas. Lo siguiente son hipótesis, no hechos probados.

### 7.1 Compatibilidad con escenarios de prueba o simulación

La secuencia completa —creación de directorio → copia de `whoami.exe` renombrado como `labsync.exe` → registro de dos entradas de persistencia en Run → ejecución del binario copiado— es técnicamente compatible con un escenario de prueba o simulación de persistencia basado en LOLBin (`whoami.exe` renombrado) `Security.evtx#2347` `Security.evtx#2384` `Security.evtx#2400` `Security.evtx#2406` `Security.evtx#2412` ✔ válida.

Los indicadores que apuntan a un entorno controlado incluyen:

- La nomenclatura deliberada: **"LabSync"**, **"LabHelper"** y el nombre del host **"WS-LAB01"** sugieren un laboratorio o ejercicio estructurado.
- El uso de `whoami.exe` —una herramienta inofensiva— renombrada como payload es típico de demostraciones de evasión más que de intrusiones reales.
- La ejecución vía QEMU Guest Agent es coherente con la orquestación automatizada desde un hipervisor de pruebas.

### 7.2 Compatibilidad con intrusión real

Desde una perspectiva puramente forense, los mismos indicadores técnicos también son compatibles con una intrusión real:

- Un atacante con acceso al canal del hipervisor QEMU podría utilizar `qemu-ga.exe` como vector de ejecución remota sin necesidad de credenciales de usuario dentro del invitado.
- El patrón LOLBin (binario legítimo renombrado) y el uso de `C:\ProgramData` como directorio de staging son técnicas documentadas de evasión.
- La ausencia de actividad posterior en la ventana no descarta que acciones adicionales ocurrieran fuera de ella.

### 7.3 Valoración general

No es posible discriminar entre ambos escenarios con las evidencias disponibles. La nomenclatura favorece la hipótesis de laboratorio, pero los indicadores técnicos son simétricos. Se requiere información adicional (ver Sección 8) para resolver esta ambigüedad.

---

## 8. Preguntas abiertas

Las siguientes cuestiones no pudieron resolverse con las evidencias analizadas y requieren investigación adicional:

1. ¿Quién emitió las órdenes a través de `qemu-ga.exe`? Es decir, ¿qué entidad o persona tenía acceso al canal del hipervisor QEMU para lanzar instrucciones en el invitado?

2. ¿Se creó y ejecutó realmente `C:\ProgramData\LabSync\helper.exe`, o solo se registró su ruta en la clave Run sin que el archivo llegara a existir en disco?

3. ¿El binario `labsync.exe` es efectivamente una copia íntegra de `whoami.exe` (verificación por hash) o fue modificado antes o después de la copia?

4. ¿Qué contienen los 9 eventos 4104 (script block) registrados en `PowerShell-Operational.evtx` fuera de la ventana de investigación? ¿Pueden revelar actividad previa o posterior relevante?

5. ¿Qué ocurre en los 930 eventos de `Security.evtx` fuera de la ventana temporal analizada? ¿Existe actividad anterior al arranque observado o posterior a la ejecución de `labsync.exe`?