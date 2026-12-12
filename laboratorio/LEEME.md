# Laboratorio

Guiones que generaron las evidencias de los escenarios y construyeron sus claves de referencia en el equipo de inferencia del TFM. Se publican para documentar el método. Dependen de la máquina virtual Windows 11 del laboratorio (libvirt y el agente invitado de QEMU) y de las rutas de ese equipo, así que no están pensados para ejecutarse en otro.

| Archivo | Función |
|---|---|
| `m5-scenario` | Restaura la máquina virtual a su imagen base, la arranca, ejecuta cada acción de `escenarios/definiciones/<escenario>.json` como una orden nativa, exporta los registros y los *hives*, los copia con su SHA-256 comprobado en los dos extremos y vuelve a restaurar la máquina |
| `m5-scenario-check` | Comprobación con herramientas independientes del prototipo (EvtxECmd y RECmd): que cada acción dejó rastro legible en las evidencias |
| `SAM-accounts.reb` | Lote de RECmd que lista las cuentas del SAM para esa comprobación |
| `m5-reference-build` | Construye las claves de W1, W2 y W3 desde las evidencias con *hash*: cada hecho cita el archivo, su SHA-256, el registro y los campos que lo respaldan, y un hecho sin evidencia no se escribe |
| `m5-reference-build-w4b` | Lo mismo para W4b, reutilizando las funciones del anterior sin modificarlo |

Las claves generadas se revisaron a mano y se congelaron (`status: FROZEN`). Las de W1, W2 y W3 se congelaron el 29 de octubre, antes de puntuar. La de W4b se generó el 2 de diciembre, antes de la batería, pero se congeló el 8 de diciembre, con la puntuación automática ya hecha. Su revisión solo precisó el texto de dos enunciados, sin cambiar ningún hecho exigido, ninguna evidencia ni ninguna afirmación prohibida, y al volver a puntuar con la clave congelada no cambió ninguna puntuación. Las sumas de las cuatro claves están en `escenarios/clave/FREEZE.sha256`, y las notas de revisión y las puntuaciones anteriores a la congelación, en `historico/`.
