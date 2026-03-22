# AGENTS.md

## Proyecto

`netool` es una CLI de red escrita en Python que puede correrse en modo comando (`./netool <comando>`) o en modo shell interactivo (`./netool`).

La herramienta apunta a inspeccionar la red local y guardar estado entre ejecuciones para reutilizar descubrimientos previos sin volver a escanear todo cada vez.

## Objetivos funcionales

- Descubrir hosts activos en la red actual con `nmap`.
- Guardar resultados de discovery y de scans detallados en disco.
- Permitir vistas derivadas sobre el estado guardado: puertos, sistema operativo, vendors, servicios, riesgos, exportes y diffs.
- Ofrecer una UX de shell con historial, autocompletado, tablas y colores.

## Estructura principal

- `netool`
  Lanzador principal. Invoca `netool_app.cli.main`.
- `netool_app/cli.py`
  Registro de comandos, shell interactiva, renderizado de tablas/cajas y handlers de comandos.
- `netool_app/network.py`
  Integración con `nmap`, detección de red activa, external IP, WiFi y parsing de salidas.
- `netool_app/storage.py`
  Persistencia de estado, snapshots, historial y exports.
- `netool_app/commands.py`
  Tipos de estado compartido y definición de comandos.
- `tests/`
  Suite de tests unitarios y de handlers.
- `test.sh`
  Corre toda la suite de tests.
- `coverage.sh`
  Calcula cobertura por archivo y total.

## Persistencia local

La app usa archivos y directorios locales en la raíz del repo:

- `.netool_state.json`
- `.netool_history`
- `.netool_snapshots/`
- `.netool_exports/`

Estos artefactos son de runtime y no deberían versionarse.

## Dependencias operativas

- Python 3.10+
- `nmap`
- macOS o Linux para detección automática de red

En macOS, algunos datos WiFi dependen de lo que el sistema expone por CLI. En ciertos entornos los SSID aparecen como `<redacted>` desde la propia salida del sistema.

## Principios para futuras modificaciones

- Mantener los comandos orientados a una shell simple y consistente.
- Reutilizar la información persistida antes de disparar scans nuevos cuando tenga sentido.
- Mantener textos, comentarios y UX en español.
- Priorizar salidas legibles en terminal: tablas, cajas, separadores y colores con significado.
- Si se agrega un comando nuevo, actualizar:
  - el registro en `netool_app/cli.py`
  - `README.md`
  - tests relevantes

## Flujo de validación

Antes de cerrar cambios, correr:

```bash
bash test.sh
bash coverage.sh
```

## Notas para agentes

- No asumir acceso de red externo más allá de lo estrictamente necesario.
- No versionar artefactos locales generados por ejecuciones interactivas.
- Si se cambia la semántica de un comando, reflejarlo en `help` y en el README.
