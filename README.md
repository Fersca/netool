# netool

`netool` es una CLI de red en Python con dos modos de uso:

- modo directo: `./netool <comando>`
- modo shell: `./netool`

La herramienta está pensada para explorar la red local, guardar resultados entre ejecuciones y ofrecer vistas más útiles sobre esos datos sin obligarte a reescanear todo constantemente.

## Requisitos

- Python 3.10+
- `nmap` instalado y disponible en `PATH`
- macOS o Linux

## Instalación rápida

```bash
chmod +x netool test.sh coverage.sh
./netool help
```

## Formas de uso

Modo directo:

```bash
./netool ip
./netool ip-discovery
./netool ports all
```

Modo interactivo:

```bash
./netool
```

Dentro de la shell:

- `Tab` autocompleta comandos y targets.
- flecha arriba / abajo recupera historial previo.
- `help` muestra ayuda ampliada.

## Persistencia

`netool` guarda estado local para reutilizar resultados:

- `.netool_state.json`: último discovery y detalle por host
- `.netool_history`: historial de la shell
- `.netool_snapshots/`: snapshots para `diff`
- `.netool_exports/`: salidas de `export`

Estos archivos son artefactos locales y no deberían subirse al repositorio.

## Comandos principales

### Descubrimiento y contexto de red

- `ip`
  Muestra la IP local actual detectando la interfaz activa en tiempo real.
- `external_ip`
  Muestra la IP pública consultando servicios externos y detalla de dónde la obtuvo.
- `subnet`
  Muestra interfaz activa, red CIDR y rango completo de la subnet.
- `ip-discovery`
  Ejecuta un `nmap -sn` sobre la red actual, guarda los hosts activos y marca el host local.
- `show-hosts`
  Reimprime la lista guardada de hosts sin volver a escanear.
- `wifis`
  Lista redes WiFi visibles en una tabla con seguridad, señal, banda y datos extra.

### Análisis por dispositivo

- `info <id|ip[,id|ip,...]|all>`
  Ejecuta un scan profundo con `nmap` y guarda el resultado detallado por host. Acepta listas separadas por comas y `all`.
- `show-info <id|ip>`
  Muestra la información detallada ya guardada para un host en una vista más legible.
- `device <id|ip>`
  Vista consolidada del dispositivo: identidad probable, OS, puertos y señales derivadas.
- `ports <id|ip[,id|ip,...]|all>`
  Muestra puertos abiertos por dispositivo. Reutiliza `info` si existe o hace un scan más liviano.
- `port <numero>`
  Lista todos los dispositivos que tienen abierto ese puerto.
- `os [texto]`
  Lista el sistema operativo detectado por host o filtra por texto.
- `names`
  Muestra nombres inferidos o nombres probables de los dispositivos.

### Vistas agregadas

- `vendors`
  Agrupa hosts por fabricante detectado.
- `services`
  Agrupa hosts por servicios expuestos.
- `web`
  Lista hosts con interfaces web abiertas.
- `risk`
  Vista rápida de exposición y riesgos básicos.

### Estado, cambios y exportes

- `refresh [info|ports]`
  Rehace el discovery, preserva detalle existente por IP cuando puede y guarda snapshot.
- `diff`
  Compara el estado actual con el snapshot previo.
- `export [json|csv|md]`
  Exporta el estado actual en formatos útiles para inspección o documentación.
- `watch [segundos]`
  Repite discovery/refresh periódicamente hasta cortar con `Ctrl+C`.

### Shell

- `help`
  Muestra todos los comandos con descripciones ampliadas y uso.
- `clear`
  Limpia la pantalla.
- `exit`
  Sale de la shell interactiva.

## Testing

Suite completa:

```bash
bash test.sh
```

Cobertura por archivo y total:

```bash
bash coverage.sh
```

## Notas operativas

- En macOS, la detección de WiFi depende de lo que expone el sistema por CLI. En algunos equipos los SSID aparecen como `<redacted>` desde la propia salida del sistema.
- Muchos comandos reutilizan el estado persistido para evitar scans innecesarios.
- `info all` y `ports all` trabajan sobre la lista guardada del último `ip-discovery`.
