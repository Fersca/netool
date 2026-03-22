from __future__ import annotations

import atexit
import concurrent.futures
import csv
import shlex
import shutil
import threading
import time
import textwrap
from collections.abc import Iterable
from pathlib import Path

from netool_app.commands import AppState, Command
from netool_app.network import (
    collect_host_ports,
    collect_host_info,
    DiscoveryResult,
    DetailedHostInsights,
    HostRecord,
    NetworkDiscoveryError,
    WifiNetwork,
    detect_active_network,
    detect_external_ip,
    detect_external_ip_with_progress,
    discover_active_ips,
    parse_detailed_nmap_output,
    scan_wifi_networks,
    subnet_range,
)
from netool_app.storage import (
    exports_dir_path,
    history_file_path,
    list_snapshots,
    load_last_discovery,
    load_snapshot,
    save_last_discovery,
    save_snapshot,
)

GREEN = "\033[32m"
ORANGE = "\033[38;5;208m"
CYAN = "\033[36m"
BLUE = "\033[34m"
YELLOW = "\033[33m"
RED = "\033[31m"
MAGENTA = "\033[35m"
BOLD = "\033[1m"
DIM = "\033[2m"
RESET = "\033[0m"


def _style(text: str, *codes: str) -> str:
    return f"{''.join(codes)}{text}{RESET}"


def _title(text: str) -> str:
    return _style(text, BOLD, CYAN)


def _subtitle(text: str) -> str:
    return _style(text, BOLD, BLUE)


def _ok(text: str) -> str:
    return _style(text, GREEN)


def _warn(text: str) -> str:
    return _style(text, YELLOW)


def _error(text: str) -> str:
    return _style(text, RED)


def _note(text: str) -> str:
    return _style(text, MAGENTA)


def _dim(text: str) -> str:
    return _style(text, DIM)


def _style_table_output(text: str) -> str:
    lines: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("+") and stripped.endswith("+"):
            lines.append(_dim(line))
        elif stripped.startswith("|"):
            if any(word in line for word in [" ID ", " IP ", " Nombre ", " Servicio ", "Sistema operativo", "Dispositivo", "Version", "Uso comun", "Encriptacion", "Puertos web"]):
                lines.append(_style(line, BOLD, CYAN))
            else:
                lines.append(line)
        else:
            lines.append(_title(line) if line else line)
    return "\n".join(lines)


def _style_box(text: str) -> str:
    lines: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("┌", "├", "└", "│")):
            if "Host:" in line or "Servicios detectados" in line or "Referencias" in line:
                lines.append(_style(line, BOLD, CYAN))
            else:
                lines.append(_style(line, CYAN))
        else:
            lines.append(line)
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    import sys

    args = list(sys.argv[1:] if argv is None else argv)
    # Si hay un estado persistido, la shell arranca con el ultimo discovery disponible.
    state = AppState(last_discovery=load_last_discovery())
    registry = CommandRegistry(_build_commands())

    if args:
        return registry.execute(state, args[0], args[1:])

    return run_shell(state, registry)


class CommandRegistry:
    def __init__(self, commands: Iterable[Command]) -> None:
        self._commands = list(commands)
        self._lookup: dict[str, Command] = {}
        for command in self._commands:
            self._lookup[command.name] = command
            for alias in command.aliases:
                self._lookup[alias] = command

    def execute(self, state: AppState, name: str, args: list[str]) -> int:
        command = self._lookup.get(name)
        if command is None:
            print(f"Comando desconocido: {name}")
            print("Usa 'help' para ver los comandos disponibles.")
            return 1
        if command.name not in {"help", "clear", "exit"}:
            print(_title(f"Comando: {command.name}"))
            print(_dim(command.runtime_note or command.description))
            if command.usage:
                print(_dim(f"Uso: {command.usage}"))
            print()
        return command.handler(state, args)

    def format_help(self) -> str:
        width = max(shutil.get_terminal_size(fallback=(120, 24)).columns, 100)
        wrap_width = max(60, width - 8)
        lines = [_title("Comandos disponibles"), _dim("Cada comando muestra una explicacion breve cuando se ejecuta."), ""]
        for command in self._commands:
            aliases = f" | aliases: {', '.join(command.aliases)}" if command.aliases else ""
            lines.append(_subtitle(f"{command.name}{aliases}"))
            for wrapped in textwrap.wrap(command.description, width=wrap_width):
                lines.append(f"  {wrapped}")
            if command.usage:
                lines.append(f"  {_dim(f'Uso: {command.usage}')}")
            lines.append("")
        return "\n".join(lines).rstrip()


def run_shell(state: AppState, registry: CommandRegistry) -> int:
    _setup_shell_readline(state, registry)
    print(_title("netool interactive shell"))
    print(_dim("Escribi 'help' para ver comandos, 'exit' para salir, y usa Tab para autocompletar."))

    while True:
        try:
            raw = input("netool> ").strip()
        except EOFError:
            print()
            return 0
        except KeyboardInterrupt:
            print()
            continue

        if not raw:
            continue

        try:
            parts = shlex.split(raw)
        except ValueError as exc:
            print(f"Error parseando comando: {exc}")
            continue

        command_name = parts[0]
        args = parts[1:]
        _add_to_history(raw)
        exit_code = registry.execute(state, command_name, args)
        if command_name in {"exit", "quit"}:
            return exit_code


def _build_commands() -> list[Command]:
    return [
        Command(
            name="help",
            description="Muestra todos los comandos disponibles con una explicacion clara de para que sirve cada uno y como se usa.",
            handler=_handle_help,
            aliases=("?",),
            usage="help",
        ),
        Command(
            name="ip-discovery",
            description="Detecta la red a la que estas conectado, calcula la subnet actual y busca hosts activos dentro de ese rango usando nmap.",
            handler=_handle_ip_discovery,
            aliases=("ip_discovery",),
            usage="ip-discovery",
            runtime_note="Hace un discovery real sobre tu subnet actual y guarda la lista de hosts para reutilizarla en otros comandos.",
        ),
        Command(
            name="ip",
            description="Muestra la IP local actual de tu equipo consultando la interfaz de red activa en ese momento.",
            handler=_handle_ip,
            usage="ip",
            runtime_note="Consulta la interfaz activa ahora mismo. No usa cache.",
        ),
        Command(
            name="subnet",
            description="Muestra la subnet actual detectada, su notacion CIDR y el rango completo de IPs cubierto por esa red.",
            handler=_handle_subnet,
            usage="subnet",
            runtime_note="Calcula la red activa y deriva el rango de IPs desde la direccion de red hasta el broadcast.",
        ),
        Command(
            name="wifis",
            description="Lista las redes WiFi visibles con nombre, encriptacion, banda, señal y datos extra como canal o modo PHY cuando el sistema los expone.",
            handler=_handle_wifis,
            usage="wifis",
            runtime_note="Consulta al sistema operativo las redes WiFi cercanas y las muestra en una tabla legible.",
        ),
        Command(
            name="external_ip",
            description="Muestra la IP publica de salida de tu red tal como la ve internet, consultando servicios externos en tiempo real.",
            handler=_handle_external_ip,
            usage="external_ip",
            runtime_note="Hace una consulta HTTP a servicios externos y muestra desde cual obtuvo la IP.",
        ),
        Command(
            name="info",
            description="Ejecuta un escaneo profundo de nmap sobre uno o varios hosts para descubrir puertos, servicios, versiones, huellas del SO y pistas para inferir el tipo de dispositivo.",
            handler=_handle_info,
            usage="info <ip|id[,ip|id,...]|all>",
            runtime_note="Puede correr varios scans en paralelo. Guarda el resultado detallado por host para reutilizarlo despues.",
        ),
        Command(
            name="ports",
            description="Muestra los puertos abiertos de uno o varios hosts. Si ya existe info detallada la reutiliza; si no, hace un scan de puertos mas liviano.",
            handler=_handle_ports,
            usage="ports <ip|id[,ip|id,...]|all>",
            runtime_note="Sirve para ver puertos por dispositivo, no para filtrar por numero de puerto. Para eso usa 'port <numero>'.",
        ),
        Command(
            name="port",
            description="Filtra todos los dispositivos que tienen abierto un puerto especifico, usando la informacion ya guardada de sus scans.",
            handler=_handle_port,
            usage="port <numero>",
            runtime_note="No escanea toda la red de nuevo. Recorre la info guardada y lista los hosts que exponen ese puerto.",
        ),
        Command(
            name="os",
            description="Lista el sistema operativo detectado por host a partir de la info guardada. Si pasas un texto, filtra por coincidencia de nombre.",
            handler=_handle_os,
            usage="os [linux|windows|mac|...]",
            runtime_note="Trabaja solo sobre la info ya guardada por 'info'. No reescanea.",
        ),
        Command(
            name="device",
            description="Muestra una vista consolidada y mas legible de un host: nombre probable, OS, latencias, servicios detectados y referencias utiles.",
            handler=_handle_device,
            usage="device <ip|id>",
            runtime_note="Es una vista resumida sobre la info guardada de un host.",
        ),
        Command(
            name="vendors",
            description="Agrupa los hosts por fabricante o marca detectada, usando vendor de MAC cuando exista o el nombre inferido del dispositivo.",
            handler=_handle_vendors,
            usage="vendors",
            runtime_note="Sirve para ver rapidamente routers, impresoras o dispositivos del mismo fabricante.",
        ),
        Command(
            name="services",
            description="Agrupa los dispositivos por servicio expuesto para que veas rapidamente quien ofrece HTTP, HTTPS, DNS, RDP, SMB u otros servicios.",
            handler=_handle_services,
            usage="services",
            runtime_note="Usa los puertos y servicios guardados en la info detallada de cada host.",
        ),
        Command(
            name="web",
            description="Lista solo los hosts que parecen tener interfaces web expuestas, por ejemplo HTTP o HTTPS en puertos comunes.",
            handler=_handle_web,
            usage="web",
            runtime_note="Filtra hosts con puertos web tipicos como 80, 443, 8080, 8443 u 8000.",
        ),
        Command(
            name="names",
            description="Muestra el hostname reportado por el sistema y el nombre probable inferido a partir de servicios, certificados o vendor.",
            handler=_handle_names,
            usage="names",
            runtime_note="Es util para identificar dispositivos aunque no tengan un hostname claro.",
        ),
        Command(
            name="export",
            description="Exporta el estado actual de la red a JSON, CSV o Markdown para analizarlo fuera de la herramienta o compartirlo.",
            handler=_handle_export,
            usage="export [json|csv|md]",
            runtime_note="Genera un archivo en .netool_exports con el formato elegido.",
        ),
        Command(
            name="diff",
            description="Compara el estado actual contra el snapshot anterior para detectar hosts nuevos, removidos o cambios en la info guardada.",
            handler=_handle_diff,
            usage="diff",
            runtime_note="Necesita al menos un snapshot previo, normalmente generado por 'refresh'.",
        ),
        Command(
            name="watch",
            description="Refresca periodicamente la red y muestra cambios entre una pasada y la siguiente. Sirve para monitoreo basico.",
            handler=_handle_watch,
            usage="watch [segundos]",
            runtime_note="Entra en un loop de monitoreo hasta que lo cortes con Ctrl+C.",
        ),
        Command(
            name="risk",
            description="Resume exposiciones o configuraciones potencialmente riesgosas, como Telnet, FTP, UPnP o interfaces web sin TLS.",
            handler=_handle_risk,
            usage="risk",
            runtime_note="Es una vista rapida de riesgo basada en los servicios detectados por host.",
        ),
        Command(
            name="refresh",
            description="Actualiza el discovery de la red, preserva la info guardada que siga aplicando y genera un snapshot nuevo para comparaciones futuras.",
            handler=_handle_refresh,
            usage="refresh [info|ports]",
            runtime_note="Puede limitarse a refrescar discovery o encadenar despues un info all o ports all.",
        ),
        Command(
            name="show-info",
            description="Muestra el detalle guardado para un host sin volver a escanearlo, en una vista mas linda y explicada.",
            handler=_handle_show_info,
            aliases=("show_info",),
            usage="show-info <ip|id>",
            runtime_note="No toca la red. Solo lee la info persistida del host pedido.",
        ),
        Command(
            name="show-hosts",
            description="Muestra la lista de hosts guardada por el ultimo ip-discovery, incluyendo nombre inferido, OS y resumen de puertos cuando existan.",
            handler=_handle_show_hosts,
            aliases=("hosts", "last-discovery"),
            usage="show-hosts",
            runtime_note="Es la vista principal del estado guardado de la red.",
        ),
        Command(
            name="clear",
            description="Limpia la pantalla de la shell interactiva.",
            handler=_handle_clear,
            usage="clear",
        ),
        Command(
            name="exit",
            description="Cierra la shell interactiva actual.",
            handler=_handle_exit,
            aliases=("quit",),
            usage="exit",
        ),
    ]


def _handle_help(state: AppState, args: list[str]) -> int:
    if args:
        print(_warn("El comando help no recibe argumentos."))
        return 1
    print(CommandRegistry(_build_commands()).format_help())
    return 0


def _handle_ip_discovery(state: AppState, args: list[str]) -> int:
    if args:
        print(_warn("El comando ip-discovery no recibe argumentos por ahora."))
        return 1

    try:
        print(_title("Iniciando ip-discovery"))
        result = discover_active_ips(progress=_print_progress)
    except NetworkDiscoveryError as exc:
        print(_error(f"Error: {exc}"))
        return 1

    state.last_discovery = _mark_local_host(result)
    save_last_discovery(state.last_discovery)
    _print_discovery_result(state.last_discovery)
    return 0


def _handle_show_hosts(state: AppState, args: list[str]) -> int:
    if args:
        print(_warn("El comando show-hosts no recibe argumentos."))
        return 1
    if state.last_discovery is None:
        state.last_discovery = load_last_discovery()
    if state.last_discovery is None:
        print(_warn("No hay resultados guardados todavia. Ejecuta 'ip-discovery' primero."))
        return 1
    _print_discovery_result(state.last_discovery)
    return 0


def _handle_ip(state: AppState, args: list[str]) -> int:
    if args:
        print(_warn("El comando ip no recibe argumentos."))
        return 1

    try:
        active_network = detect_active_network()
    except NetworkDiscoveryError as exc:
        print(_error(f"Error: {exc}"))
        return 1

    print(_title("IP actual"))
    print(_ok(active_network.local_ip))
    return 0


def _handle_subnet(state: AppState, args: list[str]) -> int:
    if args:
        print(_warn("El comando subnet no recibe argumentos."))
        return 1

    try:
        active_network = detect_active_network()
    except NetworkDiscoveryError as exc:
        print(_error(f"Error: {exc}"))
        return 1

    start_ip, end_ip = subnet_range(active_network.network)
    print(_title("Subnet actual"))
    print(f"{_subtitle('Interfaz:')} {active_network.interface}")
    print(f"{_subtitle('Red:')} {active_network.network}")
    print(f"{_subtitle('Rango:')} {start_ip} {_dim('->')} {end_ip}")
    return 0


def _handle_wifis(state: AppState, args: list[str]) -> int:
    if args:
        print(_warn("El comando wifis no recibe argumentos."))
        return 1

    try:
        networks = scan_wifi_networks()
    except NetworkDiscoveryError as exc:
        print(_error(f"Error: {exc}"))
        return 1

    print(_style_table_output(_format_wifi_table(networks)))
    return 0


def _handle_external_ip(state: AppState, args: list[str]) -> int:
    if args:
        print(_warn("El comando external_ip no recibe argumentos."))
        return 1

    try:
        print(_title("Resolviendo IP externa"))
        external_ip = detect_external_ip_with_progress(progress=_print_progress)
    except NetworkDiscoveryError as exc:
        print(_error(f"Error: {exc}"))
        return 1

    print(_ok(external_ip))
    return 0


def _handle_info(state: AppState, args: list[str]) -> int:
    targets = _parse_info_targets(state, args)
    if not targets:
        print(_warn("Uso: info <ip|id[,ip|id,...]|all>"))
        return 1

    resolved_targets: list[tuple[str, str]] = []
    for target in targets:
        target_ip = _resolve_info_target(state, target)
        if target_ip is None:
            print(_error(f"No pude resolver el objetivo '{target}'. Usa una IP valida o un ID existente de show-hosts."))
            return 1
        resolved_targets.append((target, target_ip))

    progress_lock = threading.Lock()

    def make_progress(prefix: str):
        def progress(message: str) -> None:
            with progress_lock:
                print(f"[{prefix}] {message}")

        return progress

    def run_scan(item: tuple[str, str]) -> tuple[str, str, str]:
        original_target, target_ip = item
        output = collect_host_info(target_ip, progress=make_progress(target_ip))
        return original_target, target_ip, output

    results_by_ip: dict[str, str] = {}
    max_workers = min(4, len(resolved_targets))

    try:
        if len(resolved_targets) == 1:
            _, target_ip, output = run_scan(resolved_targets[0])
            results_by_ip[target_ip] = output
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
                futures = [executor.submit(run_scan, item) for item in resolved_targets]
                for future in concurrent.futures.as_completed(futures):
                    _, target_ip, output = future.result()
                    results_by_ip[target_ip] = output
    except NetworkDiscoveryError as exc:
        print(_error(f"Error: {exc}"))
        return 1

    for _, target_ip in resolved_targets:
        state.last_discovery = _attach_detailed_info(state.last_discovery, target_ip, results_by_ip[target_ip])
    if state.last_discovery is not None:
        save_last_discovery(state.last_discovery)

    print()
    for index, (original_target, target_ip) in enumerate(resolved_targets, start=1):
        if len(resolved_targets) > 1:
            print(_title(f"Resultado {index} | target={original_target} | ip={target_ip}"))
            print()
        print(results_by_ip[target_ip].rstrip())
        if index < len(resolved_targets):
            print()
    return 0


def _handle_show_info(state: AppState, args: list[str]) -> int:
    if len(args) != 1:
        print(_warn("Uso: show-info <ip|id>"))
        return 1

    target = args[0]
    host = _resolve_host(state, target)
    if host is None:
        print(_error("No pude resolver el objetivo. Usa una IP valida o un ID existente de show-hosts."))
        return 1
    if not host.detailed_info:
        print(_warn("Ese host no tiene info guardada todavia. Ejecuta 'info <ip|id>' primero."))
        return 1

    print(_style_box(_format_host_info_box(host)).rstrip())
    return 0


def _handle_ports(state: AppState, args: list[str]) -> int:
    targets = _parse_info_targets(state, args)
    if not targets:
        print(_warn("Uso: ports <ip|id[,ip|id,...]|all>"))
        return 1

    resolved_targets: list[tuple[str, str, str | None]] = []
    for target in targets:
        host = _resolve_host(state, target)
        if host is not None:
            resolved_targets.append((target, host.ip, host.detailed_info))
            continue
        if _looks_like_ip(target):
            resolved_targets.append((target, target, None))
            continue
        print(_error(f"No pude resolver el objetivo '{target}'. Usa una IP valida o un ID existente de show-hosts."))
        return 1

    progress_lock = threading.Lock()

    def make_progress(prefix: str):
        def progress(message: str) -> None:
            with progress_lock:
                print(f"[{prefix}] {message}")

        return progress

    def collect_ports_result(item: tuple[str, str, str | None]) -> tuple[str, str, str]:
        original_target, target_ip, existing_output = item
        if existing_output is not None:
            return original_target, target_ip, existing_output
        output = collect_host_ports(target_ip, progress=make_progress(target_ip))
        return original_target, target_ip, output

    results_by_ip: dict[str, str] = {}
    max_workers = min(4, len(resolved_targets))

    try:
        if len(resolved_targets) == 1:
            _, target_ip, output = collect_ports_result(resolved_targets[0])
            results_by_ip[target_ip] = output
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
                futures = [executor.submit(collect_ports_result, item) for item in resolved_targets]
                for future in concurrent.futures.as_completed(futures):
                    _, target_ip, output = future.result()
                    results_by_ip[target_ip] = output
    except NetworkDiscoveryError as exc:
        print(_error(f"Error: {exc}"))
        return 1

    print()
    for index, (original_target, target_ip, _) in enumerate(resolved_targets, start=1):
        insights = parse_detailed_nmap_output(results_by_ip[target_ip])
        if len(resolved_targets) > 1:
            print(_title(f"Puertos {index} | target={original_target} | ip={target_ip}"))
            print()
        print(_style_table_output(_format_ports_table(target_ip, insights)))
        if index < len(resolved_targets):
            print()
    return 0


def _handle_os(state: AppState, args: list[str]) -> int:
    filter_text = " ".join(args).strip().lower()

    if state.last_discovery is None:
        state.last_discovery = load_last_discovery()
    if state.last_discovery is None:
        print(_warn("No hay resultados guardados todavia. Ejecuta 'ip-discovery' e 'info' primero."))
        return 1

    rows = _build_os_rows(state.last_discovery, filter_text)
    print(_style_table_output(_format_os_table(rows, filter_text)))
    return 0


def _handle_device(state: AppState, args: list[str]) -> int:
    if len(args) != 1:
        print(_warn("Uso: device <ip|id>"))
        return 1
    host = _load_and_resolve_host(state, args[0])
    if host is None:
        print(_error("No pude resolver el objetivo. Usa una IP valida o un ID existente de show-hosts."))
        return 1
    print(_style_box(_format_host_info_box(host)))
    return 0


def _handle_vendors(state: AppState, args: list[str]) -> int:
    if args:
        print(_warn("El comando vendors no recibe argumentos."))
        return 1
    result = _require_state(state, "Ejecuta 'ip-discovery' primero.")
    if result is None:
        return 1
    print(_format_grouped_hosts("Fabricantes detectados", _group_by_vendor(result)))
    return 0


def _handle_services(state: AppState, args: list[str]) -> int:
    if args:
        print(_warn("El comando services no recibe argumentos."))
        return 1
    result = _require_state(state, "Ejecuta 'ip-discovery' e 'info' primero.")
    if result is None:
        return 1
    print(_format_grouped_hosts("Servicios expuestos", _group_by_service(result)))
    return 0


def _handle_web(state: AppState, args: list[str]) -> int:
    if args:
        print(_warn("El comando web no recibe argumentos."))
        return 1
    result = _require_state(state, "Ejecuta 'ip-discovery' e 'info' primero.")
    if result is None:
        return 1
    print(_style_table_output(_format_web_table(_build_web_rows(result))))
    return 0


def _handle_names(state: AppState, args: list[str]) -> int:
    if args:
        print(_warn("El comando names no recibe argumentos."))
        return 1
    result = _require_state(state, "Ejecuta 'ip-discovery' primero.")
    if result is None:
        return 1
    print(_style_table_output(_format_names_table(_build_name_rows(result))))
    return 0


def _handle_export(state: AppState, args: list[str]) -> int:
    fmt = args[0].lower() if args else "json"
    if fmt not in {"json", "csv", "md"}:
        print(_warn("Uso: export [json|csv|md]"))
        return 1
    result = _require_state(state, "Ejecuta 'ip-discovery' primero.")
    if result is None:
        return 1
    path = _export_state(result, fmt)
    print(_ok(f"Export generado: {path}"))
    return 0


def _handle_diff(state: AppState, args: list[str]) -> int:
    if args:
        print(_warn("El comando diff no recibe argumentos."))
        return 1
    result = _require_state(state, "Ejecuta 'ip-discovery' primero.")
    if result is None:
        return 1
    snapshots = list_snapshots()
    if not snapshots:
        print(_warn("No hay snapshots previos para comparar. Ejecuta 'refresh' primero."))
        return 1
    previous = load_snapshot(snapshots[-1])
    print(_format_diff(previous, result))
    return 0


def _handle_watch(state: AppState, args: list[str]) -> int:
    interval = 30
    if args:
        if len(args) != 1 or not args[0].isdigit():
            print(_warn("Uso: watch [segundos]"))
            return 1
        interval = max(5, int(args[0]))
    print(_title(f"watch activo | intervalo={interval}s"))
    print(_dim("Ctrl+C para salir"))
    try:
        while True:
            previous = state.last_discovery or load_last_discovery()
            refreshed = _refresh_state(state, save_snapshot_file=False)
            if refreshed is None:
                return 1
            if previous is not None:
                print(_format_diff(previous, refreshed))
            else:
                _print_discovery_result(refreshed)
            print()
            time.sleep(interval)
    except KeyboardInterrupt:
        print()
        return 0


def _handle_risk(state: AppState, args: list[str]) -> int:
    if args:
        print(_warn("El comando risk no recibe argumentos."))
        return 1
    result = _require_state(state, "Ejecuta 'ip-discovery' e 'info' primero.")
    if result is None:
        return 1
    print(_style_table_output(_format_risk_table(_build_risk_rows(result))))
    return 0


def _handle_refresh(state: AppState, args: list[str]) -> int:
    mode = args[0].lower() if args else ""
    if mode not in {"", "info", "ports"}:
        print(_warn("Uso: refresh [info|ports]"))
        return 1
    refreshed = _refresh_state(state, save_snapshot_file=True)
    if refreshed is None:
        return 1
    if mode == "info":
        return _handle_info(state, ["all"])
    if mode == "ports":
        return _handle_ports(state, ["all"])
    _print_discovery_result(refreshed)
    return 0


def _handle_port(state: AppState, args: list[str]) -> int:
    if _handle_port_filter(state, args):
        return 0
    print(_warn("Uso: port <numero>"))
    return 1


def _handle_clear(state: AppState, args: list[str]) -> int:
    if args:
        print(_warn("El comando clear no recibe argumentos."))
        return 1
    print("\033c", end="")
    return 0


def _handle_exit(state: AppState, args: list[str]) -> int:
    if args:
        print(_warn("El comando exit no recibe argumentos."))
        return 1
    return 0


def _mark_local_host(result: DiscoveryResult) -> DiscoveryResult:
    hosts = [
        HostRecord(
            ip=host.ip,
            hostname=host.hostname,
            mac=host.mac,
            vendor=host.vendor,
            latency=host.latency,
            is_local=(host.ip == result.local_ip),
            detailed_info=host.detailed_info,
        )
        for host in result.hosts
    ]
    return DiscoveryResult(
        scanned_network=result.scanned_network,
        local_ip=result.local_ip,
        interface=result.interface,
        hosts=hosts,
    )


def _print_discovery_result(result: DiscoveryResult) -> None:
    print(_title("Discovery actual"))
    print(f"{_subtitle('Interfaz activa:')} {result.interface}")
    print(f"{_subtitle('IP local:')} {result.local_ip}")
    print(f"{_subtitle('Red escaneada:')} {result.scanned_network}")
    print(f"{_subtitle('Hosts activos:')} {_ok(str(len(result.hosts)))}")
    if not result.hosts:
        print(_warn("No se encontraron hosts activos."))
        return

    print()
    for index, host in enumerate(result.hosts, start=1):
        label = host.hostname or "-"
        mac = host.mac or "-"
        vendor = host.vendor or "-"
        latency = host.latency or "-"
        local = "local" if host.is_local else "remote"
        info_status = "info=saved" if host.detailed_info else "info=-"
        extra_summary = _host_detailed_summary(host, colored=True)
        line = (
            f"{index:>2}. {host.ip} | hostname={label} | mac={mac} | vendor={vendor} | latency={latency} | {local} | {info_status}"
        )
        if extra_summary:
            line = f"{line} | {extra_summary}"
        if host.is_local:
            print(f"{GREEN}{line}{RESET}")
            continue
        print(line)


def _print_progress(message: str) -> None:
    print(_style(f"[netool] {message}", DIM, BLUE))


def _setup_shell_readline(state: AppState, registry: CommandRegistry) -> None:
    try:
        import readline
    except ImportError:
        return

    history_path = history_file_path()
    readline.parse_and_bind("tab: complete")
    readline.parse_and_bind(r'"\e[A": history-search-backward')
    readline.parse_and_bind(r'"\e[B": history-search-forward')
    readline.set_completer(_build_completer(state, registry))
    if history_path.exists():
        readline.read_history_file(history_path)
    readline.set_history_length(500)

    def save_history() -> None:
        history_path.parent.mkdir(parents=True, exist_ok=True)
        readline.write_history_file(history_path)

    atexit.register(save_history)


def _add_to_history(command: str) -> None:
    try:
        import readline
    except ImportError:
        return

    current_length = readline.get_current_history_length()
    if current_length > 0 and readline.get_history_item(current_length) == command:
        return
    readline.add_history(command)


def _build_completer(state: AppState, registry: CommandRegistry):
    command_names = [command.name for command in registry._commands]
    alias_names = [alias for command in registry._commands for alias in command.aliases]
    all_commands = sorted(set(command_names + alias_names))

    def completer(text: str, match_index: int) -> str | None:
        try:
            import readline
        except ImportError:
            return None

        buffer = readline.get_line_buffer()
        begin = readline.get_begidx()
        tokens = buffer[:begin].split()

        if not tokens:
            options = [name for name in all_commands if name.startswith(text)]
            return _completion_at(options, match_index)

        command_name = tokens[0]
        if begin == 0:
            options = [name for name in all_commands if name.startswith(text)]
            return _completion_at(options, match_index)

        if command_name in {"info", "show-info", "show_info", "ports"}:
            options = [option for option in _host_completion_options(state) if option.startswith(text)]
            return _completion_at(options, match_index)

        return None

    return completer


def _host_completion_options(state: AppState) -> list[str]:
    if state.last_discovery is None:
        state.last_discovery = load_last_discovery()
    if state.last_discovery is None:
        return []

    options: list[str] = []
    for index, host in enumerate(state.last_discovery.hosts, start=1):
        options.append(str(index))
        options.append(host.ip)
    return options


def _completion_at(options: list[str], match_index: int) -> str | None:
    if match_index < len(options):
        return options[match_index]
    return None


def _parse_ports_filter(args: list[str]) -> str | None:
    if len(args) == 1 and args[0].isdigit():
        return args[0]
    if len(args) == 2 and args[0].lower() == "port" and args[1].isdigit():
        return args[1]
    return None


def _handle_port_filter(state: AppState, args: list[str]) -> bool:
    port_filter = _parse_ports_filter(args)
    if port_filter is None:
        return False

    if state.last_discovery is None:
        state.last_discovery = load_last_discovery()
    if state.last_discovery is None:
        print("No hay resultados guardados todavia. Ejecuta 'ip-discovery' e 'info' primero.")
        return True

    rows = _build_port_filter_rows(state.last_discovery, port_filter)
    print(_style_table_output(_format_port_filter_table(port_filter, rows)))
    return True


def _host_detailed_summary(host: HostRecord, colored: bool = False) -> str:
    if not host.detailed_info:
        return ""

    insights = parse_detailed_nmap_output(host.detailed_info)
    parts: list[str] = []
    device_name = _infer_device_name(host, insights)
    if device_name:
        name_value = f"name={device_name}"
        if colored:
            name_value = f"{ORANGE}{name_value}{RESET}"
        parts.append(name_value)
    if insights.os:
        parts.append(f"os={insights.os}")
    if insights.devices:
        parts.append(f"device={', '.join(insights.devices)}")
    if insights.open_ports:
        preview = ", ".join(
            f"{port.service}:{port.port.split('/')[0]}" for port in insights.open_ports[:3]
        )
        parts.append(f"ports={preview}")
    return " | ".join(parts)


def _format_host_info_box(host: HostRecord) -> str:
    if not host.detailed_info:
        return "No hay detalle guardado para este host."

    insights = parse_detailed_nmap_output(host.detailed_info)
    lines = [
        "┌──────────────────────────────────────────────────────────────┐",
        f"│ Host: {host.ip:<54}│",
        "├──────────────────────────────────────────────────────────────┤",
        f"│ Nombre probable: {_fit_field(_infer_device_name(host, insights) or '-', 42)} │",
        f"│ Hostname: {_fit_field(host.hostname or '-', 49)} │",
        f"│ Tipo: {_fit_field('local' if host.is_local else 'remoto', 53)} │",
        f"│ Latencia discovery: {_fit_field(host.latency or '-', 40)} │",
        f"│ Latencia scan info: {_fit_field(insights.host_latency or '-', 40)} │",
        f"│ Sistema operativo: {_fit_field(insights.os or '-', 39)} │",
        f"│ Tipo de dispositivo: {_fit_field(', '.join(insights.devices) or '-', 36)} │",
        f"│ CPE: {_fit_field(insights.cpe or '-', 50)} │",
        f"│ Certificado TLS CN: {_fit_field(insights.ssl_common_name or '-', 35)} │",
        f"│ HTTP title: {_fit_field(insights.http_title or '-', 46)} │",
        "├──────────────────────────────────────────────────────────────┤",
        "│ Servicios detectados                                         │",
        "├──────────────────────────────────────────────────────────────┤",
    ]

    if insights.open_ports:
        for port in insights.open_ports:
            service_line = (
                f"{port.port} | {port.service} | {_service_description(port.service)}"
            )
            lines.append(f"│ {_fit_field(service_line, 60)} │")
            if port.version:
                lines.append(f"│ {_fit_field(f'version: {port.version}', 60)} │")
    else:
        lines.append(f"│ {_fit_field('No se detectaron puertos abiertos.', 60)} │")

    lines.extend(
        [
            "├──────────────────────────────────────────────────────────────┤",
            "│ Referencias                                                  │",
            "├──────────────────────────────────────────────────────────────┤",
            f"│ {_fit_field('Hostname: nombre que responde el host, si existe.', 60)} │",
            f"│ {_fit_field('CPE: identificador estandar del software/SO detectado.', 60)} │",
            f"│ {_fit_field('TLS CN: nombre comun del certificado HTTPS presentado.', 60)} │",
            f"│ {_fit_field('HTTP title: titulo o respuesta principal del servicio web.', 60)} │",
        ]
    )

    lines.append("└──────────────────────────────────────────────────────────────┘")
    return "\n".join(lines)


def _fit_field(value: str, width: int) -> str:
    if len(value) <= width:
        return f"{value:<{width}}"
    return f"{value[: width - 3]}..."


def _service_description(service: str) -> str:
    descriptions = {
        "domain": "servicio DNS del equipo",
        "http": "servidor web sin TLS",
        "ssl/https": "servidor web con TLS",
        "https": "servidor web con TLS",
        "upnp": "descubrimiento y mapeo LAN",
        "rtsp": "streaming/control multimedia",
        "http-alt": "servicio web alternativo",
    }
    return descriptions.get(service, "servicio expuesto por el host")


def _port_description(port: str, service: str) -> str:
    descriptions_by_port = {
        "21": "FTP, transferencia de archivos",
        "22": "SSH, acceso remoto seguro",
        "23": "Telnet, acceso remoto legado",
        "25": "SMTP, envio de correo",
        "53": "DNS, resolucion de nombres",
        "67": "DHCP servidor",
        "68": "DHCP cliente",
        "80": "HTTP, interfaz web",
        "110": "POP3, correo entrante",
        "123": "NTP, sincronizacion horaria",
        "143": "IMAP, correo entrante",
        "161": "SNMP, monitoreo de red",
        "389": "LDAP, directorio",
        "443": "HTTPS, interfaz web segura",
        "445": "SMB, comparticion Windows",
        "465": "SMTPS, correo seguro",
        "587": "Submission SMTP",
        "631": "IPP, impresion",
        "993": "IMAPS, correo seguro",
        "995": "POP3S, correo seguro",
        "1900": "UPnP/SSDP, descubrimiento LAN",
        "3306": "MySQL/MariaDB",
        "3389": "RDP, escritorio remoto",
        "5000": "servicio alternativo web o streaming",
        "5432": "PostgreSQL",
        "6379": "Redis",
        "7000": "servicio alternativo/app custom",
        "8000": "servicio web alternativo",
        "8080": "HTTP alternativo/proxy",
        "8443": "HTTPS alternativo",
        "27017": "MongoDB",
    }
    port_number = port.split("/")[0]
    if port_number in descriptions_by_port:
        return descriptions_by_port[port_number]
    return _service_description(service)


def _format_ports_table(target_ip: str, insights: DetailedHostInsights) -> str:
    terminal_width = max(shutil.get_terminal_size(fallback=(120, 24)).columns, 100)
    inner_width = terminal_width - 5
    port_width = 10
    service_width = 14
    version_width = max(24, (inner_width - port_width - service_width) // 2)
    description_width = max(24, inner_width - port_width - service_width - version_width)

    border = (
        "+"
        + "-" * (port_width + 2)
        + "+"
        + "-" * (service_width + 2)
        + "+"
        + "-" * (version_width + 2)
        + "+"
        + "-" * (description_width + 2)
        + "+"
    )
    lines = [
        f"Puertos abiertos para {target_ip}",
        "",
        border,
        f"| {_trim_cell('Puerto', port_width)} | {_trim_cell('Servicio', service_width)} | {_trim_cell('Version', version_width)} | {_trim_cell('Uso comun', description_width)} |",
        border,
    ]

    if not insights.open_ports:
        lines.append(
            f"| {_trim_cell('-', port_width)} | {_trim_cell('-', service_width)} | {_trim_cell('-', version_width)} | {_trim_cell('No se detectaron puertos', description_width)} |"
        )
        lines.append(border)
        return "\n".join(lines)

    for port in insights.open_ports:
        version = port.version or "-"
        description = _port_description(port.port, port.service)
        lines.append(
            f"| {_trim_cell(port.port, port_width)} | {_trim_cell(port.service, service_width)} | {_trim_cell(version, version_width)} | {_trim_cell(description, description_width)} |"
        )

    lines.append(border)
    return "\n".join(lines)


def _trim_cell(value: str, width: int) -> str:
    if len(value) <= width:
        return f"{value:<{width}}"
    return f"{value[: width - 3]}..."


def _build_os_rows(result: DiscoveryResult, filter_text: str = "") -> list[tuple[str, str, str, str]]:
    rows: list[tuple[str, str, str, str]] = []
    for index, host in enumerate(result.hosts, start=1):
        if not host.detailed_info:
            continue
        insights = parse_detailed_nmap_output(host.detailed_info)
        os_name = insights.os or "desconocido"
        if filter_text and filter_text not in os_name.lower():
            continue
        probable_name = _infer_device_name(host, insights) or "-"
        rows.append((str(index), host.ip, probable_name, os_name))
    return rows


def _format_os_table(rows: list[tuple[str, str, str, str]], filter_text: str = "") -> str:
    title = "Sistemas operativos detectados"
    if filter_text:
        title = f"Sistemas operativos detectados | filtro='{filter_text}'"

    lines = [
        title,
        "",
        "+------+-----------------+--------------------------+--------------------------+",
        "| ID   | IP              | Dispositivo              | Sistema operativo        |",
        "+------+-----------------+--------------------------+--------------------------+",
    ]

    if not rows:
        lines.append("| -    | -               | -                        | Sin coincidencias        |")
        lines.append("+------+-----------------+--------------------------+--------------------------+")
        return "\n".join(lines)

    for host_id, ip, probable_name, os_name in rows:
        lines.append(
            f"| {_trim_cell(host_id, 4)} | {_trim_cell(ip, 15)} | {_trim_cell(probable_name, 24)} | {_trim_cell(os_name, 24)} |"
        )

    lines.append("+------+-----------------+--------------------------+--------------------------+")
    return "\n".join(lines)


def _build_port_filter_rows(
    result: DiscoveryResult, target_port: str
) -> list[tuple[str, str, str, str, str]]:
    rows: list[tuple[str, str, str, str, str]] = []
    for index, host in enumerate(result.hosts, start=1):
        if not host.detailed_info:
            continue
        insights = parse_detailed_nmap_output(host.detailed_info)
        probable_name = _infer_device_name(host, insights) or "-"
        for port in insights.open_ports:
            if port.port.split("/")[0] != target_port:
                continue
            rows.append(
                (
                    str(index),
                    host.ip,
                    probable_name,
                    port.service,
                    port.version or "-",
                )
            )
    return rows


def _format_port_filter_table(
    target_port: str, rows: list[tuple[str, str, str, str, str]]
) -> str:
    description = _port_description(f"{target_port}/tcp", "")
    lines = [
        f"Dispositivos con el puerto {target_port} abierto",
        f"Uso comun: {description}",
        "",
        "+------+-----------------+--------------------------+----------------+------------------------------+",
        "| ID   | IP              | Dispositivo              | Servicio       | Version                      |",
        "+------+-----------------+--------------------------+----------------+------------------------------+",
    ]

    if not rows:
        lines.append("| -    | -               | -                        | -              | Sin coincidencias            |")
        lines.append("+------+-----------------+--------------------------+----------------+------------------------------+")
        return "\n".join(lines)

    for host_id, ip, probable_name, service, version in rows:
        lines.append(
            f"| {_trim_cell(host_id, 4)} | {_trim_cell(ip, 15)} | {_trim_cell(probable_name, 24)} | {_trim_cell(service, 14)} | {_trim_cell(version, 28)} |"
        )

    lines.append("+------+-----------------+--------------------------+----------------+------------------------------+")
    return "\n".join(lines)


def _require_state(state: AppState, message: str) -> DiscoveryResult | None:
    if state.last_discovery is None:
        state.last_discovery = load_last_discovery()
    if state.last_discovery is None:
        print(f"No hay resultados guardados todavia. {message}")
        return None
    return state.last_discovery


def _load_and_resolve_host(state: AppState, target: str) -> HostRecord | None:
    if state.last_discovery is None:
        state.last_discovery = load_last_discovery()
    if state.last_discovery is None:
        return None
    return _resolve_host(state, target)


def _refresh_state(state: AppState, save_snapshot_file: bool) -> DiscoveryResult | None:
    try:
        print("Actualizando discovery...")
        result = discover_active_ips(progress=_print_progress)
    except NetworkDiscoveryError as exc:
        print(f"Error: {exc}")
        return None
    state.last_discovery = _merge_preserved_info(state.last_discovery, _mark_local_host(result))
    save_last_discovery(state.last_discovery)
    if save_snapshot_file:
        path = save_snapshot(state.last_discovery)
        print(f"Snapshot guardado: {path}")
    return state.last_discovery


def _merge_preserved_info(
    previous: DiscoveryResult | None, current: DiscoveryResult
) -> DiscoveryResult:
    if previous is None:
        return current
    previous_by_ip = {host.ip: host for host in previous.hosts}
    hosts = []
    for host in current.hosts:
        old = previous_by_ip.get(host.ip)
        hosts.append(
            HostRecord(
                ip=host.ip,
                hostname=host.hostname,
                mac=host.mac,
                vendor=host.vendor,
                latency=host.latency,
                is_local=host.is_local,
                detailed_info=old.detailed_info if old is not None else host.detailed_info,
            )
        )
    return DiscoveryResult(
        scanned_network=current.scanned_network,
        local_ip=current.local_ip,
        interface=current.interface,
        hosts=hosts,
    )


def _group_by_vendor(result: DiscoveryResult) -> dict[str, list[str]]:
    groups: dict[str, list[str]] = {}
    for index, host in enumerate(result.hosts, start=1):
        label = host.vendor or _infer_device_name(host, parse_detailed_nmap_output(host.detailed_info)) if host.detailed_info else host.vendor
        key = label or "desconocido"
        groups.setdefault(key, []).append(f"{index}:{host.ip}")
    return dict(sorted(groups.items(), key=lambda item: item[0].lower()))


def _group_by_service(result: DiscoveryResult) -> dict[str, list[str]]:
    groups: dict[str, list[str]] = {}
    for index, host in enumerate(result.hosts, start=1):
        if not host.detailed_info:
            continue
        insights = parse_detailed_nmap_output(host.detailed_info)
        for port in insights.open_ports:
            key = f"{port.service} ({port.port.split('/')[0]})"
            groups.setdefault(key, []).append(f"{index}:{host.ip}")
    return dict(sorted(groups.items(), key=lambda item: item[0].lower()))


def _format_grouped_hosts(title: str, groups: dict[str, list[str]]) -> str:
    lines = [
        title,
        "",
        "+------------------------------+----------------------------------------------+",
        "| Grupo                        | Hosts                                        |",
        "+------------------------------+----------------------------------------------+",
    ]
    if not groups:
        lines.append("| Sin datos                    | -                                            |")
        lines.append("+------------------------------+----------------------------------------------+")
        return _style_table_output("\n".join(lines))
    for key, values in groups.items():
        lines.append(
            f"| {_trim_cell(key, 28)} | {_trim_cell(', '.join(values), 44)} |"
        )
    lines.append("+------------------------------+----------------------------------------------+")
    return _style_table_output("\n".join(lines))


def _build_web_rows(result: DiscoveryResult) -> list[tuple[str, str, str, str]]:
    rows: list[tuple[str, str, str, str]] = []
    web_ports = {"80", "443", "8080", "8443", "8000"}
    for index, host in enumerate(result.hosts, start=1):
        if not host.detailed_info:
            continue
        insights = parse_detailed_nmap_output(host.detailed_info)
        exposed = [port.port for port in insights.open_ports if port.port.split("/")[0] in web_ports]
        if not exposed:
            continue
        rows.append(
            (
                str(index),
                host.ip,
                _infer_device_name(host, insights) or "-",
                ", ".join(exposed),
            )
        )
    return rows


def _format_web_table(rows: list[tuple[str, str, str, str]]) -> str:
    lines = [
        "Hosts con interfaces web",
        "",
        "+------+-----------------+--------------------------+----------------------+",
        "| ID   | IP              | Dispositivo              | Puertos web          |",
        "+------+-----------------+--------------------------+----------------------+",
    ]
    if not rows:
        lines.append("| -    | -               | -                        | Sin coincidencias    |")
        lines.append("+------+-----------------+--------------------------+----------------------+")
        return "\n".join(lines)
    for host_id, ip, name, ports in rows:
        lines.append(
            f"| {_trim_cell(host_id,4)} | {_trim_cell(ip,15)} | {_trim_cell(name,24)} | {_trim_cell(ports,20)} |"
        )
    lines.append("+------+-----------------+--------------------------+----------------------+")
    return "\n".join(lines)


def _build_name_rows(result: DiscoveryResult) -> list[tuple[str, str, str, str]]:
    rows = []
    for index, host in enumerate(result.hosts, start=1):
        insights = parse_detailed_nmap_output(host.detailed_info) if host.detailed_info else DetailedHostInsights(None, None, [], None, [], None, None, None)
        rows.append((str(index), host.ip, host.hostname or "-", _infer_device_name(host, insights) or "-"))
    return rows


def _format_names_table(rows: list[tuple[str, str, str, str]]) -> str:
    lines = [
        "Nombres de hosts",
        "",
        "+------+-----------------+--------------------------+--------------------------+",
        "| ID   | IP              | Hostname                 | Nombre probable          |",
        "+------+-----------------+--------------------------+--------------------------+",
    ]
    for host_id, ip, hostname, probable in rows:
        lines.append(
            f"| {_trim_cell(host_id,4)} | {_trim_cell(ip,15)} | {_trim_cell(hostname,24)} | {_trim_cell(probable,24)} |"
        )
    lines.append("+------+-----------------+--------------------------+--------------------------+")
    return "\n".join(lines)


def _export_state(result: DiscoveryResult, fmt: str) -> Path:
    export_dir = exports_dir_path()
    timestamp = int(time.time())
    path = export_dir / f"export_{timestamp}.{fmt}"
    if fmt == "json":
        save_payload = {
            "scanned_network": result.scanned_network,
            "local_ip": result.local_ip,
            "interface": result.interface,
            "hosts": [host.__dict__ for host in result.hosts],
        }
        path.write_text(__import__("json").dumps(save_payload, indent=2), encoding="utf-8")
        return path
    if fmt == "csv":
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(["id", "ip", "hostname", "name", "vendor", "os"])
            for index, host in enumerate(result.hosts, start=1):
                insights = parse_detailed_nmap_output(host.detailed_info) if host.detailed_info else DetailedHostInsights(None, None, [], None, [], None, None, None)
                writer.writerow(
                    [
                        index,
                        host.ip,
                        host.hostname or "",
                        _infer_device_name(host, insights) or "",
                        host.vendor or "",
                        insights.os or "",
                    ]
                )
        return path
    lines = ["# netool export", ""]
    for index, host in enumerate(result.hosts, start=1):
        insights = parse_detailed_nmap_output(host.detailed_info) if host.detailed_info else DetailedHostInsights(None, None, [], None, [], None, None, None)
        lines.append(f"- {index}. {host.ip} | name={_infer_device_name(host, insights) or '-'} | os={insights.os or '-'}")
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def _format_diff(previous: DiscoveryResult, current: DiscoveryResult) -> str:
    previous_ips = {host.ip for host in previous.hosts}
    current_ips = {host.ip for host in current.hosts}
    added = sorted(current_ips - previous_ips, key=_ip_sort_key)
    removed = sorted(previous_ips - current_ips, key=_ip_sort_key)
    common = previous_ips & current_ips
    changed = []
    previous_by_ip = {host.ip: host for host in previous.hosts}
    current_by_ip = {host.ip: host for host in current.hosts}
    for ip in sorted(common, key=_ip_sort_key):
        if (previous_by_ip[ip].detailed_info or "") != (current_by_ip[ip].detailed_info or ""):
            changed.append(ip)
    lines = [
        "Cambios detectados",
        "",
        "+----------------+----------------------------------------------+",
        "| Tipo           | Detalle                                       |",
        "+----------------+----------------------------------------------+",
        f"| {'Nuevos':<14} | {_trim_cell(', '.join(added) if added else 'ninguno', 44)} |",
        f"| {'Removidos':<14} | {_trim_cell(', '.join(removed) if removed else 'ninguno', 44)} |",
        f"| {'Info cambiada':<14} | {_trim_cell(', '.join(changed) if changed else 'ninguno', 44)} |",
        "+----------------+----------------------------------------------+",
    ]
    return _style_table_output("\n".join(lines))


def _build_risk_rows(result: DiscoveryResult) -> list[tuple[str, str, str, str]]:
    rows = []
    for index, host in enumerate(result.hosts, start=1):
        if not host.detailed_info:
            continue
        insights = parse_detailed_nmap_output(host.detailed_info)
        risks = []
        ports = {port.port.split("/")[0]: port.service for port in insights.open_ports}
        if "23" in ports:
            risks.append("Telnet expuesto")
        if "21" in ports:
            risks.append("FTP expuesto")
        if "1900" in ports:
            risks.append("UPnP expuesto")
        if "80" in ports and "443" not in ports:
            risks.append("Web sin TLS")
        if len(insights.open_ports) >= 5:
            risks.append("Muchos puertos abiertos")
        if risks:
            rows.append((str(index), host.ip, _infer_device_name(host, insights) or "-", ", ".join(risks)))
    return rows


def _format_risk_table(rows: list[tuple[str, str, str, str]]) -> str:
    lines = [
        "Riesgos detectados",
        "",
        "+------+-----------------+--------------------------+--------------------------------------+",
        "| ID   | IP              | Dispositivo              | Riesgo                               |",
        "+------+-----------------+--------------------------+--------------------------------------+",
    ]
    if not rows:
        lines.append("| -    | -               | -                        | No se detectaron riesgos             |")
        lines.append("+------+-----------------+--------------------------+--------------------------------------+")
        return "\n".join(lines)
    for host_id, ip, name, risk in rows:
        lines.append(
            f"| {_trim_cell(host_id,4)} | {_trim_cell(ip,15)} | {_trim_cell(name,24)} | {_trim_cell(risk,36)} |"
        )
    lines.append("+------+-----------------+--------------------------+--------------------------------------+")
    return "\n".join(lines)


def _ip_sort_key(ip: str) -> tuple[int, int, int, int]:
    return tuple(int(part) for part in ip.split("."))  # type: ignore[return-value]


def _format_wifi_table(networks: list[WifiNetwork]) -> str:
    lines = [
        "Redes WiFi visibles",
        "",
        "+----------------------+----------------------+-------------------+-----------+----------+----------------------+",
        "| Nombre               | Encriptacion         | BSSID             | Senal     | Banda    | Extra                |",
        "+----------------------+----------------------+-------------------+-----------+----------+----------------------+",
    ]

    if not networks:
        lines.append("| -                    | -                    | -                 | -         | -        | No se encontraron    |")
        lines.append("+----------------------+----------------------+-------------------+-----------+----------+----------------------+")
        return "\n".join(lines)

    sorted_networks = sorted(networks, key=lambda wifi: _wifi_signal_sort_key(wifi.signal_dbm), reverse=True)
    for wifi in sorted_networks:
        lines.append(
            f"| {_trim_cell(wifi.ssid or '<oculta>', 20)} | "
            f"{_trim_cell(wifi.security, 20)} | "
            f"{_trim_cell(wifi.bssid, 17)} | "
            f"{_trim_cell(wifi.signal_dbm, 9)} | "
            f"{_trim_cell(wifi.band, 8)} | "
            f"{_trim_cell(f'ch={wifi.channel} {wifi.extra}', 20)} |"
        )

    lines.append("+----------------------+----------------------+-------------------+-----------+----------+----------------------+")
    if networks and all(wifi.ssid == "<redacted>" for wifi in networks):
        lines.append("")
        lines.append("Nota: macOS esta ocultando los nombres de red y los expone como <redacted>.")
    return "\n".join(lines)


def _wifi_signal_sort_key(value: str) -> int:
    try:
        return int(value)
    except ValueError:
        return -999


def _infer_device_name(host: HostRecord, insights: DetailedHostInsights) -> str | None:
    source = "\n".join(
        [
            host.hostname or "",
            host.vendor or "",
            insights.cpe or "",
            insights.http_title or "",
            insights.ssl_common_name or "",
            " ".join(device.service for device in insights.open_ports),
            " ".join(device.version or "" for device in insights.open_ports),
            " ".join(insights.devices),
        ]
    ).lower()

    if "tplink" in source or "tp-link" in source:
        if "deco" in source:
            return "TP-Link Deco"
        return "TP-Link"
    if "openwrt" in source:
        return "Router OpenWrt"
    if "airtunes" in source or "airplay" in source:
        return "Dispositivo Apple AirPlay"
    if "router" in source:
        return "Router"
    if "wap" in source or "access point" in source:
        return "Access Point WiFi"
    if "printer" in source or "ipp" in source:
        return "Impresora de red"
    if "domain" in [port.service for port in insights.open_ports] and "http" in [port.service for port in insights.open_ports]:
        return "Router o gateway"
    if host.hostname and host.hostname != "-":
        return host.hostname
    return None


def _resolve_info_target(state: AppState, target: str) -> str | None:
    host = _resolve_host(state, target)
    if host is None:
        return None
    return host.ip


def _parse_info_targets(state: AppState, args: list[str]) -> list[str]:
    if not args:
        return []

    raw = ",".join(args)
    targets = [item.strip() for item in raw.split(",")]
    normalized = [item for item in targets if item]
    if len(normalized) == 1 and normalized[0].lower() == "all":
        if state.last_discovery is None:
            state.last_discovery = load_last_discovery()
        if state.last_discovery is None:
            return []
        return [str(index) for index, _ in enumerate(state.last_discovery.hosts, start=1)]
    return normalized


def _resolve_host(state: AppState, target: str) -> HostRecord | None:
    if _looks_like_ip(target):
        if state.last_discovery is None:
            state.last_discovery = load_last_discovery()
        if state.last_discovery is None:
            return None
        for host in state.last_discovery.hosts:
            if host.ip == target:
                return host
        return None

    if not target.isdigit():
        return None

    if state.last_discovery is None:
        state.last_discovery = load_last_discovery()
    if state.last_discovery is None:
        return None

    # Los IDs visibles para el usuario arrancan en 1, no en 0.
    index = int(target)
    if index < 1 or index > len(state.last_discovery.hosts):
        return None
    return state.last_discovery.hosts[index - 1]


def _looks_like_ip(value: str) -> bool:
    try:
        import ipaddress

        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _attach_detailed_info(
    result: DiscoveryResult | None, target_ip: str, output: str
) -> DiscoveryResult | None:
    if result is None:
        return None

    hosts = [
        HostRecord(
            ip=host.ip,
            hostname=host.hostname,
            mac=host.mac,
            vendor=host.vendor,
            latency=host.latency,
            is_local=host.is_local,
            detailed_info=output if host.ip == target_ip else host.detailed_info,
        )
        for host in result.hosts
    ]
    return DiscoveryResult(
        scanned_network=result.scanned_network,
        local_ip=result.local_ip,
        interface=result.interface,
        hosts=hosts,
    )
