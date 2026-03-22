from __future__ import annotations

import ipaddress
import json
import platform
import re
import shutil
import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Callable


class NetworkDiscoveryError(RuntimeError):
    """Raised when the active network cannot be detected or scanned."""


@dataclass(frozen=True)
class ActiveNetwork:
    interface: str
    local_ip: str
    network: str


@dataclass(frozen=True)
class HostRecord:
    ip: str
    hostname: str | None
    mac: str | None
    vendor: str | None
    latency: str | None
    is_local: bool
    detailed_info: str | None = None


@dataclass(frozen=True)
class PortService:
    port: str
    state: str
    service: str
    version: str | None


@dataclass(frozen=True)
class DetailedHostInsights:
    target_ip: str | None
    host_latency: str | None
    open_ports: list[PortService]
    os: str | None
    devices: list[str]
    cpe: str | None
    http_title: str | None
    ssl_common_name: str | None


@dataclass(frozen=True)
class WifiNetwork:
    ssid: str
    security: str
    bssid: str
    signal_dbm: str
    channel: str
    band: str
    extra: str


@dataclass(frozen=True)
class DiscoveryResult:
    scanned_network: str
    local_ip: str
    interface: str
    hosts: list[HostRecord]


ProgressCallback = Callable[[str], None]


def discover_active_ips(progress: ProgressCallback | None = None) -> DiscoveryResult:
    ensure_nmap_installed()
    _notify(progress, "Verificando disponibilidad de nmap...")
    active_network = detect_active_network(progress)
    _notify(
        progress,
        f"Interfaz detectada: {active_network.interface} | IP local: {active_network.local_ip} | red: {active_network.network}",
    )
    hosts = run_nmap_ping_scan(active_network.network, progress)
    return DiscoveryResult(
        scanned_network=active_network.network,
        local_ip=active_network.local_ip,
        interface=active_network.interface,
        hosts=hosts,
    )


def ensure_nmap_installed() -> None:
    if shutil.which("nmap") is None:
        raise NetworkDiscoveryError(
            "nmap no esta instalado o no esta en PATH. Instalarlo es requisito para ip-discovery."
        )


def detect_active_network(progress: ProgressCallback | None = None) -> ActiveNetwork:
    system = platform.system()
    _notify(progress, f"Sistema operativo detectado: {system}")

    if system == "Darwin":
        return _detect_active_network_macos(progress)
    if system == "Linux":
        return _detect_active_network_linux(progress)

    raise NetworkDiscoveryError(
        f"Sistema operativo no soportado para deteccion automatica: {system}"
    )


def subnet_range(network_cidr: str) -> tuple[str, str]:
    network = ipaddress.ip_network(network_cidr, strict=False)
    return str(network.network_address), str(network.broadcast_address)


def scan_wifi_networks() -> list[WifiNetwork]:
    system = platform.system()
    if system == "Darwin":
        return _scan_wifi_networks_macos()
    if system == "Linux":
        return _scan_wifi_networks_linux()
    raise NetworkDiscoveryError(f"Sistema operativo no soportado para escaneo WiFi: {system}")


def detect_external_ip() -> str:
    endpoints = [
        ("https://api.ipify.org?format=json", _parse_ipify_response),
        ("https://ifconfig.me/ip", _parse_plain_ip_response),
        ("https://icanhazip.com", _parse_plain_ip_response),
    ]

    errors: list[str] = []
    for url, parser in endpoints:
        try:
            with urllib.request.urlopen(url, timeout=5) as response:
                payload = response.read().decode("utf-8").strip()
            ip = parser(payload)
            if ip:
                return ip
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            errors.append(f"{url}: {exc}")

    details = "; ".join(errors) if errors else "sin detalle"
    raise NetworkDiscoveryError(f"No pude obtener la IP externa desde internet: {details}")


def detect_external_ip_with_progress(progress: ProgressCallback | None = None) -> str:
    endpoints = [
        ("https://api.ipify.org?format=json", _parse_ipify_response),
        ("https://ifconfig.me/ip", _parse_plain_ip_response),
        ("https://icanhazip.com", _parse_plain_ip_response),
    ]

    errors: list[str] = []
    for url, parser in endpoints:
        _notify(progress, f"Getting IP from: {url}")
        try:
            with urllib.request.urlopen(url, timeout=5) as response:
                payload = response.read().decode("utf-8").strip()
            ip = parser(payload)
            if ip:
                _notify(progress, f"External IP obtained from: {url}")
                return ip
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            message = f"{url}: {exc}"
            errors.append(message)
            _notify(progress, f"Source failed: {message}")

    details = "; ".join(errors) if errors else "sin detalle"
    raise NetworkDiscoveryError(f"No pude obtener la IP externa desde internet: {details}")


def collect_host_info(ip: str, progress: ProgressCallback | None = None) -> str:
    try:
        ipaddress.ip_address(ip)
    except ValueError as exc:
        raise NetworkDiscoveryError(f"IP invalida: {ip}") from exc

    ensure_nmap_installed()
    _notify(progress, f"Iniciando escaneo detallado de {ip}...")
    process = _run_streaming_command(
        ["nmap", "-A", "-Pn", "-n", "--stats-every", "5s", ip],
        progress=progress,
        output_prefix="[nmap] ",
    )
    _notify(progress, "Escaneo detallado finalizado.")
    return process.stdout


def collect_host_ports(ip: str, progress: ProgressCallback | None = None) -> str:
    try:
        ipaddress.ip_address(ip)
    except ValueError as exc:
        raise NetworkDiscoveryError(f"IP invalida: {ip}") from exc

    ensure_nmap_installed()
    _notify(progress, f"Iniciando escaneo de puertos de {ip}...")
    process = _run_streaming_command(
        ["nmap", "-sV", "-Pn", "-n", "--stats-every", "5s", ip],
        progress=progress,
        output_prefix="[nmap] ",
    )
    _notify(progress, "Escaneo de puertos finalizado.")
    return process.stdout


def run_nmap_ping_scan(
    network_cidr: str, progress: ProgressCallback | None = None
) -> list[HostRecord]:
    _notify(progress, f"Iniciando ping scan sobre {network_cidr}...")
    process = _run_streaming_command(
        ["nmap", "-sn", "-n", "--stats-every", "5s", network_cidr],
        progress=progress,
        output_prefix="[nmap] ",
    )
    _notify(progress, "Scan finalizado. Procesando resultados...")
    return _parse_nmap_ping_scan(process.stdout)


def _detect_active_network_macos(progress: ProgressCallback | None = None) -> ActiveNetwork:
    _notify(progress, "Consultando ruta por defecto...")
    route_output = _run_command(["route", "-n", "get", "default"]).stdout
    interface_match = re.search(r"interface:\s+(\S+)", route_output)
    if interface_match is None:
        raise NetworkDiscoveryError("No pude detectar la interfaz activa en macOS.")

    interface = interface_match.group(1)
    _notify(progress, f"Interfaz activa encontrada: {interface}. Leyendo configuracion de interfaz...")
    ifconfig_output = _run_command(["ifconfig", interface]).stdout
    inet_match = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)\s+netmask\s+0x([0-9a-fA-F]+)", ifconfig_output)
    if inet_match is None:
        raise NetworkDiscoveryError(
            f"No pude obtener IP y netmask de la interfaz activa {interface}."
        )

    local_ip = inet_match.group(1)
    netmask_hex = inet_match.group(2)
    netmask = str(ipaddress.IPv4Address(int(netmask_hex, 16)))
    network = _network_from_ip_and_mask(local_ip, netmask)
    return ActiveNetwork(interface=interface, local_ip=local_ip, network=network)


def _detect_active_network_linux(progress: ProgressCallback | None = None) -> ActiveNetwork:
    _notify(progress, "Consultando ruta por defecto...")
    route_output = _run_command(["ip", "route", "show", "default"]).stdout
    interface_match = re.search(r"\bdev\s+(\S+)", route_output)
    if interface_match is None:
        raise NetworkDiscoveryError("No pude detectar la interfaz activa en Linux.")

    interface = interface_match.group(1)
    _notify(progress, f"Interfaz activa encontrada: {interface}. Leyendo direccion IPv4...")
    addr_output = _run_command(["ip", "-o", "-f", "inet", "addr", "show", "dev", interface]).stdout
    inet_match = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+/\d+)", addr_output)
    if inet_match is None:
        raise NetworkDiscoveryError(
            f"No pude obtener la IP/CIDR de la interfaz activa {interface}."
        )

    interface_network = ipaddress.ip_interface(inet_match.group(1))
    return ActiveNetwork(
        interface=interface,
        local_ip=str(interface_network.ip),
        network=str(interface_network.network),
    )


def _network_from_ip_and_mask(local_ip: str, netmask: str) -> str:
    network = ipaddress.IPv4Network(f"{local_ip}/{netmask}", strict=False)
    return str(network)


def _parse_nmap_ping_scan(output: str) -> list[HostRecord]:
    hosts: list[HostRecord] = []
    current: dict[str, str | None] | None = None

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        if line.startswith("Nmap scan report for "):
            if current is not None:
                hosts.append(_host_record_from_scan(current))
            # Cada bloque de "scan report" representa un host distinto en la salida de nmap.
            current = _parse_scan_report_line(line)
            continue

        if current is None:
            continue

        latency_match = re.search(r"Host is up \(([^)]+)\)", line)
        if latency_match is not None:
            current["latency"] = latency_match.group(1)
            continue

        mac_match = re.search(r"MAC Address:\s+([0-9A-Fa-f:]+)(?:\s+\(([^)]+)\))?", line)
        if mac_match is not None:
            current["mac"] = mac_match.group(1)
            current["vendor"] = mac_match.group(2)

    if current is not None:
        hosts.append(_host_record_from_scan(current))

    return sorted(hosts, key=lambda host: tuple(int(part) for part in host.ip.split(".")))


def _parse_scan_report_line(line: str) -> dict[str, str | None]:
    target = line.removeprefix("Nmap scan report for ").strip()
    hostname_match = re.match(r"(.+)\s+\((\d+\.\d+\.\d+\.\d+)\)$", target)
    if hostname_match is not None:
        return {
            "hostname": hostname_match.group(1),
            "ip": hostname_match.group(2),
            "mac": None,
            "vendor": None,
            "latency": None,
        }

    return {
        "hostname": None,
        "ip": target,
        "mac": None,
        "vendor": None,
        "latency": None,
    }


def _host_record_from_scan(data: dict[str, str | None]) -> HostRecord:
    ip = data["ip"]
    if ip is None:
        raise NetworkDiscoveryError("No pude interpretar una IP en la salida de nmap.")

    return HostRecord(
        ip=ip,
        hostname=data["hostname"],
        mac=data["mac"],
        vendor=data["vendor"],
        latency=data["latency"],
        is_local=False,
    )


def _run_command(command: list[str]) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            command,
            check=True,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError as exc:
        raise NetworkDiscoveryError(f"No encontre el comando requerido: {command[0]}") from exc
    except subprocess.CalledProcessError as exc:
        stderr = exc.stderr.strip() or exc.stdout.strip() or "sin salida"
        raise NetworkDiscoveryError(
            f"Fallo ejecutando {' '.join(command)}: {stderr}"
        ) from exc


def _run_streaming_command(
    command: list[str],
    progress: ProgressCallback | None = None,
    output_prefix: str = "",
) -> subprocess.CompletedProcess[str]:
    try:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
    except FileNotFoundError as exc:
        raise NetworkDiscoveryError(f"No encontre el comando requerido: {command[0]}") from exc

    lines: list[str] = []
    assert process.stdout is not None
    for line in process.stdout:
        lines.append(line)
        stripped = line.strip()
        if stripped:
            # Reemitimos la salida para que la CLI muestre progreso mientras nmap sigue corriendo.
            _notify(progress, f"{output_prefix}{stripped}")

    return_code = process.wait()
    stdout = "".join(lines)
    if return_code != 0:
        raise NetworkDiscoveryError(f"Fallo ejecutando {' '.join(command)}: {stdout.strip() or 'sin salida'}")

    return subprocess.CompletedProcess(
        command,
        return_code,
        stdout=stdout,
        stderr="",
    )


def _notify(progress: ProgressCallback | None, message: str) -> None:
    if progress is not None:
        progress(message)


def _parse_ipify_response(payload: str) -> str:
    data = json.loads(payload)
    ip = data.get("ip")
    if not isinstance(ip, str) or not ip:
        raise ValueError("respuesta invalida de ipify")
    return ip


def _parse_plain_ip_response(payload: str) -> str:
    ip = payload.strip()
    if not ip:
        raise ValueError("respuesta vacia")
    return ip


def parse_detailed_nmap_output(output: str) -> DetailedHostInsights:
    target_ip: str | None = None
    host_latency: str | None = None
    open_ports: list[PortService] = []
    os_name: str | None = None
    devices: list[str] = []
    cpe: str | None = None
    http_title: str | None = None
    ssl_common_name: str | None = None

    for raw_line in output.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue

        report_match = re.match(r"Nmap scan report for (\d+\.\d+\.\d+\.\d+)", stripped)
        if report_match is not None:
            target_ip = report_match.group(1)
            continue

        latency_match = re.search(r"Host is up \(([^)]+)\)", stripped)
        if latency_match is not None:
            host_latency = latency_match.group(1)
            continue

        port_match = re.match(
            r"^(\d+/(?:tcp|udp))\s+(\S+)\s+(\S+)(?:\s+(.*))?$",
            stripped,
        )
        if port_match is not None and port_match.group(2) == "open":
            version = (port_match.group(4) or "").strip() or None
            open_ports.append(
                PortService(
                    port=port_match.group(1),
                    state=port_match.group(2),
                    service=port_match.group(3),
                    version=version,
                )
            )
            continue

        if stripped.startswith("|_http-title:"):
            http_title = stripped.split(":", 1)[1].strip()
            continue

        if stripped.startswith("| ssl-cert: Subject:"):
            ssl_match = re.search(r"commonName=([^/]+)", stripped)
            if ssl_match is not None:
                ssl_common_name = ssl_match.group(1).strip()
            continue

        if stripped.startswith("Service Info:"):
            os_match = re.search(r"OS:\s*([^;]+)", stripped)
            devices_match = re.search(r"Devices:\s*([^;]+)", stripped)
            cpe_match = re.search(r"CPE:\s*(.+)$", stripped)
            if os_match is not None:
                os_name = os_match.group(1).strip()
            if devices_match is not None:
                devices = [item.strip() for item in devices_match.group(1).split(",") if item.strip()]
            if cpe_match is not None:
                cpe = cpe_match.group(1).strip()

    return DetailedHostInsights(
        target_ip=target_ip,
        host_latency=host_latency,
        open_ports=open_ports,
        os=os_name,
        devices=devices,
        cpe=cpe,
        http_title=http_title,
        ssl_common_name=ssl_common_name,
    )


def _scan_wifi_networks_macos() -> list[WifiNetwork]:
    airport_path = (
        "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport"
    )
    process = _run_command([airport_path, "-s"])
    networks = _parse_airport_scan_output(process.stdout)
    if networks:
        return networks

    # En versiones nuevas de macOS, airport puede devolver solo el warning de deprecacion.
    profile_output = _run_command(["system_profiler", "SPAirPortDataType"]).stdout
    return _parse_system_profiler_wifi_output(profile_output)


def _scan_wifi_networks_linux() -> list[WifiNetwork]:
    process = _run_command(["nmcli", "-t", "-f", "SSID,BSSID,SIGNAL,CHAN,SECURITY", "dev", "wifi", "list"])
    return _parse_nmcli_wifi_output(process.stdout)


def _parse_airport_scan_output(output: str) -> list[WifiNetwork]:
    networks: list[WifiNetwork] = []
    for raw_line in output.splitlines()[1:]:
        line = raw_line.rstrip()
        if not line.strip():
            continue

        match = re.match(
            r"^(?P<ssid>.+?)\s+(?P<bssid>(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})\s+"
            r"(?P<rssi>-?\d+)\s+(?P<channel>\S+)\s+(?P<ht>\S+)\s+(?P<cc>\S+)\s+(?P<security>.+)$",
            line,
        )
        if match is None:
            continue

        channel = match.group("channel")
        ht = match.group("ht")
        cc = match.group("cc")
        networks.append(
            WifiNetwork(
                ssid=match.group("ssid").strip(),
                security=match.group("security").strip(),
                bssid=match.group("bssid"),
                signal_dbm=match.group("rssi"),
                channel=channel,
                band=_infer_wifi_band(channel),
                extra=f"HT={ht} CC={cc}",
            )
        )

    return networks


def _parse_nmcli_wifi_output(output: str) -> list[WifiNetwork]:
    networks: list[WifiNetwork] = []
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        parts = line.split(":")
        if len(parts) < 9:
            continue

        ssid = ":".join(parts[:-8]).strip()
        bssid = ":".join(parts[-8:-2]).strip()
        signal = parts[-2].strip()
        channel = parts[-1].strip()
        security = ""

        # nmcli en modo -t sin separador custom mezcla SECURITY al final de la cadena original.
        security_match = re.match(
            r"^(?P<ssid>.*):(?P<bssid>(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}):(?P<signal>\d+):(?P<chan>[^:]+):(?P<security>.*)$",
            line,
        )
        if security_match is not None:
            ssid = security_match.group("ssid")
            bssid = security_match.group("bssid")
            signal = security_match.group("signal")
            channel = security_match.group("chan")
            security = security_match.group("security").strip()

        networks.append(
            WifiNetwork(
                ssid=ssid or "<oculta>",
                security=security or "abierta",
                bssid=bssid,
                signal_dbm=signal,
                channel=channel,
                band=_infer_wifi_band(channel),
                extra="nmcli",
            )
        )

    return networks


def _parse_system_profiler_wifi_output(output: str) -> list[WifiNetwork]:
    networks: list[WifiNetwork] = []
    section: str | None = None
    current_ssid: str | None = None
    current_data: dict[str, str] = {}

    def flush_current() -> None:
        nonlocal current_ssid, current_data
        if current_ssid is None:
            return

        channel = current_data.get("Channel", "-")
        security = current_data.get("Security", "-")
        phy_mode = current_data.get("PHY Mode", "-")
        signal_noise = current_data.get("Signal / Noise", "-")
        network_type = current_data.get("Network Type", "-")
        signal_only = signal_noise.split("/")[0].strip() if signal_noise != "-" else "-"
        networks.append(
            WifiNetwork(
                ssid=current_ssid,
                security=security,
                bssid=current_data.get("BSSID", "-"),
                signal_dbm=signal_only,
                channel=channel,
                band=_infer_wifi_band(channel),
                extra=f"{network_type} | PHY={phy_mode}",
            )
        )
        current_ssid = None
        current_data = {}

    for raw_line in output.splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()
        if not stripped:
            continue

        if stripped == "Current Network Information:":
            flush_current()
            section = "current"
            continue
        if stripped == "Other Local Wi-Fi Networks:":
            flush_current()
            section = "others"
            continue

        if section in {"current", "others"} and line.startswith("            ") and stripped.endswith(":"):
            flush_current()
            current_ssid = stripped[:-1]
            continue

        if current_ssid is not None and line.startswith("              ") and ":" in stripped:
            key, value = stripped.split(":", 1)
            current_data[key.strip()] = value.strip()

    flush_current()
    return networks


def _infer_wifi_band(channel: str) -> str:
    match = re.search(r"\d+", channel)
    if match is None:
        return "-"
    channel_number = int(match.group(0))

    if 1 <= channel_number <= 14:
        return "2.4 GHz"
    if 36 <= channel_number <= 177:
        return "5 GHz"
    if channel_number >= 180:
        return "6 GHz"
    return "-"
