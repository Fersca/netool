from __future__ import annotations

import json
from pathlib import Path
from datetime import datetime, timezone

from netool_app.network import DiscoveryResult, HostRecord


STATE_FILE = Path(__file__).resolve().parent.parent / ".netool_state.json"
HISTORY_FILE = Path(__file__).resolve().parent.parent / ".netool_history"
SNAPSHOTS_DIR = Path(__file__).resolve().parent.parent / ".netool_snapshots"
EXPORTS_DIR = Path(__file__).resolve().parent.parent / ".netool_exports"


def save_last_discovery(result: DiscoveryResult) -> None:
    # Se guarda como JSON simple para que sea facil inspeccionarlo fuera de la app.
    payload = {
        "scanned_network": result.scanned_network,
        "local_ip": result.local_ip,
        "interface": result.interface,
        "hosts": [
            {
                "ip": host.ip,
                "hostname": host.hostname,
                "mac": host.mac,
                "vendor": host.vendor,
                "latency": host.latency,
                "is_local": host.is_local,
                "detailed_info": host.detailed_info,
            }
            for host in result.hosts
        ],
    }
    STATE_FILE.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def load_last_discovery() -> DiscoveryResult | None:
    if not STATE_FILE.exists():
        return None

    payload = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    hosts = [
        HostRecord(
            ip=host["ip"],
            hostname=host.get("hostname"),
            mac=host.get("mac"),
            vendor=host.get("vendor"),
            latency=host.get("latency"),
            is_local=bool(host.get("is_local")),
            detailed_info=host.get("detailed_info"),
        )
        for host in payload.get("hosts", [])
    ]

    return DiscoveryResult(
        scanned_network=payload["scanned_network"],
        local_ip=payload["local_ip"],
        interface=payload["interface"],
        hosts=hosts,
    )


def history_file_path() -> Path:
    return HISTORY_FILE


def save_snapshot(result: DiscoveryResult) -> Path:
    SNAPSHOTS_DIR.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = SNAPSHOTS_DIR / f"snapshot_{timestamp}.json"
    payload = {
        "scanned_network": result.scanned_network,
        "local_ip": result.local_ip,
        "interface": result.interface,
        "hosts": [
            {
                "ip": host.ip,
                "hostname": host.hostname,
                "mac": host.mac,
                "vendor": host.vendor,
                "latency": host.latency,
                "is_local": host.is_local,
                "detailed_info": host.detailed_info,
            }
            for host in result.hosts
        ],
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def list_snapshots() -> list[Path]:
    if not SNAPSHOTS_DIR.exists():
        return []
    return sorted(SNAPSHOTS_DIR.glob("snapshot_*.json"))


def load_snapshot(path: Path) -> DiscoveryResult:
    payload = json.loads(path.read_text(encoding="utf-8"))
    hosts = [
        HostRecord(
            ip=host["ip"],
            hostname=host.get("hostname"),
            mac=host.get("mac"),
            vendor=host.get("vendor"),
            latency=host.get("latency"),
            is_local=bool(host.get("is_local")),
            detailed_info=host.get("detailed_info"),
        )
        for host in payload.get("hosts", [])
    ]
    return DiscoveryResult(
        scanned_network=payload["scanned_network"],
        local_ip=payload["local_ip"],
        interface=payload["interface"],
        hosts=hosts,
    )


def exports_dir_path() -> Path:
    EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
    return EXPORTS_DIR
