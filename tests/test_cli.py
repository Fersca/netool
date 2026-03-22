from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from netool_app.cli import (
    _attach_detailed_info,
    _build_port_filter_rows,
    _build_risk_rows,
    _build_web_rows,
    _build_os_rows,
    _build_name_rows,
    _export_state,
    _format_diff,
    _format_grouped_hosts,
    _group_by_service,
    _group_by_vendor,
    _infer_device_name,
    _merge_preserved_info,
    _parse_ports_filter,
    _parse_info_targets,
    _resolve_host,
    _resolve_info_target,
)
from netool_app.commands import AppState
from netool_app.network import DetailedHostInsights, DiscoveryResult, HostRecord, PortService


def build_discovery() -> DiscoveryResult:
    return DiscoveryResult(
        scanned_network="192.168.1.0/24",
        local_ip="192.168.1.10",
        interface="en0",
        hosts=[
            HostRecord(
                ip="192.168.1.1",
                hostname="router",
                mac=None,
                vendor=None,
                latency="0.01s latency",
                is_local=False,
            ),
            HostRecord(
                ip="192.168.1.10",
                hostname="local",
                mac=None,
                vendor=None,
                latency="0.001s latency",
                is_local=True,
            ),
        ],
    )


class ResolveTargetTests(unittest.TestCase):
    def test_resolve_host_by_id(self) -> None:
        state = AppState(last_discovery=build_discovery())

        host = _resolve_host(state, "2")

        self.assertIsNotNone(host)
        assert host is not None
        self.assertEqual(host.ip, "192.168.1.10")

    def test_resolve_host_by_ip(self) -> None:
        state = AppState(last_discovery=build_discovery())

        host = _resolve_host(state, "192.168.1.1")

        self.assertIsNotNone(host)
        assert host is not None
        self.assertEqual(host.hostname, "router")

    def test_resolve_info_target_returns_ip_for_id(self) -> None:
        state = AppState(last_discovery=build_discovery())

        target_ip = _resolve_info_target(state, "1")

        self.assertEqual(target_ip, "192.168.1.1")

    def test_attach_detailed_info_only_updates_target_host(self) -> None:
        result = build_discovery()

        updated = _attach_detailed_info(result, "192.168.1.1", "detalle nmap")

        self.assertIsNotNone(updated)
        assert updated is not None
        self.assertEqual(updated.hosts[0].detailed_info, "detalle nmap")
        self.assertIsNone(updated.hosts[1].detailed_info)

    def test_infer_device_name_uses_router_hints(self) -> None:
        host = build_discovery().hosts[0]
        insights = DetailedHostInsights(
            target_ip="192.168.1.1",
            host_latency="0.001s latency",
            open_ports=[
                PortService(port="80/tcp", state="open", service="http", version="OpenWrt uHTTPd"),
                PortService(port="1900/tcp", state="open", service="upnp", version="MiniUPnP 1.8 (TP-LINK router)"),
            ],
            os="Linux",
            devices=["WAP", "broadband router"],
            cpe="cpe:/o:linux:linux_kernel",
            http_title=None,
            ssl_common_name="tplinkdeco.net",
        )

        device_name = _infer_device_name(host, insights)

        self.assertEqual(device_name, "TP-Link Deco")

    def test_parse_info_targets_supports_commas_and_spaces(self) -> None:
        state = AppState(last_discovery=build_discovery())
        targets = _parse_info_targets(state, ["1,", "2,3", " 4 "])

        self.assertEqual(targets, ["1", "2", "3", "4"])

    def test_parse_info_targets_supports_all_keyword(self) -> None:
        state = AppState(last_discovery=build_discovery())

        targets = _parse_info_targets(state, ["all"])

        self.assertEqual(targets, ["1", "2"])

    def test_build_os_rows_filters_by_os_name(self) -> None:
        result = build_discovery()
        result = _attach_detailed_info(
            result,
            "192.168.1.1",
            "Nmap scan report for 192.168.1.1\nService Info: OS: Linux; Devices: broadband router; CPE: cpe:/o:linux:linux_kernel",
        )
        result = _attach_detailed_info(
            result,
            "192.168.1.10",
            "Nmap scan report for 192.168.1.10\nService Info: OS: Apple macOS; Devices: general purpose; CPE: cpe:/o:apple:mac_os",
        )
        assert result is not None

        rows = _build_os_rows(result, "linux")

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][0], "1")
        self.assertEqual(rows[0][3], "Linux")

    def test_parse_ports_filter_supports_explicit_port_mode(self) -> None:
        self.assertEqual(_parse_ports_filter(["port", "80"]), "80")
        self.assertEqual(_parse_ports_filter(["80"]), "80")

    def test_build_port_filter_rows_returns_matching_devices(self) -> None:
        result = build_discovery()
        result = _attach_detailed_info(
            result,
            "192.168.1.1",
            "Nmap scan report for 192.168.1.1\n80/tcp open http OpenWrt uHTTPd\n443/tcp open ssl/https\nService Info: OS: Linux; Devices: broadband router; CPE: cpe:/o:linux:linux_kernel",
        )
        result = _attach_detailed_info(
            result,
            "192.168.1.10",
            "Nmap scan report for 192.168.1.10\n22/tcp open ssh OpenSSH\nService Info: OS: Apple macOS; Devices: general purpose; CPE: cpe:/o:apple:mac_os",
        )
        assert result is not None

        rows = _build_port_filter_rows(result, "80")

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][0], "1")
        self.assertEqual(rows[0][1], "192.168.1.1")
        self.assertEqual(rows[0][3], "http")

    def test_group_by_vendor_uses_inferred_name_when_available(self) -> None:
        result = build_discovery()
        result = _attach_detailed_info(
            result,
            "192.168.1.1",
            "Nmap scan report for 192.168.1.1\n80/tcp open http OpenWrt uHTTPd\n443/tcp open ssl/https\n| ssl-cert: Subject: commonName=tplinkdeco.net/countryName=CN\nService Info: OS: Linux; Devices: broadband router; CPE: cpe:/o:linux:linux_kernel",
        )
        assert result is not None

        groups = _group_by_vendor(result)

        self.assertIn("TP-Link Deco", groups)
        self.assertIn("1:192.168.1.1", groups["TP-Link Deco"])

    def test_group_by_service_collects_hosts_by_service_and_port(self) -> None:
        result = build_discovery()
        result = _attach_detailed_info(
            result,
            "192.168.1.1",
            "Nmap scan report for 192.168.1.1\n80/tcp open http OpenWrt uHTTPd\n443/tcp open ssl/https\n",
        )
        assert result is not None

        groups = _group_by_service(result)

        self.assertEqual(groups["http (80)"], ["1:192.168.1.1"])
        self.assertEqual(groups["ssl/https (443)"], ["1:192.168.1.1"])

    def test_build_web_rows_returns_only_hosts_with_web_ports(self) -> None:
        result = build_discovery()
        result = _attach_detailed_info(
            result,
            "192.168.1.1",
            "Nmap scan report for 192.168.1.1\n80/tcp open http OpenWrt uHTTPd\n",
        )
        result = _attach_detailed_info(
            result,
            "192.168.1.10",
            "Nmap scan report for 192.168.1.10\n22/tcp open ssh OpenSSH\n",
        )
        assert result is not None

        rows = _build_web_rows(result)

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][1], "192.168.1.1")

    def test_build_name_rows_includes_hostname_and_probable_name(self) -> None:
        result = build_discovery()
        result = _attach_detailed_info(
            result,
            "192.168.1.1",
            "Nmap scan report for 192.168.1.1\n80/tcp open http OpenWrt uHTTPd\n| ssl-cert: Subject: commonName=tplinkdeco.net/countryName=CN\nService Info: OS: Linux; Devices: broadband router; CPE: cpe:/o:linux:linux_kernel",
        )
        assert result is not None

        rows = _build_name_rows(result)

        self.assertEqual(rows[0][2], "router")
        self.assertEqual(rows[0][3], "TP-Link Deco")

    def test_build_risk_rows_detects_insecure_services(self) -> None:
        result = build_discovery()
        result = _attach_detailed_info(
            result,
            "192.168.1.1",
            "Nmap scan report for 192.168.1.1\n21/tcp open ftp\n23/tcp open telnet\n80/tcp open http\n1900/tcp open upnp\n",
        )
        assert result is not None

        rows = _build_risk_rows(result)

        self.assertEqual(len(rows), 1)
        self.assertIn("Telnet expuesto", rows[0][3])
        self.assertIn("FTP expuesto", rows[0][3])
        self.assertIn("UPnP expuesto", rows[0][3])

    def test_merge_preserved_info_keeps_existing_detailed_info_by_ip(self) -> None:
        previous = build_discovery()
        previous = _attach_detailed_info(previous, "192.168.1.1", "detalle router")
        assert previous is not None
        current = DiscoveryResult(
            scanned_network="192.168.1.0/24",
            local_ip="192.168.1.10",
            interface="en0",
            hosts=[
                HostRecord(
                    ip="192.168.1.1",
                    hostname="router",
                    mac=None,
                    vendor=None,
                    latency="0.02s latency",
                    is_local=False,
                )
            ],
        )

        merged = _merge_preserved_info(previous, current)

        self.assertEqual(merged.hosts[0].detailed_info, "detalle router")

    def test_format_diff_reports_added_removed_and_changed(self) -> None:
        previous = build_discovery()
        previous = _attach_detailed_info(previous, "192.168.1.1", "detalle viejo")
        assert previous is not None
        current = DiscoveryResult(
            scanned_network="192.168.1.0/24",
            local_ip="192.168.1.10",
            interface="en0",
            hosts=[
                HostRecord(
                    ip="192.168.1.1",
                    hostname="router",
                    mac=None,
                    vendor=None,
                    latency="0.01s latency",
                    is_local=False,
                    detailed_info="detalle nuevo",
                ),
                HostRecord(
                    ip="192.168.1.20",
                    hostname="nuevo",
                    mac=None,
                    vendor=None,
                    latency="0.01s latency",
                    is_local=False,
                ),
            ],
        )

        diff = _format_diff(previous, current)

        self.assertIn("192.168.1.20", diff)
        self.assertIn("Info cambiada", diff)

    def test_format_grouped_hosts_renders_table(self) -> None:
        rendered = _format_grouped_hosts("Servicios", {"http": ["1:192.168.1.1"]})

        self.assertIn("Servicios", rendered)
        self.assertIn("http", rendered)
        self.assertIn("1:192.168.1.1", rendered)

    def test_export_state_writes_json_csv_and_md(self) -> None:
        result = build_discovery()
        result = _attach_detailed_info(
            result,
            "192.168.1.1",
            "Nmap scan report for 192.168.1.1\nService Info: OS: Linux; Devices: broadband router; CPE: cpe:/o:linux:linux_kernel",
        )
        assert result is not None

        with tempfile.TemporaryDirectory() as tmpdir:
            export_dir = Path(tmpdir)
            with patch("netool_app.cli.exports_dir_path", return_value=export_dir):
                json_path = _export_state(result, "json")
                csv_path = _export_state(result, "csv")
                md_path = _export_state(result, "md")
                self.assertTrue(json_path.exists())
                self.assertTrue(csv_path.exists())
                self.assertTrue(md_path.exists())
                self.assertIn('"scanned_network"', json_path.read_text(encoding="utf-8"))
                self.assertIn("id,ip,hostname,name,vendor,os", csv_path.read_text(encoding="utf-8"))
                self.assertIn("# netool export", md_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
