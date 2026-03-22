from __future__ import annotations

import io
import runpy
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from netool_app import cli
from netool_app.commands import AppState, Command
from netool_app.network import DiscoveryResult, HostRecord, NetworkDiscoveryError, WifiNetwork


def sample_result() -> DiscoveryResult:
    return DiscoveryResult(
        scanned_network="192.168.1.0/24",
        local_ip="192.168.1.10",
        interface="en0",
        hosts=[
            HostRecord(
                ip="192.168.1.1",
                hostname="router",
                mac="AA:BB:CC:DD:EE:FF",
                vendor="Acme",
                latency="0.01s latency",
                is_local=False,
                detailed_info="Nmap scan report for 192.168.1.1\n80/tcp open http OpenWrt uHTTPd\nService Info: OS: Linux; Devices: broadband router; CPE: cpe:/o:linux:linux_kernel",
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


class CliHandlerTests(unittest.TestCase):
    def capture(self, fn, *args):
        stream = io.StringIO()
        with redirect_stdout(stream):
            code = fn(*args)
        return code, stream.getvalue()

    def test_command_registry_execute_unknown_command(self) -> None:
        registry = cli.CommandRegistry([])
        code, output = self.capture(registry.execute, AppState(), "missing", [])
        self.assertEqual(code, 1)
        self.assertIn("Comando desconocido", output)

    def test_handle_help_with_args_returns_error(self) -> None:
        code, output = self.capture(cli._handle_help, AppState(), ["x"])
        self.assertEqual(code, 1)
        self.assertIn("help no recibe argumentos", output)

    @patch("netool_app.cli.detect_active_network")
    def test_handle_ip_success(self, detect_active_network) -> None:
        detect_active_network.return_value = type("AN", (), {"local_ip": "192.168.1.10"})()
        code, output = self.capture(cli._handle_ip, AppState(), [])
        self.assertEqual(code, 0)
        self.assertIn("192.168.1.10", output)

    @patch("netool_app.cli.detect_active_network", side_effect=NetworkDiscoveryError("boom"))
    def test_handle_ip_error(self, _) -> None:
        code, output = self.capture(cli._handle_ip, AppState(), [])
        self.assertEqual(code, 1)
        self.assertIn("Error", output)

    @patch("netool_app.cli.detect_active_network")
    def test_handle_subnet_success(self, detect_active_network) -> None:
        detect_active_network.return_value = type("AN", (), {"interface": "en0", "network": "192.168.1.0/24"})()
        code, output = self.capture(cli._handle_subnet, AppState(), [])
        self.assertEqual(code, 0)
        self.assertIn("192.168.1.0/24", output)

    @patch("netool_app.cli.scan_wifi_networks")
    def test_handle_wifis_success(self, scan_wifi_networks) -> None:
        scan_wifi_networks.return_value = [
            WifiNetwork("Casa", "WPA2", "aa", "-60 dBm", "36", "5 GHz", "extra"),
        ]
        code, output = self.capture(cli._handle_wifis, AppState(), [])
        self.assertEqual(code, 0)
        self.assertIn("Casa", output)

    @patch("netool_app.cli.scan_wifi_networks", side_effect=NetworkDiscoveryError("wifi fail"))
    def test_handle_wifis_error(self, _) -> None:
        code, output = self.capture(cli._handle_wifis, AppState(), [])
        self.assertEqual(code, 1)
        self.assertIn("wifi fail", output)

    @patch("netool_app.cli.detect_external_ip_with_progress", return_value="8.8.8.8")
    def test_handle_external_ip_success(self, _) -> None:
        code, output = self.capture(cli._handle_external_ip, AppState(), [])
        self.assertEqual(code, 0)
        self.assertIn("8.8.8.8", output)

    @patch("netool_app.cli.collect_host_info", return_value="Nmap scan report for 192.168.1.1")
    def test_handle_info_single_target_saves_result(self, collect_host_info) -> None:
        state = AppState(last_discovery=sample_result())
        with patch("netool_app.cli.save_last_discovery") as save_last_discovery:
            code, output = self.capture(cli._handle_info, state, ["1"])
        self.assertEqual(code, 0)
        self.assertTrue(state.last_discovery.hosts[0].detailed_info.startswith("Nmap"))
        save_last_discovery.assert_called_once()
        collect_host_info.assert_called_once()
        self.assertIn("Nmap scan report", output)

    @patch("netool_app.cli.collect_host_ports", return_value="Nmap scan report for 192.168.1.10\n22/tcp open ssh OpenSSH")
    def test_handle_ports_single_target_scans_when_needed(self, collect_host_ports) -> None:
        state = AppState(last_discovery=sample_result())
        code, output = self.capture(cli._handle_ports, state, ["2"])
        self.assertEqual(code, 0)
        collect_host_ports.assert_called_once()
        self.assertIn("Puertos abiertos para 192.168.1.10", output)

    def test_handle_port_uses_saved_state(self) -> None:
        state = AppState(last_discovery=sample_result())
        code, output = self.capture(cli._handle_port, state, ["80"])
        self.assertEqual(code, 0)
        self.assertIn("puerto 80", output.lower())

    def test_handle_os_without_state_returns_error(self) -> None:
        with patch("netool_app.cli.load_last_discovery", return_value=None):
            code, output = self.capture(cli._handle_os, AppState(), [])
        self.assertEqual(code, 1)
        self.assertIn("No hay resultados guardados", output)

    def test_handle_device_success(self) -> None:
        code, output = self.capture(cli._handle_device, AppState(last_discovery=sample_result()), ["1"])
        self.assertEqual(code, 0)
        self.assertIn("Nombre probable", output)

    def test_handle_vendors_requires_no_args(self) -> None:
        code, output = self.capture(cli._handle_vendors, AppState(), ["x"])
        self.assertEqual(code, 1)
        self.assertIn("no recibe argumentos", output)

    def test_handle_vendors_success(self) -> None:
        code, output = self.capture(cli._handle_vendors, AppState(last_discovery=sample_result()), [])
        self.assertEqual(code, 0)
        self.assertIn("Fabricantes detectados", output)

    def test_handle_services_success(self) -> None:
        code, output = self.capture(cli._handle_services, AppState(last_discovery=sample_result()), [])
        self.assertEqual(code, 0)
        self.assertIn("Servicios expuestos", output)

    def test_handle_web_success(self) -> None:
        code, output = self.capture(cli._handle_web, AppState(last_discovery=sample_result()), [])
        self.assertEqual(code, 0)
        self.assertIn("Hosts con interfaces web", output)

    def test_handle_names_success(self) -> None:
        code, output = self.capture(cli._handle_names, AppState(last_discovery=sample_result()), [])
        self.assertEqual(code, 0)
        self.assertIn("Nombres de hosts", output)

    def test_handle_export_invalid_format(self) -> None:
        code, output = self.capture(cli._handle_export, AppState(last_discovery=sample_result()), ["bad"])
        self.assertEqual(code, 1)
        self.assertIn("Uso: export", output)

    @patch("netool_app.cli._export_state")
    def test_handle_export_success(self, export_state) -> None:
        export_state.return_value = cli.Path("/tmp/file.json")
        code, output = self.capture(cli._handle_export, AppState(last_discovery=sample_result()), ["json"])
        self.assertEqual(code, 0)
        self.assertIn("Export generado", output)

    def test_handle_diff_without_snapshots(self) -> None:
        with patch("netool_app.cli.list_snapshots", return_value=[]):
            code, output = self.capture(cli._handle_diff, AppState(last_discovery=sample_result()), [])
        self.assertEqual(code, 1)
        self.assertIn("snapshots previos", output)

    def test_handle_diff_success(self) -> None:
        prev = sample_result()
        curr = sample_result()
        with patch("netool_app.cli.list_snapshots", return_value=[cli.Path("/tmp/a.json")]), patch(
            "netool_app.cli.load_snapshot", return_value=prev
        ):
            code, output = self.capture(cli._handle_diff, AppState(last_discovery=curr), [])
        self.assertEqual(code, 0)
        self.assertIn("Cambios detectados", output)

    def test_handle_risk_success(self) -> None:
        code, output = self.capture(cli._handle_risk, AppState(last_discovery=sample_result()), [])
        self.assertEqual(code, 0)
        self.assertIn("Riesgos detectados", output)

    @patch("netool_app.cli._refresh_state")
    def test_handle_refresh_modes(self, refresh_state) -> None:
        refresh_state.return_value = sample_result()
        with patch("netool_app.cli._handle_info", return_value=0) as handle_info:
            code, _ = self.capture(cli._handle_refresh, AppState(last_discovery=sample_result()), ["info"])
            self.assertEqual(code, 0)
            handle_info.assert_called_once()
        with patch("netool_app.cli._handle_ports", return_value=0) as handle_ports:
            code, _ = self.capture(cli._handle_refresh, AppState(last_discovery=sample_result()), ["ports"])
            self.assertEqual(code, 0)
            handle_ports.assert_called_once()

    def test_handle_refresh_invalid_mode(self) -> None:
        code, output = self.capture(cli._handle_refresh, AppState(), ["bad"])
        self.assertEqual(code, 1)
        self.assertIn("Uso: refresh", output)

    def test_refresh_state_handles_discovery_error(self) -> None:
        with patch("netool_app.cli.discover_active_ips", side_effect=NetworkDiscoveryError("fail")):
            refreshed = cli._refresh_state(AppState(), save_snapshot_file=False)
        self.assertIsNone(refreshed)

    def test_refresh_state_success_saves_snapshot_when_requested(self) -> None:
        state = AppState(last_discovery=sample_result())
        new_result = DiscoveryResult(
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
        with patch("netool_app.cli.discover_active_ips", return_value=new_result), patch(
            "netool_app.cli.save_last_discovery"
        ) as save_last_discovery, patch("netool_app.cli.save_snapshot") as save_snapshot:
            refreshed = cli._refresh_state(state, save_snapshot_file=True)
        self.assertIsNotNone(refreshed)
        save_last_discovery.assert_called_once()
        save_snapshot.assert_called_once()
        assert refreshed is not None
        self.assertEqual(refreshed.hosts[0].detailed_info, sample_result().hosts[0].detailed_info)

    def test_require_state_loads_from_storage(self) -> None:
        with patch("netool_app.cli.load_last_discovery", return_value=sample_result()):
            result = cli._require_state(AppState(), "msg")
        self.assertIsNotNone(result)

    def test_load_and_resolve_host_uses_storage(self) -> None:
        with patch("netool_app.cli.load_last_discovery", return_value=sample_result()):
            host = cli._load_and_resolve_host(AppState(), "1")
        self.assertIsNotNone(host)
        assert host is not None
        self.assertEqual(host.ip, "192.168.1.1")

    def test_main_direct_mode(self) -> None:
        with patch("netool_app.cli.CommandRegistry.execute", return_value=0) as execute:
            code = cli.main(["help"])
        self.assertEqual(code, 0)
        execute.assert_called_once()

    def test_main_shell_mode(self) -> None:
        with patch("netool_app.cli.run_shell", return_value=0) as run_shell:
            code = cli.main([])
        self.assertEqual(code, 0)
        run_shell.assert_called_once()

    def test_run_shell_parses_and_executes_until_exit(self) -> None:
        registry = cli.CommandRegistry(
            [
                Command("help", "desc", lambda state, args: 0),
                Command("exit", "desc", lambda state, args: 0),
            ]
        )
        inputs = iter(["help", "exit"])
        with patch("builtins.input", side_effect=lambda _: next(inputs)), patch(
            "netool_app.cli._setup_shell_readline"
        ), patch("netool_app.cli._add_to_history") as add_history:
            code, output = self.capture(cli.run_shell, AppState(), registry)
        self.assertEqual(code, 0)
        self.assertIn("interactive shell", output)
        self.assertEqual(add_history.call_count, 2)

    def test_run_shell_handles_parse_error(self) -> None:
        registry = cli.CommandRegistry([Command("exit", "desc", lambda state, args: 0)])
        inputs = iter(['"', "exit"])
        with patch("builtins.input", side_effect=lambda _: next(inputs)), patch(
            "netool_app.cli._setup_shell_readline"
        ), patch("netool_app.cli._add_to_history"):
            code, output = self.capture(cli.run_shell, AppState(), registry)
        self.assertEqual(code, 0)
        self.assertIn("Error parseando comando", output)

    def test_handle_show_info_usage_and_missing_cases(self) -> None:
        code, output = self.capture(cli._handle_show_info, AppState(), [])
        self.assertEqual(code, 1)
        self.assertIn("Uso: show-info", output)

        state = AppState(last_discovery=sample_result())
        code, output = self.capture(cli._handle_show_info, state, ["2"])
        self.assertEqual(code, 1)
        self.assertIn("no tiene info guardada", output)

    def test_handle_port_filter_without_state(self) -> None:
        with patch("netool_app.cli.load_last_discovery", return_value=None):
            handled = cli._handle_port_filter(AppState(), ["80"])
        self.assertTrue(handled)

    def test_handle_clear_and_exit(self) -> None:
        code, _ = self.capture(cli._handle_clear, AppState(), [])
        self.assertEqual(code, 0)
        code, output = self.capture(cli._handle_clear, AppState(), ["x"])
        self.assertEqual(code, 1)
        self.assertIn("clear no recibe argumentos", output)

        code, _ = self.capture(cli._handle_exit, AppState(), [])
        self.assertEqual(code, 0)
        code, output = self.capture(cli._handle_exit, AppState(), ["x"])
        self.assertEqual(code, 1)
        self.assertIn("exit no recibe argumentos", output)

    def test_handle_watch_usage_error_and_interrupt(self) -> None:
        code, output = self.capture(cli._handle_watch, AppState(), ["bad"])
        self.assertEqual(code, 1)
        self.assertIn("Uso: watch", output)

        with patch("netool_app.cli._refresh_state", return_value=sample_result()), patch(
            "netool_app.cli.time.sleep", side_effect=KeyboardInterrupt()
        ):
            code, output = self.capture(cli._handle_watch, AppState(last_discovery=sample_result()), ["5"])
        self.assertEqual(code, 0)
        self.assertIn("watch activo", output)

    def test_style_helpers_and_formatters(self) -> None:
        self.assertIn("\033", cli._style("x", cli.GREEN))
        self.assertIn("Comando", cli._title("Comando"))
        self.assertIn("test", cli._subtitle("test"))
        self.assertIn("\033", cli._style_table_output("+---+\n| ID |\n+---+"))
        self.assertIn("\033", cli._style_box("┌─┐\n│ Host: x │\n└─┘"))
        self.assertEqual(cli._completion_at(["a"], 1), None)
        self.assertEqual(cli._wifi_signal_sort_key("-55"), -55)
        self.assertEqual(cli._wifi_signal_sort_key("bad"), -999)

    def test_build_completer_for_commands_and_hosts(self) -> None:
        registry = cli.CommandRegistry(
            [
                Command("info", "desc", lambda state, args: 0),
                Command("show-info", "desc", lambda state, args: 0),
            ]
        )
        state = AppState(last_discovery=sample_result())
        completer = cli._build_completer(state, registry)
        fake_readline = type(
            "FakeReadline",
            (),
            {
                "get_line_buffer": staticmethod(lambda: "info 1"),
                "get_begidx": staticmethod(lambda: 5),
            },
        )
        with patch.dict("sys.modules", {"readline": fake_readline}):
            self.assertEqual(completer("1", 0), "1")

    def test_launcher_script_invokes_main(self) -> None:
        with patch("netool_app.cli.main", return_value=0) as main:
            with patch("sys.argv", ["netool"]), self.assertRaises(SystemExit):
                runpy.run_path("netool", run_name="__main__")
        main.assert_called_once()


if __name__ == "__main__":
    unittest.main()
