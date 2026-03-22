from __future__ import annotations

import io
import subprocess
import unittest
import urllib.error
from unittest.mock import MagicMock, patch

from netool_app import network
from netool_app.network import NetworkDiscoveryError


class NetworkHandlersTests(unittest.TestCase):
    def test_ensure_nmap_installed_raises_when_missing(self) -> None:
        with patch("netool_app.network.shutil.which", return_value=None):
            with self.assertRaises(NetworkDiscoveryError):
                network.ensure_nmap_installed()

    def test_detect_active_network_unsupported_system(self) -> None:
        with patch("netool_app.network.platform.system", return_value="Windows"):
            with self.assertRaises(NetworkDiscoveryError):
                network.detect_active_network()

    def test_detect_active_network_dispatches_to_macos(self) -> None:
        with patch("netool_app.network.platform.system", return_value="Darwin"), patch(
            "netool_app.network._detect_active_network_macos", return_value="ok"
        ) as fn:
            result = network.detect_active_network()
        self.assertEqual(result, "ok")
        fn.assert_called_once()

    def test_detect_active_network_dispatches_to_linux(self) -> None:
        with patch("netool_app.network.platform.system", return_value="Linux"), patch(
            "netool_app.network._detect_active_network_linux", return_value="ok"
        ) as fn:
            result = network.detect_active_network()
        self.assertEqual(result, "ok")
        fn.assert_called_once()

    def test_detect_external_ip_success(self) -> None:
        response = MagicMock()
        response.read.return_value = b'{"ip":"1.2.3.4"}'
        response.__enter__.return_value = response
        response.__exit__.return_value = None
        with patch("netool_app.network.urllib.request.urlopen", return_value=response):
            ip = network.detect_external_ip()
        self.assertEqual(ip, "1.2.3.4")

    def test_detect_external_ip_fallback(self) -> None:
        response = MagicMock()
        response.read.return_value = b"5.6.7.8"
        response.__enter__.return_value = response
        response.__exit__.return_value = None
        with patch(
            "netool_app.network.urllib.request.urlopen",
            side_effect=[urllib.error.URLError("fail"), response],
        ):
            ip = network.detect_external_ip()
        self.assertEqual(ip, "5.6.7.8")

    def test_detect_external_ip_with_progress_reports_steps(self) -> None:
        events: list[str] = []
        response = MagicMock()
        response.read.return_value = b'{"ip":"1.2.3.4"}'
        response.__enter__.return_value = response
        response.__exit__.return_value = None
        with patch("netool_app.network.urllib.request.urlopen", return_value=response):
            ip = network.detect_external_ip_with_progress(events.append)
        self.assertEqual(ip, "1.2.3.4")
        self.assertTrue(any("Getting IP from" in event for event in events))
        self.assertTrue(any("obtained" in event for event in events))

    def test_detect_external_ip_failure_raises(self) -> None:
        with patch("netool_app.network.urllib.request.urlopen", side_effect=urllib.error.URLError("fail")):
            with self.assertRaises(NetworkDiscoveryError):
                network.detect_external_ip()

    def test_collect_host_info_invalid_ip(self) -> None:
        with self.assertRaises(NetworkDiscoveryError):
            network.collect_host_info("bad-ip")

    def test_collect_host_info_success(self) -> None:
        completed = subprocess.CompletedProcess(["nmap"], 0, stdout="ok", stderr="")
        with patch("netool_app.network.ensure_nmap_installed"), patch(
            "netool_app.network._run_streaming_command", return_value=completed
        ) as run_streaming:
            output = network.collect_host_info("192.168.1.1")
        self.assertEqual(output, "ok")
        run_streaming.assert_called_once()

    def test_collect_host_ports_success(self) -> None:
        completed = subprocess.CompletedProcess(["nmap"], 0, stdout="ports", stderr="")
        with patch("netool_app.network.ensure_nmap_installed"), patch(
            "netool_app.network._run_streaming_command", return_value=completed
        ) as run_streaming:
            output = network.collect_host_ports("192.168.1.1")
        self.assertEqual(output, "ports")
        run_streaming.assert_called_once()

    def test_run_nmap_ping_scan_parses_results(self) -> None:
        completed = subprocess.CompletedProcess(
            ["nmap"],
            0,
            stdout="Nmap scan report for 192.168.1.1\nHost is up (0.01s latency).\n",
            stderr="",
        )
        with patch("netool_app.network._run_streaming_command", return_value=completed):
            hosts = network.run_nmap_ping_scan("192.168.1.0/24")
        self.assertEqual(len(hosts), 1)
        self.assertEqual(hosts[0].ip, "192.168.1.1")

    def test_detect_active_network_macos_parses_outputs(self) -> None:
        outputs = [
            subprocess.CompletedProcess(["route"], 0, stdout="interface: en0\n", stderr=""),
            subprocess.CompletedProcess(
                ["ifconfig"],
                0,
                stdout="inet 192.168.1.10 netmask 0xffffff00 broadcast 192.168.1.255\n",
                stderr="",
            ),
        ]
        with patch("netool_app.network._run_command", side_effect=outputs):
            result = network._detect_active_network_macos()
        self.assertEqual(result.interface, "en0")
        self.assertEqual(result.network, "192.168.1.0/24")

    def test_detect_active_network_linux_parses_outputs(self) -> None:
        outputs = [
            subprocess.CompletedProcess(["ip"], 0, stdout="default via 1.1.1.1 dev eth0\n", stderr=""),
            subprocess.CompletedProcess(["ip"], 0, stdout="2: eth0    inet 192.168.1.10/24 brd 192.168.1.255\n", stderr=""),
        ]
        with patch("netool_app.network._run_command", side_effect=outputs):
            result = network._detect_active_network_linux()
        self.assertEqual(result.interface, "eth0")
        self.assertEqual(result.network, "192.168.1.0/24")

    def test_network_from_ip_and_mask(self) -> None:
        self.assertEqual(network._network_from_ip_and_mask("192.168.1.10", "255.255.255.0"), "192.168.1.0/24")

    def test_parse_scan_report_line_without_hostname(self) -> None:
        parsed = network._parse_scan_report_line("Nmap scan report for 192.168.1.10")
        self.assertEqual(parsed["ip"], "192.168.1.10")
        self.assertIsNone(parsed["hostname"])

    def test_host_record_from_scan_requires_ip(self) -> None:
        with self.assertRaises(NetworkDiscoveryError):
            network._host_record_from_scan({"ip": None, "hostname": None, "mac": None, "vendor": None, "latency": None})

    def test_run_command_file_not_found(self) -> None:
        with patch("netool_app.network.subprocess.run", side_effect=FileNotFoundError()):
            with self.assertRaises(NetworkDiscoveryError):
                network._run_command(["missing"])

    def test_run_command_called_process_error(self) -> None:
        err = subprocess.CalledProcessError(1, ["cmd"], output="out", stderr="err")
        with patch("netool_app.network.subprocess.run", side_effect=err):
            with self.assertRaises(NetworkDiscoveryError):
                network._run_command(["cmd"])

    def test_run_streaming_command_success(self) -> None:
        class FakeProcess:
            def __init__(self):
                self.stdout = io.StringIO("line 1\nline 2\n")

            def wait(self):
                return 0

        with patch("netool_app.network.subprocess.Popen", return_value=FakeProcess()):
            completed = network._run_streaming_command(["cmd"])
        self.assertIn("line 1", completed.stdout)

    def test_run_streaming_command_failure(self) -> None:
        class FakeProcess:
            def __init__(self):
                self.stdout = io.StringIO("boom\n")

            def wait(self):
                return 1

        with patch("netool_app.network.subprocess.Popen", return_value=FakeProcess()):
            with self.assertRaises(NetworkDiscoveryError):
                network._run_streaming_command(["cmd"])

    def test_scan_wifi_networks_dispatches_by_system(self) -> None:
        with patch("netool_app.network.platform.system", return_value="Darwin"), patch(
            "netool_app.network._scan_wifi_networks_macos", return_value=[]
        ) as fn:
            network.scan_wifi_networks()
        fn.assert_called_once()

    def test_scan_wifi_networks_unsupported(self) -> None:
        with patch("netool_app.network.platform.system", return_value="Windows"):
            with self.assertRaises(NetworkDiscoveryError):
                network.scan_wifi_networks()

    def test_scan_wifi_networks_macos_falls_back_to_system_profiler(self) -> None:
        outputs = [
            subprocess.CompletedProcess(["airport"], 0, stdout="warning only", stderr=""),
            subprocess.CompletedProcess(["system_profiler"], 0, stdout="Wi-Fi:\n", stderr=""),
        ]
        with patch("netool_app.network._run_command", side_effect=outputs), patch(
            "netool_app.network._parse_airport_scan_output", return_value=[]
        ), patch("netool_app.network._parse_system_profiler_wifi_output", return_value=["x"]) as parser:
            result = network._scan_wifi_networks_macos()
        self.assertEqual(result, ["x"])
        parser.assert_called_once()

    def test_parse_nmcli_wifi_output(self) -> None:
        output = "Casa:aa:bb:cc:dd:ee:ff:80:36:WPA2\n"
        networks = network._parse_nmcli_wifi_output(output)
        self.assertEqual(networks[0].ssid, "Casa")
        self.assertEqual(networks[0].band, "5 GHz")

    def test_infer_wifi_band_invalid(self) -> None:
        self.assertEqual(network._infer_wifi_band("x"), "-")

    def test_parse_ipify_response_invalid(self) -> None:
        with self.assertRaises(ValueError):
            network._parse_ipify_response("{}")

    def test_parse_plain_ip_response_invalid(self) -> None:
        with self.assertRaises(ValueError):
            network._parse_plain_ip_response("   ")


if __name__ == "__main__":
    unittest.main()
