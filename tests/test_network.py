from __future__ import annotations

import unittest

from netool_app.network import (
    _parse_airport_scan_output,
    _parse_nmap_ping_scan,
    _parse_system_profiler_wifi_output,
    parse_detailed_nmap_output,
    subnet_range,
)


class ParseNmapPingScanTests(unittest.TestCase):
    def test_parse_hosts_with_hostname_mac_and_vendor(self) -> None:
        output = """
Starting Nmap 7.98 at some time
Nmap scan report for router.local (192.168.1.1)
Host is up (0.012s latency).
MAC Address: AA:BB:CC:DD:EE:FF (Acme Devices)
Nmap scan report for 192.168.1.20
Host is up (0.020s latency).
Nmap done: 256 IP addresses (2 hosts up) scanned in 2.20 seconds
"""

        hosts = _parse_nmap_ping_scan(output)

        self.assertEqual(len(hosts), 2)
        self.assertEqual(hosts[0].ip, "192.168.1.1")
        self.assertEqual(hosts[0].hostname, "router.local")
        self.assertEqual(hosts[0].mac, "AA:BB:CC:DD:EE:FF")
        self.assertEqual(hosts[0].vendor, "Acme Devices")
        self.assertEqual(hosts[0].latency, "0.012s latency")
        self.assertEqual(hosts[1].ip, "192.168.1.20")
        self.assertIsNone(hosts[1].hostname)

    def test_subnet_range_returns_network_and_broadcast(self) -> None:
        start_ip, end_ip = subnet_range("192.168.68.0/22")

        self.assertEqual(start_ip, "192.168.68.0")
        self.assertEqual(end_ip, "192.168.71.255")

    def test_parse_detailed_output_extracts_relevant_insights(self) -> None:
        output = """
Nmap scan report for 192.168.68.1
Host is up (0.0058s latency).
PORT     STATE SERVICE   VERSION
53/tcp   open  domain    (generic dns response: no error)
80/tcp   open  http      OpenWrt uHTTPd
443/tcp  open  ssl/https
| ssl-cert: Subject: commonName=tplinkdeco.net/countryName=CN
1900/tcp open  upnp      MiniUPnP 1.8 (TP-LINK router; UPnP 1.1)
|_http-title: Site doesn't have a title (text/html).
Service Info: OS: Linux; Devices: WAP, broadband router; CPE: cpe:/o:linux:linux_kernel
"""

        insights = parse_detailed_nmap_output(output)

        self.assertEqual(insights.target_ip, "192.168.68.1")
        self.assertEqual(insights.host_latency, "0.0058s latency")
        self.assertEqual(insights.os, "Linux")
        self.assertEqual(insights.devices, ["WAP", "broadband router"])
        self.assertEqual(insights.ssl_common_name, "tplinkdeco.net")
        self.assertEqual(len(insights.open_ports), 4)
        self.assertEqual(insights.open_ports[1].service, "http")

    def test_parse_airport_scan_output_extracts_wifi_rows(self) -> None:
        output = """
                            SSID BSSID             RSSI CHANNEL HT CC SECURITY (auth/unicast/group)
                     MiWifiCasa aa:bb:cc:dd:ee:ff -49  44      Y  AR WPA2(PSK/AES/AES)
                     RedInvitados 11:22:33:44:55:66 -77  6       Y  AR WPA2(PSK/AES/AES)
"""

        networks = _parse_airport_scan_output(output)

        self.assertEqual(len(networks), 2)
        self.assertEqual(networks[0].ssid, "MiWifiCasa")
        self.assertEqual(networks[0].security, "WPA2(PSK/AES/AES)")
        self.assertEqual(networks[0].band, "5 GHz")

    def test_parse_system_profiler_wifi_output_extracts_visible_entries(self) -> None:
        output = """
Wi-Fi:
      Interfaces:
        en0:
          Current Network Information:
            Casa:
              PHY Mode: 802.11ax
              Channel: 36 (5GHz, 160MHz)
              Network Type: Infrastructure
              Security: WPA2 Personal
              Signal / Noise: -67 dBm / -93 dBm
          Other Local Wi-Fi Networks:
            Invitados:
              PHY Mode: 802.11b/g/n
              Channel: 11 (2GHz, 20MHz)
              Network Type: Infrastructure
              Security: None
"""

        networks = _parse_system_profiler_wifi_output(output)

        self.assertEqual(len(networks), 2)
        self.assertEqual(networks[0].ssid, "Casa")
        self.assertEqual(networks[0].security, "WPA2 Personal")
        self.assertEqual(networks[0].band, "5 GHz")
        self.assertEqual(networks[1].ssid, "Invitados")
        self.assertEqual(networks[1].security, "None")


if __name__ == "__main__":
    unittest.main()
