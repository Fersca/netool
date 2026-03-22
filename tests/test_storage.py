from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from netool_app.network import DiscoveryResult, HostRecord
from netool_app.storage import (
    exports_dir_path,
    list_snapshots,
    load_last_discovery,
    load_snapshot,
    save_last_discovery,
    save_snapshot,
)


class StorageTests(unittest.TestCase):
    def test_save_and_load_roundtrip(self) -> None:
        result = DiscoveryResult(
            scanned_network="192.168.1.0/24",
            local_ip="192.168.1.10",
            interface="en0",
            hosts=[
                HostRecord(
                    ip="192.168.1.10",
                    hostname="local",
                    mac="AA:BB:CC:DD:EE:FF",
                    vendor="Acme",
                    latency="0.001s latency",
                    is_local=True,
                    detailed_info="detalle",
                )
            ],
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            state_file = Path(tmpdir) / "state.json"
            with patch("netool_app.storage.STATE_FILE", state_file):
                save_last_discovery(result)
                loaded = load_last_discovery()

        self.assertIsNotNone(loaded)
        assert loaded is not None
        self.assertEqual(loaded.local_ip, "192.168.1.10")
        self.assertEqual(loaded.hosts[0].detailed_info, "detalle")
        self.assertEqual(loaded.hosts[0].vendor, "Acme")

    def test_save_snapshot_and_load_snapshot_roundtrip(self) -> None:
        result = DiscoveryResult(
            scanned_network="192.168.1.0/24",
            local_ip="192.168.1.10",
            interface="en0",
            hosts=[
                HostRecord(
                    ip="192.168.1.10",
                    hostname="local",
                    mac=None,
                    vendor=None,
                    latency="0.001s latency",
                    is_local=True,
                    detailed_info="detalle",
                )
            ],
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            snapshots_dir = Path(tmpdir) / "snapshots"
            with patch("netool_app.storage.SNAPSHOTS_DIR", snapshots_dir):
                snapshot_path = save_snapshot(result)
                listed = list_snapshots()
                loaded = load_snapshot(snapshot_path)

        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0], snapshot_path)
        self.assertEqual(loaded.hosts[0].detailed_info, "detalle")

    def test_exports_dir_path_creates_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            export_dir = Path(tmpdir) / "exports"
            with patch("netool_app.storage.EXPORTS_DIR", export_dir):
                created = exports_dir_path()
                self.assertEqual(created, export_dir)
                self.assertTrue(created.exists())


if __name__ == "__main__":
    unittest.main()
