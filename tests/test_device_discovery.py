import unittest
from unittest.mock import patch

from discovery.device_discovery import _read_linux_neighbors, _read_linux_leases, discover_devices


class DeviceDiscoveryTests(unittest.TestCase):
    @patch("discovery.device_discovery._run")
    def test_neighbor_parser_extracts_hotspot_client(self, run):
        run.return_value = "10.42.0.88 dev wlan0 lladdr c2:bc:23:e3:37:5a REACHABLE\n"
        rows = _read_linux_neighbors("wlan0")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ip"], "10.42.0.88")
        self.assertEqual(rows[0]["mac"], "c2:bc:23:e3:37:5a")
        self.assertEqual(rows[0]["state"], "REACHABLE")

    @patch("discovery.device_discovery._lease_files")
    def test_dhcp_lease_parser_reads_hostname(self, lease_files):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as temp:
            lease = Path(temp) / "leases"
            lease.write_text("1795502490 c2:bc:23:e3:37:5a 10.42.0.88 Redmi-Note-12-5G 01:c2:bc:23:e3:37:5a\n")
            lease_files.return_value = [lease]
            rows = _read_linux_leases("wlan0")
        self.assertEqual(rows[0]["hostname"], "Redmi-Note-12-5G")
        self.assertEqual(rows[0]["state"], "LEASED")


if __name__ == "__main__":
    unittest.main()
