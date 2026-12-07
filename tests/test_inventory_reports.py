import io
import tempfile
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import core.database as database
from core.reports import collect_report_data, build_summary, build_report_zip
from discovery.inventory import merge_inventory, CONNECTED, FAILED, LEASE_ONLY, NOT_ASSOCIATED, OTHER_IFACE
from monitoring.bandwidth_alerts import threshold_events
from monitoring.event_processor import process_feature_sample
from monitoring.feature_extractor import features_by_client


class InventoryTests(unittest.TestCase):
    def test_status_classification(self):
        devices = [
            {"ip": "10.42.0.88", "mac": "aa:aa:aa:aa:aa:aa", "interface": "wlan0", "state": "STALE"},
            {"ip": "10.42.0.90", "mac": "bb:bb:bb:bb:bb:bb", "interface": "wlan0", "state": "FAILED"},
            {"ip": "10.42.0.91", "mac": "cc:cc:cc:cc:cc:cc", "interface": "wlan0", "state": "LEASED"},
            {"ip": "10.42.0.92", "mac": "dd:dd:dd:dd:dd:dd", "interface": "wlan0", "state": "STALE"},
            {"ip": "172.17.0.2", "mac": "ee:ee:ee:ee:ee:ee", "interface": "docker0", "state": "STALE"},
        ]
        stations = [{"mac": "aa:aa:aa:aa:aa:aa"}, {"mac": "ff:ff:ff:ff:ff:ff", "ip": "10.42.0.99"}]
        rows = {r["mac"]: r["status"] for r in merge_inventory(devices, stations, "wlan0")}
        self.assertEqual(rows["aa:aa:aa:aa:aa:aa"], CONNECTED)
        self.assertEqual(rows["bb:bb:bb:bb:bb:bb"], FAILED)
        self.assertEqual(rows["cc:cc:cc:cc:cc:cc"], LEASE_ONLY)
        self.assertEqual(rows["dd:dd:dd:dd:dd:dd"], NOT_ASSOCIATED)
        self.assertEqual(rows["ee:ee:ee:ee:ee:ee"], OTHER_IFACE)
        self.assertEqual(rows["ff:ff:ff:ff:ff:ff"], CONNECTED)   # station with no stored record

    def test_failed_entry_is_not_connected_even_if_listed_first(self):
        rows = merge_inventory([{"ip": "1.1.1.1", "mac": "", "interface": "wlan0", "state": "FAILED"}], [], "wlan0")
        self.assertNotEqual(rows[0]["status"], CONNECTED)


class FeatureAndAlertTests(unittest.TestCase):
    def test_features_per_private_client_only(self):
        rows = [{"src_ip": "10.42.0.88", "dst_ip": f"8.8.8.{i % 3}", "protocol": "TCP", "packet_length": 100}
                for i in range(9)]
        rows += [{"src_ip": "8.8.8.8", "dst_ip": "10.42.0.88", "protocol": "TCP", "packet_length": 900}] * 20
        samples = features_by_client(rows)
        self.assertEqual([s["src_ip"] for s in samples], ["10.42.0.88"])
        f = samples[0]["features"]
        self.assertEqual((f["bytes_out"], f["unique_destinations"], f["connection_count"], f["failed_logins"]),
                         (900, 3, 3, 0))

    def test_sparse_clients_are_skipped(self):
        rows = [{"src_ip": "10.42.0.5", "dst_ip": "1.1.1.1", "protocol": "UDP", "packet_length": 60}] * 2
        self.assertEqual(features_by_client(rows), [])

    def test_threshold_alert(self):
        rows = [{"client_ip": "10.42.0.88", "upload_mbps": 1.0, "download_mbps": 7.5, "window_seconds": 10},
                {"client_ip": "10.42.0.89", "upload_mbps": 0.1, "download_mbps": 0.2, "window_seconds": 10}]
        events = threshold_events(rows, 5.0)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["src_ip"], "10.42.0.88")
        self.assertIn("download 7.50 Mbps", events[0]["description"])
        self.assertEqual(events[0]["source"], "bandwidth-monitor")


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.original = database.DB_PATH
        self.temp = tempfile.TemporaryDirectory()
        database.DB_PATH = Path(self.temp.name) / "report.db"
        database.initialize_database()

    def tearDown(self):
        database.DB_PATH = self.original
        self.temp.cleanup()

    def test_process_sample_records_source_and_ip(self):
        sample = {"timestamp": "2026-12-04T10:00:00+00:00", "src_ip": "10.42.0.88",
                  "features": {"failed_logins": 0, "connection_count": 5, "bytes_out": 60_000_000,
                               "unique_destinations": 3, "avg_packet_size": 900}}
        process_feature_sample(sample, source="live-capture")
        event = database.get_security_events()[0]
        self.assertEqual((event["source"], event["src_ip"]), ("live-capture", "10.42.0.88"))
        self.assertEqual(event["event_type"], "Unusual outbound transfer")

    def test_report_period_filter_and_zip(self):
        now = datetime(2026, 12, 4, 12, 0, 0, tzinfo=timezone.utc)
        database.save_security_event({"timestamp": "2026-12-04T11:30:00+00:00", "source": "simulation",
                                      "event_type": "Possible brute-force activity", "severity": "HIGH", "score": 90})
        database.save_security_event({"timestamp": "2026-12-01T11:30:00+00:00", "source": "suricata",
                                      "event_type": "old", "severity": "LOW", "score": 10})
        database.update_wifi_client_usage([{"mac": "aa:aa:aa:aa:aa:aa", "rx_bytes": 0, "tx_bytes": 0}], "wlan0",
                                          now="2026-12-04T11:00:00")
        database.update_wifi_client_usage([{"mac": "aa:aa:aa:aa:aa:aa", "rx_bytes": 2_000_000, "tx_bytes": 8_000_000}],
                                          "wlan0", now="2026-12-04T11:10:00")
        report = collect_report_data(hours=3, now=now)
        self.assertEqual(len(report["data"]["security_events"]), 1)
        summary = build_summary(report, now)
        self.assertIn("Observed upload (client->AP):   2.00 MB", summary)
        self.assertIn("Observed download (AP->client): 8.00 MB", summary)
        self.assertIn("'simulation': 1", summary)
        with zipfile.ZipFile(io.BytesIO(build_report_zip(report, now))) as z:
            self.assertIn("summary.txt", z.namelist())
            self.assertIn("Possible brute-force activity", z.read("security_events.csv").decode())
            self.assertNotIn("old", z.read("security_events.csv").decode().replace("Possible", ""))


if __name__ == "__main__":
    unittest.main()
