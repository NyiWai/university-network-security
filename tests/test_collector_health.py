import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import core.database as database
from core import health
from discovery.inventory import (
    is_randomized_mac, mac_type, is_virtual_interface, interface_role, merge_inventory, CONNECTED,
)
from monitoring import collector, collector_control, sampler
from monitoring.rate_alerts import SustainedRateDetector

MAC_A = "c2:bc:23:e3:37:5a"   # locally administered (randomized)
MAC_B = "00:1a:2b:3c:4d:5e"   # globally unique


class TempDb(unittest.TestCase):
    def setUp(self):
        self._orig = database.DB_PATH
        self._tmp = tempfile.TemporaryDirectory()
        database.DB_PATH = Path(self._tmp.name) / "t.db"
        database.initialize_database()

    def tearDown(self):
        database.DB_PATH = self._orig
        self._tmp.cleanup()


class UsageDeltaTests(TempDb):
    def test_update_returns_new_flag_and_deltas(self):
        first = database.update_wifi_client_usage([{"mac": MAC_A, "rx_bytes": 100, "tx_bytes": 200}], "wlan0")
        self.assertEqual(first, [{"mac": MAC_A, "rx_delta": 0, "tx_delta": 0, "new": True}])
        second = database.update_wifi_client_usage([{"mac": MAC_A, "rx_bytes": 150, "tx_bytes": 500}], "wlan0")
        self.assertEqual(second, [{"mac": MAC_A, "rx_delta": 50, "tx_delta": 300, "new": False}])
        database.update_wifi_client_usage([], "wlan0")                       # leaves
        back = database.update_wifi_client_usage([{"mac": MAC_A, "rx_bytes": 7, "tx_bytes": 9}], "wlan0")
        self.assertEqual((back[0]["rx_delta"], back[0]["tx_delta"]), (7, 9))  # restarted counters counted in full


class TimeSeriesTests(TempDb):
    def _seed(self):
        now = datetime(2026, 12, 4, 17, 0, 0, tzinfo=timezone.utc)
        rows = []
        for minutes_ago, mac, rx, tx in ((5, MAC_A, 1000, 9000), (4, MAC_A, 1000, 1000),
                                         (3, MAC_B, 500, 100), (60 * 30, MAC_A, 5, 5)):
            ts = (now - timedelta(minutes=minutes_ago)).strftime("%Y-%m-%dT%H:%M:%S")
            rows.append({"timestamp": ts, "mac": mac, "interface": "wlan0", "rx_delta": rx, "tx_delta": tx,
                         "upload_mbps": 1.0, "download_mbps": 2.0, "signal_dbm": -50})
        database.save_wifi_usage_samples(rows)
        return now

    def test_top_talkers_and_range(self):
        now = self._seed()
        since = database.utc_since(3600, now)
        top = database.get_top_talkers(since, "wlan0")
        self.assertEqual([r["mac"] for r in top], [MAC_A, MAC_B])
        self.assertEqual((top[0]["upload_bytes"], top[0]["download_bytes"]), (2000, 10000))
        self.assertEqual(len(database.get_wifi_usage_samples(since, "wlan0")), 3)
        self.assertEqual(len(database.get_wifi_usage_samples(since, "wlan0", [MAC_B.upper()])), 1)

    def test_daily_usage_respects_local_day_boundary(self):
        self._seed()  # samples around 16:55-16:57 UTC on 2026-12-04, plus one 30 h earlier
        since = "2026-12-01T00:00:00"
        utc_days = {r["day"] for r in database.get_daily_usage(since, "wlan0", 0)}
        self.assertEqual(utc_days, {"2026-12-04", "2026-12-03"})
        jakarta = database.get_daily_usage(since, "wlan0", 420)   # UTC+7: 16:55 UTC -> 23:55 same day
        self.assertIn("2026-12-04", {r["day"] for r in jakarta})
        plus9 = {r["day"] for r in database.get_daily_usage(since, "wlan0", 540)}  # 16:55 UTC -> 01:55 next day
        self.assertIn("2026-12-05", plus9)

    def test_prune_removes_only_old_rows(self):
        now = self._seed()
        removed = database.prune_wifi_usage_samples(1, now)
        self.assertEqual(removed, 1)
        self.assertEqual(len(database.get_wifi_usage_samples("2000-01-01T00:00:00")), 3)

    def test_labels_roundtrip_and_clear(self):
        database.set_device_label(MAC_A.upper(), " Phone ", "Aung")
        self.assertEqual(database.get_device_labels(), {MAC_A: {"label": "Phone", "owner": "Aung"}})
        database.set_device_label(MAC_A, "", "")
        self.assertEqual(database.get_device_labels(), {})

    def test_local_day_start(self):
        tz = timezone(timedelta(hours=7))
        now = datetime(2026, 12, 4, 23, 43, tzinfo=tz)
        self.assertEqual(database.local_day_start_utc(now), "2026-12-03T17:00:00")
        self.assertEqual(database.local_utc_offset_minutes(now), 420)


class RateDetectorTests(unittest.TestCase):
    def test_needs_consecutive_samples_then_cooldown(self):
        det = SustainedRateDetector(threshold_mbps=10, consecutive=3, cooldown_s=60)
        self.assertIsNone(det.update(MAC_A, 0, 12, 0))
        self.assertIsNone(det.update(MAC_A, 0, 12, 3))
        event = det.update(MAC_A, 0, 15, 6)
        self.assertEqual(event["event_type"], "Sustained high bandwidth")
        self.assertIn("download", event["description"])
        self.assertIsNone(det.update(MAC_A, 0, 15, 9))          # cooldown
        self.assertIsNotNone(det.update(MAC_A, 0, 15, 70))      # streak continued, cooldown over

    def test_dip_resets_streak(self):
        det = SustainedRateDetector(10, 3, 0)
        det.update(MAC_A, 11, 0, 0)
        det.update(MAC_A, 11, 0, 3)
        det.update(MAC_A, 1, 0, 6)                              # dip
        self.assertIsNone(det.update(MAC_A, 11, 0, 9))


class CollectorTests(TempDb):
    def _patch(self, stations):
        return (mock.patch.object(sampler, "read_wifi_stations", lambda iface: stations),
                mock.patch.object(sampler, "read_wifi_station_ips", lambda iface: {MAC_A: "10.42.0.88"}))

    def test_collect_once_writes_samples_and_one_new_client_event(self):
        st = [{"mac": MAC_A, "rx_bytes": 100, "tx_bytes": 200, "signal_dbm": -50,
               "upload_mbps": 0.0, "download_mbps": 0.0}]
        p1, p2 = self._patch(st)
        with p1, p2:
            written, error, _ = collector.collect_once("wlan0")
            self.assertEqual((written, error), (1, None))
            st[0].update(rx_bytes=1100, tx_bytes=5200, upload_mbps=2.5, download_mbps=9.5)
            collector.collect_once("wlan0")
        samples = database.get_wifi_usage_samples("2000-01-01T00:00:00")
        self.assertEqual([(s["rx_delta"], s["tx_delta"]) for s in samples], [(0, 0), (1000, 5000)])
        self.assertEqual(samples[1]["download_mbps"], 9.5)
        events = [e for e in database.get_security_events() if e["event_type"] == "New Wi-Fi client"]
        self.assertEqual(len(events), 1)
        self.assertIn("randomized", events[0]["description"])
        self.assertEqual(events[0]["src_ip"], "10.42.0.88")

    def test_allow_listed_client_raises_no_new_client_event(self):
        from adapters.access_control import allow_device
        allow_device(MAC_A, "Phone")
        st = [{"mac": MAC_A, "rx_bytes": 1, "tx_bytes": 1, "signal_dbm": -50}]
        p1, p2 = self._patch(st)
        with p1, p2:
            collector.collect_once("wlan0")
        self.assertEqual(database.get_security_events(), [])

    def test_read_error_is_reported_not_raised(self):
        def boom(iface):
            raise RuntimeError("no iw")
        with mock.patch.object(sampler, "read_wifi_stations", boom):
            self.assertEqual(collector.collect_once("wlan0"), (0, "no iw", []))

    def test_run_records_heartbeat_and_clears_pid(self):
        st = [{"mac": MAC_A, "rx_bytes": 1, "tx_bytes": 1, "signal_dbm": -50}]
        p1, p2 = self._patch(st)
        with p1, p2, mock.patch("monitoring.collector.signal.signal"):
            collector.run("wlan0", interval=0.2, max_loops=2)
        row = database.get_collector_status("wifi")
        self.assertEqual(row["pid"], 0)
        self.assertEqual(row["samples"], 2)
        self.assertEqual(row["last_error"], "")

    def test_collector_state(self):
        self.assertFalse(collector_control.collector_state()["running"])
        now = datetime.now(timezone.utc)
        database.upsert_collector_status("wifi", pid=4242, interface="wlan0", interval_s=3,
                                         started_at=now.isoformat(timespec="seconds"),
                                         heartbeat_at=now.isoformat(timespec="seconds"))
        with mock.patch.object(collector_control, "_is_collector_pid", return_value=True):
            self.assertTrue(collector_control.collector_state()["running"])
            stale = (now - timedelta(minutes=5)).isoformat(timespec="seconds")
            database.upsert_collector_status("wifi", heartbeat_at=stale)
            self.assertFalse(collector_control.collector_state()["running"])
        with mock.patch.object(collector_control, "_is_collector_pid", return_value=False):
            database.upsert_collector_status("wifi", heartbeat_at=now.isoformat(timespec="seconds"))
            self.assertEqual(collector_control.collector_state()["message"], "Stopped")
            self.assertFalse(collector_control.stop_collector()[0])


class InventoryTests(unittest.TestCase):
    def test_randomized_mac_detection(self):
        self.assertTrue(is_randomized_mac(MAC_A))
        self.assertFalse(is_randomized_mac(MAC_B))
        self.assertEqual(mac_type(MAC_A), "Randomized (private)")
        self.assertEqual(mac_type(MAC_B), "Hardware")
        self.assertEqual(mac_type("Not reported"), "Unknown")

    def test_interface_roles_and_virtual(self):
        self.assertTrue(all(is_virtual_interface(n) for n in ("lo", "docker0", "veth12ab", "br-1f2e", "virbr0")))
        self.assertFalse(is_virtual_interface("wlan1"))
        self.assertFalse(is_virtual_interface("usb0"))
        self.assertEqual(interface_role("wlan0", "wlan0", "wlan1"), "Hotspot (AP)")
        self.assertEqual(interface_role("wlan1", "wlan0", "wlan1"), "Upstream (Internet)")
        self.assertEqual(interface_role("docker0", "wlan0", "wlan1"), "Virtual / container")

    def test_merge_adds_label_owner_allowed(self):
        devices = [{"ip": "10.42.0.88", "mac": MAC_A, "interface": "wlan0", "state": "STALE", "hostname": "Redmi"}]
        stations = [{"mac": MAC_A, "ip": "10.42.0.88"}, {"mac": MAC_B, "ip": "10.42.0.50", "hostname": "Laptop"}]
        rows = merge_inventory(devices, stations, "wlan0", labels={MAC_A: {"label": "My phone", "owner": "Aung"}},
                               allowed={MAC_B})
        by_mac = {r["mac"]: r for r in rows}
        self.assertEqual(by_mac[MAC_A]["label"], "My phone")
        self.assertFalse(by_mac[MAC_A]["allowed"])
        self.assertEqual(by_mac[MAC_A]["status"], CONNECTED)
        self.assertTrue(by_mac[MAC_B]["allowed"])
        self.assertEqual(by_mac[MAC_B]["hostname"], "Laptop")


class HealthTests(unittest.TestCase):
    def test_parsers(self):
        self.assertEqual(health.parse_interface_type("Interface wlan0\n\ttype AP\n\tssid Lab"), "AP")
        self.assertIsNone(health.parse_interface_type("nothing"))
        self.assertEqual(health.parse_default_route("default via 192.168.1.1 dev wlan1 proto dhcp\n"),
                         ("wlan1", "192.168.1.1"))
        self.assertEqual(health.parse_default_route(""), (None, None))

    def _checks(self, outputs, forward="1", dns=True, capture=True, collector_state=None):
        def runner(command, timeout=4):
            for key, value in outputs.items():
                if key in command:
                    return value
            return 1, ""
        with tempfile.NamedTemporaryFile("w", suffix=".fwd", delete=False) as f:
            f.write(forward)
        results = health.run_health_checks("wlan0", runner=runner, dns=lambda: dns, forward_path=f.name,
                                           capture_ok=lambda: capture, collector=collector_state)
        return {r["name"]: r for r in results}

    def test_all_good(self):
        res = self._checks({"iw": (0, "type AP"), "route": (0, "default via 1.1.1.2 dev wlan1"), "ping": (0, "")},
                           collector_state={"running": True, "message": "Running"})
        self.assertEqual({r["status"] for r in res.values()}, {"OK"})

    def test_failures_and_warnings(self):
        res = self._checks({"iw": (0, "type managed"), "route": (0, "default via 10.42.0.1 dev wlan0"),
                            "ping": (1, "")}, forward="0", dns=False, capture=False,
                           collector_state={"running": False, "message": "Stopped"})
        self.assertEqual(res["Hotspot interface"]["status"], "FAIL")
        self.assertEqual(res["Upstream route"]["status"], "FAIL")
        self.assertEqual(res["IP forwarding"]["status"], "WARN")
        self.assertEqual(res["Internet reachability"]["status"], "FAIL")
        self.assertEqual(res["DNS"]["status"], "FAIL")
        self.assertEqual(res["Background collector"]["status"], "WARN")
        self.assertEqual(res["Packet-capture privilege"]["status"], "WARN")

    def test_missing_commands_are_unknown_not_crashes(self):
        def runner(command, timeout=4):
            raise FileNotFoundError(command[0])
        res = {r["name"]: r for r in health.run_health_checks("wlan0", runner=runner, dns=lambda: True,
                                                                forward_path="/nonexistent", capture_ok=lambda: True)}
        self.assertEqual(res["Hotspot interface"]["status"], "UNKNOWN")
        self.assertEqual(res["Internet reachability"]["status"], "UNKNOWN")
        self.assertEqual(res["IP forwarding"]["status"], "UNKNOWN")

    def test_capture_privilege_reads_capeff(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("Name:\tpython\nCapEff:\t0000000000002000\n")   # bit 13 set
        self.assertTrue(health.has_capture_privilege(f.name, euid=1000))
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("CapEff:\t0000000000000000\n")
        self.assertFalse(health.has_capture_privilege(f.name, euid=1000))
        self.assertTrue(health.has_capture_privilege(f.name, euid=0))


if __name__ == "__main__":
    unittest.main()
