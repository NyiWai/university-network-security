import tempfile
import unittest
from pathlib import Path

import core.database as database
from monitoring.wifi_station_monitor import (
    parse_station_dump, parse_neighbor_ips, compute_station_rates,
)

DUMP = """Station c2:bc:23:e3:37:5a (on wlan0)
\tinactive time:\t120 ms
\trx bytes:\t5000
\trx packets:\t40
\ttx bytes:\t90000
\tsignal:  \t-47 dBm
\ttx bitrate:\t72.2 MBit/s
\trx bitrate:\t65.0 MBit/s
Station 0a:dd:2a:6f:ca:14 (on wlan0)
\tinactive time:\t900 ms
\trx bytes:\t10
\ttx bytes:\t20
\tsignal:  \t-60 dBm
"""

NEIGH = """10.42.0.88 lladdr c2:bc:23:e3:37:5a STALE
10.42.0.89 lladdr c2:bc:23:e3:37:5a REACHABLE
10.42.0.90 lladdr 0a:dd:2a:6f:ca:14 FAILED
10.42.0.91 dev wlan0  FAILED
10.42.0.92 lladdr 11:22:33:44:55:66 INCOMPLETE
"""


class ParserTests(unittest.TestCase):
    def test_station_dump(self):
        rows = parse_station_dump(DUMP)
        self.assertEqual([r["mac"] for r in rows], ["c2:bc:23:e3:37:5a", "0a:dd:2a:6f:ca:14"])
        self.assertEqual(rows[0]["rx_bytes"], 5000)
        self.assertEqual(rows[0]["tx_bytes"], 90000)
        self.assertEqual(rows[0]["signal_dbm"], -47)
        self.assertEqual(rows[0]["inactive_ms"], 120)
        self.assertEqual(rows[0]["tx_bitrate"], "72.2 MBit/s")

    def test_neighbor_ips_skip_failed_and_prefer_reachable(self):
        ips = parse_neighbor_ips(NEIGH)
        self.assertEqual(ips, {"c2:bc:23:e3:37:5a": "10.42.0.89"})

    def test_rates_and_counter_reset(self):
        prev = {}
        st = [{"mac": "aa:aa:aa:aa:aa:aa", "rx_bytes": 1_000_000, "tx_bytes": 2_000_000}]
        first = compute_station_rates(st, now=0.0, previous=prev)
        self.assertEqual(first[0]["upload_mbps"], 0.0)
        st = [{"mac": "aa:aa:aa:aa:aa:aa", "rx_bytes": 2_000_000, "tx_bytes": 4_000_000}]
        second = compute_station_rates(st, now=2.0, previous=prev)
        self.assertEqual(second[0]["upload_mbps"], 4.0)    # 1 MB in 2 s = 4 Mbps
        self.assertEqual(second[0]["download_mbps"], 8.0)
        st = [{"mac": "aa:aa:aa:aa:aa:aa", "rx_bytes": 5, "tx_bytes": 5}]  # counters restarted
        third = compute_station_rates(st, now=4.0, previous=prev)
        self.assertEqual(third[0]["upload_mbps"], 0.0)
        compute_station_rates([], now=6.0, previous=prev)
        self.assertEqual(prev, {})                          # departed stations forgotten


class UsagePersistenceTests(unittest.TestCase):
    MAC = "c2:bc:23:e3:37:5a"

    def setUp(self):
        self.original = database.DB_PATH
        self.temp = tempfile.TemporaryDirectory()
        database.DB_PATH = Path(self.temp.name) / "usage.db"
        database.initialize_database()

    def tearDown(self):
        database.DB_PATH = self.original
        self.temp.cleanup()

    def sample(self, rx, tx, **kw):
        database.update_wifi_client_usage(
            [{"mac": self.MAC, "rx_bytes": rx, "tx_bytes": tx, "signal_dbm": -50}],
            "wlan0", ip_map={self.MAC: "10.42.0.88"}, hostname_map={self.MAC: "phone"}, **kw)

    def row(self):
        rows = database.get_wifi_client_usage("wlan0")
        self.assertEqual(len(rows), 1)
        return rows[0]

    def test_first_sight_is_baseline_then_accumulates(self):
        self.sample(1000, 5000)
        self.assertEqual((self.row()["total_rx_bytes"], self.row()["total_tx_bytes"]), (0, 0))
        self.sample(1600, 7000)
        self.assertEqual((self.row()["total_rx_bytes"], self.row()["total_tx_bytes"]), (600, 2000))
        self.assertEqual(self.row()["ip"], "10.42.0.88")
        self.assertEqual(self.row()["hostname"], "phone")
        self.assertEqual(self.row()["connected"], 1)

    def test_counter_reset_adds_new_value(self):
        self.sample(10_000, 10_000)
        self.sample(12_000, 11_000)            # +2000 / +1000
        self.sample(300, 200)                  # re-association: whole new value counts
        self.assertEqual((self.row()["total_rx_bytes"], self.row()["total_tx_bytes"]), (2300, 1200))

    def test_disconnect_then_reconnect_continues_total(self):
        self.sample(0, 0)
        self.sample(1000, 4000)
        database.update_wifi_client_usage([], "wlan0")
        self.assertEqual(self.row()["connected"], 0)
        self.assertEqual(self.row()["total_rx_bytes"], 1000)   # history kept while offline
        # Reconnect: kernel counters restarted and already exceed the old ones.
        self.sample(5000, 9000)
        self.assertEqual((self.row()["total_rx_bytes"], self.row()["total_tx_bytes"]), (6000, 13000))
        self.assertEqual(self.row()["connected"], 1)

    def test_usage_survives_restart_and_keeps_first_seen(self):
        self.sample(0, 0, now="2026-12-04T10:00:00")
        self.sample(500, 500, now="2026-12-04T10:00:02")
        database.initialize_database()         # what a Streamlit restart does
        row = self.row()
        self.assertEqual(row["total_rx_bytes"], 500)
        self.assertEqual(row["first_seen"], "2026-12-04T10:00:00")
        self.assertEqual(row["last_seen"], "2026-12-04T10:00:02")

    def test_interfaces_are_separate(self):
        self.sample(0, 0)
        database.update_wifi_client_usage([], "wlan9")   # other interface must not disconnect wlan0 rows
        self.assertEqual(self.row()["connected"], 1)


if __name__ == "__main__":
    unittest.main()
