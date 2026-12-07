import json
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import core.database as database
from core import alerts, db_tools, html_report, status
from core.reports import collect_report_data, build_report_zip, build_summary
from detector import baseline, evaluation
from detector.simulator import generate_scenario
from monitoring import suricata, traffic_summary

MAC = "c2:bc:23:e3:37:5a"
NOW = datetime(2026, 12, 5, 4, 0, 0, tzinfo=timezone.utc)


class TempDb(unittest.TestCase):
    def setUp(self):
        self._orig = database.DB_PATH
        self._tmp = tempfile.TemporaryDirectory()
        database.DB_PATH = Path(self._tmp.name) / "t.db"
        database.initialize_database()

    def tearDown(self):
        database.DB_PATH = self._orig
        self._tmp.cleanup()

    def event(self, **kw):
        base = {"timestamp": NOW.isoformat(timespec="seconds"), "source": "simulation", "src_ip": "10.42.0.88",
                "event_type": "Possible brute-force activity", "severity": "HIGH", "score": 90, "description": "d"}
        base.update(kw)
        return database.save_security_event(base)


class EvaluationTests(unittest.TestCase):
    def test_simulator_is_deterministic_without_rng_and_jitters_with_it(self):
        import random
        self.assertEqual(generate_scenario("Normal activity")["features"]["connection_count"], 22)
        a = generate_scenario("Brute-force simulation", random.Random(1))["features"]
        b = generate_scenario("Brute-force simulation", random.Random(1))["features"]
        self.assertEqual(a, b)
        self.assertGreaterEqual(a["failed_logins"], 10)

    def test_evaluate_with_stub_detector(self):
        def stub(features):
            rules = [{"event_type": "Possible brute-force activity"}] if features["failed_logins"] >= 8 else []
            return {"rules": rules, "model": {"anomaly": False}, "suspicious": bool(rules)}
        rows, summary = evaluation.evaluate(trials=10, analyze=stub)
        by = {r["Scenario"]: r for r in rows}
        self.assertEqual(by["Normal activity"]["Result"], "PASS")
        self.assertEqual(by["Brute-force simulation"]["Result"], "PASS")
        self.assertEqual(by["Unusual data transfer"]["Result"], "CHECK")   # stub misses it -> reported honestly
        self.assertEqual(summary["true_positives"], 10)
        self.assertEqual(summary["false_negatives"], 20)
        self.assertEqual(summary["false_positive_rate"], 0.0)

    def test_real_detector_catches_all_simulated_attacks(self):
        rows, summary = evaluation.evaluate(trials=15)
        self.assertEqual(summary["detection_rate"], 1.0)
        self.assertLessEqual(summary["false_positive_rate"], 0.15)


def minute_samples(start, minutes, per_minute_bytes, mac=MAC):
    """One sample per minute with `per_minute_bytes` of download."""
    rows = []
    for i in range(minutes):
        ts = (start + timedelta(minutes=i, seconds=10)).strftime("%Y-%m-%dT%H:%M:%S")
        rows.append({"timestamp": ts, "mac": mac, "interface": "wlan0", "rx_delta": 0,
                     "tx_delta": per_minute_bytes(i), "upload_mbps": 0, "download_mbps": 0, "signal_dbm": -50})
    return rows


class BaselineTests(TempDb):
    def test_insufficient_data(self):
        series = baseline.per_minute_series(minute_samples(NOW - timedelta(minutes=20), 20, lambda i: 1000))
        result = baseline.score_device(series, NOW)
        self.assertEqual(result["status"], "insufficient-data")
        self.assertIn("more minute", result["explanation"])

    def test_idle_device_then_burst_is_anomaly_with_explanation(self):
        quiet = minute_samples(NOW - timedelta(minutes=90), 80, lambda i: 7_500)          # ~0.001 Mbps
        burst = minute_samples(NOW - timedelta(minutes=6), 5, lambda i: 30_000_000)       # 4 Mbps
        result = baseline.score_device(baseline.per_minute_series(quiet + burst), NOW)
        self.assertEqual(result["status"], "anomaly")
        self.assertEqual(result["direction"], "download")
        self.assertIn("usual level", result["explanation"])
        self.assertGreater(result["recent_mbps"], 3.5)

    def test_steady_heavy_user_is_not_flagged(self):
        steady = minute_samples(NOW - timedelta(minutes=90), 89, lambda i: 30_000_000)
        result = baseline.score_device(baseline.per_minute_series(steady), NOW)
        self.assertEqual(result["status"], "normal")

    def test_small_bursts_below_floor_ignored(self):
        quiet = minute_samples(NOW - timedelta(minutes=90), 80, lambda i: 0)
        small = minute_samples(NOW - timedelta(minutes=6), 5, lambda i: 1_000_000)        # ~0.13 Mbps
        result = baseline.score_device(baseline.per_minute_series(quiet + small), NOW)
        self.assertEqual(result["status"], "normal")

    def test_current_incomplete_minute_is_excluded_and_no_recent_data(self):
        quiet = minute_samples(NOW - timedelta(minutes=90), 80, lambda i: 100)
        result = baseline.score_device(baseline.per_minute_series(quiet), NOW)            # last sample ~10 min ago
        self.assertEqual(result["status"], "no-recent-data")

    def test_scan_and_record_with_cooldown(self):
        database.update_wifi_client_usage([{"mac": MAC, "rx_bytes": 0, "tx_bytes": 0}], "wlan0",
                                          ip_map={MAC: "10.42.0.88"})
        samples = (minute_samples(NOW - timedelta(minutes=90), 80, lambda i: 7_500)
                   + minute_samples(NOW - timedelta(minutes=6), 5, lambda i: 30_000_000))
        database.save_wifi_usage_samples(samples)
        results = baseline.scan_devices(now=NOW, interface="wlan0")
        self.assertEqual([r["status"] for r in results], ["anomaly"])
        first = baseline.record_anomalies(results, now=NOW)
        self.assertEqual(len(first), 1)
        self.assertEqual(first[0]["source"], "baseline-monitor")
        self.assertEqual(first[0]["src_ip"], "10.42.0.88")
        again = baseline.record_anomalies(results, now=NOW + timedelta(minutes=5))
        self.assertEqual(again, [])                                                      # cooldown
        later = baseline.record_anomalies(results, now=NOW + timedelta(minutes=45))
        self.assertEqual(len(later), 1)


class FeedbackAndAlertTests(TempDb):
    def test_feedback_summary_and_bulk_status(self):
        a = self.event(source="simulation")
        b = self.event(source="baseline-monitor")
        c = self.event(source="baseline-monitor")
        self.event(source="simulation", severity="INFO", event_type="Normal activity")
        database.set_event_feedback(b, "false_positive")
        database.set_event_feedback(c, "true_positive")
        database.set_event_feedback(c, "true_positive", "confirmed")      # upsert
        summary = {r["source"]: r for r in database.get_feedback_summary()}
        self.assertEqual(summary["baseline-monitor"]["reviewed"], 2)
        self.assertEqual(summary["baseline-monitor"]["false_positive_rate"], 0.5)
        self.assertIsNone(summary["simulation"]["false_positive_rate"])
        self.assertEqual(summary["simulation"]["events"], 1)              # INFO excluded
        with self.assertRaises(ValueError):
            database.set_event_feedback(a, "maybe")
        self.assertEqual(database.bulk_update_event_status([a, b], "CLOSED"), 2)
        statuses = {e["id"]: e["status"] for e in database.get_security_events()}
        self.assertEqual((statuses[a], statuses[b], statuses[c]), ("CLOSED", "CLOSED", "OPEN"))
        self.assertEqual(database.bulk_update_event_status([], "CLOSED"), 0)
        with self.assertRaises(ValueError):
            database.bulk_update_event_status([a], "DONE")

    def test_delete_simulation_only(self):
        sim = self.event(source="simulation")
        real = self.event(source="suricata")
        database.set_event_feedback(sim, "false_positive")
        self.assertEqual(database.delete_simulation_events(), 1)
        self.assertEqual([e["id"] for e in database.get_security_events()], [real])
        self.assertEqual(database.get_event_feedback(), {})

    def test_prune_traffic_samples(self):
        with database.get_connection() as db:
            for i, ts in enumerate(["2020-01-01T00:00:00+00:00", datetime.now(timezone.utc).isoformat(),
                                    datetime.now(timezone.utc).isoformat()]):
                db.execute("INSERT INTO traffic_samples(timestamp,interface,src_ip,dst_ip,protocol,packet_length) "
                           "VALUES(?,?,?,?,?,?)", (ts, "wlan0", "10.42.0.88", "1.1.1.1", "TCP", 100))
        self.assertEqual(database.prune_traffic_samples(days=7, max_rows=10), 1)
        self.assertEqual(database.prune_traffic_samples(days=7, max_rows=1), 1)
        self.assertEqual(len(database.get_traffic_samples()), 1)


class AlertHelperTests(unittest.TestCase):
    def ev(self, i, minutes, **kw):
        base = {"id": i, "timestamp": (NOW + timedelta(minutes=minutes)).isoformat(timespec="seconds"),
                "source": "baseline-monitor", "event_type": "X", "src_ip": "10.42.0.88",
                "severity": "MEDIUM", "status": "OPEN"}
        base.update(kw)
        return base

    def test_parse_ts_formats(self):
        for text in ("2026-12-05T04:00:00+00:00", "2026-12-05 04:00:00", "2026-12-05T04:00:00.123456+0000"):
            self.assertEqual(alerts.parse_ts(text).hour, 4, text)
        self.assertIsNone(alerts.parse_ts("garbage"))
        self.assertIsNone(alerts.parse_ts(""))

    def test_group_events_window_and_keys(self):
        events = [self.ev(1, 0), self.ev(2, 5), self.ev(3, 9, severity="HIGH"), self.ev(4, 40),
                  self.ev(5, 1, src_ip="10.42.0.99")]
        groups = {(g["src_ip"], g["count"]): g for g in alerts.group_events(events, window_s=600)}
        self.assertEqual(set(groups), {("10.42.0.88", 3), ("10.42.0.88", 1), ("10.42.0.99", 1)})
        self.assertEqual(groups[("10.42.0.88", 3)]["severity"], "HIGH")
        self.assertEqual(groups[("10.42.0.88", 3)]["ids"], [1, 2, 3])

    def test_summarize_timeline_and_counts(self):
        events = [self.ev(1, -30), self.ev(2, -90, severity="HIGH"), self.ev(3, 0, severity="INFO"),
                  self.ev(4, -60 * 30)]                        # outside 24 h
        summary = alerts.summarize_events(events, now=NOW, hours=24)
        self.assertEqual(summary["actionable"], 3)
        self.assertEqual(summary["open_actionable"], 3)
        self.assertEqual(len(summary["timeline"]), 24)
        self.assertEqual(sum(h["MEDIUM"] + h["HIGH"] for h in summary["timeline"]), 2)


class HtmlReportTests(TempDb):
    def test_report_is_escaped_and_complete(self):
        self.event(event_type="<script>alert(1)</script>", description="x", severity="HIGH",
                   timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"))
        database.update_wifi_client_usage([{"mac": MAC, "rx_bytes": 0, "tx_bytes": 0}], "wlan0")
        database.update_wifi_client_usage([{"mac": MAC, "rx_bytes": 2_000_000, "tx_bytes": 9_000_000}], "wlan0")
        report = collect_report_data(24)
        html = html_report.build_html_report(
            report, alerts.summarize_events(report["data"]["security_events"]),
            database.get_wifi_client_usage("wlan0"),
            [{"mac": MAC, "upload_bytes": 2_000_000, "download_bytes": 9_000_000, "total_bytes": 11_000_000}],
            {MAC: {"label": "Aung <phone>", "owner": ""}},
            health=[{"name": "DNS", "status": "OK", "detail": "fine"}])
        self.assertNotIn("<script>alert", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("Aung &lt;phone&gt;", html)
        for text in ("Gateway health", "Devices and observed usage", "Top users in the period", "Limitations", "9.00"):
            self.assertIn(text, html)
        self.assertTrue(html.startswith("<!DOCTYPE html>"))

    def test_zip_has_collector_csv(self):
        import io
        import zipfile
        database.save_wifi_usage_samples([{"timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"),
                                           "mac": MAC, "interface": "wlan0", "rx_delta": 1, "tx_delta": 2}])
        report = collect_report_data(1)
        self.assertIn("Collector time-series samples: 1", build_summary(report))
        with zipfile.ZipFile(io.BytesIO(build_report_zip(report))) as z:
            self.assertIn("wifi_usage_samples.csv", z.namelist())


EVE = "\n".join(json.dumps(x) for x in [
    {"timestamp": "2026-12-05T04:00:00.000000+0000", "event_type": "alert", "src_ip": "10.42.0.88",
     "dest_ip": "1.2.3.4", "alert": {"signature": "ET SCAN test", "signature_id": 2001, "severity": 2}},
    {"timestamp": "2026-12-05T04:01:00.000000+0000", "event_type": "flow"},
    {"timestamp": "2026-12-05T04:02:00.000000+0000", "event_type": "alert", "src_ip": "10.42.0.89",
     "dest_ip": "5.6.7.8", "alert": {"signature": "ET POLICY other", "signature_id": 2002, "severity": 1}},
])


class SuricataTests(TempDb):
    def test_import_is_idempotent(self):
        path = Path(self._tmp.name) / "eve.json"
        path.write_text(EVE)
        self.assertEqual(suricata.import_eve_alerts(path), (2, 0))
        self.assertEqual(suricata.import_eve_alerts(path), (0, 2))
        with path.open("a") as f:
            f.write("\n" + json.dumps({"timestamp": "2026-12-05T04:03:00.000000+0000", "event_type": "alert",
                                       "src_ip": "10.42.0.90", "dest_ip": "9.9.9.9",
                                       "alert": {"signature": "new", "signature_id": 3, "severity": 3}}))
        self.assertEqual(suricata.import_eve_alerts(path), (1, 2))
        self.assertEqual(len([e for e in database.get_security_events() if e["source"] == "suricata"]), 3)

    def test_status_variants(self):
        missing = suricata.suricata_status(Path(self._tmp.name) / "nope.json", which=lambda name: None)
        self.assertFalse(missing["installed"])
        self.assertFalse(missing["exists"])
        self.assertTrue(any("not installed" in a for a in missing["advice"]))
        path = Path(self._tmp.name) / "eve.json"
        path.write_text(EVE)
        ok = suricata.suricata_status(path, which=lambda name: "/usr/bin/suricata")
        self.assertTrue(ok["readable"])
        self.assertEqual(ok["last_alert"], "2026-12-05T04:02:00.000000+0000")
        self.assertEqual(ok["advice"], [])
        stale = suricata.suricata_status(path, which=lambda n: "/x", now=path.stat().st_mtime + 7200)
        self.assertTrue(any("over an hour" in a for a in stale["advice"]))


class TrafficSummaryTests(unittest.TestCase):
    def test_summary(self):
        rows = [{"src_ip": "10.42.0.88", "dst_ip": "1.1.1.1", "protocol": "TCP", "packet_length": 1000},
                {"src_ip": "10.42.0.88", "dst_ip": "1.1.1.1", "protocol": "TCP", "packet_length": 500},
                {"src_ip": "10.42.0.88", "dst_ip": "8.8.8.8", "protocol": "UDP", "packet_length": 100},
                {"src_ip": "1.1.1.1", "dst_ip": "10.42.0.88", "protocol": "TCP", "packet_length": 9000}]
        out = traffic_summary.summarize_traffic(rows)
        self.assertEqual(out["records"], 4)
        self.assertEqual(out["protocols"][0], {"protocol": "TCP", "packets": 3, "bytes": 10500})
        self.assertEqual(list(out["clients"]), ["10.42.0.88"])                      # public source is not a client
        self.assertEqual(out["clients"]["10.42.0.88"]["top_destinations"][0]["dst_ip"], "1.1.1.1")
        self.assertEqual(out["top_destinations"][0]["dst_ip"], "10.42.0.88")


class DbToolsAndStatusTests(TempDb):
    def test_overview_backup_and_guarded_clear(self):
        self.event()
        database.save_wifi_usage_samples([{"mac": MAC, "interface": "wlan0"}])
        database.set_device_label(MAC, "keep me", "")
        database.update_wifi_client_usage([{"mac": MAC, "rx_bytes": 1, "tx_bytes": 1}], "wlan0")
        overview = db_tools.db_overview()
        self.assertEqual(overview["tables"]["security_events"], 1)
        self.assertGreater(overview["size_bytes"], 0)
        backup, deleted = db_tools.clear_data(["security_events", "wifi_usage_samples"])
        self.assertTrue(backup.exists())
        self.assertEqual(deleted["security_events"], 1)
        after = db_tools.db_overview()["tables"]
        self.assertEqual((after["security_events"], after["wifi_usage_samples"]), (0, 0))
        self.assertEqual(after["device_labels"], 1)                                   # untouched
        self.assertEqual(after["wifi_client_usage"], 1)                               # untouched
        copy = sqlite3.connect(backup)
        self.assertEqual(copy.execute("SELECT COUNT(*) FROM security_events").fetchone()[0], 1)   # backup is pre-clear
        copy.close()
        with self.assertRaises(ValueError):
            db_tools.clear_data(["allowed_devices"])

    def test_feature_status_reflects_environment(self):
        env = status.gather_environment(collector_running=False, capture_privilege=False, model_exists=False,
                                        suricata={"installed": False, "readable": False},
                                        which=lambda name: None, importable=lambda m: False)
        rows = {r["Feature"]: r for r in status.feature_status(env)}
        self.assertEqual(rows["Wi-Fi station monitoring"]["State"], "Unavailable")
        self.assertEqual(rows["Background collector"]["State"], "Not running")
        self.assertEqual(rows["Per-client packet measurement"]["State"], "Unavailable")
        self.assertEqual(rows["Suricata import"]["State"], "Unavailable")
        self.assertEqual(rows["Application allow-list"]["State"], "Record only")
        self.assertEqual(rows["AP access blocking"]["State"], "Not implemented")
        env = status.gather_environment(collector_running=True, capture_privilege=True, model_exists=True,
                                        suricata={"installed": True, "readable": True},
                                        which=lambda name: "/usr/bin/x", importable=lambda m: True)
        rows = {r["Feature"]: r for r in status.feature_status(env)}
        for feature in ("Wi-Fi station monitoring", "Background collector", "Per-client packet measurement", "Suricata import"):
            self.assertIn(rows[feature]["State"], ("Live", "Ready"))


if __name__ == "__main__":
    unittest.main()
