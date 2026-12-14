"""Background Wi-Fi usage collector.

Samples `iw dev <iface> station dump` every few seconds, independent of the
dashboard, so usage is counted whether or not a browser is open.

    python -m monitoring.collector --interface wlan0 --interval 3

Needs no root (the same read the dashboard does). Stop with Ctrl+C or from the
dashboard. Data goes to the project database.

It also watches DNS / TLS-SNI lookups for suspicious (phishing-like) domains; see
monitoring/dns_monitor.py. Use --dns-source off to disable that part.
"""
from __future__ import annotations

import argparse
import os
import signal
import time
from datetime import datetime, timezone

from core.database import (
    initialize_database, save_wifi_usage_samples, prune_wifi_usage_samples,
    save_security_event, upsert_collector_status,
)
from detector.baseline import scan_devices, record_anomalies
from monitoring.dns_monitor import DEFAULT_LOG, SOURCES, DnsMonitor, housekeeping, report_status
from monitoring.rate_alerts import SustainedRateDetector
from monitoring.sampler import sample_stations

NAME = "wifi"


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def collect_once(interface, detector=None, mono=None):
    """Take one sample. Returns (samples_written, error, alerts)."""
    stations, error, deltas = sample_stations(interface, with_deltas=True)
    if error:
        return 0, error, []
    by_mac = {d["mac"]: d for d in deltas}
    now, mono = _now(), (time.monotonic() if mono is None else mono)
    rows, alerts = [], []
    for station in stations:
        delta = by_mac.get(station["mac"], {"rx_delta": 0, "tx_delta": 0})
        rows.append({"timestamp": now, "mac": station["mac"], "interface": interface,
                     "rx_delta": delta["rx_delta"], "tx_delta": delta["tx_delta"],
                     "upload_mbps": station.get("upload_mbps", 0.0),
                     "download_mbps": station.get("download_mbps", 0.0),
                     "signal_dbm": station.get("signal_dbm")})
        if detector:
            event = detector.update(station["mac"], station.get("upload_mbps", 0.0),
                                    station.get("download_mbps", 0.0), mono,
                                    ip=station.get("ip", ""), interface=interface)
            if event:
                alerts.append(event)
    save_wifi_usage_samples(rows)
    for event in alerts:
        save_security_event(event)
    return len(rows), None, alerts


def baseline_scan(interface):
    """Compare each device's last minutes with its own normal; record anomalies (30 min cooldown)."""
    return record_anomalies(scan_devices(interface=interface))


def run(interface, interval=3.0, alert_mbps=20.0, alert_samples=5, retention_days=7, max_loops=None,
        baseline=True, dns_source="auto", dns_log=DEFAULT_LOG, dns_alert_score=45):
    initialize_database()
    dns = DnsMonitor(dns_source, interface, dns_log, alert_min_score=dns_alert_score)
    dns_started = _now()
    dns.start()
    report_status(dns, interface, interval, started_at=dns_started)
    detector = SustainedRateDetector(alert_mbps, alert_samples)
    stop = {"flag": False}

    def _stop(*_):
        stop["flag"] = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    upsert_collector_status(NAME, pid=os.getpid(), interface=interface, interval_s=interval,
                            started_at=_now(), heartbeat_at=_now(), last_error="", samples=0)
    total, last_prune, last_scan, loops = 0, 0.0, time.monotonic(), 0
    while not stop["flag"]:
        started = time.monotonic()
        try:
            written, error, _ = collect_once(interface, detector)
            total += written
        except Exception as exc:  # keep running; surface in the dashboard
            error = f"{type(exc).__name__}: {exc}"
        if baseline and started - last_scan >= 60:
            last_scan = started
            try:
                baseline_scan(interface)
            except Exception as exc:
                error = error or f"baseline scan: {type(exc).__name__}: {exc}"
        try:
            dns.poll()
            report_status(dns, interface, interval)
        except Exception as exc:
            error = error or f"dns monitor: {type(exc).__name__}: {exc}"
        if started - last_prune > 3600:
            try:
                prune_wifi_usage_samples(retention_days)
                housekeeping()
            except Exception:
                pass
            last_prune = started
        upsert_collector_status(NAME, heartbeat_at=_now(), last_error=error or "", samples=total)
        loops += 1
        if max_loops is not None and loops >= max_loops:
            break
        time.sleep(max(0.2, interval - (time.monotonic() - started)))
    dns.stop()
    upsert_collector_status(NAME, pid=0, heartbeat_at=_now())
    upsert_collector_status("dns", pid=0, heartbeat_at=_now())


def main():
    parser = argparse.ArgumentParser(description="Background Wi-Fi usage collector")
    parser.add_argument("--interface", default="wlan0")
    parser.add_argument("--interval", type=float, default=3.0, help="seconds between samples")
    parser.add_argument("--alert-mbps", type=float, default=20.0)
    parser.add_argument("--alert-samples", type=int, default=5, help="consecutive samples above threshold")
    parser.add_argument("--retention-days", type=int, default=7)
    parser.add_argument("--no-baseline", action="store_true",
                        help="disable the per-device 'usage above normal' scan (runs once a minute)")
    parser.add_argument("--dns-source", choices=SOURCES, default="auto",
                        help="how to watch DNS/SNI lookups for suspicious domains: scapy (needs CAP_NET_RAW), "
                             "log (dnsmasq query log), both, off, or auto (scapy if allowed, else log)")
    parser.add_argument("--dns-log", default=DEFAULT_LOG, help="dnsmasq query log file for the log sensor")
    parser.add_argument("--dns-alert-score", type=int, default=45, help="score (0-100) that raises an alert")
    args = parser.parse_args()
    run(args.interface, args.interval, args.alert_mbps, args.alert_samples, args.retention_days,
        baseline=not args.no_baseline, dns_source=args.dns_source, dns_log=args.dns_log,
        dns_alert_score=args.dns_alert_score)


if __name__ == "__main__":
    main()
