"""Report generation: device inventory, usage, bandwidth, events for a period.

All timestamps in the database are UTC. Records written by older versions may
use a space instead of 'T' between date and time, so comparisons normalize it.
"""
from __future__ import annotations

import csv
import io
import zipfile
from datetime import datetime, timedelta, timezone

from core.database import get_connection

# table -> (timestamp column used for the period filter, report file name)
_SOURCES = {
    "devices": ("last_seen", "devices.csv"),
    "wifi_client_usage": ("last_seen", "wifi_client_usage.csv"),
    "wifi_usage_samples": ("timestamp", "wifi_usage_samples.csv"),
    "bandwidth_samples": ("timestamp", "bandwidth_samples.csv"),
    "security_events": ("timestamp", "security_events.csv"),
    "access_events": ("created_at", "access_events.csv"),
    "dns_observations": ("last_seen", "suspicious_domain_lookups.csv"),
}


def period_start(hours, now=None):
    now = now or datetime.now(timezone.utc)
    return (now - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")


def collect_report_data(hours=24, now=None):
    since = period_start(hours, now)
    data = {}
    with get_connection() as db:
        for table, (column, _) in _SOURCES.items():
            rows = db.execute(
                f"SELECT * FROM {table} WHERE replace(substr({column},1,19),'T',' ') >= ? ORDER BY {column} DESC",
                (since,))
            data[table] = [dict(r) for r in rows]
    return {"since": since, "hours": hours, "data": data}


def _mb(value):
    return f"{value / 1_000_000:.2f} MB"


def build_summary(report, now=None):
    now = now or datetime.now(timezone.utc)
    data = report["data"]
    usage, events = data["wifi_client_usage"], data["security_events"]
    by_sev = {}
    for event in events:
        by_sev[event["severity"]] = by_sev.get(event["severity"], 0) + 1
    by_source = {}
    for event in events:
        by_source[event["source"]] = by_source.get(event["source"], 0) + 1
    lines = [
        "University Network Security Lab - Report",
        f"Generated (UTC): {now.strftime('%Y-%m-%d %H:%M:%S')}",
        f"Period: last {report['hours']} h (since {report['since']} UTC)",
        "",
        f"Device records seen in period: {len(data['devices'])}",
        f"Wi-Fi clients with usage records: {len(usage)} "
        f"({sum(1 for u in usage if u['connected'])} connected at last sample)",
        f"Observed upload (client->AP):   {_mb(sum(u['total_rx_bytes'] for u in usage))}",
        f"Observed download (AP->client): {_mb(sum(u['total_tx_bytes'] for u in usage))}",
        f"Collector time-series samples: {len(data['wifi_usage_samples'])}",
        f"Per-client capture measurements: {len(data['bandwidth_samples'])}",
        f"Security events: {len(events)}  by severity: {by_sev or 'none'}",
        f"Event sources: {by_source or 'none'}",
        f"Allow-list decisions: {len(data['access_events'])}",
        f"Suspicious-domain lookups (score 30+): {len(data['dns_observations'])}"
        f"  ({sum(1 for r in data['dns_observations'] if r['score'] >= 45)} at alert level)",
        "",
        "Notes",
        "- Usage totals are bytes observed by this application since it began monitoring each client.",
        "- Events with source 'simulation' are built-in demonstrations, not real traffic.",
        "- The allow-list is an application record; it is not enforced at the access point.",
        "- Suspicious-domain lookups show that a device contacted a domain; they do not show who sent a link or what was typed.",
        "- Bandwidth policies and firewall rules are previews unless stated otherwise.",
    ]
    return "\n".join(lines) + "\n"


def rows_to_csv(rows):
    if not rows:
        return ""
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=list(rows[0].keys()))
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue()


def build_report_zip(report, now=None):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("summary.txt", build_summary(report, now))
        for table, (_, name) in _SOURCES.items():
            archive.writestr(name, rows_to_csv(report["data"][table]))
    return out.getvalue()
