"""Threshold alerts for per-client bandwidth rows.

An alert here is an operational signal (a rate crossed a configured threshold
in one measurement window). It is not proof of malicious behavior.
"""
from datetime import datetime, timezone


def threshold_events(rows, threshold_mbps, now=None):
    now = now or datetime.now(timezone.utc).isoformat()
    events = []
    for row in rows:
        up, down = float(row.get("upload_mbps", 0)), float(row.get("download_mbps", 0))
        hits = []
        if up >= threshold_mbps:
            hits.append(f"upload {up:.2f} Mbps")
        if down >= threshold_mbps:
            hits.append(f"download {down:.2f} Mbps")
        if not hits:
            continue
        events.append({
            "timestamp": now, "source": "bandwidth-monitor",
            "src_ip": row.get("client_ip", ""),
            "event_type": "Bandwidth threshold reached", "severity": "MEDIUM",
            "score": min(100.0, max(up, down) / threshold_mbps * 50),
            "description": f"{', '.join(hits)} (threshold {threshold_mbps} Mbps, "
                           f"{row.get('window_seconds', '?')} s window)",
        })
    return events
