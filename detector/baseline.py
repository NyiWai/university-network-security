"""Per-device "normal usage" baseline built from the collector's time series.

Method (deliberately simple and explainable): for each device and direction,
take per-minute average Mbps. The *baseline* is the older minutes; the
*recent window* is the last few complete minutes. A device is flagged when its
recent average is far above its own median (robust z-score using the median
absolute deviation), above an absolute floor, and several times its median.

It learns this lab network's own behaviour, and needs enough history first.
It is an operational signal (busy vs usual), not proof of an attack.
"""
from __future__ import annotations

import statistics
from datetime import datetime, timezone

from core.database import (
    get_wifi_usage_samples, get_wifi_client_usage, save_security_event, get_connection, utc_since,
)

SOURCE = "baseline-monitor"
EVENT_TYPE = "Usage above this device's normal"
DEFAULTS = {"recent_minutes": 5, "min_baseline_minutes": 30, "z_threshold": 4.0,
            "min_mbps": 1.0, "min_ratio": 3.0, "sigma_floor": 0.25}


def per_minute_series(samples):
    """samples (timestamp, rx_delta, tx_delta) -> {minute 'YYYY-MM-DDTHH:MM': (up_mbps, down_mbps)}."""
    buckets = {}
    for sample in samples:
        minute = str(sample["timestamp"])[:16]
        up, down = buckets.get(minute, (0, 0))
        buckets[minute] = (up + int(sample["rx_delta"]), down + int(sample["tx_delta"]))
    return {m: (up * 8 / 60 / 1e6, down * 8 / 60 / 1e6) for m, (up, down) in buckets.items()}


def _robust(values, sigma_floor):
    median = statistics.median(values)
    mad = statistics.median(abs(v - median) for v in values)
    return median, max(1.4826 * mad, sigma_floor)


def score_device(series, now, **overrides):
    """Score one device. `series` is per_minute_series output; `now` a UTC datetime."""
    cfg = {**DEFAULTS, **overrides}
    now_minute = now.strftime("%Y-%m-%dT%H:%M")           # the current, still-incomplete minute
    all_minutes = sorted(series)
    recent_start = (now.replace(second=0, microsecond=0)
                    .timestamp() - cfg["recent_minutes"] * 60)
    recent_start = datetime.fromtimestamp(recent_start, timezone.utc).strftime("%Y-%m-%dT%H:%M")
    recent = [m for m in all_minutes if recent_start <= m < now_minute]
    baseline = [m for m in all_minutes if m < recent_start]
    base = {"status": "", "baseline_minutes": len(baseline), "recent_minutes": len(recent)}
    if len(baseline) < cfg["min_baseline_minutes"]:
        need = cfg["min_baseline_minutes"] - len(baseline)
        return {**base, "status": "insufficient-data",
                "explanation": f"Learning this device's normal usage: {need} more minute(s) of history needed."}
    if not recent:
        return {**base, "status": "no-recent-data",
                "explanation": "No collector samples in the recent window."}
    worst = None
    for index, direction in ((0, "upload"), (1, "download")):
        history = [series[m][index] for m in baseline]
        median, sigma = _robust(history, cfg["sigma_floor"])
        current = sum(series[m][index] for m in recent) / len(recent)
        z = (current - median) / sigma
        ratio = current / median if median > 0 else float("inf")
        flagged = current >= cfg["min_mbps"] and z >= cfg["z_threshold"] and ratio >= cfg["min_ratio"]
        entry = {"direction": direction, "recent_mbps": round(current, 3), "median_mbps": round(median, 3),
                 "typical_high_mbps": round(median + 3 * sigma, 3), "z": round(z, 1), "flagged": flagged,
                 "ratio": None if ratio == float("inf") else round(ratio, 1)}
        if worst is None or (entry["flagged"], entry["z"]) > (worst["flagged"], worst["z"]):
            worst = entry
    ratio_text = "" if worst["ratio"] is None else f" ({worst['ratio']}x its median)"
    text = (f"{worst['direction'].capitalize()} averaged {worst['recent_mbps']} Mbps over the last "
            f"{len(recent)} minute(s); this device's usual level is {worst['median_mbps']} Mbps "
            f"(typically up to about {worst['typical_high_mbps']} Mbps){ratio_text}.")
    return {**base, **worst, "status": "anomaly" if worst["flagged"] else "normal", "explanation": text}


def scan_devices(now=None, lookback_hours=24, interface=None, **overrides):
    now = now or datetime.now(timezone.utc)
    samples = get_wifi_usage_samples(utc_since(lookback_hours * 3600, now), interface)
    by_mac = {}
    for sample in samples:
        by_mac.setdefault(sample["mac"], []).append(sample)
    return [{"mac": mac, **score_device(per_minute_series(rows), now, **overrides)}
            for mac, rows in sorted(by_mac.items())]


def _recent_event_exists(mac, since):
    with get_connection() as db:
        return db.execute("""SELECT 1 FROM security_events WHERE source=? AND event_type=?
            AND substr(timestamp,1,19) >= ? AND features_json LIKE ? LIMIT 1""",
                          (SOURCE, EVENT_TYPE, since, f'%"{mac}"%')).fetchone() is not None


def record_anomalies(results, now=None, cooldown_s=1800):
    """Save one MEDIUM event per anomalous device, at most once per cooldown."""
    import json
    now = now or datetime.now(timezone.utc)
    since = utc_since(cooldown_s, now)
    ips = {row["mac"]: row["ip"] for row in get_wifi_client_usage()}
    saved = []
    for result in results:
        if result["status"] != "anomaly" or _recent_event_exists(result["mac"], since):
            continue
        event = {"timestamp": now.isoformat(timespec="seconds"), "source": SOURCE,
                 "src_ip": ips.get(result["mac"], ""), "event_type": EVENT_TYPE, "severity": "MEDIUM",
                 "score": min(100.0, 40 + result["z"] * 2),
                 "description": f"{result['mac']}: {result['explanation']}",
                 "features_json": json.dumps({k: result[k] for k in (
                     "mac", "direction", "recent_mbps", "median_mbps", "typical_high_mbps", "z", "ratio")})}
        save_security_event(event)
        saved.append(event)
    return saved
