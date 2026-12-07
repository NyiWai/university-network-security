"""Alert summaries and grouping (pure functions over security_events rows)."""
from __future__ import annotations

import re
from collections import Counter
from datetime import datetime, timedelta, timezone

SEVERITIES = ["HIGH", "MEDIUM", "LOW", "INFO"]
_RANK = {name: index for index, name in enumerate(SEVERITIES)}


def parse_ts(value):
    """Parse the timestamp formats used in the database to an aware UTC datetime (or None)."""
    text = str(value or "").strip().replace(" ", "T", 1)
    if not text:
        return None
    text = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", text)       # Suricata writes +0000; older Pythons need +00:00
    text = re.sub(r"\.(\d{6})\d+", r".\1", text)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)


def summarize_events(events, now=None, hours=24):
    """Counts by severity/source/status plus an hourly timeline for the last `hours`."""
    now = now or datetime.now(timezone.utc)
    actionable = [e for e in events if e.get("severity") != "INFO"]
    start = now.replace(minute=0, second=0, microsecond=0) - timedelta(hours=hours - 1)
    timeline = {start + timedelta(hours=i): Counter() for i in range(hours)}
    for event in actionable:
        stamp = parse_ts(event.get("timestamp"))
        if stamp is None:
            continue
        bucket = stamp.replace(minute=0, second=0, microsecond=0)
        if bucket in timeline:
            timeline[bucket][event.get("severity", "INFO")] += 1
    return {
        "total": len(events), "actionable": len(actionable),
        "open_actionable": sum(1 for e in actionable if e.get("status") == "OPEN"),
        "by_severity": dict(Counter(e.get("severity", "INFO") for e in events)),
        "by_source": dict(Counter(e.get("source", "") for e in actionable)),
        "by_status": dict(Counter(e.get("status", "") for e in actionable)),
        "timeline": [{"hour": hour, **{sev: counts.get(sev, 0) for sev in ("HIGH", "MEDIUM", "LOW")}}
                     for hour, counts in sorted(timeline.items())],
    }


def group_events(events, window_s=600):
    """Collapse repeats of (source, type, client) whose gaps are <= window_s into one row."""
    ordered = sorted(events, key=lambda e: (parse_ts(e.get("timestamp")) or datetime.min.replace(tzinfo=timezone.utc)))
    open_groups, finished = {}, []
    for event in ordered:
        key = (event.get("source", ""), event.get("event_type", ""), event.get("src_ip", ""))
        stamp = parse_ts(event.get("timestamp"))
        group = open_groups.get(key)
        if group and stamp and group["_last"] and (stamp - group["_last"]).total_seconds() <= window_s:
            group["count"] += 1
            group["ids"].append(event["id"])
            group["last"] = event.get("timestamp")
            group["_last"] = stamp
            if _RANK.get(event.get("severity"), 9) < _RANK.get(group["severity"], 9):
                group["severity"] = event["severity"]
            if event.get("status") == "OPEN":
                group["status"] = "OPEN"
            continue
        if group:
            finished.append(group)
        open_groups[key] = {"source": key[0], "event_type": key[1], "src_ip": key[2],
                            "severity": event.get("severity", "INFO"), "status": event.get("status", ""),
                            "count": 1, "first": event.get("timestamp"), "last": event.get("timestamp"),
                            "ids": [event["id"]], "_last": stamp}
    finished.extend(open_groups.values())
    for group in finished:
        group.pop("_last", None)
    return sorted(finished, key=lambda g: str(g["last"]), reverse=True)
