import json
import os
import shutil
import time
from pathlib import Path

from core.database import get_connection, save_security_event


def read_eve_alerts(path, limit=200):
    file = Path(path).expanduser()
    if not file.exists():
        return []
    events = []
    with file.open(encoding="utf-8", errors="replace") as handle:
        for line in handle:
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if item.get("event_type") == "alert":
                alert = item.get("alert", {})
                events.append({"timestamp": item.get("timestamp", ""),
                               "source": "suricata", "src_ip": item.get("src_ip", ""),
                               "dst_ip": item.get("dest_ip", ""),
                               "event_type": alert.get("signature", "Suricata alert"),
                               "severity": {1: "HIGH", 2: "MEDIUM", 3: "LOW"}.get(alert.get("severity"), "INFO"),
                               "score": max(0, 4 - int(alert.get("severity", 4))) * 25,
                               "description": f"SID {alert.get('signature_id', 'unknown')}"})
    return events[-limit:]


def event_key(event):
    return (event.get("timestamp", ""), event.get("src_ip", ""), event.get("dst_ip", ""),
            event.get("event_type", ""), event.get("description", ""))


def import_eve_alerts(path, limit=200):
    """Import alerts, skipping any already stored. Returns (imported, skipped_duplicates)."""
    with get_connection() as db:
        existing = {(r["timestamp"], r["src_ip"], r["dst_ip"], r["event_type"], r["description"])
                    for r in db.execute("""SELECT timestamp, src_ip, dst_ip, event_type, description
                                           FROM security_events WHERE source='suricata'""")}
    imported = skipped = 0
    for event in read_eve_alerts(path, limit):
        key = event_key(event)
        if key in existing:
            skipped += 1
            continue
        save_security_event(event)
        existing.add(key)
        imported += 1
    return imported, skipped


def suricata_status(path, which=shutil.which, now=None):
    """Describe whether Suricata and its EVE file are usable. Read-only."""
    now = time.time() if now is None else now
    binary = which("suricata")
    file = Path(path).expanduser()
    exists = file.exists()
    readable = exists and os.access(file, os.R_OK)
    status = {"installed": bool(binary), "binary": binary, "path": str(file), "exists": exists,
              "readable": bool(readable), "size": None, "age_s": None, "last_alert": None, "advice": []}
    if exists:
        stat = file.stat()
        status.update(size=stat.st_size, age_s=max(0.0, now - stat.st_mtime))
    if readable:
        alerts = read_eve_alerts(file, limit=1)
        status["last_alert"] = alerts[-1]["timestamp"] if alerts else None
    if not binary:
        status["advice"].append("Suricata is not installed (e.g. `sudo apt install suricata`); the import only reads an existing EVE file.")
    if not exists:
        status["advice"].append(f"{file} does not exist. Check Suricata's `eve-log` output path.")
    elif not readable:
        status["advice"].append("The file exists but this user cannot read it. Suricata logs are usually root-only: "
                                f"`sudo setfacl -m u:$USER:r {file}` (or run the dashboard with sudo).")
    elif status["age_s"] is not None and status["age_s"] > 3600:
        status["advice"].append("The EVE file has not been written for over an hour; check that Suricata is running.")
    return status
