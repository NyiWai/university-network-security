"""Start/stop/inspect the background collector from the dashboard."""
from __future__ import annotations

import os
import signal
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import psutil

from core.database import get_collector_status, upsert_collector_status, ROOT

NAME = "wifi"
LOG_PATH = ROOT / "data" / "collector.log"


def _age_seconds(timestamp, now=None):
    if not timestamp:
        return None
    now = now or datetime.now(timezone.utc)
    try:
        return (now - datetime.fromisoformat(timestamp)).total_seconds()
    except ValueError:
        return None


def _is_collector_pid(pid):
    try:
        return "monitoring.collector" in " ".join(psutil.Process(pid).cmdline())
    except (psutil.Error, ValueError):
        return False


def collector_state(now=None):
    """Return dict: running (bool), age_s, status row, message."""
    row = get_collector_status(NAME)
    if not row or not row["started_at"]:
        return {"running": False, "age_s": None, "row": row, "message": "Collector has never run."}
    age = _age_seconds(row["heartbeat_at"], now)
    limit = max(10.0, row["interval_s"] * 4)
    alive = bool(row["pid"]) and _is_collector_pid(row["pid"])
    running = alive and age is not None and age <= limit
    if running:
        message = f"Running (pid {row['pid']}, last sample {age:.0f} s ago)"
    elif alive:
        message = f"Process exists but has not reported for {age:.0f} s"
    else:
        message = "Stopped"
    return {"running": running, "age_s": age, "row": row, "message": message}


def start_collector(interface, interval=3.0):
    if collector_state()["running"]:
        return False, "Collector is already running."
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(LOG_PATH, "ab") as log:
        proc = subprocess.Popen(
            [sys.executable, "-m", "monitoring.collector", "--interface", interface,
             "--interval", str(interval)],
            cwd=str(ROOT), stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    return True, f"Started collector (pid {proc.pid}). Log: {LOG_PATH.name}"


def stop_collector():
    row = get_collector_status(NAME)
    if not row or not row["pid"] or not _is_collector_pid(row["pid"]):
        return False, "Collector is not running."
    os.kill(row["pid"], signal.SIGTERM)
    upsert_collector_status(NAME, pid=0)
    return True, "Stop signal sent."
