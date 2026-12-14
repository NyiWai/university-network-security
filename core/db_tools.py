"""Database overview, backup and guarded cleanup for the System page."""
from __future__ import annotations

import sqlite3
from datetime import datetime

import core.database as database

# Monitoring/demo data that is safe to clear. Never includes devices, labels,
# the allow-list, usage totals or policies.
CLEARABLE = {
    "security_events": ("security_events", "event_feedback"),
    "traffic_samples": ("traffic_samples",),
    "bandwidth_samples": ("bandwidth_samples",),
    "wifi_usage_samples": ("wifi_usage_samples",),
    "access_events": ("access_events",),
    "dns_observations": ("dns_observations",),
}


def db_overview():
    path = database.DB_PATH
    with database.get_connection() as db:
        names = [r[0] for r in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
        counts = {name: db.execute(f'SELECT COUNT(*) FROM "{name}"').fetchone()[0] for name in names}
    return {"path": str(path), "size_bytes": path.stat().st_size if path.exists() else 0, "tables": counts}


def backup_database(stamp=None):
    """Consistent copy via SQLite's backup API into data/backups/. Returns the new path."""
    stamp = stamp or datetime.now().strftime("%Y%m%d_%H%M%S")
    target_dir = database.DB_PATH.parent / "backups"
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / f"network_security_{stamp}.db"
    source = sqlite3.connect(database.DB_PATH)
    dest = sqlite3.connect(target)
    try:
        source.backup(dest)
    finally:
        dest.close()
        source.close()
    return target


def clear_data(groups):
    """Back up, then clear the chosen groups (keys of CLEARABLE). Returns (backup_path, rows_deleted)."""
    unknown = [g for g in groups if g not in CLEARABLE]
    if unknown:
        raise ValueError(f"Not clearable: {', '.join(unknown)}")
    backup = backup_database()
    deleted = {}
    with database.get_connection() as db:
        for group in groups:
            for table in CLEARABLE[group]:
                deleted[table] = db.execute(f'DELETE FROM "{table}"').rowcount
    return backup, deleted
