import sqlite3
from pathlib import Path
from contextlib import contextmanager

ROOT = Path(__file__).resolve().parent.parent
DB_PATH = ROOT / "data" / "network_security.db"


@contextmanager
def get_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


_WIFI_USAGE_COLUMNS = ("id", "mac", "interface", "ip", "hostname", "total_rx_bytes", "total_tx_bytes",
                       "last_rx_bytes", "last_tx_bytes", "signal_dbm", "connected", "first_seen", "last_seen")


def _set_aside_legacy_wifi_usage(db):
    """Rename an older/different wifi_client_usage table instead of deleting it."""
    columns = {row[1] for row in db.execute("PRAGMA table_info(wifi_client_usage)")}
    if not columns or set(_WIFI_USAGE_COLUMNS) <= columns:
        return None
    existing = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    name, n = "wifi_client_usage_legacy", 1
    while name in existing:
        n += 1
        name = f"wifi_client_usage_legacy_{n}"
    db.execute(f"ALTER TABLE wifi_client_usage RENAME TO {name}")
    return name


def _copy_legacy_wifi_usage(db, legacy):
    """Best-effort copy of same-named columns from the legacy table."""
    legacy_cols = [row[1] for row in db.execute(f"PRAGMA table_info({legacy})")]
    if "mac" not in legacy_cols:
        return
    shared = [c for c in legacy_cols if c in _WIFI_USAGE_COLUMNS and c != "id"]
    select, insert = list(shared), list(shared)
    for column in ("first_seen", "last_seen"):
        if column not in shared:
            insert.append(column)
            select.append("strftime('%Y-%m-%dT%H:%M:%S','now')")
    try:
        db.execute(f"INSERT OR IGNORE INTO wifi_client_usage({','.join(insert)}) "
                   f"SELECT {','.join(select)} FROM {legacy}")
    except sqlite3.Error:
        pass  # legacy table stays intact for manual recovery


def initialize_database():
    with get_connection() as db:
        legacy_wifi_table = _set_aside_legacy_wifi_usage(db)
        db.executescript("""
        CREATE TABLE IF NOT EXISTS devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT NOT NULL,
            mac TEXT NOT NULL DEFAULT '',
            interface TEXT NOT NULL DEFAULT '',
            state TEXT NOT NULL DEFAULT 'UNKNOWN',
            hostname TEXT NOT NULL DEFAULT '',
            source TEXT NOT NULL DEFAULT '',
            lease_expires TEXT NOT NULL DEFAULT '',
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            UNIQUE(ip, mac, interface)
        );
        CREATE TABLE IF NOT EXISTS allowed_devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            mac TEXT NOT NULL UNIQUE,
            device_name TEXT NOT NULL,
            description TEXT DEFAULT '',
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS access_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            mac TEXT NOT NULL,
            device_name TEXT DEFAULT '',
            action TEXT NOT NULL,
            reason TEXT DEFAULT '',
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            source TEXT NOT NULL DEFAULT 'system',
            src_ip TEXT DEFAULT '',
            dst_ip TEXT DEFAULT '',
            event_type TEXT NOT NULL,
            severity TEXT NOT NULL DEFAULT 'INFO',
            score REAL NOT NULL DEFAULT 0,
            description TEXT DEFAULT '',
            status TEXT NOT NULL DEFAULT 'OPEN',
            features_json TEXT DEFAULT '{}'
        );
        CREATE INDEX IF NOT EXISTS idx_events_timestamp ON security_events(timestamp);
        CREATE INDEX IF NOT EXISTS idx_events_status ON security_events(status);
        CREATE TABLE IF NOT EXISTS traffic_samples (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            interface TEXT NOT NULL,
            src_ip TEXT DEFAULT '',
            dst_ip TEXT DEFAULT '',
            protocol TEXT DEFAULT 'OTHER',
            packet_length INTEGER DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS bandwidth_policies (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_ip TEXT NOT NULL,
            upload_interface TEXT DEFAULT '',
            download_interface TEXT DEFAULT '',
            limit_mbps INTEGER NOT NULL,
            direction TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'PENDING',
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            approved_at TEXT DEFAULT '',
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            notes TEXT DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_bandwidth_status ON bandwidth_policies(status);
        CREATE TABLE IF NOT EXISTS bandwidth_samples (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            interface TEXT NOT NULL,
            client_ip TEXT NOT NULL,
            upload_bytes INTEGER NOT NULL DEFAULT 0,
            download_bytes INTEGER NOT NULL DEFAULT 0,
            upload_mbps REAL NOT NULL DEFAULT 0,
            download_mbps REAL NOT NULL DEFAULT 0,
            total_mbps REAL NOT NULL DEFAULT 0,
            packets INTEGER NOT NULL DEFAULT 0,
            window_seconds REAL NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_bandwidth_samples_ip_time
            ON bandwidth_samples(client_ip, timestamp);
        CREATE TABLE IF NOT EXISTS wifi_client_usage (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            mac TEXT NOT NULL,
            interface TEXT NOT NULL DEFAULT '',
            ip TEXT NOT NULL DEFAULT '',
            hostname TEXT NOT NULL DEFAULT '',
            total_rx_bytes INTEGER NOT NULL DEFAULT 0,
            total_tx_bytes INTEGER NOT NULL DEFAULT 0,
            last_rx_bytes INTEGER NOT NULL DEFAULT 0,
            last_tx_bytes INTEGER NOT NULL DEFAULT 0,
            signal_dbm INTEGER,
            connected INTEGER NOT NULL DEFAULT 0,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            UNIQUE(mac, interface)
        );
        CREATE TABLE IF NOT EXISTS wifi_usage_samples (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            mac TEXT NOT NULL,
            interface TEXT NOT NULL DEFAULT '',
            rx_delta INTEGER NOT NULL DEFAULT 0,
            tx_delta INTEGER NOT NULL DEFAULT 0,
            upload_mbps REAL NOT NULL DEFAULT 0,
            download_mbps REAL NOT NULL DEFAULT 0,
            signal_dbm INTEGER
        );
        CREATE INDEX IF NOT EXISTS idx_wifi_samples_time ON wifi_usage_samples(timestamp);
        CREATE INDEX IF NOT EXISTS idx_wifi_samples_mac_time ON wifi_usage_samples(mac, timestamp);
        CREATE TABLE IF NOT EXISTS device_labels (
            mac TEXT PRIMARY KEY,
            label TEXT NOT NULL DEFAULT '',
            owner TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS event_feedback (
            event_id INTEGER PRIMARY KEY,
            verdict TEXT NOT NULL CHECK (verdict IN ('true_positive','false_positive')),
            note TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS domain_allowlist (
            domain TEXT PRIMARY KEY,
            note TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS dns_observations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            client_ip TEXT NOT NULL,
            domain TEXT NOT NULL,
            registrable TEXT NOT NULL DEFAULT '',
            mac TEXT NOT NULL DEFAULT '',
            hostname TEXT NOT NULL DEFAULT '',
            score INTEGER NOT NULL DEFAULT 0,
            severity TEXT NOT NULL DEFAULT 'LOW',
            reasons_json TEXT NOT NULL DEFAULT '[]',
            method TEXT NOT NULL DEFAULT 'dns',
            blocklisted INTEGER NOT NULL DEFAULT 0,
            hits INTEGER NOT NULL DEFAULT 1,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            last_alert_at TEXT NOT NULL DEFAULT '',
            UNIQUE(client_ip, domain)
        );
        CREATE INDEX IF NOT EXISTS idx_dns_obs_last_seen ON dns_observations(last_seen);
        CREATE TABLE IF NOT EXISTS collector_status (
            name TEXT PRIMARY KEY,
            pid INTEGER NOT NULL DEFAULT 0,
            interface TEXT NOT NULL DEFAULT '',
            interval_s REAL NOT NULL DEFAULT 0,
            started_at TEXT NOT NULL DEFAULT '',
            heartbeat_at TEXT NOT NULL DEFAULT '',
            last_error TEXT NOT NULL DEFAULT '',
            samples INTEGER NOT NULL DEFAULT 0
        );
        """)
        if legacy_wifi_table:
            _copy_legacy_wifi_usage(db, legacy_wifi_table)
        # Upgrade databases created by earlier project versions without deleting data.
        device_columns = {row[1] for row in db.execute("PRAGMA table_info(devices)")}
        for column, definition in (("hostname", "TEXT NOT NULL DEFAULT ''"),
                                   ("source", "TEXT NOT NULL DEFAULT ''"),
                                   ("lease_expires", "TEXT NOT NULL DEFAULT ''")):
            if column not in device_columns:
                db.execute(f"ALTER TABLE devices ADD COLUMN {column} {definition}")


def save_devices(devices):
    """Insert or refresh discovered devices without overwriting first_seen."""
    with get_connection() as db:
        for device in devices:
            ip = str(device.get("ip", "")).strip()
            mac = str(device.get("mac") or "").lower().replace("-", ":").strip()
            interface = str(device.get("interface") or "").strip()
            seen = device.get("discovered_at") or device.get("last_seen") or device.get("first_seen")
            if not ip or not seen:
                continue
            db.execute("""
                INSERT INTO devices(ip, mac, interface, state, hostname, source, lease_expires, first_seen, last_seen)
                VALUES(?,?,?,?,?,?,?,?,?)
                ON CONFLICT(ip, mac, interface) DO UPDATE SET
                    state=excluded.state,
                    hostname=CASE WHEN excluded.hostname <> '' THEN excluded.hostname ELSE devices.hostname END,
                    source=excluded.source,
                    lease_expires=excluded.lease_expires,
                    last_seen=excluded.last_seen
            """, (ip, mac, interface, device.get("state", "UNKNOWN"),
                  device.get("hostname", ""), device.get("source", ""),
                  device.get("lease_expires", ""), seen, seen))


def get_all_devices():
    with get_connection() as db:
        return [dict(r) for r in db.execute("SELECT * FROM devices ORDER BY last_seen DESC")]


def add_access_event(mac, name, action, reason):
    with get_connection() as db:
        db.execute("INSERT INTO access_events(mac,device_name,action,reason) VALUES(?,?,?,?)",
                   (mac, name, action, reason))


def save_security_event(event):
    with get_connection() as db:
        cur = db.execute("""
            INSERT INTO security_events(timestamp,source,src_ip,dst_ip,event_type,severity,score,description,status,features_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
        """, (event.get("timestamp"), event.get("source", "system"), event.get("src_ip", ""),
              event.get("dst_ip", ""), event.get("event_type", "UNKNOWN"), event.get("severity", "INFO"),
              float(event.get("score", 0)), event.get("description", ""), event.get("status", "OPEN"),
              event.get("features_json", "{}")))
        return cur.lastrowid


def get_security_events(limit=500):
    with get_connection() as db:
        return [dict(r) for r in db.execute("SELECT * FROM security_events ORDER BY id DESC LIMIT ?", (limit,))]


def update_event_status(event_id, status):
    if status not in {"OPEN", "ACKNOWLEDGED", "CLOSED"}:
        raise ValueError("Invalid event status")
    with get_connection() as db:
        db.execute("UPDATE security_events SET status=? WHERE id=?", (status, int(event_id)))


def get_access_events(limit=200):
    with get_connection() as db:
        return [dict(r) for r in db.execute("SELECT * FROM access_events ORDER BY id DESC LIMIT ?", (limit,))]


def get_traffic_samples(limit=1000):
    with get_connection() as db:
        return [dict(r) for r in db.execute("SELECT * FROM traffic_samples ORDER BY id DESC LIMIT ?", (limit,))]


def create_bandwidth_policy(policy):
    with get_connection() as db:
        cur = db.execute("""INSERT INTO bandwidth_policies
            (target_ip, upload_interface, download_interface, limit_mbps, direction, status, notes)
            VALUES(?,?,?,?,?,'PENDING',?)""",
            (policy['target_ip'], policy['upload_interface'], policy['download_interface'],
             policy['limit_mbps'], policy['direction'], 'Preview-only lab policy'))
        return cur.lastrowid


def get_bandwidth_policies(limit=200):
    with get_connection() as db:
        return [dict(r) for r in db.execute(
            "SELECT * FROM bandwidth_policies ORDER BY id DESC LIMIT ?", (limit,))]


def update_bandwidth_policy_status(policy_id, status):
    allowed = {'PENDING', 'APPROVED', 'PREVIEWED', 'ROLLED_BACK'}
    if status not in allowed:
        raise ValueError('Invalid bandwidth policy status')
    with get_connection() as db:
        row = db.execute('SELECT id FROM bandwidth_policies WHERE id=?', (int(policy_id),)).fetchone()
        if row is None:
            raise ValueError('Bandwidth policy not found')
        if status == 'APPROVED':
            db.execute("UPDATE bandwidth_policies SET status=?, approved_at=CURRENT_TIMESTAMP, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                       (status, int(policy_id)))
        else:
            db.execute("UPDATE bandwidth_policies SET status=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                       (status, int(policy_id)))


def save_bandwidth_samples(samples):
    """Persist bounded per-client bandwidth measurements."""
    if not samples:
        return 0
    with get_connection() as db:
        db.executemany("""INSERT INTO bandwidth_samples
            (timestamp, interface, client_ip, upload_bytes, download_bytes,
             upload_mbps, download_mbps, total_mbps, packets, window_seconds)
            VALUES(?,?,?,?,?,?,?,?,?,?)""",
            [(row["timestamp"], row["interface"], row["client_ip"],
              int(row["upload_bytes"]), int(row["download_bytes"]),
              float(row["upload_mbps"]), float(row["download_mbps"]),
              float(row["total_mbps"]), int(row["packets"]),
              float(row["window_seconds"])) for row in samples])
    return len(samples)


def get_bandwidth_samples(limit=500):
    with get_connection() as db:
        return [dict(row) for row in db.execute(
            "SELECT * FROM bandwidth_samples ORDER BY id DESC LIMIT ?", (int(limit),))]


# --------------------------------------------------------------------------
# Persistent per-client Wi-Fi usage (from `iw dev <ap> station dump`)
#
# Direction convention on the AP: station "rx bytes" = bytes received FROM the
# client (client upload); "tx bytes" = bytes sent TO the client (client
# download). Totals are bytes *observed by this application* since monitoring
# began for that client; they cannot recover traffic from before monitoring.
# --------------------------------------------------------------------------
def _counter_delta(previous, current):
    """Bytes added since the previous sample.

    A station counter that goes backwards means the client re-associated and
    the kernel counter restarted, so the whole new value is new traffic.
    """
    previous, current = int(previous), int(current)
    return current if current < previous else current - previous


def update_wifi_client_usage(stations, interface, ip_map=None, hostname_map=None, now=None):
    """Fold one station-dump snapshot into the persistent usage table.

    `stations` is the full current list from the AP (may be empty). Rows for
    clients that are absent from it are marked disconnected and their stored
    counters reset to 0, so a reconnect (whose kernel counters restart at 0)
    is counted in full. A client seen for the first time is baselined at its
    current counters (nothing is attributed to time before monitoring began).
    """
    from datetime import datetime, timezone
    now = now or datetime.now(timezone.utc).isoformat(timespec="seconds")
    ip_map = {str(k).lower(): v for k, v in (ip_map or {}).items()}
    hostname_map = {str(k).lower(): v for k, v in (hostname_map or {}).items()}
    present = set()
    results = []
    with get_connection() as db:
        for station in stations:
            mac = str(station.get("mac", "")).lower().replace("-", ":").strip()
            if not mac:
                continue
            present.add(mac)
            rx = int(station.get("rx_bytes") or 0)
            tx = int(station.get("tx_bytes") or 0)
            signal = station.get("signal_dbm")
            ip = ip_map.get(mac, "")
            host = hostname_map.get(mac, "")
            row = db.execute("SELECT * FROM wifi_client_usage WHERE mac=? AND interface=?",
                             (mac, interface)).fetchone()
            if row is None:
                db.execute("""INSERT INTO wifi_client_usage
                    (mac, interface, ip, hostname, total_rx_bytes, total_tx_bytes,
                     last_rx_bytes, last_tx_bytes, signal_dbm, connected, first_seen, last_seen)
                    VALUES(?,?,?,?,0,0,?,?,?,1,?,?)""",
                    (mac, interface, ip, host, rx, tx, signal, now, now))
                results.append({"mac": mac, "rx_delta": 0, "tx_delta": 0, "new": True})
                continue
            rx_delta = _counter_delta(row["last_rx_bytes"], rx)
            tx_delta = _counter_delta(row["last_tx_bytes"], tx)
            results.append({"mac": mac, "rx_delta": rx_delta, "tx_delta": tx_delta, "new": False})
            total_rx = row["total_rx_bytes"] + rx_delta
            total_tx = row["total_tx_bytes"] + tx_delta
            db.execute("""UPDATE wifi_client_usage SET
                ip=CASE WHEN ?<>'' THEN ? ELSE ip END,
                hostname=CASE WHEN ?<>'' THEN ? ELSE hostname END,
                total_rx_bytes=?, total_tx_bytes=?, last_rx_bytes=?, last_tx_bytes=?,
                signal_dbm=?, connected=1, last_seen=? WHERE id=?""",
                (ip, ip, host, host, total_rx, total_tx, rx, tx, signal, now, row["id"]))
        # Anyone currently marked connected but not in this snapshot has left.
        for row in db.execute("SELECT id, mac FROM wifi_client_usage WHERE interface=? AND connected=1",
                              (interface,)).fetchall():
            if row["mac"] not in present:
                db.execute("""UPDATE wifi_client_usage SET connected=0,
                    last_rx_bytes=0, last_tx_bytes=0, signal_dbm=NULL WHERE id=?""", (row["id"],))
    return results


def get_wifi_client_usage(interface=None):
    with get_connection() as db:
        if interface:
            rows = db.execute("SELECT * FROM wifi_client_usage WHERE interface=? ORDER BY connected DESC, last_seen DESC",
                              (interface,))
        else:
            rows = db.execute("SELECT * FROM wifi_client_usage ORDER BY connected DESC, last_seen DESC")
        return [dict(r) for r in rows]


# --------------------------------------------------------------------------
# Time-series usage (written by the background collector), labels, collector state
# --------------------------------------------------------------------------
def _utc_now():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def utc_since(seconds, now=None):
    """UTC timestamp `seconds` before now, in the stored 'YYYY-MM-DDTHH:MM:SS' format."""
    from datetime import datetime, timedelta, timezone
    now = now or datetime.now(timezone.utc)
    return (now - timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S")


def save_wifi_usage_samples(samples):
    """Insert per-client samples: dicts with mac, interface, rx_delta, tx_delta, rates, signal."""
    rows = [(s.get("timestamp") or _utc_now(), str(s["mac"]).lower(), s.get("interface", ""),
             int(s.get("rx_delta", 0)), int(s.get("tx_delta", 0)),
             float(s.get("upload_mbps", 0)), float(s.get("download_mbps", 0)), s.get("signal_dbm"))
            for s in samples]
    if not rows:
        return 0
    with get_connection() as db:
        db.executemany("""INSERT INTO wifi_usage_samples
            (timestamp, mac, interface, rx_delta, tx_delta, upload_mbps, download_mbps, signal_dbm)
            VALUES(?,?,?,?,?,?,?,?)""", rows)
    return len(rows)


def prune_wifi_usage_samples(days=7, now=None):
    with get_connection() as db:
        cur = db.execute("DELETE FROM wifi_usage_samples WHERE timestamp < ?", (utc_since(days * 86400, now),))
        return cur.rowcount


def get_wifi_usage_samples(since, interface=None, macs=None):
    query, args = "SELECT * FROM wifi_usage_samples WHERE timestamp >= ?", [since]
    if interface:
        query += " AND interface=?"
        args.append(interface)
    if macs:
        query += f" AND mac IN ({','.join('?' * len(macs))})"
        args.extend(m.lower() for m in macs)
    with get_connection() as db:
        return [dict(r) for r in db.execute(query + " ORDER BY timestamp", args)]


def get_top_talkers(since, interface=None, limit=10):
    """Bytes per client since `since`. rx = client upload, tx = client download."""
    query = """SELECT mac, SUM(rx_delta) AS upload_bytes, SUM(tx_delta) AS download_bytes,
               SUM(rx_delta + tx_delta) AS total_bytes
               FROM wifi_usage_samples WHERE timestamp >= ?"""
    args = [since]
    if interface:
        query += " AND interface=?"
        args.append(interface)
    query += " GROUP BY mac ORDER BY total_bytes DESC LIMIT ?"
    args.append(int(limit))
    with get_connection() as db:
        return [dict(r) for r in db.execute(query, args)]


def get_daily_usage(since, interface=None, tz_offset_minutes=0):
    """Bytes per client per local day (day boundary shifted by tz_offset_minutes)."""
    shift = f"{int(tz_offset_minutes):+d} minutes"
    query = """SELECT date(substr(timestamp,1,19), ?) AS day, mac,
               SUM(rx_delta) AS upload_bytes, SUM(tx_delta) AS download_bytes
               FROM wifi_usage_samples WHERE timestamp >= ?"""
    args = [shift, since]
    if interface:
        query += " AND interface=?"
        args.append(interface)
    query += " GROUP BY day, mac ORDER BY day DESC, (SUM(rx_delta)+SUM(tx_delta)) DESC"
    with get_connection() as db:
        return [dict(r) for r in db.execute(query, args)]


def set_device_label(mac, label="", owner=""):
    mac = str(mac).strip().lower().replace("-", ":")
    if not mac:
        raise ValueError("MAC address is required.")
    with get_connection() as db:
        if not (label or "").strip() and not (owner or "").strip():
            db.execute("DELETE FROM device_labels WHERE mac=?", (mac,))
            return
        db.execute("""INSERT INTO device_labels(mac,label,owner,updated_at) VALUES(?,?,?,?)
            ON CONFLICT(mac) DO UPDATE SET label=excluded.label, owner=excluded.owner,
            updated_at=excluded.updated_at""", (mac, (label or "").strip(), (owner or "").strip(), _utc_now()))


def get_device_labels():
    with get_connection() as db:
        return {r["mac"]: {"label": r["label"], "owner": r["owner"]}
                for r in db.execute("SELECT mac,label,owner FROM device_labels")}


def upsert_collector_status(name, **fields):
    allowed = {"pid", "interface", "interval_s", "started_at", "heartbeat_at", "last_error", "samples"}
    fields = {k: v for k, v in fields.items() if k in allowed}
    with get_connection() as db:
        db.execute("INSERT OR IGNORE INTO collector_status(name) VALUES(?)", (name,))
        if fields:
            sets = ",".join(f"{k}=?" for k in fields)
            db.execute(f"UPDATE collector_status SET {sets} WHERE name=?", (*fields.values(), name))


def get_collector_status(name="wifi"):
    with get_connection() as db:
        row = db.execute("SELECT * FROM collector_status WHERE name=?", (name,)).fetchone()
        return dict(row) if row else None


def local_day_start_utc(now=None):
    """Start of the machine's local day, as a stored-format UTC timestamp."""
    from datetime import datetime, timezone
    local = (now or datetime.now().astimezone()).replace(hour=0, minute=0, second=0, microsecond=0)
    return local.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")


def local_utc_offset_minutes(now=None):
    from datetime import datetime
    return int((now or datetime.now().astimezone()).utcoffset().total_seconds() // 60)


# --------------------------------------------------------------------------
# Alert management: feedback, bulk status, cleanup, packet-metadata retention
# --------------------------------------------------------------------------
def set_event_feedback(event_id, verdict, note=""):
    if verdict not in {"true_positive", "false_positive"}:
        raise ValueError("verdict must be true_positive or false_positive")
    with get_connection() as db:
        db.execute("""INSERT INTO event_feedback(event_id, verdict, note, created_at) VALUES(?,?,?,?)
            ON CONFLICT(event_id) DO UPDATE SET verdict=excluded.verdict, note=excluded.note,
            created_at=excluded.created_at""", (int(event_id), verdict, note or "", _utc_now()))


def clear_event_feedback(event_id):
    with get_connection() as db:
        db.execute("DELETE FROM event_feedback WHERE event_id=?", (int(event_id),))


def get_event_feedback():
    with get_connection() as db:
        return {r["event_id"]: dict(r) for r in db.execute("SELECT * FROM event_feedback")}


def get_feedback_summary():
    """Per source: events, reviewed, true/false positives, false-positive share of reviewed."""
    with get_connection() as db:
        rows = db.execute("""SELECT e.source AS source, COUNT(*) AS events,
            SUM(CASE WHEN f.verdict='true_positive' THEN 1 ELSE 0 END) AS true_positives,
            SUM(CASE WHEN f.verdict='false_positive' THEN 1 ELSE 0 END) AS false_positives
            FROM security_events e LEFT JOIN event_feedback f ON f.event_id = e.id
            WHERE e.severity <> 'INFO' GROUP BY e.source ORDER BY e.source""")
        result = []
        for r in rows:
            reviewed = (r["true_positives"] or 0) + (r["false_positives"] or 0)
            result.append({"source": r["source"], "events": r["events"],
                           "true_positives": r["true_positives"] or 0,
                           "false_positives": r["false_positives"] or 0, "reviewed": reviewed,
                           "false_positive_rate": round((r["false_positives"] or 0) / reviewed, 3) if reviewed else None})
        return result


def bulk_update_event_status(event_ids, status):
    if status not in {"OPEN", "ACKNOWLEDGED", "CLOSED"}:
        raise ValueError("Invalid event status")
    ids = [int(i) for i in event_ids]
    if not ids:
        return 0
    with get_connection() as db:
        cur = db.execute(f"UPDATE security_events SET status=? WHERE id IN ({','.join('?' * len(ids))})",
                         (status, *ids))
        return cur.rowcount


def delete_simulation_events():
    """Delete only events labelled source='simulation' (demo data) and their feedback."""
    with get_connection() as db:
        db.execute("""DELETE FROM event_feedback WHERE event_id IN
                      (SELECT id FROM security_events WHERE source='simulation')""")
        cur = db.execute("DELETE FROM security_events WHERE source='simulation'")
        return cur.rowcount


def prune_traffic_samples(days=7, max_rows=50000):
    """Keep packet metadata bounded: drop rows older than `days`, then keep the newest `max_rows`."""
    with get_connection() as db:
        removed = db.execute("DELETE FROM traffic_samples WHERE substr(timestamp,1,19) < ?",
                             (utc_since(days * 86400),)).rowcount
        removed += db.execute("""DELETE FROM traffic_samples WHERE id NOT IN
                                 (SELECT id FROM traffic_samples ORDER BY id DESC LIMIT ?)""",
                              (int(max_rows),)).rowcount
        return removed


# ---- phishing / malicious-domain monitor ------------------------------------------------

def add_domain_allow(domain, note=""):
    domain = (domain or "").strip().lower().strip(".")
    if not domain or "." not in domain or " " in domain or "/" in domain:
        raise ValueError("Enter a domain name such as example.edu")
    with get_connection() as db:
        db.execute("""INSERT INTO domain_allowlist(domain, note) VALUES(?,?)
                      ON CONFLICT(domain) DO UPDATE SET note=excluded.note""", (domain, (note or "").strip()))
    return domain


def remove_domain_allow(domain):
    with get_connection() as db:
        return db.execute("DELETE FROM domain_allowlist WHERE domain=?", ((domain or "").strip().lower(),)).rowcount


def get_domain_allowlist():
    with get_connection() as db:
        return [dict(r) for r in db.execute("SELECT * FROM domain_allowlist ORDER BY domain")]


def record_dns_observation(client_ip, domain, *, registrable="", mac="", hostname="", score=0, severity="LOW",
                           reasons_json="[]", method="dns", blocklisted=False, hits=1, now=None,
                           alert_min_score=45, cooldown_s=1800):
    """Remember that `client_ip` looked up a suspicious `domain`.

    One row per (client, domain); repeats raise `hits`. Returns True when the caller should
    raise an alert now: the score reaches `alert_min_score` and no alert was raised for this
    pair in the last `cooldown_s` seconds (the cooldown is stored, so it survives restarts).
    """
    from datetime import datetime
    now = now or _utc_now()
    with get_connection() as db:
        row = db.execute("SELECT id, last_alert_at FROM dns_observations WHERE client_ip=? AND domain=?",
                         (client_ip, domain)).fetchone()
        alert = False
        if score >= alert_min_score:
            if not row or not row["last_alert_at"]:
                alert = True
            else:
                try:
                    last = datetime.fromisoformat(row["last_alert_at"])
                    alert = (datetime.fromisoformat(now) - last).total_seconds() >= cooldown_s
                except ValueError:
                    alert = True
        if row:
            db.execute("""UPDATE dns_observations SET hits=hits+?, last_seen=?, score=?, severity=?, reasons_json=?,
                          registrable=?, blocklisted=?, method=?,
                          mac=CASE WHEN ?<>'' THEN ? ELSE mac END,
                          hostname=CASE WHEN ?<>'' THEN ? ELSE hostname END,
                          last_alert_at=CASE WHEN ? THEN ? ELSE last_alert_at END WHERE id=?""",
                       (hits, now, score, severity, reasons_json, registrable, int(blocklisted), method,
                        mac, mac, hostname, hostname, int(alert), now, row["id"]))
        else:
            db.execute("""INSERT INTO dns_observations(client_ip,domain,registrable,mac,hostname,score,severity,
                          reasons_json,method,blocklisted,hits,first_seen,last_seen,last_alert_at)
                          VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                       (client_ip, domain, registrable, mac, hostname, score, severity, reasons_json, method,
                        int(blocklisted), hits, now, now, now if alert else ""))
        return alert


def get_dns_observations(limit=200, min_score=0, since=None):
    sql, args = "SELECT * FROM dns_observations WHERE score>=?", [min_score]
    if since:
        sql += " AND substr(last_seen,1,19)>=?"
        args.append(since)
    sql += " ORDER BY last_seen DESC, id DESC LIMIT ?"
    args.append(limit)
    with get_connection() as db:
        return [dict(r) for r in db.execute(sql, args)]


def delete_dns_observations_for_domain(domain):
    with get_connection() as db:
        return db.execute("DELETE FROM dns_observations WHERE domain=? OR domain LIKE ?",
                          (domain, "%." + domain)).rowcount


def prune_dns_observations(days=30):
    with get_connection() as db:
        return db.execute("DELETE FROM dns_observations WHERE substr(last_seen,1,19) < ?",
                          (utc_since(days * 86400),)).rowcount


def find_client_by_ip(ip):
    """(mac, hostname) most recently seen using this IP in the Wi-Fi usage table, else ('','')."""
    with get_connection() as db:
        row = db.execute("SELECT mac, hostname FROM wifi_client_usage WHERE ip=? ORDER BY last_seen DESC LIMIT 1",
                         (ip,)).fetchone()
        if not row:
            row = db.execute("SELECT mac, hostname FROM devices WHERE ip=? ORDER BY last_seen DESC LIMIT 1",
                             (ip,)).fetchone()
        return (row["mac"], row["hostname"] or "") if row else ("", "")
