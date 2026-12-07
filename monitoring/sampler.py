"""One Wi-Fi station sample: read the AP, map IP/hostname, fold into usage.

Used by the dashboard (so pages work without the collector) and by the
background collector. It is safe to call from both at once: the stored
counters in `wifi_client_usage` make every byte count exactly once.
"""
from __future__ import annotations

from datetime import datetime, timezone

from core.database import (
    get_all_devices, update_wifi_client_usage, save_security_event, get_connection,
)
from discovery.inventory import is_randomized_mac
from monitoring.wifi_station_monitor import read_wifi_stations, read_wifi_station_ips


def _allowed_macs():
    with get_connection() as db:
        return {row["mac"] for row in db.execute("SELECT mac FROM allowed_devices")}


def new_client_event(mac, interface, ip="", hostname="", now=None):
    now = now or datetime.now(timezone.utc).isoformat(timespec="seconds")
    name = f" ({hostname})" if hostname else ""
    random_note = " The MAC is randomized, so the same phone may appear under a new address." \
        if is_randomized_mac(mac) else ""
    return {
        "timestamp": now, "source": "wifi-monitor", "src_ip": ip,
        "event_type": "New Wi-Fi client", "severity": "MEDIUM", "score": 40,
        "description": f"Device {mac}{name} joined {interface} and is not in the allow-list.{random_note}",
    }


def sample_stations(iface, with_deltas=False):
    """Return (stations, error[, deltas]). Never raises.

    On a machine without `iw`/an AP interface it returns ([], reason).
    New clients that are not allow-listed raise one MEDIUM event, once.
    """
    try:
        stations = read_wifi_stations(iface)
    except Exception as exc:  # no iw, not Linux, interface missing, no permission
        return (([], str(exc), []) if with_deltas else ([], str(exc)))
    try:
        ip_map = read_wifi_station_ips(iface)
    except Exception:
        ip_map = {}
    hostnames = {d["mac"]: d["hostname"] for d in get_all_devices()
                 if d.get("interface") == iface and d.get("hostname") and d["hostname"] != "Unknown device"}
    deltas = update_wifi_client_usage(stations, iface, ip_map, hostnames)
    new_macs = [d["mac"] for d in deltas if d["new"]]
    if new_macs:
        allowed = _allowed_macs()
        for mac in new_macs:
            if mac not in allowed:
                save_security_event(new_client_event(mac, iface, ip_map.get(mac, ""), hostnames.get(mac, "")))
    for station in stations:
        station["ip"] = ip_map.get(station["mac"], "")
        station["hostname"] = hostnames.get(station["mac"], "")
    return (stations, None, deltas) if with_deltas else (stations, None)
