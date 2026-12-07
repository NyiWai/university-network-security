"""Merge stored device records with live Wi-Fi station data.

Stored records (neighbor table / DHCP leases / ARP scan) are history. Only a
MAC that is currently associated to the AP counts as a connected client.
FAILED / INCOMPLETE neighbor entries and bare DHCP leases are never "connected".
"""
from __future__ import annotations

INACTIVE_STATES = {"FAILED", "INCOMPLETE"}
CONNECTED = "Connected (Wi-Fi station)"
NOT_ASSOCIATED = "Not associated"
LEASE_ONLY = "Lease only (not associated)"
FAILED = "Unreachable (stale record)"
OTHER_IFACE = "Other interface"


VIRTUAL_PREFIXES = ("docker", "veth", "br-", "virbr", "lo")
RANDOMIZED = "Randomized (private)"
HARDWARE = "Hardware"


def is_randomized_mac(mac):
    """True for a locally administered MAC (bit 0x02 of the first octet).

    Phones use these per-network "private" addresses, so one phone can show up
    under a different MAC after a Wi-Fi setting change or a forget/rejoin.
    """
    try:
        return bool(int(str(mac).split(":")[0], 16) & 0x02)
    except (ValueError, IndexError):
        return False


def mac_type(mac):
    value = str(mac or "")
    if len(value.split(":")) != 6:
        return "Unknown"
    return RANDOMIZED if is_randomized_mac(value) else HARDWARE


def is_virtual_interface(name):
    """Loopback/container/bridge interfaces that are not part of the Wi-Fi lab."""
    name = str(name or "")
    return name == "lo" or name.startswith(VIRTUAL_PREFIXES)


def interface_role(name, ap_interface, upstream_interface=None):
    if name == ap_interface:
        return "Hotspot (AP)"
    if upstream_interface and name == upstream_interface:
        return "Upstream (Internet)"
    if is_virtual_interface(name):
        return "Virtual / container"
    return "Other"


def classify(device, station_macs, ap_interface):
    state = (device.get("state") or "UNKNOWN").upper()
    mac = (device.get("mac") or "").lower()
    if device.get("interface") != ap_interface:
        return OTHER_IFACE
    if mac and mac in station_macs:
        return CONNECTED
    if state in INACTIVE_STATES:
        return FAILED
    if state == "LEASED":
        return LEASE_ONLY
    return NOT_ASSOCIATED


def merge_inventory(devices, stations, ap_interface, now="", labels=None, allowed=None):
    """Return display rows: every stored device plus stations with no record.

    `labels` maps MAC -> {"label", "owner"}; `allowed` is a set of allow-listed MACs.
    """
    labels = {k.lower(): v for k, v in (labels or {}).items()}
    allowed = {m.lower() for m in (allowed or ())}
    station_macs = {s["mac"].lower() for s in stations}
    rows, seen_macs = [], set()
    for device in devices:
        status = classify(device, station_macs, ap_interface)
        if device.get("interface") == ap_interface and device.get("mac"):
            seen_macs.add(device["mac"].lower())
        mac_value = (device.get("mac") or "").lower()
        label = labels.get(mac_value, {})
        rows.append({
            "status": status,
            "hostname": device.get("hostname") or "Unknown device",
            "label": label.get("label", ""), "owner": label.get("owner", ""),
            "mac_type": mac_type(mac_value), "allowed": mac_value in allowed,
            "ip": device.get("ip", ""),
            "mac": device.get("mac") or "Not reported",
            "interface": device.get("interface", ""),
            "source": device.get("source", ""),
            "first_seen": device.get("first_seen", ""),
            "last_seen": device.get("last_seen", ""),
        })
    for station in stations:
        mac = station["mac"].lower()
        if mac not in seen_macs:
            label = labels.get(mac, {})
            rows.append({"status": CONNECTED, "hostname": station.get("hostname") or "Unknown device",
                         "label": label.get("label", ""), "owner": label.get("owner", ""),
                         "mac_type": mac_type(mac), "allowed": mac in allowed,
                         "ip": station.get("ip", ""), "mac": mac,
                         "interface": ap_interface, "source": "Wi-Fi station",
                         "first_seen": now, "last_seen": now})
    order = {CONNECTED: 0, NOT_ASSOCIATED: 1, LEASE_ONLY: 2, FAILED: 3, OTHER_IFACE: 4}
    rows.sort(key=lambda r: (order.get(r["status"], 9), r["ip"]))
    return rows
