"""Feature status derived from what is actually available on this machine."""
from __future__ import annotations

import importlib.util
import shutil


def gather_environment(collector_running=False, capture_privilege=False, model_exists=False,
                       suricata=None, dns_sensor=None, which=shutil.which, importable=lambda m: importlib.util.find_spec(m) is not None):
    suricata = suricata or {}
    dns_sensor = dns_sensor or {}
    return {
        "dns_state": dns_sensor.get("state", "Not running"), "dns_method": dns_sensor.get("method", ""),
        "dns_detail": dns_sensor.get("detail", ""),
        "iw": bool(which("iw")), "nft": bool(which("nft")), "tc": bool(which("tc")),
        "scapy": importable("scapy"), "collector_running": collector_running,
        "capture_privilege": capture_privilege, "model_exists": model_exists,
        "suricata_installed": bool(suricata.get("installed")),
        "eve_readable": bool(suricata.get("readable")),
    }


def feature_status(env):
    """Rows of (Feature, State, Detail). State is Live / Ready / Not running / Unavailable /
    Record only / Preview only / Not implemented."""
    def row(feature, state, detail):
        return {"Feature": feature, "State": state, "Detail": detail}

    rows = [
        row("Interface monitoring", "Live", "psutil interface counters"),
        row("Wi-Fi station monitoring", "Live" if env["iw"] else "Unavailable",
            "per-client rates and signal from `iw`" if env["iw"] else "`iw` not found (needs Linux + iw + AP-mode interface)"),
        row("Background collector", "Live" if env["collector_running"] else "Not running",
            "sampling every few seconds" if env["collector_running"] else "usage is counted only while a dashboard page is open"),
        row("Persistent usage history", "Live", "bytes observed since monitoring began"),
        row("Device discovery", "Live", "neighbor table, DHCP leases, optional ARP scan"),
        row("Per-client packet measurement", "Ready" if env["scapy"] and env["capture_privilege"] else "Unavailable",
            "Scapy installed, capture privilege present" if env["scapy"] and env["capture_privilege"]
            else ("Scapy missing" if not env["scapy"] else "needs root or CAP_NET_RAW")),
        row("Suricata import", "Ready" if env["suricata_installed"] and env["eve_readable"] else "Unavailable",
            "imports alerts from an existing EVE file" if env["suricata_installed"] and env["eve_readable"]
            else ("Suricata not installed" if not env["suricata_installed"] else "EVE file missing or not readable")),
        row("Phishing / suspicious-domain monitor", env.get("dns_state", "Not running"),
            {"Live": f"watching DNS/TLS names via {env.get('dns_method')}; scores domains, alerts on likely phishing",
             "Unavailable": "no sensor could start: " + (env.get("dns_detail") or "see Security Monitoring > Setup"),
             }.get(env.get("dns_state", "Not running"),
                   "needs the background collector; the link checker works without it")),
        row("AI detection (rules + Isolation Forest)", "Ready",
            "model file present" if env["model_exists"] else "model is trained on first use"),
        row("Usage baseline (per device)", "Live" if env["collector_running"] else "Not running",
            "scans collector data for usage far above a device's normal"
            if env["collector_running"] else "needs the background collector"),
        row("Alerts, CSV and period reports", "Live", "includes printable HTML report"),
        row("Application allow-list", "Record only", "does not block anyone at the access point"),
        row("Firewall rule generation", "Preview only", "nftables text; nothing is applied"),
        row("Bandwidth policies", "Preview only", "records and command preview; nothing is applied"),
        row("AP access blocking", "Not implemented", "not verified"),
        row("Firewall enforcement / traffic shaping", "Not implemented", "not verified"),
    ]
    return rows
