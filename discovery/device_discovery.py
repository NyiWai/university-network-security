"""Discover devices visible on a directly connected local network.

Linux: combines the selected interface's neighbor table with NetworkManager
DHCP lease records. Windows: reads the local ARP neighbor table.
This is local-network inventory, not a complete Wi-Fi association monitor.
"""

from __future__ import annotations

import platform
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

_MAC_RE = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _valid_ipv4(value: str) -> bool:
    if not _IPV4_RE.fullmatch(value):
        return False
    return all(0 <= int(part) <= 255 for part in value.split("."))


def _run(command: list[str], timeout: int = 8) -> str:
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"Could not run {' '.join(command)}: {exc}") from exc
    if result.returncode != 0 and not result.stdout.strip():
        return ""
    return result.stdout


def _read_linux_neighbors(interface: str | None) -> list[dict]:
    command = ["ip", "-4", "neigh", "show"]
    if interface:
        command += ["dev", interface]
    rows = []
    for line in _run(command).splitlines():
        parts = line.split()
        if not parts or not _valid_ipv4(parts[0]):
            continue
        ip = parts[0]
        iface = parts[parts.index("dev") + 1] if "dev" in parts and parts.index("dev") + 1 < len(parts) else (interface or "")
        mac = parts[parts.index("lladdr") + 1].lower() if "lladdr" in parts and parts.index("lladdr") + 1 < len(parts) else ""
        if mac and not _MAC_RE.fullmatch(mac):
            mac = ""
        state = next((item for item in reversed(parts) if item in {"REACHABLE", "STALE", "DELAY", "PROBE", "FAILED", "INCOMPLETE", "PERMANENT", "NOARP"}), "UNKNOWN")
        rows.append({"ip": ip, "mac": mac, "interface": iface, "state": state, "hostname": "", "source": "Neighbor table", "lease_expires": "", "discovered_at": _now()})
    return rows


def _lease_files(interface: str | None) -> list[Path]:
    """Return current lease files only; avoid importing stale leases from old profiles."""
    root = Path("/var/lib/NetworkManager")
    candidates: list[Path] = []
    if interface:
        candidates.append(root / f"dnsmasq-{interface}.leases")
        try:
            result = subprocess.run(
                ["nmcli", "-t", "-f", "UUID,DEVICE", "connection", "show", "--active"],
                capture_output=True, text=True, timeout=5, check=False,
            )
            for line in result.stdout.splitlines():
                fields = line.split(":", 1)
                if len(fields) == 2 and fields[1] == interface:
                    candidates.append(root / f"internal-{fields[0]}-{interface}.lease")
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass
    else:
        candidates.extend(root.glob("dnsmasq-*.leases"))
    # Preserve order and remove duplicate paths.
    return list(dict.fromkeys(path for path in candidates if path.is_file()))


def _read_linux_leases(interface: str | None) -> list[dict]:
    rows = []
    seen = set()
    for path in _lease_files(interface):
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            # dnsmasq format: expiry_epoch MAC IPv4 hostname client_id
            if len(parts) < 3 or not parts[0].isdigit():
                continue
            expiry, mac, ip = parts[:3]
            mac = mac.lower()
            if not _valid_ipv4(ip) or not _MAC_RE.fullmatch(mac):
                continue
            key = (ip, mac)
            if key in seen:
                continue
            seen.add(key)
            hostname = parts[3] if len(parts) > 3 and parts[3] != "*" else "Unknown device"
            try:
                expires = datetime.fromtimestamp(int(expiry), timezone.utc).isoformat(timespec="seconds")
            except (ValueError, OverflowError, OSError):
                expires = ""
            rows.append({"ip": ip, "mac": mac, "interface": interface or "", "state": "LEASED", "hostname": hostname, "source": "DHCP lease", "lease_expires": expires, "discovered_at": _now()})
    return rows


def _read_windows_neighbors(interface: str | None = None) -> list[dict]:
    rows = []
    output = _run(["arp", "-a"])
    pattern = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F-]{17})\s+(\w+)")
    for line in output.splitlines():
        match = pattern.search(line)
        if not match:
            continue
        ip, mac, state = match.groups()
        if not _valid_ipv4(ip):
            continue
        mac = mac.replace("-", ":").lower()
        rows.append({"ip": ip, "mac": mac, "interface": interface or "", "state": state.upper(), "hostname": "", "source": "ARP table", "lease_expires": "", "discovered_at": _now()})
    return rows


def discover_devices(interface: str | None = None) -> list[dict]:
    """Return deduplicated local devices, optionally scoped to one interface."""
    system = platform.system()
    if system == "Linux":
        sources = _read_linux_neighbors(interface) + _read_linux_leases(interface)
    elif system == "Windows":
        sources = _read_windows_neighbors(interface)
    else:
        raise RuntimeError(f"Device discovery is not supported on {system}.")

    merged: dict[tuple[str, str, str], dict] = {}
    for item in sources:
        key = (item["ip"], item["mac"], item["interface"])
        current = merged.get(key)
        if current is None:
            merged[key] = item
            continue
        # Prefer the DHCP hostname/lease metadata while retaining neighbor state.
        if item["hostname"]:
            current["hostname"] = item["hostname"]
        if item["lease_expires"]:
            current["lease_expires"] = item["lease_expires"]
        if item["source"] not in current["source"]:
            current["source"] += " + " + item["source"]
        if item["state"] not in {"LEASED", "UNKNOWN"}:
            current["state"] = item["state"]
    return sorted(merged.values(), key=lambda row: tuple(int(part) for part in row["ip"].split(".")))
