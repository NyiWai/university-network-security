"""Quick, read-only health checks for the hotspot gateway (Linux).

Each check returns {"name", "status", "detail"} with status OK / WARN / FAIL /
UNKNOWN. Nothing here changes system state. Commands are run through an
injectable `runner` so the logic can be tested without a real network.
"""
from __future__ import annotations

import os
import re
import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeout

OK, WARN, FAIL, UNKNOWN = "OK", "WARN", "FAIL", "UNKNOWN"
CAP_NET_RAW_BIT = 13


def _run(command, timeout=4):
    result = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
    return result.returncode, result.stdout


def check(name, status, detail):
    return {"name": name, "status": status, "detail": detail}


def parse_interface_type(text):
    match = re.search(r"^\s*type\s+(\S+)", text, re.MULTILINE)
    return match.group(1) if match else None


def parse_default_route(text):
    """First `default via <gw> dev <iface>` -> (iface, gateway) or (None, None)."""
    for line in text.splitlines():
        parts = line.split()
        if parts[:1] == ["default"] and "dev" in parts:
            iface = parts[parts.index("dev") + 1]
            gateway = parts[parts.index("via") + 1] if "via" in parts else ""
            return iface, gateway
    return None, None


def upstream_interface(runner=_run):
    try:
        code, out = runner(["ip", "-4", "route", "show", "default"])
        return parse_default_route(out)[0] if code == 0 else None
    except Exception:
        return None


def has_capture_privilege(proc_status="/proc/self/status", euid=None):
    """True when this process can open raw sockets (root or CAP_NET_RAW)."""
    euid = os.geteuid() if euid is None and hasattr(os, "geteuid") else euid
    if euid == 0:
        return True
    try:
        with open(proc_status) as handle:
            for line in handle:
                if line.startswith("CapEff:"):
                    return bool(int(line.split()[1], 16) >> CAP_NET_RAW_BIT & 1)
    except OSError:
        pass
    return False


def resolve_dns(host="example.com", timeout=3.0):
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(socket.getaddrinfo, host, 80)
        try:
            future.result(timeout=timeout)
            return True
        except (FuturesTimeout, OSError):
            return False


def run_health_checks(ap_interface, runner=_run, dns=resolve_dns, forward_path="/proc/sys/net/ipv4/ip_forward",
                      capture_ok=has_capture_privilege, collector=None):
    """Run all checks. `collector` is an optional {"running": bool, "message": str}."""
    if not sys.platform.startswith("linux"):
        return [check("Platform", UNKNOWN, "Health checks are written for the Linux/Kali gateway.")]
    results = []

    try:
        code, out = runner(["iw", "dev", ap_interface, "info"])
        kind = parse_interface_type(out) if code == 0 else None
        if kind == "AP":
            results.append(check("Hotspot interface", OK, f"{ap_interface} is in AP mode"))
        elif kind:
            results.append(check("Hotspot interface", FAIL, f"{ap_interface} is in '{kind}' mode, not AP"))
        else:
            results.append(check("Hotspot interface", FAIL, f"{ap_interface} not found or `iw` cannot read it"))
    except Exception as exc:
        results.append(check("Hotspot interface", UNKNOWN, f"Could not run iw: {exc}"))

    gateway_iface = None
    try:
        code, out = runner(["ip", "-4", "route", "show", "default"])
        gateway_iface, gateway = parse_default_route(out) if code == 0 else (None, None)
        if not gateway_iface:
            results.append(check("Upstream route", FAIL, "No default route: the laptop has no Internet path"))
        elif gateway_iface == ap_interface:
            results.append(check("Upstream route", FAIL, f"Default route uses the hotspot interface {ap_interface}"))
        else:
            results.append(check("Upstream route", OK, f"Internet via {gateway_iface}" + (f" (gateway {gateway})" if gateway else "")))
    except Exception as exc:
        results.append(check("Upstream route", UNKNOWN, f"Could not read routes: {exc}"))

    try:
        value = open(forward_path).read().strip()
        results.append(check("IP forwarding", OK if value == "1" else WARN,
                             "Enabled" if value == "1" else "Disabled: clients may connect but get no Internet "
                             "(NetworkManager hotspot normally enables it)"))
    except OSError:
        results.append(check("IP forwarding", UNKNOWN, "Cannot read ip_forward"))

    try:
        code, _ = runner(["ping", "-c", "1", "-W", "2", "1.1.1.1"], 5)
        results.append(check("Internet reachability", OK if code == 0 else FAIL,
                             "Ping to 1.1.1.1 succeeded" if code == 0 else "Ping to 1.1.1.1 failed"))
    except Exception as exc:
        results.append(check("Internet reachability", UNKNOWN, f"Could not run ping: {exc}"))

    try:
        good = dns()
        results.append(check("DNS", OK if good else FAIL,
                             "Resolved example.com" if good else "Could not resolve example.com"))
    except Exception as exc:
        results.append(check("DNS", UNKNOWN, str(exc)))

    if collector is not None:
        results.append(check("Background collector", OK if collector["running"] else WARN,
                             collector["message"] if collector["running"]
                             else collector["message"] + ": usage is only counted while a dashboard page is open"))

    capture = capture_ok()
    results.append(check("Packet-capture privilege", OK if capture else WARN,
                         "Raw sockets allowed" if capture else
                         "No CAP_NET_RAW: the Scapy per-client measurement will be refused"))
    return results
