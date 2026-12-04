"""Bounded per-client IPv4 bandwidth measurement for an authorized lab interface.

This captures packet metadata only. It counts IPv4 packet bytes by client IP over
one short measurement window; it does not inspect or store packet payloads.
"""
from __future__ import annotations

import ipaddress
import time
from collections import defaultdict
from datetime import datetime, timezone


def measure_client_bandwidth(interface: str, subnet: str, duration_seconds: int = 10) -> list[dict]:
    """Measure upload/download rates for clients in a private IPv4 subnet.

    Upload: packet source is a client address.
    Download: packet destination is a client address.

    Requires packet-capture permissions and visibility on the selected gateway
    interface. Results represent observed traffic on that interface only.
    """
    if not interface or len(interface) > 15:
        raise ValueError("Select a valid network interface.")
    network = ipaddress.ip_network(subnet, strict=False)
    if network.version != 4 or not network.is_private or network.is_loopback or network.is_link_local:
        raise ValueError("Choose an authorized private IPv4 subnet.")
    if not 3 <= int(duration_seconds) <= 30:
        raise ValueError("Measurement duration must be between 3 and 30 seconds.")

    try:
        from scapy.all import IP, sniff
    except ImportError as exc:
        raise RuntimeError("Scapy is required. Install the project requirements.") from exc

    totals: dict[str, dict[str, int]] = defaultdict(lambda: {"upload_bytes": 0, "download_bytes": 0, "packets": 0})
    started = time.monotonic()

    def handle(packet):
        if IP not in packet:
            return
        ip_packet = packet[IP]
        packet_bytes = int(ip_packet.len or len(ip_packet))
        try:
            source = ipaddress.ip_address(ip_packet.src)
            destination = ipaddress.ip_address(ip_packet.dst)
        except ValueError:
            return
        if source in network and source != network.network_address and source != network.broadcast_address:
            totals[str(source)]["upload_bytes"] += packet_bytes
            totals[str(source)]["packets"] += 1
        if destination in network and destination != network.network_address and destination != network.broadcast_address:
            totals[str(destination)]["download_bytes"] += packet_bytes
            totals[str(destination)]["packets"] += 1

    sniff(iface=interface, prn=handle, store=False, timeout=int(duration_seconds))
    elapsed = max(time.monotonic() - started, 0.001)
    captured_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    rows = []
    for client_ip, values in sorted(totals.items()):
        upload_mbps = values["upload_bytes"] * 8 / elapsed / 1_000_000
        download_mbps = values["download_bytes"] * 8 / elapsed / 1_000_000
        rows.append({
            "timestamp": captured_at,
            "interface": interface,
            "client_ip": client_ip,
            "upload_bytes": values["upload_bytes"],
            "download_bytes": values["download_bytes"],
            "upload_mbps": round(upload_mbps, 3),
            "download_mbps": round(download_mbps, 3),
            "total_mbps": round(upload_mbps + download_mbps, 3),
            "packets": values["packets"],
            "window_seconds": round(elapsed, 2),
        })
    return rows
