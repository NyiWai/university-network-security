"""Summaries of stored packet metadata (src/dst IP, protocol, length). No payloads exist."""
from __future__ import annotations

import ipaddress
from collections import defaultdict


def _private_v4(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return address.version == 4 and address.is_private and not address.is_loopback


def _top(table, key_name, limit):
    ranked = sorted(table.items(), key=lambda kv: kv[1]["bytes"], reverse=True)[:limit]
    return [{key_name: key, "packets": value["packets"], "bytes": value["bytes"]} for key, value in ranked]


def summarize_traffic(rows, limit=5):
    protocols = defaultdict(lambda: {"packets": 0, "bytes": 0})
    destinations = defaultdict(lambda: {"packets": 0, "bytes": 0})
    clients = defaultdict(lambda: {"packets": 0, "bytes": 0, "dest": defaultdict(lambda: {"packets": 0, "bytes": 0})})
    for row in rows:
        size = int(row.get("packet_length") or 0)
        protocol = row.get("protocol") or "OTHER"
        protocols[protocol]["packets"] += 1
        protocols[protocol]["bytes"] += size
        destination = row.get("dst_ip", "")
        destinations[destination]["packets"] += 1
        destinations[destination]["bytes"] += size
        source = row.get("src_ip", "")
        if _private_v4(source):
            clients[source]["packets"] += 1
            clients[source]["bytes"] += size
            clients[source]["dest"][destination]["packets"] += 1
            clients[source]["dest"][destination]["bytes"] += size
    return {
        "records": len(rows),
        "protocols": _top(protocols, "protocol", 10),
        "top_destinations": _top(destinations, "dst_ip", limit),
        "clients": {ip: {"packets": v["packets"], "bytes": v["bytes"], "top_destinations": _top(v["dest"], "dst_ip", limit)}
                    for ip, v in sorted(clients.items(), key=lambda kv: kv[1]["bytes"], reverse=True)},
    }
