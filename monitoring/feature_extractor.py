"""Turn captured packet metadata into per-client feature samples.

Only metadata is available (src/dst IP, protocol, length). `failed_logins`
cannot be observed from metadata, so it is always 0 here, and "connections"
are approximated as distinct (destination, protocol) pairs. The Isolation
Forest baseline is synthetic, so results are uncalibrated.
"""
import ipaddress
from collections import defaultdict
from datetime import datetime, timezone


def features_by_client(rows, min_packets=5):
    groups = defaultdict(list)
    for row in rows:
        try:
            src = ipaddress.ip_address(row.get("src_ip", ""))
        except ValueError:
            continue
        if src.version == 4 and src.is_private and not src.is_loopback:
            groups[str(src)].append(row)
    samples = []
    for ip, items in sorted(groups.items()):
        if len(items) < min_packets:
            continue
        lengths = [int(r.get("packet_length") or 0) for r in items]
        samples.append({
            "src_ip": ip,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "features": {
                "failed_logins": 0,
                "connection_count": len({(r.get("dst_ip"), r.get("protocol")) for r in items}),
                "bytes_out": sum(lengths),
                "unique_destinations": len({r.get("dst_ip") for r in items}),
                "avg_packet_size": round(sum(lengths) / len(lengths), 1),
            },
        })
    return samples
