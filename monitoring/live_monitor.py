"""Unprivileged live interface bandwidth monitoring."""
import time
import psutil


def read_interface_stats(interface):
    stats = psutil.net_io_counters(pernic=True).get(interface)
    if stats is None:
        raise RuntimeError(f"Interface {interface} is unavailable.")

    now = time.monotonic()
    return {
        "time": now,
        "rx_bytes": stats.bytes_recv,
        "tx_bytes": stats.bytes_sent,
    }


def calculate_rates(previous, current):
    elapsed = current["time"] - previous["time"]
    if elapsed <= 0:
        return {"upload_mbps": 0.0, "download_mbps": 0.0}

    # On the hotspot AP: RX = client upload, TX = client download.
    upload = (current["rx_bytes"] - previous["rx_bytes"]) * 8 / elapsed / 1_000_000
    download = (current["tx_bytes"] - previous["tx_bytes"]) * 8 / elapsed / 1_000_000

    return {
        "upload_mbps": round(max(0, upload), 3),
        "download_mbps": round(max(0, download), 3),
    }
