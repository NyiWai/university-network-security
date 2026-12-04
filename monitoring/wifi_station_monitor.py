"""Read-only per-client Wi-Fi AP station monitoring."""
import re
import subprocess
import time

_previous = {}


def read_wifi_stations(interface="wlan0"):
    result = subprocess.run(
        ["iw", "dev", interface, "station", "dump"],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )

    if result.returncode:
        raise RuntimeError(result.stderr.strip() or "Unable to read Wi-Fi stations")

    now = time.monotonic()
    stations = []
    current = None

    for line in result.stdout.splitlines():
        line = line.strip()

        if line.startswith("Station "):
            if current:
                stations.append(current)
            current = {
                "mac": line.split()[1].lower(),
                "rx_bytes": 0,
                "tx_bytes": 0,
                "signal_dbm": None,
                "inactive_ms": None,
                "rx_bitrate": "",
                "tx_bitrate": "",
            }
            continue

        if current is None:
            continue

        match = re.match(r"(rx bytes|tx bytes|signal|inactive time):\s*(-?\d+)", line)
        if match:
            key, value = match.groups()
            key_map = {
                "rx bytes": "rx_bytes",
                "tx bytes": "tx_bytes",
                "signal": "signal_dbm",
                "inactive time": "inactive_ms",
            }
            current[key_map[key]] = int(value)

        elif line.startswith("rx bitrate:"):
            current["rx_bitrate"] = line.split(":", 1)[1].strip()
        elif line.startswith("tx bitrate:"):
            current["tx_bitrate"] = line.split(":", 1)[1].strip()

    if current:
        stations.append(current)

    output = []
    for station in stations:
        mac = station["mac"]
        old = _previous.get(mac)
        elapsed = now - old["time"] if old else 0

        if old and elapsed > 0:
            upload = max(0, station["rx_bytes"] - old["rx"]) * 8 / elapsed / 1_000_000
            download = max(0, station["tx_bytes"] - old["tx"]) * 8 / elapsed / 1_000_000
        else:
            upload = download = 0.0

        _previous[mac] = {
            "time": now,
            "rx": station["rx_bytes"],
            "tx": station["tx_bytes"],
        }

        station.update({
            "upload_mbps": round(upload, 3),
            "download_mbps": round(download, 3),
        })
        output.append(station)

    active_macs = {item["mac"] for item in stations}
    for mac in list(_previous):
        if mac not in active_macs:
            del _previous[mac]

    return output
