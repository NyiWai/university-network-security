"""Read-only per-client Wi-Fi AP station monitoring (`iw dev <iface> station dump`).

Direction on the AP: station "rx bytes" = received from the client (client
upload); "tx bytes" = sent to the client (client download).
"""
import re
import subprocess
import time

_previous = {}

_COUNTER = re.compile(r"(rx bytes|tx bytes|signal|inactive time):\s*(-?\d+)")
_KEY_MAP = {"rx bytes": "rx_bytes", "tx bytes": "tx_bytes",
            "signal": "signal_dbm", "inactive time": "inactive_ms"}
_MAC = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")
_INACTIVE_STATES = {"FAILED", "INCOMPLETE"}


def parse_station_dump(text):
    """Parse `iw dev X station dump` output into a list of station dicts."""
    stations, current = [], None
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("Station "):
            if current:
                stations.append(current)
            current = {"mac": line.split()[1].lower(), "rx_bytes": 0, "tx_bytes": 0,
                       "signal_dbm": None, "inactive_ms": None,
                       "rx_bitrate": "", "tx_bitrate": ""}
            continue
        if current is None:
            continue
        match = _COUNTER.match(line)
        if match:
            key, value = match.groups()
            current[_KEY_MAP[key]] = int(value)
        elif line.startswith("rx bitrate:"):
            current["rx_bitrate"] = line.split(":", 1)[1].strip()
        elif line.startswith("tx bitrate:"):
            current["tx_bitrate"] = line.split(":", 1)[1].strip()
    if current:
        stations.append(current)
    return stations


def parse_neighbor_ips(text):
    """Map MAC -> IPv4 from `ip -4 neigh show` output.

    FAILED / INCOMPLETE entries are ignored (they are not live clients). If a
    MAC has several entries, REACHABLE beats DELAY/PROBE beats STALE.
    """
    rank = {"REACHABLE": 0, "PERMANENT": 0, "DELAY": 1, "PROBE": 1, "STALE": 2}
    best = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4 or "lladdr" not in parts:
            continue
        ip = parts[0]
        if not re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", ip):
            continue
        idx = parts.index("lladdr")
        if idx + 1 >= len(parts):
            continue
        mac = parts[idx + 1].lower()
        state = parts[-1]
        if not _MAC.fullmatch(mac) or state in _INACTIVE_STATES:
            continue
        score = rank.get(state, 3)
        if mac not in best or score < best[mac][0]:
            best[mac] = (score, ip)
    return {mac: ip for mac, (score, ip) in best.items()}


def read_wifi_station_ips(interface="wlan0"):
    result = subprocess.run(["ip", "-4", "neigh", "show", "dev", interface],
                            capture_output=True, text=True, timeout=5, check=False)
    return parse_neighbor_ips(result.stdout)


def compute_station_rates(stations, now=None, previous=None):
    """Add upload_mbps/download_mbps to each station using the prior sample.

    `previous` (default: module state) is mutated: it keeps the last counters
    for stations that are still present and drops stations that left.
    """
    previous = _previous if previous is None else previous
    now = time.monotonic() if now is None else now
    output = []
    for station in stations:
        mac = station["mac"]
        old = previous.get(mac)
        elapsed = now - old["time"] if old else 0
        if old and elapsed > 0:
            # A counter that went backwards = re-association; treat as no data.
            upload = max(0, station["rx_bytes"] - old["rx"]) * 8 / elapsed / 1_000_000
            download = max(0, station["tx_bytes"] - old["tx"]) * 8 / elapsed / 1_000_000
        else:
            upload = download = 0.0
        previous[mac] = {"time": now, "rx": station["rx_bytes"], "tx": station["tx_bytes"]}
        station = dict(station)
        station.update({"upload_mbps": round(upload, 3), "download_mbps": round(download, 3)})
        output.append(station)
    active = {item["mac"] for item in stations}
    for mac in list(previous):
        if mac not in active:
            del previous[mac]
    return output


def read_wifi_stations(interface="wlan0"):
    result = subprocess.run(["iw", "dev", interface, "station", "dump"],
                            capture_output=True, text=True, timeout=5, check=False)
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or "Unable to read Wi-Fi stations")
    return compute_station_rates(parse_station_dump(result.stdout))
