"""Live suspicious-domain monitor for Wi-Fi clients (DNS lookups and TLS SNI).

A network sensor cannot read encrypted chat messages, so it cannot see a phishing link
being *sent*. It can see the moment a phone *looks up* the link's domain (DNS) or opens a
TLS connection to it (SNI). This module watches for that and scores the domain with
``detector.phishing``. Only the domain name and the client address are used; page content,
paths inside HTTPS and passwords are never visible and never stored.

Two interchangeable sensors feed the same scorer:

* ``scapy``  - sniffs DNS queries (UDP 53) and the TLS ClientHello (TCP 443) on the AP
               interface. Needs CAP_NET_RAW (the same setcap used for packet capture).
* ``log``    - follows the hotspot dnsmasq query log (needs no root). Enable it with
               ``log-queries`` and ``log-facility=...`` (see ``log_setup_commands``).

Blind spots: Private DNS / DNS-over-HTTPS hides lookups (SNI still works unless the browser
uses ECH), VPNs and mobile data bypass the hotspot, QUIC/HTTP3 hides SNI, and links opened on
another device are not seen at all.
"""
from __future__ import annotations

import json
import os
import re
import time
from datetime import datetime, timezone

from core.database import (
    find_client_by_ip, get_device_labels, get_domain_allowlist, initialize_database, record_dns_observation,
    save_security_event, upsert_collector_status, get_collector_status, prune_dns_observations,
)
from detector.phishing import (
    ALERT_MIN_SCORE, RECORD_MIN_SCORE, analyze, get_blocklist, is_ignorable, reasons_json, reasons_text,
)

NAME = "dns"
DEFAULT_LOG = "/var/log/dnsmasq-hotspot.log"
QUERY_TYPES = {"A", "AAAA", "HTTPS", "SVCB", "CNAME"}
SOURCES = ("auto", "scapy", "log", "both", "off")

_QUERY_RE = re.compile(r"query\[(?P<type>[A-Za-z0-9]+)\]\s+(?P<name>\S+)\s+from\s+(?P<client>\S+)")


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ------------------------------------------------------------------ parsing helpers

def parse_dnsmasq_line(line):
    """`... dnsmasq[12]: query[A] example.com from 10.42.0.88` -> (client_ip, name) or None."""
    match = _QUERY_RE.search(line)
    if not match or match.group("type").upper() not in QUERY_TYPES:
        return None
    return match.group("client"), match.group("name").strip(".").lower()


def extract_sni(data):
    """Server name from a TLS ClientHello record, or None. Never raises on bad or cut-off data."""
    try:
        if len(data) < 6 or data[0] != 0x16 or data[5] != 0x01:  # handshake record, ClientHello
            return None
        pos = 5 + 4 + 2 + 32                                      # record hdr, hs hdr, version, random
        pos += 1 + data[pos]                                      # session id
        pos += 2 + int.from_bytes(data[pos:pos + 2], "big")       # cipher suites
        pos += 1 + data[pos]                                      # compression methods
        end = pos + 2 + int.from_bytes(data[pos:pos + 2], "big")
        pos += 2
        while pos + 4 <= min(end, len(data)):
            ext_type = int.from_bytes(data[pos:pos + 2], "big")
            ext_len = int.from_bytes(data[pos + 2:pos + 4], "big")
            pos += 4
            if ext_type == 0:                                     # server_name
                if pos + 5 > len(data):
                    return None
                name_len = int.from_bytes(data[pos + 3:pos + 5], "big")
                name = data[pos + 5:pos + 5 + name_len]
                text = name.decode("ascii", errors="ignore").lower().strip(".")
                return text if text and len(name) == name_len else None
            pos += ext_len
    except (IndexError, ValueError):
        return None
    return None


def parse_scapy_packet(pkt):
    """(client_ip, name, method) from a Scapy packet, or None. method is 'dns' or 'sni'."""
    from scapy.all import DNS, DNSQR, ICMP, IP, IPv6, TCP, Raw
    if pkt.haslayer(ICMP):   # an ICMP error echoes the original packet; do not count it twice
        return None
    if pkt.haslayer(DNSQR) and pkt.haslayer(DNS) and pkt[DNS].qr == 0:
        qtype = pkt[DNSQR].qtype
        if qtype not in (1, 28, 65, 64, 5):
            return None
        ip = pkt[IP].src if pkt.haslayer(IP) else (pkt[IPv6].src if pkt.haslayer(IPv6) else "")
        raw = pkt[DNSQR].qname
        name = raw.decode("ascii", errors="ignore") if isinstance(raw, bytes) else str(raw)
        name = name.strip(".").lower()
        return (ip, name, "dns") if ip and name else None
    if pkt.haslayer(TCP) and pkt.haslayer(Raw) and pkt[TCP].dport == 443:
        sni = extract_sni(bytes(pkt[Raw].load))
        ip = pkt[IP].src if pkt.haslayer(IP) else (pkt[IPv6].src if pkt.haslayer(IPv6) else "")
        return (ip, sni, "sni") if ip and sni else None
    return None


# ------------------------------------------------------------------------ sensors

class LogTail:
    """Follows a text file like `tail -F`: starts at the end, survives rotation and truncation."""

    MAX_READ = 2_000_000

    def __init__(self, path, from_start=False):
        self.path, self.from_start = path, from_start
        self._inode, self._pos, self.error = None, None, ""

    def read_new(self):
        try:
            stat = os.stat(self.path)
        except OSError as exc:
            self.error = f"{type(exc).__name__}: {exc.strerror or exc}"
            self._inode, self._pos = None, None
            return []
        self.error = ""
        if self._pos is None:
            self._pos = 0 if self.from_start else stat.st_size
            self._inode = stat.st_ino
            if not self.from_start:
                return []
        if stat.st_ino != self._inode or stat.st_size < self._pos:
            self._inode, self._pos = stat.st_ino, 0
        if stat.st_size == self._pos:
            return []
        try:
            with open(self.path, "rb") as handle:
                handle.seek(self._pos)
                chunk = handle.read(self.MAX_READ)
        except OSError as exc:
            self.error = f"{type(exc).__name__}: {exc.strerror or exc}"
            return []
        last_newline = chunk.rfind(b"\n")
        if last_newline < 0:
            return []
        self._pos += last_newline + 1
        return chunk[:last_newline].decode("utf-8", errors="ignore").splitlines()


class ScapySensor:
    """Background sniffer for DNS queries and TLS ClientHello (SNI). Results are polled with drain()."""

    def __init__(self, interface, ignore_ips=()):
        self.interface, self.ignore_ips = interface, set(ignore_ips)
        self._items, self._sniffer = [], None
        self.error, self.filtered = "", True

    def _callback(self, pkt):
        try:
            parsed = parse_scapy_packet(pkt)
        except Exception:
            return
        if parsed and parsed[0] not in self.ignore_ips:
            self._items.append(parsed)
            if len(self._items) > 20000:   # never grow without bound
                del self._items[:10000]

    def _launch(self, bpf):
        from scapy.all import AsyncSniffer
        sniffer = AsyncSniffer(iface=self.interface, prn=self._callback, store=False,
                               **({"filter": bpf} if bpf else {}))
        sniffer.start()
        time.sleep(0.6)
        error = getattr(sniffer, "exception", None)
        if error is not None or not getattr(sniffer, "running", True):
            try:
                sniffer.stop(join=False)
            except Exception:
                pass
            raise RuntimeError(str(error) if error else "sniffer stopped immediately")
        return sniffer

    def start(self):
        bpf = "udp dst port 53 or (tcp dst port 443 and tcp[tcpflags] & tcp-push != 0)"
        try:
            self._sniffer = self._launch(bpf)
            self.filtered = True
        except PermissionError as exc:
            raise PermissionError("capture refused (needs CAP_NET_RAW or root)") from exc
        except Exception as first:
            # Most often: no tcpdump to compile the BPF filter. Retry and filter in Python instead.
            try:
                self._sniffer = self._launch(None)
                self.filtered = False
            except PermissionError as exc:
                raise PermissionError("capture refused (needs CAP_NET_RAW or root)") from exc
            except Exception as second:
                raise RuntimeError(f"{first}; {second}") from second

    def drain(self):
        items, self._items = self._items, []
        if self._sniffer is not None and getattr(self._sniffer, "exception", None):
            self.error = str(self._sniffer.exception)
        return items

    def stop(self):
        if self._sniffer is not None:
            try:
                self._sniffer.stop(join=False)
            except Exception:
                pass
            self._sniffer = None


def local_ips(interface):
    """Addresses of this laptop on `interface` (its own lookups are not client activity)."""
    try:
        import psutil
        return {a.address for a in psutil.net_if_addrs().get(interface, []) if a.address}
    except Exception:
        return set()


def log_setup_commands(log_path=DEFAULT_LOG):
    """Shell commands that make the NetworkManager hotspot dnsmasq write a query log."""
    return "\n".join([
        "sudo mkdir -p /etc/NetworkManager/dnsmasq-shared.d",
        f"printf 'log-queries\\nlog-facility={log_path}\\n' | sudo tee /etc/NetworkManager/dnsmasq-shared.d/99-log-queries.conf",
        f"sudo touch {log_path} && sudo chmod 644 {log_path}",
        "# restart the hotspot so its dnsmasq reads the new setting (only wlan0 clients reconnect):",
        "nmcli connection down <your-hotspot-name> && nmcli connection up <your-hotspot-name>",
        f"# check:  tail -f {log_path}   (lookups from phones should appear)",
        "# disable later:  sudo rm /etc/NetworkManager/dnsmasq-shared.d/99-log-queries.conf  and restart the hotspot",
    ])


# --------------------------------------------------------------------- the monitor

class DnsMonitor:
    """Reads lookups from the chosen sensor(s), scores new domains, records and alerts."""

    def __init__(self, source="auto", interface="wlan0", log_path=DEFAULT_LOG, alert_min_score=ALERT_MIN_SCORE,
                 cooldown_s=1800, capture_ok=None, scapy_factory=None, blocklist_getter=get_blocklist):
        if source not in SOURCES:
            raise ValueError(f"source must be one of {SOURCES}")
        self.source, self.interface, self.log_path = source, interface, log_path
        self.alert_min_score, self.cooldown_s = alert_min_score, cooldown_s
        self._capture_ok = capture_ok
        self._scapy_factory = scapy_factory or (lambda: ScapySensor(interface, local_ips(interface)))
        self._blocklist_getter = blocklist_getter
        self.scapy = self.tail = None
        self.methods, self.problems = [], []
        self.queries = 0
        self.alerts_raised = 0
        self._cache, self._cache_at = {}, 0.0
        self._allow, self._allow_at = set(), 0.0
        self._clients = {}

    # -- lifecycle
    def start(self):
        """Start sensors. Returns {'active': bool, 'method': str, 'detail': str}."""
        self.methods, self.problems = [], []
        wanted = {"auto": ("scapy", "log"), "scapy": ("scapy",), "log": ("log",), "both": ("scapy", "log"),
                  "off": ()}[self.source]
        want_all = self.source == "both"
        for method in wanted:
            if method == "scapy":
                self._start_scapy()
            else:
                self._start_log()
            if self.methods and not want_all and self.source == "auto":
                break
        if self.source == "off":
            return {"active": False, "method": "off", "detail": "disabled (--dns-source off)"}
        if self.methods:
            return {"active": True, "method": "+".join(self.methods), "detail": "; ".join(self.problems)}
        return {"active": False, "method": "none", "detail": "; ".join(self.problems) or "no sensor available"}

    def _start_scapy(self):
        if self._capture_ok is None:
            from core.health import has_capture_privilege
            ok = has_capture_privilege()
        else:
            ok = self._capture_ok() if callable(self._capture_ok) else bool(self._capture_ok)
        if not ok:
            self.problems.append("scapy sensor: no capture privilege (run setcap or use sudo)")
            return
        try:
            self.scapy = self._scapy_factory()
            self.scapy.start()
            self.methods.append("scapy")
            if not getattr(self.scapy, "filtered", True):
                self.problems.append("scapy: no tcpdump for a BPF filter, filtering in Python (slower on busy links)")
        except ImportError:
            self.scapy = None
            self.problems.append("scapy sensor: Scapy is not installed")
        except Exception as exc:
            self.scapy = None
            self.problems.append(f"scapy sensor: {exc}")

    def _start_log(self):
        if not os.path.exists(self.log_path):
            self.problems.append(f"log sensor: {self.log_path} not found (enable dnsmasq query logging)")
            return
        if not os.access(self.log_path, os.R_OK):
            self.problems.append(f"log sensor: {self.log_path} is not readable by this user")
            return
        self.tail = LogTail(self.log_path)
        self.tail.read_new()   # remember the end of the file; only new lookups are processed
        self.methods.append("log")

    def stop(self):
        if self.scapy:
            self.scapy.stop()
            self.scapy = None

    # -- scoring
    def _allowlist(self):
        if time.monotonic() - self._allow_at > 30:
            self._allow = {row["domain"] for row in get_domain_allowlist()}
            self._allow_at = time.monotonic()
            self._cache.clear()
        return self._allow

    def score(self, domain):
        if time.monotonic() - self._cache_at > 300:
            self._cache.clear()
            self._cache_at = time.monotonic()
        allow = self._allowlist()
        if domain not in self._cache:
            if len(self._cache) > 20000:
                self._cache.clear()
            try:
                self._cache[domain] = analyze(domain, mode="dns", blocklist=self._blocklist_getter(), allowlist=allow)
            except ValueError:
                self._cache[domain] = None
        return self._cache[domain]

    def _client(self, ip):
        if ip not in self._clients:
            mac, hostname = find_client_by_ip(ip)
            label = get_device_labels().get(mac, {}).get("label", "") if mac else ""
            self._clients[ip] = (mac, hostname, label)
        return self._clients[ip]

    # -- processing
    def process(self, lookups, now=None):
        """Handle [(client_ip, domain, method)]. Returns the alert events that were saved."""
        now = now or _now()
        self._clients.clear()
        pending = {}
        for client_ip, domain, method in lookups:
            domain = (domain or "").strip(".").lower()
            self.queries += 1
            if not client_ip or is_ignorable(domain):
                continue
            result = self.score(domain)
            if not result or result["score"] < RECORD_MIN_SCORE:
                continue
            entry = pending.setdefault((client_ip, domain), {"result": result, "method": method, "hits": 0})
            entry["hits"] += 1
        events = []
        for (client_ip, domain), entry in pending.items():
            result, mac_host = entry["result"], self._client(client_ip)
            mac, hostname, label = mac_host
            should_alert = record_dns_observation(
                client_ip, domain, registrable=result["registrable"], mac=mac, hostname=hostname,
                score=result["score"], severity=result["severity"], reasons_json=reasons_json(result),
                method=entry["method"], blocklisted=result["blocklisted"], hits=entry["hits"], now=now,
                alert_min_score=self.alert_min_score, cooldown_s=self.cooldown_s)
            if should_alert:
                events.append(build_event(client_ip, mac, hostname, label, domain, result, entry["method"], now))
        for event in events:
            save_security_event(event)
        self.alerts_raised += len(events)
        return events

    def poll(self, now=None):
        """Collect new lookups from the sensors and process them. Returns the alert events."""
        lookups = []
        if self.scapy:
            lookups += self.scapy.drain()
            if self.scapy.error:
                self.problems = [p for p in self.problems if not p.startswith("scapy runtime")]
                self.problems.append(f"scapy runtime: {self.scapy.error}")
        if self.tail:
            for line in self.tail.read_new():
                parsed = parse_dnsmasq_line(line)
                if parsed:
                    lookups.append((parsed[0], parsed[1], "dns"))
            if self.tail.error and not any("log runtime" in p for p in self.problems):
                self.problems.append(f"log runtime: {self.tail.error}")
        return self.process(lookups, now=now) if lookups else []


def who_text(ip, mac, hostname, label):
    name = label or (hostname if hostname and hostname != "Unknown device" else "")
    bits = [name] if name else []
    if mac:
        bits.append(mac)
    bits.append(ip)
    return " / ".join(bits)


def build_event(client_ip, mac, hostname, label, domain, result, method, now):
    known = result["blocklisted"]
    kind = "Known phishing/malicious domain" if known else "Suspicious domain lookup"
    how = "TLS connection (SNI)" if method == "sni" else "DNS lookup"
    return {
        "timestamp": now, "source": "dns-monitor", "src_ip": client_ip, "dst_ip": "",
        "event_type": kind, "severity": result["severity"] if result["severity"] in {"LOW", "MEDIUM", "HIGH"} else "MEDIUM",
        "score": result["score"],
        "description": (f"{who_text(client_ip, mac, hostname, label)} made a {how} for {domain}. "
                        f"Score {result['score']}/100: {reasons_text(result)}. "
                        "This shows the domain was contacted, not who sent the link or what was typed."),
        "features_json": json.dumps({"domain": domain, "method": method, "mac": mac,
                                     "registrable": result["registrable"], "blocklisted": known,
                                     "blocklist_source": result["blocklist_source"],
                                     "reasons": result["reasons"]}, ensure_ascii=False),
    }


# ----------------------------------------------------------- status for the dashboard

def sensor_state(now=None):
    """What the dashboard shows: state (Live / Not running / Unavailable), detail, queries seen."""
    row = get_collector_status(NAME)
    if not row or not row["started_at"]:
        return {"state": "Not running", "detail": "The collector has not started the DNS sensor yet.",
                "method": "", "queries": 0, "row": row}
    now = now or datetime.now(timezone.utc)
    try:
        age = (now - datetime.fromisoformat(row["heartbeat_at"])).total_seconds()
    except ValueError:
        age = None
    alive = bool(row["pid"]) and age is not None and age <= max(15.0, row["interval_s"] * 4)
    method = row["interface"]
    if alive and method not in ("", "none", "off"):
        return {"state": "Live", "detail": f"Watching via {method}" + (f". Note: {row['last_error']}" if row["last_error"] else ""),
                "method": method, "queries": row["samples"], "row": row}
    if alive:
        return {"state": "Unavailable", "detail": row["last_error"] or "No sensor could start.",
                "method": method, "queries": row["samples"], "row": row}
    return {"state": "Not running", "detail": "The collector is not running, so no lookups are being watched.",
            "method": method, "queries": row["samples"], "row": row}


def report_status(monitor, interface, interval=3.0, started_at=None, started=None):
    """Write the sensor's heartbeat row (called by the collector every loop)."""
    method = "+".join(monitor.methods) if monitor.methods else ("off" if monitor.source == "off" else "none")
    fields = dict(pid=os.getpid(), interface=method, interval_s=interval, heartbeat_at=_now(),
                  last_error="; ".join(monitor.problems)[:500], samples=monitor.queries)
    if started_at:
        fields["started_at"] = started_at
    upsert_collector_status(NAME, **fields)


def housekeeping():
    try:
        prune_dns_observations(30)
    except Exception:
        pass
