"""Sustained-rate detection for the collector.

A single fast sample is normal (a page load, an app update burst). An alert
needs `consecutive` samples in a row above the threshold, then stays quiet for
`cooldown_s`. It is an operational signal, not proof of misuse.
"""
from __future__ import annotations

from datetime import datetime, timezone


class SustainedRateDetector:
    def __init__(self, threshold_mbps=20.0, consecutive=5, cooldown_s=300.0):
        self.threshold = float(threshold_mbps)
        self.consecutive = max(1, int(consecutive))
        self.cooldown = float(cooldown_s)
        self._streak = {}      # (mac, direction) -> count
        self._last_alert = {}  # mac -> time

    def update(self, mac, upload_mbps, download_mbps, now, ip="", interface=""):
        """Feed one sample. Returns an event dict when an alert fires, else None."""
        fired = []
        for direction, rate in (("upload", upload_mbps), ("download", download_mbps)):
            key = (mac, direction)
            if rate >= self.threshold:
                self._streak[key] = self._streak.get(key, 0) + 1
                if self._streak[key] >= self.consecutive:
                    fired.append((direction, rate))
            else:
                self._streak[key] = 0
        if not fired:
            return None
        if now - self._last_alert.get(mac, float("-inf")) < self.cooldown:
            return None
        self._last_alert[mac] = now
        direction, rate = max(fired, key=lambda item: item[1])
        return {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "source": "bandwidth-monitor", "src_ip": ip,
            "event_type": "Sustained high bandwidth", "severity": "MEDIUM",
            "score": min(100.0, rate / self.threshold * 50),
            "description": f"{mac} on {interface or 'AP'}: {direction} {rate:.2f} Mbps for "
                           f"{self.consecutive}+ consecutive samples (threshold {self.threshold:g} Mbps).",
        }
