"""A standalone, printable HTML report (no scripts, all text escaped).

Open it in a browser and use Print -> Save as PDF for a PDF copy.
"""
from __future__ import annotations

from datetime import datetime, timezone
from html import escape

_CSS = """
body{font-family:Arial,Helvetica,sans-serif;margin:32px auto;max-width:960px;color:#1c2330;line-height:1.45}
h1{margin-bottom:0}h2{margin-top:28px;border-bottom:2px solid #e3e7ee;padding-bottom:4px}
table{border-collapse:collapse;width:100%;font-size:13px;margin:8px 0}
th,td{border:1px solid #d5dae3;padding:5px 8px;text-align:left;vertical-align:top}
th{background:#f1f4f9}.muted{color:#5b6475;font-size:12px}
.ok{color:#0a7a3d;font-weight:bold}.warn{color:#9a6700;font-weight:bold}.fail{color:#b42318;font-weight:bold}
.cards{display:flex;gap:12px;flex-wrap:wrap}.card{border:1px solid #d5dae3;border-radius:6px;padding:8px 14px;min-width:130px}
.card b{font-size:22px;display:block}
@media print{body{margin:12mm}h2{page-break-after:avoid}tr{page-break-inside:avoid}}
"""
_STATUS_CLASS = {"OK": "ok", "WARN": "warn", "FAIL": "fail", "UNKNOWN": "warn"}


def _mb(value):
    return f"{(value or 0) / 1_000_000:.2f}"


def _table(headers, rows):
    head = "".join(f"<th>{escape(str(h))}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    return f"<table><tr>{head}</tr>{body}</table>"


def _e(value):
    return escape(str(value if value not in (None, "") else "-"))


def build_html_report(report, summary, usage_rows, talkers, labels, health=None, now=None, title="Network Monitoring Report"):
    """report: collect_report_data(); summary: core.alerts.summarize_events(); labels: MAC -> {label, owner}."""
    now = now or datetime.now(timezone.utc)
    labels = {k.lower(): v for k, v in (labels or {}).items()}

    def name(mac):
        return labels.get(str(mac).lower(), {}).get("label") or str(mac)

    events = [e for e in report["data"]["security_events"] if e.get("severity") != "INFO"]
    up = sum(r["total_rx_bytes"] for r in usage_rows)
    down = sum(r["total_tx_bytes"] for r in usage_rows)
    connected = sum(1 for r in usage_rows if r["connected"])
    high = summary["by_severity"].get("HIGH", 0)
    medium = summary["by_severity"].get("MEDIUM", 0)

    parts = [f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>{escape(title)}</title>"
             f"<style>{_CSS}</style></head><body>",
             f"<h1>{escape(title)}</h1>",
             f"<p class='muted'>Generated {now.strftime('%Y-%m-%d %H:%M:%S')} UTC &middot; period: last "
             f"{report['hours']} h (since {escape(report['since'])} UTC)</p>",
             "<h2>At a glance</h2><div class='cards'>"
             f"<div class='card'><b>{len(usage_rows)}</b>Wi-Fi clients seen</div>"
             f"<div class='card'><b>{connected}</b>connected at last sample</div>"
             f"<div class='card'><b>{_mb(down)} MB</b>observed download</div>"
             f"<div class='card'><b>{_mb(up)} MB</b>observed upload</div>"
             f"<div class='card'><b>{summary['actionable']}</b>alerts (HIGH {high}, MEDIUM {medium})</div></div>"]

    parts.append("<h2>Gateway health</h2>")
    if health:
        parts.append(_table(["Check", "Status", "Detail"], [
            [_e(h["name"]), f"<span class='{_STATUS_CLASS.get(h['status'], 'warn')}'>{escape(h['status'])}</span>",
             _e(h["detail"])] for h in health]))
    else:
        parts.append("<p class='muted'>No health snapshot was supplied.</p>")

    parts.append("<h2>Devices and observed usage</h2>")
    parts.append(_table(["Name", "MAC", "Status", "Upload MB", "Download MB", "Last seen (UTC)"], [
        [_e(name(r["mac"])), _e(r["mac"]), "Connected" if r["connected"] else "Disconnected",
         _mb(r["total_rx_bytes"]), _mb(r["total_tx_bytes"]), _e(r["last_seen"])] for r in usage_rows]
    ) if usage_rows else "<p class='muted'>No Wi-Fi client has been observed.</p>")

    parts.append("<h2>Top users in the period</h2>")
    parts.append(_table(["Name", "MAC", "Upload MB", "Download MB", "Total MB"], [
        [_e(name(t["mac"])), _e(t["mac"]), _mb(t["upload_bytes"]), _mb(t["download_bytes"]), _mb(t["total_bytes"])]
        for t in talkers]) if talkers else
        "<p class='muted'>No time-series data in this period (start the background collector).</p>")

    parts.append("<h2>Alerts</h2>")
    parts.append(_table(["Severity", "Count"], [[_e(k), v] for k, v in sorted(summary["by_severity"].items())])
                 if summary["by_severity"] else "<p class='muted'>No alerts recorded.</p>")
    if events:
        parts.append("<p class='muted'>Most recent alerts in the period (excluding informational):</p>")
        parts.append(_table(["Time (UTC)", "Source", "Client", "Type", "Severity", "Status"], [
            [_e(e["timestamp"]), _e(e["source"]), _e(e["src_ip"]), _e(e["event_type"]),
             _e(e["severity"]), _e(e["status"])] for e in events[:15]]))

    parts.append("<h2>Limitations</h2><ul>"
                 "<li>Usage totals are bytes observed by this application since it began monitoring each client.</li>"
                 "<li>Events with source &lsquo;simulation&rsquo; are built-in demonstrations, not real traffic.</li>"
                 "<li>AI detection is validated only on simulated scenarios; it has not been measured on real university traffic.</li>"
                 "<li>The allow-list is an application record; it is not enforced at the access point.</li>"
                 "<li>Randomized (private) Wi-Fi MAC addresses can change, so one phone may appear as several devices.</li>"
                 "<li>Bandwidth policies and firewall rules are previews only.</li></ul></body></html>")
    return "".join(parts)
