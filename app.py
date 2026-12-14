from __future__ import annotations

import platform
import socket

import pandas as pd
import streamlit as st

from adapters.access_control import allow_device, revoke_device, get_allowed_devices, is_device_allowed
from adapters.bandwidth import validate_policy, build_preview, get_platform_capabilities
from adapters.linux.firewall import generate_ruleset
from core.database import (
    initialize_database, get_connection, get_all_devices, save_devices,
    get_security_events, update_event_status, get_access_events,
    save_security_event, create_bandwidth_policy, get_bandwidth_policies,
    update_bandwidth_policy_status, save_bandwidth_samples, get_bandwidth_samples,
)
from core.platform_detector import get_platform_details
from core.database import (
    update_wifi_client_usage, get_wifi_client_usage, get_traffic_samples,
)
from core.reports import collect_report_data, build_summary, build_report_zip
from detector.detector import MODEL_PATH
from detector.simulator import generate_scenario
from discovery.inventory import (
    merge_inventory, CONNECTED, is_randomized_mac, is_virtual_interface, interface_role,
)
from discovery.active_discovery import get_ipv4_networks, scan_network
from discovery.device_discovery import discover_devices
from discovery.interface_scanner import get_network_interfaces
from monitoring.event_processor import process_feature_sample
from monitoring.feature_extractor import features_by_client
from monitoring.sampler import sample_stations
from monitoring.suricata import import_eve_alerts, suricata_status
from monitoring.traffic_summary import summarize_traffic
from core.alerts import summarize_events, group_events
from core.html_report import build_html_report
from core.status import gather_environment, feature_status
from core.db_tools import db_overview, backup_database, clear_data, CLEARABLE
from detector.evaluation import evaluate
from detector.baseline import scan_devices, record_anomalies, per_minute_series, DEFAULTS as BASELINE_DEFAULTS
from detector.rules import RULE_THRESHOLDS
from core.database import (
    set_event_feedback, clear_event_feedback, get_event_feedback, get_feedback_summary,
    bulk_update_event_status, delete_simulation_events, prune_traffic_samples,
)
from monitoring.collector_control import collector_state, start_collector, stop_collector
from dashboard.phishing_panel import render as render_phishing_panel
from monitoring.dns_monitor import sensor_state
from core.health import run_health_checks, upstream_interface, has_capture_privilege
from core.database import (
    get_wifi_usage_samples, get_top_talkers, get_daily_usage, utc_since, local_day_start_utc,
    local_utc_offset_minutes, set_device_label, get_device_labels,
)

st.set_page_config(page_title="University Network Security Lab", page_icon="🛡️", layout="wide")
initialize_database()


def mb(value):
    return round(value / 1_000_000, 2)


@st.cache_data(ttl=15, show_spinner=False)
def cached_health(ap_iface, collector_running, collector_message):
    """Health checks run a ping/DNS lookup, so reuse the result for 15 s between reruns."""
    return run_health_checks(ap_iface, collector={"running": collector_running, "message": collector_message})


HEALTH_ICON = {"OK": "✅ OK", "WARN": "⚠️ Warning", "FAIL": "❌ Failing", "UNKNOWN": "❔ Unknown"}


def flash(kind, text):
    st.session_state["flash"] = (kind, text)


def show_flash():
    message = st.session_state.pop("flash", None)
    if message:
        getattr(st, message[0])(message[1])

st.title("University Network Security Monitoring")
st.caption("Authorized lab network · Device inventory · Traffic visibility · Security events")

interfaces = get_network_interfaces()
devices = get_all_devices()
events = get_security_events()
open_alerts = sum(1 for event in events if event["status"] == "OPEN" and event["severity"] in {"HIGH", "MEDIUM"})

up_names = [item["name"] for item in interfaces if item["is_up"] and item["name"] != "lo"]
AP_IFACE = "wlan0" if any(item["name"] == "wlan0" for item in interfaces) else (up_names[0] if up_names else "wlan0")
top_stations, top_station_error = sample_stations(AP_IFACE)
UPSTREAM_IFACE = upstream_interface()
labels = get_device_labels()
allowed_macs = {row["mac"] for row in get_allowed_devices()}
collector = collector_state()


def who(mac, hostname=""):
    """Friendly device name: your label, else the DHCP hostname, else the MAC."""
    mac = str(mac or "").lower()
    return labels.get(mac, {}).get("label") or (hostname if hostname and hostname != "Unknown device" else "") or mac


unknown_connected = [row for row in top_stations if row["mac"] not in allowed_macs]

m1, m2, m3, m4, m5 = st.columns(5)
m1.metric("Platform", platform.system())
m2.metric("Active interfaces", sum(1 for item in interfaces if item["is_up"]))
m3.metric("Connected Wi-Fi clients", "n/a" if top_station_error else len(top_stations),
          help=top_station_error or f"Associated stations on {AP_IFACE} (iw station dump)")
m4.metric("Recorded devices", len(devices))
m5.metric("Open alerts", open_alerts)

pages = st.tabs([
    "Overview", "Devices", "Live Bandwidth", "Access Control",
    "Security Monitoring", "AI Detection", "Alerts & Reports", "System & Policies",
])

with pages[0]:
    st.subheader("Health check")
    health = cached_health(AP_IFACE, collector["running"], collector["message"])
    tally = {key: sum(1 for item in health if item["status"] == key) for key in ("OK", "WARN", "FAIL")}
    h1, h2, h3 = st.columns(3)
    h1.metric("Passing", tally["OK"])
    h2.metric("Warnings", tally["WARN"])
    h3.metric("Failing", tally["FAIL"])
    st.dataframe(pd.DataFrame([{"Status": HEALTH_ICON.get(item["status"], item["status"]),
                                "Check": item["name"], "Detail": item["detail"]} for item in health]),
                 hide_index=True, use_container_width=True)
    if st.button("Re-check now"):
        cached_health.clear()
        st.rerun()
    st.caption("Read-only checks, refreshed at most every 15 s. They look at the laptop gateway only, "
               "not at the upstream university network.")

    if unknown_connected:
        st.warning("Connected but not in the allow-list: "
                   + ", ".join(who(row["mac"], row.get("hostname", "")) + ("" if who(row["mac"], row.get("hostname", "")) == row["mac"] else f" ({row['mac']})") for row in unknown_connected)
                   + ". Name them or add them on the Devices tab. The allow-list is a record; it does not block anyone.")
    elif top_stations:
        st.success("Every connected Wi-Fi client is in the allow-list.")

    st.subheader("Network status")
    show_virtual_ov = st.checkbox("Show virtual / container interfaces", key="ov_show_virtual")
    st.dataframe(pd.DataFrame([
        {"Interface": item["name"], "Role": interface_role(item["name"], AP_IFACE, UPSTREAM_IFACE),
         "Status": "Up" if item["is_up"] else "Down",
         "IPv4": ", ".join(item["ipv4"]), "MAC address": item["mac"] or "—"}
        for item in interfaces if show_virtual_ov or not is_virtual_interface(item["name"])
    ]), hide_index=True, use_container_width=True)

    st.subheader(f"Wi-Fi client usage on {AP_IFACE}")
    usage_rows = get_wifi_client_usage(AP_IFACE)
    if top_station_error:
        st.info(f"Per-client Wi-Fi data unavailable here: {top_station_error}. "
                "This needs Linux with `iw` and an interface in AP mode.")
    today = get_top_talkers(local_day_start_utc(), AP_IFACE, limit=5)
    if today:
        st.markdown("**Top users today** (since local midnight, from the background collector)")
        t1, t2 = st.columns(2)
        t1.metric("Upload today", f"{mb(sum(r['upload_bytes'] for r in today))} MB")
        t2.metric("Download today", f"{mb(sum(r['download_bytes'] for r in today))} MB")
        st.bar_chart(pd.DataFrame({
            "Upload MB": [mb(r["upload_bytes"]) for r in today],
            "Download MB": [mb(r["download_bytes"]) for r in today],
        }, index=[who(r["mac"]) for r in today]))
    elif usage_rows:
        st.caption("Today's usage appears here once the background collector is running (Live Bandwidth tab).")
    if usage_rows:
        o1, o2 = st.columns(2)
        o1.metric("Observed upload (total)", f"{mb(sum(r['total_rx_bytes'] for r in usage_rows))} MB")
        o2.metric("Observed download (total)", f"{mb(sum(r['total_tx_bytes'] for r in usage_rows))} MB")
        st.dataframe(pd.DataFrame([{
            "Status": "Connected" if r["connected"] else "Disconnected",
            "Name": who(r["mac"], r["hostname"]), "MAC": r["mac"], "IP": r["ip"] or "—",
            "Upload MB": mb(r["total_rx_bytes"]), "Download MB": mb(r["total_tx_bytes"]),
            "Last seen (UTC)": r["last_seen"],
        } for r in usage_rows]), hide_index=True, use_container_width=True)
        st.caption("Totals are bytes observed by this application since it began monitoring each client. "
                   "Live rates are on the Live Bandwidth page.")
    elif not top_station_error:
        st.info("No Wi-Fi client has been observed yet.")
    st.subheader("Recent security events")
    if events:
        columns = ["timestamp", "source", "src_ip", "event_type", "severity", "status"]
        st.dataframe(pd.DataFrame(events)[columns], hide_index=True, use_container_width=True)
    else:
        st.info("No security events have been recorded.")
    st.caption("The overview reports records collected by this application; it does not represent a complete view of the upstream university network.")

with pages[1]:
    st.subheader("Connected device inventory")
    st.caption("Inventory combines the local neighbor table, DHCP leases and the live Wi-Fi station list. "
               "A DHCP lease alone does not prove that a device is online now.")
    show_flash()
    networks = get_ipv4_networks()
    show_virtual_dev = st.checkbox("Show virtual / container interfaces (docker0, veth, ...)", key="dev_show_virtual")
    all_ifaces = sorted({row["interface"] for row in networks if row.get("interface")})
    if not all_ifaces:
        all_ifaces = [row["name"] for row in interfaces if row["is_up"] and row["name"] != "lo"]
    available_ifaces = all_ifaces if show_virtual_dev else [n for n in all_ifaces if not is_virtual_interface(n)] or all_ifaces
    if available_ifaces:
        preferred = "wlan0" if "wlan0" in available_ifaces else available_ifaces[0]
        selected_iface = st.selectbox("Lab network interface", available_ifaces,
                                      index=available_ifaces.index(preferred),
                                      help="For your current Kali hotspot, choose wlan0.")
        network_rows = [row for row in networks if row["interface"] == selected_iface]
        selected_network = network_rows[0] if network_rows else None
        if selected_network:
            st.info(f"Selected interface: {selected_iface} · Subnet: {selected_network['network']} · Gateway address: {selected_network['ip']}")
        if st.button("Refresh device inventory", type="primary"):
            try:
                found = discover_devices(selected_iface)
                save_devices(found)
                st.success(f"Discovery completed: {len(found)} record(s) found on {selected_iface}.")
                st.rerun()
            except Exception as exc:
                st.error(f"Device discovery failed: {exc}")
        dev_stations, dev_station_error = sample_stations(selected_iface)
        from datetime import datetime, timezone
        inventory = merge_inventory([row for row in get_all_devices() if row.get("interface") == selected_iface],
                                    dev_stations, selected_iface,
                                    now=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                    labels=labels, allowed=allowed_macs)
        if inventory:
            connected_rows = [row for row in inventory if row["status"] == CONNECTED]
            d1, d2, d3, d4 = st.columns(4)
            d1.metric("Records on this interface", len(inventory))
            d2.metric("Connected now", len(connected_rows),
                      help=dev_station_error or "MACs currently associated to the access point")
            d3.metric("Historical only", len(inventory) - len(connected_rows))
            d4.metric("Not allow-listed (connected)", sum(1 for row in connected_rows if not row["allowed"]))
            unknown_now = [row for row in connected_rows if not row["allowed"]]
            if unknown_now:
                st.warning("Connected but not in the allow-list: "
                           + ", ".join(row["mac"] if (row["label"] or row["hostname"]) in ("", "Unknown device")
                                       else f"{row['label'] or row['hostname']} ({row['mac']})" for row in unknown_now))
            if any(row["mac_type"].startswith("Randomized") for row in connected_rows):
                st.info("Some connected devices use a randomized (private) MAC address. Phones create one per "
                        "Wi-Fi network, and it can change if the setting is toggled or the network is forgotten, "
                        "so one phone may later appear as a different MAC. The MAC is a weak identity.")
            st.dataframe(pd.DataFrame([{
                "Status": row["status"], "Name": row["label"] or row["hostname"], "Owner": row["owner"] or "—",
                "IP address": row["ip"], "MAC address": row["mac"], "MAC type": row["mac_type"],
                "Allow-listed": "Yes" if row["allowed"] else "No", "Found by": row["source"],
                "First seen (UTC)": row["first_seen"], "Last seen (UTC)": row["last_seen"],
            } for row in inventory]), hide_index=True, use_container_width=True)
            if dev_station_error:
                st.caption(f"Live association data unavailable ({dev_station_error}); "
                           "every row is shown as historical, not as a connected client.")
            with st.expander("Name a device / add to allow-list"):
                manage_macs = []
                for row in inventory:
                    if row["mac"] != "Not reported" and row["mac"] not in manage_macs:
                        manage_macs.append(row["mac"])
                names = {row["mac"]: (row["label"] or row["hostname"]) for row in inventory}
                if manage_macs:
                    with st.form("device_manage_form"):
                        choices = {f"{names.get(m) or 'Unnamed'} · {m}": m for m in manage_macs}
                        pick = choices[st.selectbox("Device", list(choices))]
                        label_in = st.text_input("Label", placeholder="e.g. Teacher laptop")
                        owner_in = st.text_input("Owner", placeholder="e.g. Mr. Aung")
                        f1, f2 = st.columns(2)
                        save_label = f1.form_submit_button("Save label")
                        add_allow = f2.form_submit_button("Add to allow-list (record only)")
                    if save_label:
                        set_device_label(pick, label_in, owner_in)
                        flash("success", f"Saved label for {pick}.")
                        st.rerun()
                    if add_allow:
                        try:
                            allow_device(pick, label_in or names.get(pick, "") or pick, f"Added from Devices tab; owner: {owner_in or 'n/a'}")
                            if label_in or owner_in:
                                set_device_label(pick, label_in, owner_in)
                            flash("success", f"{pick} added to the allow-list (application record; not enforced at the access point).")
                            st.rerun()
                        except ValueError as exc:
                            st.error(str(exc))
        else:
            st.info("No devices recorded yet. Connect an authorized test device, open a web page, then refresh the inventory.")
        with st.expander("Optional active discovery"):
            if selected_network:
                st.warning("Only scan a private subnet that you own or have explicit permission to test. The scan is limited to 256 IPv4 addresses.")
                authorized = st.checkbox("I am authorized to scan this lab subnet.", key="arp_authorized")
                if st.button("Run bounded ARP scan", disabled=not authorized):
                    try:
                        found = scan_network(selected_network["network"], selected_iface)
                        save_devices(found)
                        st.success(f"ARP scan completed: {len(found)} responding device(s).")
                        st.rerun()
                    except Exception as exc:
                        st.error(str(exc))
            else:
                st.info("No eligible private IPv4 subnet was found on this interface.")
    else:
        st.info("No active network interface is available.")

with pages[2]:
    import time
    from datetime import datetime
    from monitoring.bandwidth_alerts import threshold_events
    from monitoring.bandwidth_monitor import measure_client_bandwidth
    from monitoring.live_monitor import read_interface_stats, calculate_rates

    st.subheader("Live Network Monitoring")
    st.caption("2-second refresh · aggregate interface counters (psutil) + per-device Wi-Fi station counters (iw)")

    live_networks = get_ipv4_networks()
    live_ifaces = sorted({row["interface"] for row in live_networks})
    if not live_ifaces:
        st.error("No interface with an eligible private IPv4 subnet is available.")
    else:
        iface = st.selectbox("Monitored interface", live_ifaces,
                             index=live_ifaces.index("wlan0") if "wlan0" in live_ifaces else 0, key="live_iface")
        selected = next(row for row in live_networks if row["interface"] == iface)
        st.info(f"Monitoring {iface} · {selected['network']}")

        cstate = collector_state()
        cp1, cp2 = st.columns([4, 1])
        if cstate["running"]:
            cp1.success(f"Background collector: {cstate['message']}. Usage is counted even when this page is closed.")
            if cp2.button("Stop collector"):
                ok, text = stop_collector()
                flash("success" if ok else "warning", text)
                st.rerun()
        else:
            cp1.warning(f"Background collector: {cstate['message']}. Without it, usage is only counted while a "
                        "dashboard page is open. Terminal alternative: `python -m monitoring.collector --interface "
                        f"{iface}`")
            if cp2.button("Start collector", type="primary"):
                ok, text = start_collector(iface)
                flash("success" if ok else "warning", text)
                st.rerun()
        if cstate["row"] and cstate["row"].get("last_error"):
            st.error(f"Collector error: {cstate['row']['last_error']}")
        show_flash()

        for key, default in (("live_previous", None), ("live_history", []),
                             ("live_devices", []), ("live_last_discovery", 0)):
            st.session_state.setdefault(key, default)

        @st.fragment(run_every="2s")
        def live_panel():
            current = read_interface_stats(iface)
            previous = st.session_state.live_previous
            if previous and previous["interface"] == iface:
                rates = calculate_rates(previous["stats"], current)
            else:
                rates = {"upload_mbps": 0.0, "download_mbps": 0.0}
            st.session_state.live_previous = {"interface": iface, "stats": current}

            now = time.time()
            if now - st.session_state.live_last_discovery >= 10:
                try:
                    found = discover_devices(iface)
                    save_devices(found)
                    st.session_state.live_devices = found
                    st.session_state.live_last_discovery = now
                except Exception as exc:
                    st.warning(f"Device refresh failed: {exc}")

            stations, station_error = sample_stations(iface)
            usage = {row["mac"]: row for row in get_wifi_client_usage(iface)}

            c1, c2, c3, c4 = st.columns(4)
            c1.metric("Aggregate download", f"{rates['download_mbps']:.3f} Mbps")
            c2.metric("Aggregate upload", f"{rates['upload_mbps']:.3f} Mbps")
            c3.metric("Connected clients", "n/a" if station_error else len(stations))
            c4.metric("Known device records", len(st.session_state.live_devices))

            st.session_state.live_history.append({"Time": time.strftime("%H:%M:%S"),
                                                  "Download": rates["download_mbps"],
                                                  "Upload": rates["upload_mbps"]})
            st.session_state.live_history = st.session_state.live_history[-60:]
            st.subheader("Aggregate bandwidth")
            history = pd.DataFrame(st.session_state.live_history)
            if not history.empty:
                st.line_chart(history.set_index("Time")[["Download", "Upload"]])

            st.subheader("Per-device speed (Wi-Fi stations)")
            if station_error:
                st.info(f"Per-device data unavailable: {station_error}. Requires Linux, `iw`, and an AP-mode interface.")
            elif not stations:
                st.info("No client is currently associated to this access point.")
            else:
                st.dataframe(pd.DataFrame([{
                    "Name": who(s["mac"], s["hostname"]), "MAC": s["mac"], "IP": s["ip"] or "—",
                    "Download Mbps": s["download_mbps"], "Upload Mbps": s["upload_mbps"],
                    "Signal dBm": s["signal_dbm"],
                    "Total download MB": mb(usage.get(s["mac"], {}).get("total_tx_bytes", 0)),
                    "Total upload MB": mb(usage.get(s["mac"], {}).get("total_rx_bytes", 0)),
                } for s in stations]), hide_index=True, use_container_width=True)

            st.subheader("Client usage history")
            history_rows = list(usage.values())
            if history_rows:
                st.dataframe(pd.DataFrame([{
                    "Status": "Connected" if r["connected"] else "Disconnected",
                    "Name": who(r["mac"], r["hostname"]), "MAC": r["mac"], "IP": r["ip"] or "—",
                    "Total download MB": mb(r["total_tx_bytes"]), "Total upload MB": mb(r["total_rx_bytes"]),
                    "First seen (UTC)": r["first_seen"], "Last seen (UTC)": r["last_seen"],
                } for r in history_rows]), hide_index=True, use_container_width=True)
            st.caption("Station counters: RX = client upload, TX = client download. Totals are bytes observed by this "
                       "app since it began monitoring a client; traffic from before that cannot be recovered. "
                       "Aggregate rates include all traffic on the interface, not one device.")

        live_panel()

        @st.fragment(run_every="10s")
        def history_panel():
            st.subheader("Usage history (from the background collector)")
            ranges = {"Last 15 minutes": (900, "6s"), "Last hour": (3600, "30s"),
                      "Last 24 hours": (86400, "5min"), "Last 7 days": (604800, "30min")}
            period = st.selectbox("Period", list(ranges), index=1, key="hist_period")
            seconds, bucket = ranges[period]
            since = utc_since(seconds)
            samples = get_wifi_usage_samples(since, iface)
            if not samples:
                st.info("No collector data in this period yet. Start the background collector above, "
                        "then connect a client and generate some traffic.")
                return
            frame = pd.DataFrame(samples)
            frame["Device"] = [f"{who(mac)} ·{mac[-5:]}" for mac in frame["mac"]]
            frame["time"] = (pd.to_datetime(frame["timestamp"], utc=True)
                             .dt.tz_convert(datetime.now().astimezone().tzinfo).dt.tz_localize(None))
            picks = st.multiselect("Devices", sorted(frame["Device"].unique()),
                                   default=sorted(frame["Device"].unique()), key="hist_devices")
            frame = frame[frame["Device"].isin(picks)]
            if frame.empty:
                st.info("Select at least one device.")
            else:
                grouped = frame.groupby(["Device", pd.Grouper(key="time", freq=bucket)])[
                    ["download_mbps", "upload_mbps"]].mean().reset_index()
                st.markdown("**Download speed per device (Mbps, local time)**")
                st.line_chart(grouped, x="time", y="download_mbps", color="Device")
                st.markdown("**Upload speed per device (Mbps, local time)**")
                st.line_chart(grouped, x="time", y="upload_mbps", color="Device")

            st.markdown(f"**Top talkers · {period.lower()}**")
            talkers = get_top_talkers(since, iface, limit=10)
            if talkers:
                st.dataframe(pd.DataFrame([{
                    "Name": who(r["mac"]), "MAC": r["mac"], "Upload MB": mb(r["upload_bytes"]),
                    "Download MB": mb(r["download_bytes"]), "Total MB": mb(r["total_bytes"]),
                } for r in talkers]), hide_index=True, use_container_width=True)
                st.bar_chart(pd.DataFrame({"Total MB": [mb(r["total_bytes"]) for r in talkers]},
                                          index=[who(r["mac"]) for r in talkers]))

            st.markdown("**Daily usage (last 7 days, local days)**")
            daily = get_daily_usage(utc_since(7 * 86400), iface, local_utc_offset_minutes())
            if daily:
                st.dataframe(pd.DataFrame([{
                    "Date": r["day"], "Name": who(r["mac"]), "MAC": r["mac"],
                    "Upload MB": mb(r["upload_bytes"]), "Download MB": mb(r["download_bytes"]),
                } for r in daily]), hide_index=True, use_container_width=True)
            st.caption("Bytes are the increase in the access point's per-client counters, summed per sample. "
                       "Collector samples every ~3 s; traffic while the collector is stopped is not counted.")

            recent = [e for e in get_security_events(200) if e["source"] in {"bandwidth-monitor", "wifi-monitor"}][:8]
            st.markdown("**Recent bandwidth / new-client alerts**")
            if recent:
                st.dataframe(pd.DataFrame(recent)[["timestamp", "source", "src_ip", "event_type", "severity", "description"]],
                             hide_index=True, use_container_width=True)
            else:
                st.caption("None. A sustained-rate alert needs several consecutive samples above the collector's "
                           "threshold (default 20 Mbps for 5 samples, then a 5-minute cooldown).")

        history_panel()

        with st.expander("Bounded per-client packet measurement (Scapy) and threshold alert"):
            st.caption("Counts IPv4 packet bytes per client IP on the selected interface for a short window. "
                       "Needs capture privileges; metadata only, no payloads are stored.")
            can_capture = has_capture_privilege()
            if can_capture:
                st.caption("Capture privilege: available to this dashboard process.")
            else:
                st.warning("This dashboard process has no raw-socket privilege (CAP_NET_RAW), so capture would be "
                           "refused. Either run the dashboard with `sudo`, or grant the Python binary the "
                           "capability: `sudo setcap cap_net_raw,cap_net_admin=eip \"$(readlink -f \"$(which python3)\")\"`, "
                           "then restart. The station counters above work without it.")
            duration = st.slider("Window (seconds)", 3, 30, 10, key="bw_duration")
            threshold = st.number_input("Alert threshold (Mbps)", min_value=0.1, value=5.0, step=0.5, key="bw_threshold")
            bw_authorized = st.checkbox("I am authorized to capture on this lab interface.", key="bw_authorized")
            if st.button("Run measurement", disabled=not (bw_authorized and can_capture)):
                try:
                    with st.spinner(f"Measuring for {duration} s..."):
                        rows = measure_client_bandwidth(iface, selected["network"], duration)
                    save_bandwidth_samples(rows)
                    alerts = threshold_events(rows, threshold)
                    for alert in alerts:
                        save_security_event(alert)
                    st.success(f"{len(rows)} client(s) observed; {len(alerts)} threshold alert(s) recorded.")
                    if rows:
                        st.dataframe(pd.DataFrame(rows), hide_index=True, use_container_width=True)
                except PermissionError:
                    st.error("Packet capture was refused by the operating system (needs root or CAP_NET_RAW).")
                except Exception as exc:
                    st.error(f"Measurement failed: {exc}")
            saved = get_bandwidth_samples(50)
            if saved:
                st.caption("Most recent saved measurements")
                st.dataframe(pd.DataFrame(saved), hide_index=True, use_container_width=True)

with pages[3]:
    st.subheader("Application allow-list")
    st.warning("This is an application record only. It does not authenticate Wi-Fi users or block devices at the access point.")
    with st.form("allow_device_form"):
        mac = st.text_input("MAC address", placeholder="AA:BB:CC:DD:EE:FF")
        device_name = st.text_input("Device label")
        owner = st.text_input("Owner or description")
        submitted = st.form_submit_button("Save allow-list entry")
        if submitted:
            try:
                allow_device(mac, device_name, owner)
                st.success("Allow-list entry saved.")
                st.rerun()
            except ValueError as exc:
                st.error(str(exc))
    allow_rows = get_allowed_devices()
    if allow_rows:
        st.dataframe(pd.DataFrame(allow_rows), hide_index=True, use_container_width=True)
        revoke_mac = st.selectbox("Select an entry to revoke", [row["mac"] for row in allow_rows])
        if st.button("Revoke selected entry"):
            revoke_device(revoke_mac)
            st.success("Entry removed from the application allow-list.")
            st.rerun()
    st.subheader("Check authorization record")
    check_mac = st.text_input("MAC address to check")
    if st.button("Check allow-list"):
        try:
            st.info("Present in allow-list" if is_device_allowed(check_mac) else "Not present in allow-list")
        except ValueError as exc:
            st.error(str(exc))
    access_history = get_access_events()
    if access_history:
        st.subheader("Access decision history")
        st.dataframe(pd.DataFrame(access_history), hide_index=True, use_container_width=True)

with pages[4]:
    render_phishing_panel(who)
    st.divider()
    st.subheader("Packet metadata and IDS events")
    st.caption("Capture is opt-in and bounded. Only IPv4 metadata is stored; payload contents are not saved. "
               "Stored packet metadata is limited to 7 days / 50,000 rows.")
    active_names = [row["name"] for row in interfaces if row["is_up"]]
    capture_names = [n for n in active_names if not is_virtual_interface(n)] or active_names
    can_capture_sm = has_capture_privilege()
    if capture_names:
        if not can_capture_sm:
            st.warning("This dashboard process has no raw-socket privilege (CAP_NET_RAW), so capture would be refused. "
                       "Run the dashboard with `sudo`, or grant the Python binary the capability and restart: "
                       "`sudo setcap cap_net_raw,cap_net_admin=eip \"$(readlink -f \"$(which python3)\")\"`.")
        iface = st.selectbox("Capture interface", capture_names, index=capture_names.index("wlan0") if "wlan0" in capture_names else 0)
        packet_count = st.slider("Maximum packets", 10, 500, 100, 10)
        authorized = st.checkbox("I am authorized to capture metadata on this interface.", key="packet_capture_authorized")
        if st.button("Capture packet metadata", disabled=not (authorized and can_capture_sm)):
            try:
                from monitoring.packet_monitor import capture_metadata
                captured = capture_metadata(iface, packet_count, 20)
                with get_connection() as db:
                    db.executemany("INSERT INTO traffic_samples(timestamp,interface,src_ip,dst_ip,protocol,packet_length) VALUES(?,?,?,?,?,?)",
                                   [(row["timestamp"], row["interface"], row["src_ip"], row["dst_ip"], row["protocol"], row["packet_length"]) for row in captured])
                prune_traffic_samples()
                st.success(f"Captured {len(captured)} metadata record(s).")
            except PermissionError:
                st.error("Capture was refused by the operating system (needs root or CAP_NET_RAW).")
            except Exception as exc:
                st.error(f"Capture failed: {exc}")

    stored = get_traffic_samples(5000)
    st.subheader("Captured traffic summary")
    if stored:
        traffic_summary = summarize_traffic(stored)
        t1, t2, t3 = st.columns(3)
        t1.metric("Stored packet records", traffic_summary["records"])
        t2.metric("Clients seen (private IPv4)", len(traffic_summary["clients"]))
        t3.metric("Protocols", len(traffic_summary["protocols"]))
        sc1, sc2 = st.columns(2)
        with sc1:
            st.markdown("**Bytes by protocol**")
            st.bar_chart(pd.DataFrame({"KB": [round(item["bytes"] / 1000, 1) for item in traffic_summary["protocols"]]},
                                      index=[item["protocol"] for item in traffic_summary["protocols"]]))
        with sc2:
            st.markdown("**Top destinations (all captured traffic)**")
            st.dataframe(pd.DataFrame([{"Destination": item["dst_ip"], "Packets": item["packets"],
                                        "KB": round(item["bytes"] / 1000, 1)} for item in traffic_summary["top_destinations"]]),
                         hide_index=True, use_container_width=True)
        if traffic_summary["clients"]:
            with st.expander("Per-client top destinations"):
                for client_ip, info in traffic_summary["clients"].items():
                    owner = next((who(r["mac"], r["hostname"]) for r in get_wifi_client_usage() if r["ip"] == client_ip), "")
                    st.markdown(f"**{client_ip}**" + (f" ({owner})" if owner else "")
                                + f" · {info['packets']} packets · {round(info['bytes'] / 1000, 1)} KB")
                    st.dataframe(pd.DataFrame([{"Destination": d["dst_ip"], "Packets": d["packets"],
                                                "KB": round(d["bytes"] / 1000, 1)} for d in info["top_destinations"]]),
                                 hide_index=True, use_container_width=True)
        st.caption("Metadata only (addresses, protocol, size). Destinations are IP addresses; no domain names or payloads are stored.")
    else:
        st.info("No packet metadata stored yet. Run a capture above while a client is generating traffic.")

    st.subheader("Suricata alerts")
    eve_path = st.text_input("Suricata EVE JSON file", value="/var/log/suricata/eve.json")
    sur = suricata_status(eve_path)
    sa, sb, sc_, sd = st.columns(4)
    sa.metric("Suricata installed", "Yes" if sur["installed"] else "No")
    sb.metric("EVE file", "Readable" if sur["readable"] else ("Not readable" if sur["exists"] else "Missing"))
    sc_.metric("File size", "-" if sur["size"] is None else f"{sur['size'] / 1000:.0f} KB")
    sd.metric("Last alert", (sur["last_alert"] or "none")[:19])
    for advice in sur["advice"]:
        st.info(advice)
    if st.button("Import alert events"):
        imported_n, skipped_n = import_eve_alerts(eve_path)
        if imported_n or skipped_n:
            st.success(f"Imported {imported_n} new alert event(s); skipped {skipped_n} already stored.")
        else:
            st.info("No alert events found in that file.")
    suricata_events = [e for e in get_security_events(500) if e["source"] == "suricata"][:10]
    if suricata_events:
        st.dataframe(pd.DataFrame(suricata_events)[["timestamp", "src_ip", "dst_ip", "event_type", "severity", "status"]],
                     hide_index=True, use_container_width=True)
    if stored:
        with st.expander("Recent raw packet metadata"):
            st.dataframe(pd.DataFrame(stored[:200]), hide_index=True, use_container_width=True)

with pages[5]:
    st.subheader("Anomaly detection")
    a1, a2, a3 = st.columns(3)
    a1.metric("Isolation Forest model", "Present" if MODEL_PATH.exists() else "Will be trained on first use")
    a2.metric("Rule thresholds", f"{len(RULE_THRESHOLDS)} rules")
    a3.metric("Baseline data", "Synthetic + this network")
    st.info("The Isolation Forest baseline is synthetic. The per-device usage baseline below learns this lab network. "
            "Neither has been validated on real university traffic: treat results as demonstrations of the workflow.")

    st.markdown("#### Detector evaluation  ·  simulated scenarios")
    st.caption("Runs many jittered samples of each built-in scenario through the rules + model and compares the result "
               "with what the scenario should produce. Nothing is stored. Because the attack scenarios are generated by "
               "this project, high scores show the detector is wired correctly; they are **not** an accuracy figure for real traffic.")
    ev1, ev2 = st.columns([3, 1])
    trials = ev1.slider("Samples per scenario", 10, 100, 20, 10, key="eval_trials")
    if ev2.button("Run evaluation", type="primary"):
        with st.spinner("Evaluating..."):
            st.session_state["eval_result"] = evaluate(trials=trials)
    if "eval_result" in st.session_state:
        eval_rows, eval_summary = st.session_state["eval_result"]
        e1, e2, e3, e4 = st.columns(4)
        e1.metric("Attack detection rate", f"{eval_summary['detection_rate'] * 100:.0f}%",
                  help=f"{eval_summary['true_positives']} of {eval_summary['attack_trials']} simulated attacks flagged")
        e2.metric("False-positive rate", f"{eval_summary['false_positive_rate'] * 100:.0f}%",
                  help=f"{eval_summary['false_positives']} of {eval_summary['normal_trials']} normal samples flagged")
        e3.metric("Precision", f"{eval_summary['precision'] * 100:.0f}%")
        e4.metric("Samples", eval_summary["attack_trials"] + eval_summary["normal_trials"])
        st.dataframe(pd.DataFrame(eval_rows), hide_index=True, use_container_width=True)

    st.markdown("#### Per-device usage baseline  ·  `source = baseline-monitor`")
    st.caption("Learns each device's normal Mbps from the background collector (per-minute averages) and flags a device "
               "only when its recent usage is far above its own normal. Needs the collector and at least 30 minutes of history. "
               "It means busier than usual, not malicious.")
    with st.expander("Sensitivity"):
        bl1, bl2, bl3 = st.columns(3)
        recent_minutes = bl1.slider("Recent window (minutes)", 3, 15, BASELINE_DEFAULTS["recent_minutes"], key="bl_recent")
        min_mbps = bl2.number_input("Ignore usage below (Mbps)", 0.1, 100.0, BASELINE_DEFAULTS["min_mbps"], 0.5, key="bl_min")
        z_threshold = bl3.number_input("Sensitivity (z-score, lower = more alerts)", 2.0, 20.0,
                                       BASELINE_DEFAULTS["z_threshold"], 0.5, key="bl_z")
    baseline_results = scan_devices(interface=AP_IFACE, recent_minutes=recent_minutes, min_mbps=min_mbps,
                                    z_threshold=z_threshold)
    if not collector["running"]:
        st.warning("Background collector is not running, so the baseline is not updating. Start it on the Live Bandwidth tab.")
    if baseline_results:
        status_label = {"anomaly": "Above normal", "normal": "Normal", "insufficient-data": "Learning",
                        "no-recent-data": "No recent data"}
        st.dataframe(pd.DataFrame([{
            "Device": who(r["mac"]), "MAC": r["mac"], "State": status_label.get(r["status"], r["status"]),
            "Baseline minutes": r["baseline_minutes"], "Why": r["explanation"],
        } for r in baseline_results]), hide_index=True, use_container_width=True)
        if any(r["status"] == "anomaly" for r in baseline_results) and st.button("Record anomalies as alerts"):
            saved_alerts = record_anomalies(baseline_results)
            st.success(f"Recorded {len(saved_alerts)} alert(s) (a device is not alerted again for 30 minutes).")
        chart_mac = st.selectbox("Show history for", [f"{who(r['mac'])} · {r['mac']}" for r in baseline_results],
                                 key="bl_chart_device").rsplit(" · ", 1)[-1]
        history_rows = get_wifi_usage_samples(utc_since(3 * 3600), AP_IFACE, [chart_mac])
        if history_rows:
            minute_series = per_minute_series(history_rows)
            st.line_chart(pd.DataFrame({"Upload Mbps": [v[0] for _, v in sorted(minute_series.items())],
                                        "Download Mbps": [v[1] for _, v in sorted(minute_series.items())]},
                                       index=pd.to_datetime(sorted(minute_series))))
            st.caption("Per-minute averages, last 3 hours (UTC clock).")
    else:
        st.info("No collector data yet. Start the background collector and connect a device.")

    st.markdown("#### Simulation  ·  `source = simulation`")
    scenario = st.selectbox("Test scenario", ["Normal activity", "Brute-force simulation", "Unusual data transfer", "Port / destination sweep simulation"])
    if st.button("Run detection scenario"):
        try:
            sample = generate_scenario(scenario)
            result, generated = process_feature_sample(sample, source="simulation")
            st.warning("SIMULATED sample - not observed network traffic.")
            st.json({"features": sample["features"], "analysis": result})
            st.success(f"Recorded {len(generated)} event(s) labeled 'simulation'.")
        except Exception as exc:
            st.error(str(exc))

    st.markdown("#### Live capture  ·  `source = live-capture`")
    st.caption("Builds per-client features from packet metadata saved on the Security Monitoring page. "
               "Failed logins cannot be seen in metadata and are fixed at 0; connections are approximated as "
               "distinct (destination, protocol) pairs. Uncalibrated against the synthetic baseline.")
    capture_rows = get_traffic_samples(1000)
    live_samples = features_by_client(capture_rows)
    st.write(f"{len(capture_rows)} stored metadata record(s) -> {len(live_samples)} client sample(s) with enough packets.")
    if live_samples:
        st.dataframe(pd.DataFrame([{"Client IP": x["src_ip"], **x["features"]} for x in live_samples]),
                     hide_index=True, use_container_width=True)
    if st.button("Analyze captured traffic", disabled=not live_samples):
        try:
            for sample in live_samples:
                result, generated = process_feature_sample(sample, source="live-capture", src_ip=sample["src_ip"])
                flagged = [g["event_type"] for g in generated if g["severity"] != "INFO"]
                st.write(f"**{sample['src_ip']}** - rules: {len(result['rules'])}, "
                         f"model: {result['model']}, result: {', '.join(flagged) or 'Normal activity'}")
            st.success("Events recorded with source 'live-capture'.")
        except Exception as exc:
            st.error(str(exc))

    st.markdown("#### Review alerts  ·  false-positive feedback")
    st.caption("Mark an alert as a correct detection or a false alarm. The counts below show how noisy each detector is "
               "in practice, which is the honest way to judge it.")
    reviewable = [e for e in get_security_events(300) if e["severity"] != "INFO"][:50]
    feedback = get_event_feedback()
    if reviewable:
        labels_map = {f"#{e['id']} · {str(e['timestamp'])[:19]} · {e['source']} · {e['event_type']}"
                      f"{' · ' + feedback[e['id']]['verdict'].replace('_', ' ') if e['id'] in feedback else ''}": e["id"]
                      for e in reviewable}
        review_pick = labels_map[st.selectbox("Alert", list(labels_map), key="review_pick")]
        rv1, rv2, rv3 = st.columns(3)
        if rv1.button("Mark correct detection", key="rv_tp"):
            set_event_feedback(review_pick, "true_positive")
            st.rerun()
        if rv2.button("Mark false alarm", key="rv_fp"):
            set_event_feedback(review_pick, "false_positive")
            st.rerun()
        if rv3.button("Clear mark", key="rv_clear"):
            clear_event_feedback(review_pick)
            st.rerun()
    else:
        st.info("No alerts to review yet.")
    summary_rows = get_feedback_summary()
    if summary_rows:
        st.dataframe(pd.DataFrame([{
            "Source": r["source"], "Alerts": r["events"], "Reviewed": r["reviewed"],
            "Correct": r["true_positives"], "False alarms": r["false_positives"],
            "False-alarm share of reviewed": "-" if r["false_positive_rate"] is None else f"{r['false_positive_rate'] * 100:.0f}%",
        } for r in summary_rows]), hide_index=True, use_container_width=True)

    with st.expander("Model card: what the detector is and is not"):
        st.markdown(
            "**Rules** (fixed thresholds): " + ", ".join(f"`{k}` >= {v:,}" for k, v in RULE_THRESHOLDS.items()) + ".\n\n"
            "**Isolation Forest**: 150 trees, trained once on 600 *synthetic* samples (seeded), "
            "5 features: failed logins, connection count, bytes out, unique destinations, average packet size. "
            "It flags samples that are unusual relative to that synthetic baseline.\n\n"
            "**Per-device usage baseline**: per-minute average Mbps per device from the collector; "
            "robust z-score against the device's own median (median absolute deviation); needs 30+ minutes of history; "
            "flags (by default) only if above 1 Mbps, at least 4 sigma and 3x the median.\n\n"
            "**Limitations**: the Isolation Forest baseline is not real traffic; packet-metadata features cannot see failed logins "
            "or encrypted content; the usage baseline sees volume only; none of it has been measured on real university traffic.")

with pages[6]:
    import json as _json
    from datetime import datetime as _dt
    all_events = get_security_events(2000)
    st.subheader("Security alerts")
    show_flash()
    if all_events:
        summ = summarize_events(all_events)
        k1, k2, k3, k4 = st.columns(4)
        k1.metric("Open alerts (HIGH/MEDIUM/LOW)", summ["open_actionable"])
        k2.metric("High", summ["by_severity"].get("HIGH", 0))
        k3.metric("Medium", summ["by_severity"].get("MEDIUM", 0))
        k4.metric("All events (incl. informational)", summ["total"])
        timeline = pd.DataFrame(summ["timeline"])
        if timeline[["HIGH", "MEDIUM", "LOW"]].to_numpy().sum() > 0:
            st.markdown("**Alerts per hour, last 24 h (local time)**")
            hour_labels = [item["hour"].astimezone().strftime("%d %H:00") for item in summ["timeline"]]
            st.bar_chart(timeline[["HIGH", "MEDIUM", "LOW"]].set_axis(hour_labels))
        if summ["by_source"]:
            st.caption("By source: " + " · ".join(f"{k} {v}" for k, v in sorted(summ["by_source"].items())))

        frame = pd.DataFrame(all_events)
        f1, f2, f3 = st.columns(3)
        sources = sorted(frame["source"].unique())
        chosen_sources = f1.multiselect("Source", sources, default=sources)
        severities = ["HIGH", "MEDIUM", "LOW", "INFO"]
        chosen_sev = f2.multiselect("Severity", severities, default=["HIGH", "MEDIUM", "LOW"],
                                    help="Informational 'Normal activity' records are hidden by default.")
        statuses = ["OPEN", "ACKNOWLEDGED", "CLOSED"]
        chosen_status = f3.multiselect("Status", statuses, default=statuses)
        shown = frame[frame["source"].isin(chosen_sources) & frame["severity"].isin(chosen_sev)
                      & frame["status"].isin(chosen_status)]
        shown_events = shown.to_dict("records")
        st.caption(f"{len(shown_events)} alert(s) match the filters.")
        if st.checkbox("Group repeated alerts (same source, type and client within 10 minutes)", key="alerts_group"):
            grouped_rows = group_events(shown_events)
            st.dataframe(pd.DataFrame([{
                "Last seen": g["last"], "Count": g["count"], "Severity": g["severity"], "Status": g["status"],
                "Source": g["source"], "Type": g["event_type"], "Client": g["src_ip"], "First seen": g["first"],
            } for g in grouped_rows]), hide_index=True, use_container_width=True)
        else:
            st.dataframe(shown.drop(columns=["features_json"], errors="ignore"), hide_index=True, use_container_width=True)

        ba1, ba2, ba3 = st.columns([2, 2, 3])
        if ba1.button("Acknowledge all shown", disabled=not shown_events):
            bulk_update_event_status([e["id"] for e in shown_events if e["status"] == "OPEN"], "ACKNOWLEDGED")
            st.rerun()
        if ba2.button("Close all shown", disabled=not shown_events):
            bulk_update_event_status([e["id"] for e in shown_events], "CLOSED")
            st.rerun()
        ba3.download_button("Export shown alerts as CSV", shown.to_csv(index=False).encode("utf-8"),
                            "security_alerts.csv", "text/csv")

        st.markdown("**Alert detail**")
        if shown_events:
            options = {f"#{e['id']} · {str(e['timestamp'])[:19]} · {e['event_type']} · {e['src_ip'] or '-'}": e
                       for e in shown_events[:200]}
            chosen = options[st.selectbox("Alert record", list(options))]
            dc1, dc2, dc3, dc4 = st.columns(4)
            dc1.metric("Severity", chosen["severity"])
            dc2.metric("Status", chosen["status"])
            dc3.metric("Source", chosen["source"])
            dc4.metric("Score", f"{chosen['score']:.0f}")
            st.write(chosen["description"] or "(no description)")
            try:
                features = _json.loads(chosen.get("features_json") or "{}")
            except ValueError:
                features = {}
            if features:
                st.json(features, expanded=False)
            new_status = st.selectbox("New status", statuses, index=statuses.index(chosen["status"]) if chosen["status"] in statuses else 0)
            dd1, dd2, dd3 = st.columns(3)
            if dd1.button("Update alert status"):
                update_event_status(chosen["id"], new_status)
                st.rerun()
            if dd2.button("Mark correct detection", key="al_tp"):
                set_event_feedback(chosen["id"], "true_positive")
                st.success("Marked as a correct detection.")
            if dd3.button("Mark false alarm", key="al_fp"):
                set_event_feedback(chosen["id"], "false_positive")
                st.success("Marked as a false alarm.")

        sim_count = sum(1 for e in all_events if e["source"] == "simulation")
        with st.expander(f"Demo data cleanup ({sim_count} simulation event(s))"):
            st.caption("Simulation events come from the built-in scenarios, not real traffic. Close them to hide them from "
                       "the open-alert count, or delete them (only events with source 'simulation' are affected).")
            sc1, sc2 = st.columns(2)
            if sc1.button("Close all simulation events", disabled=not sim_count):
                bulk_update_event_status([e["id"] for e in all_events if e["source"] == "simulation"], "CLOSED")
                st.rerun()
            confirm_delete = sc2.checkbox("I understand this deletes them permanently", key="sim_delete_confirm")
            if sc2.button("Delete simulation events", disabled=not (sim_count and confirm_delete)):
                removed_n = delete_simulation_events()
                flash("success", f"Deleted {removed_n} simulation event(s).")
                st.rerun()
    else:
        st.info("No security alerts recorded.")

    st.subheader("Network report")
    period_label = st.selectbox("Reporting period", ["Last 1 hour", "Last 6 hours", "Last 24 hours", "Last 3 days", "Last 7 days"], index=2)
    hours = {"Last 1 hour": 1, "Last 6 hours": 6, "Last 24 hours": 24, "Last 3 days": 72, "Last 7 days": 168}[period_label]
    report = collect_report_data(hours)
    st.text(build_summary(report))
    d1, d2 = st.columns(2)
    d1.download_button("Download full report (ZIP of CSV files + summary)", build_report_zip(report),
                       f"network_report_{hours}h.zip", "application/zip")
    html_report = build_html_report(
        report, summarize_events(report["data"]["security_events"]), get_wifi_client_usage(AP_IFACE),
        get_top_talkers(utc_since(hours * 3600), AP_IFACE, limit=10), labels, health=health)
    d2.download_button("Download printable report (HTML, print to PDF)", html_report.encode("utf-8"),
                       f"network_report_{hours}h.html", "text/html")

with pages[7]:
    import streamlit as _st_mod
    STATE_ICON = {"Live": "🟢 Live", "Ready": "🟢 Ready", "Not running": "🟡 Not running",
                  "Unavailable": "🔴 Unavailable", "Record only": "⚪ Record only",
                  "Preview only": "⚪ Preview only", "Not implemented": "⚫ Not implemented"}
    st.subheader("Feature status")
    st.caption("Checked against this machine right now, not a fixed list: what is live, what is only a record or preview, "
               "and what is not implemented.")
    env_status = gather_environment(
        collector_running=collector["running"], capture_privilege=has_capture_privilege(),
        model_exists=MODEL_PATH.exists(), suricata=suricata_status("/var/log/suricata/eve.json"),
        dns_sensor=sensor_state())
    st.dataframe(pd.DataFrame([{"Feature": r["Feature"], "State": STATE_ICON.get(r["State"], r["State"]),
                                "Detail": r["Detail"]} for r in feature_status(env_status)]),
                 hide_index=True, use_container_width=True)

    st.subheader("System information")
    details = get_platform_details()
    st.dataframe(pd.DataFrame([{"Item": k.replace("_", " ").title(), "Value": str(v) or "-"} for k, v in details.items()]
                              + [{"Item": "Host name", "Value": socket.gethostname()},
                                 {"Item": "Streamlit", "Value": _st_mod.__version__},
                                 {"Item": "Hotspot interface", "Value": AP_IFACE},
                                 {"Item": "Upstream interface", "Value": UPSTREAM_IFACE or "not detected"}]),
                 hide_index=True, use_container_width=True)

    st.subheader("Database")
    overview_db = db_overview()
    dbm1, dbm2, dbm3 = st.columns(3)
    dbm1.metric("Database size", f"{overview_db['size_bytes'] / 1_000_000:.2f} MB")
    dbm2.metric("Tables", len(overview_db["tables"]))
    dbm3.metric("Total rows", sum(overview_db["tables"].values()))
    st.caption(f"File: {overview_db['path']}")
    with st.expander("Rows per table"):
        st.dataframe(pd.DataFrame([{"Table": k, "Rows": v} for k, v in overview_db["tables"].items()]),
                     hide_index=True, use_container_width=True)
    if st.button("Back up database now"):
        st.success(f"Backup saved: {backup_database()}")
    with st.expander("Clear monitoring / demo data"):
        st.caption("Removes only the selected monitoring data. Devices, labels, the allow-list, usage totals and policies are never "
                   "touched. A backup is made first.")
        clear_labels = {"security_events": "Alerts and alert feedback", "traffic_samples": "Packet metadata",
                        "bandwidth_samples": "Per-client capture measurements",
                        "wifi_usage_samples": "Collector time-series", "access_events": "Allow-list decision history",
                        "dns_observations": "Suspicious-domain lookups"}
        to_clear = st.multiselect("Data to clear", list(CLEARABLE), format_func=lambda k: clear_labels[k], key="clear_groups")
        typed = st.text_input("Type RESET to confirm", key="clear_confirm")
        if st.button("Back up and clear selected data", disabled=not (to_clear and typed.strip() == "RESET")):
            backup_path, deleted_rows = clear_data(to_clear)
            flash("success", f"Backed up to {backup_path}. Deleted rows: " + ", ".join(f"{k} {v}" for k, v in deleted_rows.items()))
            st.rerun()
    show_flash()

    st.subheader("Firewall ruleset preview")
    if platform.system() == "Linux":
        names = [row["name"] for row in interfaces]
        if names:
            iface = st.selectbox("Interface", names, key="firewall_preview_iface")
            cidr = st.text_input("Private lab subnet", "10.42.0.0/24")
            if st.button("Generate nftables preview"):
                try:
                    st.code(generate_ruleset(iface, cidr), language="text")
                    st.caption("Preview only. No firewall rules are applied.")
                except Exception as exc:
                    st.error(str(exc))
    caps = get_platform_capabilities()
    st.subheader("Bandwidth policy management")
    st.info(f"Mode: {caps['mode']} · {caps['reason']}")
    active_names = [row["name"] for row in interfaces if row["is_up"]]
    with st.form("bandwidth_policy_form"):
        target_ip = st.text_input("Client IPv4 address", placeholder="10.42.0.88")
        direction = st.selectbox("Direction", ["Both", "Upload", "Download"])
        limit_mbps = st.number_input("Limit (Mbps)", min_value=1, max_value=10, value=2)
        choices = active_names or ["lab-interface"]
        upload_iface = st.selectbox("WAN egress interface", choices, index=choices.index("wlan1") if "wlan1" in choices else 0)
        download_iface = st.selectbox("LAN egress interface", choices, index=choices.index("wlan0") if "wlan0" in choices else 0)
        authorized = st.checkbox("I own or am authorized to manage this isolated lab network.", key="policy_authorized")
        submitted = st.form_submit_button("Create policy")
        if submitted:
            if not authorized:
                st.error("Confirm authorization before creating a policy.")
            else:
                try:
                    policy = validate_policy(target_ip, upload_iface, download_iface, limit_mbps, direction)
                    policy_id = create_bandwidth_policy(policy)
                    st.success(f"Policy #{policy_id} created. Status: PENDING. No traffic has been changed.")
                    st.rerun()
                except ValueError as exc:
                    st.error(str(exc))
    policies = get_bandwidth_policies()
    if policies:
        st.dataframe(pd.DataFrame(policies), hide_index=True, use_container_width=True)
        policy_ids = [int(row["id"]) for row in policies]
        policy_id = st.selectbox("Select policy", policy_ids)
        selected = next(row for row in policies if int(row["id"]) == policy_id)
        c1, c2, c3 = st.columns(3)
        if c1.button("Approve", disabled=selected["status"] not in {"PENDING", "ROLLED_BACK"}):
            update_bandwidth_policy_status(policy_id, "APPROVED")
            st.rerun()
        if c2.button("Preview commands", disabled=selected["status"] not in {"PENDING", "APPROVED", "PREVIEWED"}):
            normalized = validate_policy(selected["target_ip"], selected["upload_interface"], selected["download_interface"], selected["limit_mbps"], selected["direction"])
            st.code(build_preview(normalized), language="bash" if platform.system() == "Linux" else "powershell")
            if selected["status"] == "APPROVED":
                update_bandwidth_policy_status(policy_id, "PREVIEWED")
        if c3.button("Cancel / rollback record", disabled=selected["status"] == "ROLLED_BACK"):
            update_bandwidth_policy_status(policy_id, "ROLLED_BACK")
            st.rerun()
    st.warning("Important: bandwidth policies are currently administrative records and command previews only. Actual traffic shaping is not enabled in this version. Do not run preview commands on a laptop connected to a campus or dormitory network.")

st.divider()
st.caption(f"University Network Security Lab · {socket.gethostname()} · Metadata-only monitoring")
