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
from detector.simulator import generate_scenario
from discovery.active_discovery import get_ipv4_networks, scan_network
from discovery.device_discovery import discover_devices
from discovery.interface_scanner import get_network_interfaces
from monitoring.event_processor import process_feature_sample
from monitoring.suricata import read_eve_alerts

st.set_page_config(page_title="University Network Security Lab", page_icon="🛡️", layout="wide")
initialize_database()

st.title("University Network Security Monitoring")
st.caption("Authorized lab network · Device inventory · Traffic visibility · Security events")

interfaces = get_network_interfaces()
devices = get_all_devices()
events = get_security_events()
open_alerts = sum(1 for event in events if event["status"] == "OPEN" and event["severity"] in {"HIGH", "MEDIUM"})

m1, m2, m3, m4 = st.columns(4)
m1.metric("Platform", platform.system())
m2.metric("Active interfaces", sum(1 for item in interfaces if item["is_up"]))
m3.metric("Recorded devices", len(devices))
m4.metric("Open alerts", open_alerts)

pages = st.tabs([
    "Overview", "Devices", "Live Bandwidth", "Access Control",
    "Security Monitoring", "AI Detection", "Alerts & Reports", "System & Policies",
])

with pages[0]:
    st.subheader("Network status")
    st.dataframe(pd.DataFrame([
        {"Interface": item["name"], "Status": "Up" if item["is_up"] else "Down",
         "IPv4": ", ".join(item["ipv4"]), "MAC address": item["mac"] or "—"}
        for item in interfaces
    ]), hide_index=True, use_container_width=True)
    st.subheader("Recent security events")
    if events:
        columns = ["timestamp", "source", "src_ip", "event_type", "severity", "status"]
        st.dataframe(pd.DataFrame(events)[columns], hide_index=True, use_container_width=True)
    else:
        st.info("No security events have been recorded.")
    st.caption("The overview reports records collected by this application; it does not represent a complete view of the upstream university network.")

with pages[1]:
    st.subheader("Connected device inventory")
    st.caption("Inventory combines the local neighbor table with DHCP leases where available. A DHCP lease alone does not prove that a device is online now.")
    networks = get_ipv4_networks()
    available_ifaces = sorted({row["interface"] for row in networks if row.get("interface")})
    if not available_ifaces:
        available_ifaces = [row["name"] for row in interfaces if row["is_up"] and row["name"] != "lo"]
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
        current_devices = [row for row in get_all_devices() if row.get("interface") == selected_iface]
        if current_devices:
            d1, d2 = st.columns(2)
            d1.metric("Device records", len(current_devices))
            d2.metric("Recently reachable", sum(row.get("state") in {"REACHABLE", "DELAY", "PROBE", "PERMANENT"} for row in current_devices))
            display = [{
                "Device name": row.get("hostname") or "Unknown device",
                "IP address": row.get("ip", ""),
                "MAC address": row.get("mac") or "Not reported",
                "Status": row.get("state", "UNKNOWN").replace("_", " ").title(),
                "Interface": row.get("interface", ""),
                "Found by": row.get("source", ""),
                "Last seen (UTC)": row.get("last_seen", ""),
            } for row in current_devices]
            st.dataframe(pd.DataFrame(display), hide_index=True, use_container_width=True)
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
    from monitoring.live_monitor import (
        read_interface_stats, calculate_rates
    )

    st.subheader("Live Network Monitoring")
    st.caption("Automatic 2-second refresh · Interface-level traffic counters")

    live_networks = [
        row for row in get_ipv4_networks()
        if row["interface"] == "wlan0"
    ]

    if not live_networks:
        st.error("wlan0 is not available or has no eligible IPv4 subnet.")
    else:
        selected = live_networks[0]
        iface = selected["interface"]

        st.info(f"Monitoring {iface} · {selected['network']}")

        if "live_previous" not in st.session_state:
            st.session_state.live_previous = None
        if "live_history" not in st.session_state:
            st.session_state.live_history = []
        if "live_devices" not in st.session_state:
            st.session_state.live_devices = []
        if "live_last_discovery" not in st.session_state:
            st.session_state.live_last_discovery = 0

        @st.fragment(run_every="2s")
        def live_panel():
            current = read_interface_stats(iface)
            previous = st.session_state.live_previous

            if previous and previous["interface"] == iface:
                rates = calculate_rates(previous["stats"], current)
            else:
                rates = {"upload_mbps": 0.0, "download_mbps": 0.0}

            st.session_state.live_previous = {
                "interface": iface,
                "stats": current
            }

            now = time.time()
            if now - st.session_state.live_last_discovery >= 10:
                try:
                    found = discover_devices(iface)
                    save_devices(found)
                    st.session_state.live_devices = found
                    st.session_state.live_last_discovery = now
                except Exception as exc:
                    st.warning(f"Device refresh failed: {exc}")

            c1, c2, c3 = st.columns(3)
            c1.metric("Download", f"{rates['download_mbps']:.3f} Mbps")
            c2.metric("Upload", f"{rates['upload_mbps']:.3f} Mbps")
            c3.metric(
                "Known devices",
                len(st.session_state.live_devices)
            )

            st.session_state.live_history.append({
                "Time": time.strftime("%H:%M:%S"),
                "Download": rates["download_mbps"],
                "Upload": rates["upload_mbps"],
            })
            st.session_state.live_history = (
                st.session_state.live_history[-60:]
            )

            st.subheader("Live Bandwidth Graph")
            history = pd.DataFrame(st.session_state.live_history)
            if not history.empty:
                st.line_chart(
                    history.set_index("Time")[["Download", "Upload"]]
                )

            st.subheader("Connected Device Inventory")
            devices_now = st.session_state.live_devices

            if devices_now:
                display = [{
                    "IP Address": d.get("ip", ""),
                    "MAC Address": d.get("mac") or "Unknown",
                    "Hostname": d.get("hostname") or "Unknown",
                    "State": d.get("state", "UNKNOWN"),
                    "Source": d.get("source", ""),
                } for d in devices_now]

                st.dataframe(
                    pd.DataFrame(display),
                    hide_index=True,
                    use_container_width=True
                )
            else:
                st.info("No device records found yet.")

            st.caption(
                "Interface-level bandwidth is aggregate traffic, "
                "not per-device bandwidth. Device records are refreshed "
                "every 10 seconds. DHCP leases do not prove current presence."
            )

        live_panel()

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
    st.subheader("Packet metadata and IDS events")
    st.caption("Capture is opt-in and bounded. Only IPv4 metadata is stored; payload contents are not saved.")
    active_names = [row["name"] for row in interfaces if row["is_up"]]
    if active_names:
        iface = st.selectbox("Capture interface", active_names, index=active_names.index("wlan0") if "wlan0" in active_names else 0)
        packet_count = st.slider("Maximum packets", 10, 500, 100, 10)
        authorized = st.checkbox("I am authorized to capture metadata on this interface.", key="packet_capture_authorized")
        if st.button("Capture packet metadata", disabled=not authorized):
            try:
                from monitoring.packet_monitor import capture_metadata
                captured = capture_metadata(iface, packet_count, 20)
                with get_connection() as db:
                    db.executemany("INSERT INTO traffic_samples(timestamp,interface,src_ip,dst_ip,protocol,packet_length) VALUES(?,?,?,?,?,?)",
                                   [(row["timestamp"], row["interface"], row["src_ip"], row["dst_ip"], row["protocol"], row["packet_length"]) for row in captured])
                st.success(f"Captured {len(captured)} metadata record(s).")
                if captured:
                    st.dataframe(pd.DataFrame(captured), hide_index=True, use_container_width=True)
            except Exception as exc:
                st.error(f"Capture failed: {exc}")
    st.subheader("Import Suricata alerts")
    eve_path = st.text_input("Suricata EVE JSON file", value="/var/log/suricata/eve.json")
    if st.button("Import alert events"):
        imported = read_eve_alerts(eve_path)
        for event in imported:
            save_security_event(event)
        st.success(f"Imported {len(imported)} alert event(s).")
    with get_connection() as db:
        traffic = [dict(row) for row in db.execute("SELECT * FROM traffic_samples ORDER BY id DESC LIMIT 200")]
    if traffic:
        st.subheader("Recent packet metadata")
        st.dataframe(pd.DataFrame(traffic), hide_index=True, use_container_width=True)

with pages[5]:
    st.subheader("Detection demonstration")
    st.info("The Isolation Forest model uses synthetic baseline data. These scenarios demonstrate the workflow; they are not validated real-world detection results.")
    scenario = st.selectbox("Test scenario", ["Normal activity", "Brute-force simulation", "Unusual data transfer", "Port / destination sweep simulation"])
    if st.button("Run detection scenario"):
        try:
            sample = generate_scenario(scenario)
            result, generated = process_feature_sample(sample)
            st.json({"features": sample["features"], "analysis": result})
            st.success(f"Recorded {len(generated)} event(s).")
        except Exception as exc:
            st.error(str(exc))

with pages[6]:
    st.subheader("Security alerts")
    if events:
        frame = pd.DataFrame(get_security_events())
        st.dataframe(frame, hide_index=True, use_container_width=True)
        event_ids = [int(row["id"]) for row in events]
        selected_id = st.selectbox("Alert record", event_ids)
        new_status = st.selectbox("New status", ["OPEN", "ACKNOWLEDGED", "CLOSED"])
        if st.button("Update alert status"):
            update_event_status(selected_id, new_status)
            st.success("Alert status updated.")
            st.rerun()
        st.download_button("Export alerts as CSV", frame.to_csv(index=False).encode("utf-8"), "security_alerts.csv", "text/csv")
    else:
        st.info("No security alerts recorded.")

with pages[7]:
    st.subheader("System information")
    st.json(get_platform_details())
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
