# University Network Security Monitoring Lab

A Python/Streamlit prototype for an **authorized, small network lab**. The current build supports local device inventory, bounded packet-metadata capture, short-window per-client IPv4 bandwidth measurement, alert records, a synthetic AI demonstration, Suricata EVE import, and bandwidth-policy review.

> **Deployment status:** This is a lab prototype, not a production university network controller. It does not currently enforce Wi-Fi admission control or apply real bandwidth limits. Do not describe preview-only controls as active enforcement.

## What works in this build

| Area | Current behavior |
|---|---|
| Device inventory | Linux neighbor table + current NetworkManager DHCP leases; Windows ARP table |
| Active discovery | Optional Scapy ARP scan, private IPv4 subnets up to 256 addresses |
| Per-device bandwidth | Bounded 3–30 second IPv4 packet-metadata measurement on a selected interface; upload/download estimates by client IP |
| Threshold alerts | Creates an alert record when a measured upload or download rate reaches the configured threshold in that window |
| Packet monitoring | Bounded IPv4 metadata capture; no payload storage |
| Access control | Application allow-list and decision history only; does not block a Wi-Fi client |
| AI detection | Synthetic scenarios and synthetic Isolation Forest baseline; not validated against real university traffic |
| Suricata | Imports alert events from an existing EVE JSON file; Suricata is installed/configured separately |
| Bandwidth policy | Validate, approve, preview, cancel/rollback the database record; no OS traffic-shaping command is applied |
| Firewall | nftables ruleset preview only; does not change the host firewall |

## Lab topology

For the Kali laptop setup used in the demonstration:

```text
Existing authorized Wi-Fi / Internet
              |
        TP-Link adapter
          wlan1 (STA)
              |
       +--------------+
       | Kali laptop  |  Streamlit dashboard :8501
       | gateway host |
       +--------------+
              |
       Internal Wi-Fi adapter
          wlan0 (AP)
       10.42.0.1/24
              |
    University-Network-Lab
       /      |      \
    Phone   Phone   Test laptop
```

The laptop is a Wi-Fi client on the upstream network and an access point for the isolated lab subnet. It can route/NAT client traffic if NetworkManager sharing and the upstream network permit it. Campus/dormitory networks may prohibit connection sharing or block downstream traffic. Obtain permission before sharing that connection; use a dedicated travel router or isolated lab uplink if policy does not allow it.

The known test addresses from the supplied Kali session were `wlan1 = 10.9.8.220` and `wlan0 = 10.42.0.1`. Addresses can change; verify them on each run.

## Requirements

- Python 3.11+
- Kali Linux or another supported Linux distribution; Windows can run the dashboard, but the current live per-client capture workflow is intended for Linux/Scapy lab testing
- NetworkManager for the documented Kali hotspot workflow
- Two independent Wi-Fi radios for simultaneous upstream-client and hotspot-AP operation (your current setup uses TP-Link `wlan1` and internal `wlan0`)
- Root/capture privileges for Scapy packet capture

## Install

From the repository root (the folder containing `app.py`):

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip iw network-manager iproute2 tcpdump libcap2-bin
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Start the Kali hotspot

First identify the interfaces:

```bash
nmcli -f DEVICE,TYPE,STATE,CONNECTION device status
iw dev
```

For the current topology, `wlan1` is the upstream Wi-Fi client and `wlan0` is the AP. Verify the names rather than assuming they never change.

Connect the upstream adapter to a network you are allowed to share:

```bash
nmcli device wifi list ifname wlan1
nmcli device wifi connect "YOUR_UPSTREAM_WIFI" password "YOUR_WIFI_PASSWORD" ifname wlan1
```

Create the lab hotspot on the second adapter (use a new strong password):

```bash
sudo nmcli device wifi hotspot \
  ifname wlan0 \
  ssid "University-Network-Lab" \
  password "REPLACE_WITH_A_STRONG_LAB_PASSWORD"
```

Verify:

```bash
nmcli connection show --active
ip -4 addr show wlan0
ip route
sysctl net.ipv4.ip_forward
ping -c 4 1.1.1.1
```

NetworkManager's shared mode normally configures the hotspot subnet, DHCP, forwarding, and NAT. Do not add manual NAT/firewall rules until the route and current nftables rules have been inspected. Avoid `nft flush ruleset`, `iptables -F`, or broad qdisc deletion commands.

Connect only authorized test devices to `University-Network-Lab`. On Kali, check the assigned clients:

```bash
ip neigh show dev wlan0
sudo cat /var/lib/NetworkManager/dnsmasq-wlan0.leases
```

The neighbor table shows recently learned IP/MAC neighbors. The DHCP lease file shows addresses assigned by the hotspot; a lease does not prove a device is currently active.

## Run the dashboard

```bash
cd ~/codewithVscode/Python/NetworkSecurity/university-network-security
source .venv/bin/activate
streamlit run app.py --server.address 0.0.0.0 --server.port 8501
```

Open on Kali: `http://localhost:8501`

Open from a device connected to the lab hotspot: `http://10.42.0.1:8501` (replace with the current `wlan0` IPv4 address if it changes).

If the dashboard is reachable but the client has no Internet, local hotspot-to-dashboard connectivity is still working; troubleshoot upstream forwarding separately. Do not assume that an Internet-sharing failure is a Wi-Fi adapter failure.

## Live test procedure

1. Connect one phone to the lab hotspot.
2. Open the dashboard from that phone to generate traffic.
3. In **Devices**, select `wlan0` and choose **Refresh device inventory**. Confirm its IP and MAC against `ip neigh show dev wlan0` and the DHCP lease file.
4. In **Live Bandwidth**, select `wlan0 · 10.42.0.0/24`, authorize capture, and run a 10-second measurement.
5. While the measurement is running, use the phone to download a known test file or run an approved throughput test. Repeat with one device at a time to make attribution easier.
6. Compare the measured upload/download Mbps and inspect any threshold alert under **Alerts & Reports**.
7. Repeat with 2–5 authorized devices and record the test conditions, device IP, direction, time window, and results.
8. In **Access Control**, demonstrate allow-list record creation/revocation, while clearly stating that it is not enforced at the AP.
9. In **System & Policies**, demonstrate bandwidth policy validation, approval, and command preview only. Do not run the preview commands on a shared dormitory/campus network.

### Packet-capture permissions

Scapy capture may require elevated packet-capture permissions. Prefer granting only the required capabilities to the virtual-environment Python interpreter rather than running the entire Streamlit application as root:

```bash
PYTHON_BIN="$(readlink -f .venv/bin/python)"
sudo setcap cap_net_raw,cap_net_admin+eip "$PYTHON_BIN"
getcap "$PYTHON_BIN"
```

After the lab, remove those capabilities if they are no longer needed:

```bash
sudo setcap -r "$(readlink -f .venv/bin/python)"
```

If your distribution or driver does not permit capture on the AP interface, the measurement may return no client traffic. In that case, use a dedicated gateway/router with supported per-client counters rather than claiming the interface-wide measurement is per-device.

## Dashboard sections

- **Overview:** interfaces and recent security events.
- **Devices:** DHCP/neighbor-based local inventory and optional bounded ARP scan.
- **Live Bandwidth:** short-window per-client IPv4 rates and threshold alerts.
- **Access Control:** application allow-list and decision history only.
- **Security Monitoring:** bounded packet metadata capture and Suricata EVE import.
- **AI Detection:** synthetic scenarios and model demonstration.
- **Alerts & Reports:** event review, status updates, CSV export.
- **System & Policies:** platform details, firewall preview, bandwidth policy lifecycle and command preview.

## Run tests

```bash
source .venv/bin/activate
python -m compileall -q .
python -m unittest discover -s tests -v
```

## Troubleshooting

### Phone says “Connected, no Internet”

This message does not by itself mean the hotspot is broken. First try `http://10.42.0.1:8501`. If that opens, local Wi-Fi connectivity works. Then test the upstream route from Kali and check whether the dormitory network allows sharing. A VPN interface can also change routing; inspect `ip route` and `ip rule` before changing anything.

### Phone cannot open the dashboard

```bash
ip -4 addr show wlan0
ss -ltnp | grep 8501
```

Ensure Streamlit listens on `0.0.0.0:8501`, the phone is connected to the lab SSID, and the URL uses the AP-side IP, not the upstream Wi-Fi IP.

### Device not listed

Generate traffic from the phone, then run:

```bash
ip neigh show dev wlan0
sudo cat /var/lib/NetworkManager/dnsmasq-wlan0.leases
```

Client isolation, randomized MAC addresses, stale leases, and driver behavior can affect discovery. The application inventory is not a complete Wi-Fi association database.

## Security and privacy

- Use only networks and devices you own or are explicitly authorized to monitor.
- Use a unique hotspot password and do not commit credentials, `.env` secrets, packet captures, or database files.
- The application stores packet metadata and measurement summaries, not packet payloads.
- Do not collect traffic from unrelated dormitory users. Restrict capture to your own lab interface and test devices.
- MAC addresses can be randomized and are not strong identity credentials.
- Back up the SQLite database before upgrades. Schema updates add columns/tables without deleting existing records.

## Known limitations / next engineering milestones

1. Per-client bandwidth is a short-window packet observation, not a continuous accounting service; validate it against the chosen adapter/driver and a known traffic generator.
2. The threshold alert is a configurable operational signal, not proof of malicious behavior. Add persistence across multiple windows and suppression/cooldown before operational use.
3. AI detection is synthetic-data demonstration only; it needs representative labeled data and measured false-positive/false-negative rates.
4. Suricata must be separately installed, configured, and permissioned.
5. Application allow-list is not Wi-Fi admission control. Real enforcement needs an AP/controller integration or gateway firewall design.
6. Bandwidth policy is preview-only. Actual shaping needs a dedicated gateway, NAT-aware classification, separate upload/download handling, preservation of existing qdiscs, and tested rollback. It is intentionally not enabled in this build.
7. Add authentication, role-based access control, audit logging, and a production database before any shared deployment.

## License

Add the license selected by the project owner before public distribution.
