# Real-World Lab Test Plan

## Purpose

Validate the prototype using only the owner's Kali laptop, its authorized upstream connection, and 1–5 test devices connected to the laptop's `University-Network-Lab` hotspot.

## Topology under test

- Upstream/client adapter: `wlan1` (TP-Link USB Wi-Fi in the current setup)
- Hotspot/AP adapter: `wlan0` (internal Wi-Fi in the current setup)
- Hotspot gateway: `10.42.0.1/24` (verify at runtime)
- Dashboard: TCP `8501`
- Example client previously observed: Redmi Note 12 5G, `10.42.0.88`

## Test cases

| ID | Test | Procedure | Pass criteria |
|---|---|---|---|
| NET-01 | Upstream connectivity | From Kali, ping a public IP and resolve a DNS name | Both tests succeed |
| NET-02 | AP operation | Check `iw dev` and `nmcli device status` | `wlan0` is `type AP`, hotspot active |
| NET-03 | DHCP lease | Connect a test phone; inspect NetworkManager lease file | Client receives an address in hotspot subnet |
| NET-04 | Local dashboard | Open `http://HOTSPOT_GATEWAY:8501` on the phone | Streamlit page loads |
| DEV-01 | Inventory | Refresh Devices page after client generates traffic | Client IP/MAC/hostname appears where exposed by OS |
| BW-01 | Per-client observation | Run a bounded measurement while one client generates test traffic | Client row appears with upload/download rate |
| BW-02 | Threshold alert | Use a controlled test and a suitable threshold | Alert record created when observed rate crosses threshold |
| IDS-01 | Metadata capture | Run bounded packet capture on authorized lab interface | Metadata rows saved without payload |
| AI-01 | Synthetic detection | Run each built-in scenario | Event is recorded; clearly labeled as simulation |
| ACL-01 | Allow-list workflow | Add/check/revoke a test MAC | Application records update; no claim of AP blocking |
| POL-01 | Bandwidth policy | Create, approve, preview, cancel a policy | Policy lifecycle updates; actual speed remains unchanged |
| USE-01 | Station mapping | Connect one phone, generate traffic, open Live Bandwidth | Row shows the phone's MAC, current IP, hostname (if leased), signal |
| USE-02 | Per-device vs aggregate | With only that phone active, compare per-device Mbps with aggregate Mbps | Values track each other closely (background traffic and window timing can differ slightly) |
| USE-03 | Cumulative usage | Download a known-size file (e.g. 50 MB) on the phone | Total download rises by about that size (plus protocol overhead) |
| USE-04 | Disconnect / reconnect | Turn Wi-Fi off on the phone, then on; transfer more data | Status goes Disconnected then Connected; total keeps increasing, not reset |
| USE-05 | Restart persistence | Stop and restart Streamlit | Totals and first-seen are unchanged |
| COL-01 | Collector runs without the browser | Click **Start collector**, close every dashboard tab, use the phone for 2 minutes, reopen the dashboard | Collector shows *Running*; usage history has samples covering the closed period |
| COL-02 | Collector accuracy | Download a known-size file (e.g. 50 MB) with the collector running | Top talkers / daily usage rise by about that size |
| COL-03 | Collector stop | Click **Stop collector** | Status becomes *Stopped*; no new samples appear |
| COL-04 | Sustained alert | Run `python -m monitoring.collector --interface wlan0 --alert-mbps 2 --alert-samples 3`, then stream a video | One *Sustained high bandwidth* event, no repeats inside 5 minutes |
| COL-05 | Per-device charts | Use two phones differently | Each device has its own line; labels match |
| HLT-01 | Health check | Turn off the upstream Wi-Fi, then re-check | Upstream/Internet/DNS rows turn failing; they recover after reconnecting |
| DEV-01 | New-device alert | Join with a phone that is not in the allow-list | One *New Wi-Fi client* MEDIUM event; Overview shows the unlisted-device warning |
| DEV-02 | Label and allow-list | Name the phone and add it to the allow-list | Name shows on every tab; warning disappears; the phone is **not** blocked or admitted differently (record only) |
| DEV-03 | Randomized MAC | Toggle the phone's private-address setting for this Wi-Fi network and reconnect | New MAC appears with *Randomized (private)*; the old one shows disconnected |
| AI-03 | Evaluation | AI Detection -> Run evaluation | Attack detection near 100%, false-positive rate low; rows PASS. Remember this is simulated data |
| AI-04 | Usage baseline learns | Keep the collector running with the phone idle/light for 40+ minutes | State moves from *Learning* to *Normal* |
| AI-05 | Usage baseline flags | After AI-04, stream a video or run a speed test for 5+ minutes | State *Above normal* with a reason such as "averaged X Mbps; usual level Y"; one alert, none repeated within 30 minutes |
| ALR-01 | Alert summary | Generate a few alerts, open Alerts & Reports | Cards and hourly chart match the table; INFO rows hidden by default |
| ALR-02 | Grouping and bulk actions | Tick group repeated alerts; Acknowledge all shown | Repeats collapse with a count; statuses change only for the shown alerts |
| ALR-03 | Demo cleanup | Run simulation scenarios, then Close / Delete simulation events | Only `simulation` events are affected; real alerts remain |
| ALR-04 | Printable report | Download the HTML report, open it, print to PDF | Totals match the dashboard; health, devices, top users, alerts and limitations are present |
| SEC-01 | Capture privilege | Start the dashboard without sudo/setcap | Warning shown, capture button disabled; after setcap it works |
| SEC-02 | Packet summary | Capture 100 packets while the phone browses | Protocol chart and top destinations appear; per-client list shows the phone's IP |
| SEC-03 | Suricata status | Open Security Monitoring with and without Suricata installed / EVE readable | Metrics and advice match reality |
| SEC-04 | Import de-duplication | Import the same EVE file twice | Second import reports 0 new, N skipped |
| SYS-01 | Feature status | Start/stop the collector | The collector row changes between Live and Not running |
| SYS-02 | Backup and clear | Back up, then clear packet metadata | Backup file appears in `data/backups/`; devices, labels, allow-list and usage totals are unchanged |
| PHI-01 | Link checker | Security Monitoring > Link checker: check `https://paypal.com@secure-login[.]top/verify`, then `https://www.google.com` | First: *Likely phishing*, with reasons; second: *No indicators found*. Nothing is opened |
| PHI-02 | Sensor starts | Start the collector with `--dns-source auto` (after setcap, or with the dnsmasq log enabled) | *DNS/SNI sensor* shows **Live** with the method (scapy / log); System tab row shows Live |
| PHI-03 | Test-domain alert | On a phone connected to the hotspot, open `http://phish-test.lab.test` | Within a few seconds a HIGH *Known phishing/malicious domain* alert (source `dns-monitor`) names the phone, its IP and the domain; the page itself does not load |
| PHI-04 | Normal browsing is quiet | Browse Google, YouTube, Facebook, a news site for 5 minutes | No `dns-monitor` alerts; any LOW rows in the recent list are explainable |
| PHI-05 | Alert cooldown | Open the test domain five times in one minute | One alert, `Lookups` count rises; a second alert only after 30 minutes |
| PHI-06 | Allow-list | Add the test domain to the domain allow-list, open it again | No new alert; the stored rows for it are cleared |
| PHI-07 | Private DNS blind spot | Turn on Android *Private DNS* (or Chrome Secure DNS) and repeat PHI-03 | With the Scapy sensor the lookup may still appear via the TLS name; with the log sensor it does not. Record which. This is a known limit, not a bug |
| PHI-08 | Real feed | Download an OpenPhish or URLhaus feed into `data/blocklists/`, reload the dashboard | Blocklist entries count rises; link checker reports *listed in <file>* for a feed URL. Do **not** open real phishing URLs; check them as text only |
| PHI-09 | Message-sending scenario | Send the test link between two phones on the hotspot (and from a phone off the hotspot) | **No alert at send time** (expected: encrypted messages). An alert appears only when the receiving phone opens the link |
| INV-01 | Inventory accuracy | Compare Devices page with `iw dev wlan0 station dump` | Only associated MACs are *Connected*; stale/FAILED/lease-only rows are not |
| RPT-01 | Report | Download the 1 h report after the tests | Summary totals match the usage table; ZIP contains all CSV files |
| AI-02 | Live-capture features | Capture metadata, then Analyze captured traffic | Events appear with source `live-capture`; remember the baseline is synthetic, so ordinary heavy transfers can be flagged |

## Record results

For every run, record date/time, interface names, hotspot subnet, test device, test action, duration, expected result, observed result, and pass/fail. Do not use the dormitory/campus network for disruptive enforcement tests.

## Known boundary

The current application measures packet bytes visible on the selected interface during a short capture window. It does not guarantee complete per-client accounting on every Wi-Fi driver or network topology. Bandwidth enforcement remains disabled. A dedicated gateway/router lab is required before implementing or validating actual speed limits.
