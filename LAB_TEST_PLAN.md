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

## Record results

For every run, record date/time, interface names, hotspot subnet, test device, test action, duration, expected result, observed result, and pass/fail. Do not use the dormitory/campus network for disruptive enforcement tests.

## Known boundary

The current application measures packet bytes visible on the selected interface during a short capture window. It does not guarantee complete per-client accounting on every Wi-Fi driver or network topology. Bandwidth enforcement remains disabled. A dedicated gateway/router lab is required before implementing or validating actual speed limits.
