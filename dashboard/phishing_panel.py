"""Streamlit panel for the phishing / malicious-domain monitor (Security Monitoring tab)."""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import streamlit as st

from core.database import (
    add_domain_allow, delete_dns_observations_for_domain, get_dns_observations, get_domain_allowlist,
    remove_domain_allow, save_security_event, utc_since,
)
from detector.phishing import (
    ALERT_MIN_SCORE, BLOCKLIST_DIR, BRANDS_FILE, check_url, get_blocklist, rdap_age_days, score_domain,
)
from monitoring.dns_monitor import DEFAULT_LOG, build_event, log_setup_commands, sensor_state

SETCAP = 'sudo setcap cap_net_raw,cap_net_admin=eip "$(readlink -f "$(which python3)")"'
SEVERITY_ICON = {"HIGH": "🔴 HIGH", "MEDIUM": "🟠 MEDIUM", "LOW": "🟡 LOW", "INFO": "⚪ INFO"}


def _local(timestamp):
    try:
        return (pd.Timestamp(timestamp).tz_convert(datetime.now().astimezone().tzinfo)
                .strftime("%Y-%m-%d %H:%M:%S"))
    except (ValueError, TypeError):
        return str(timestamp)[:19]


def _why(reasons_json):
    try:
        return "; ".join(r["reason"] for r in json.loads(reasons_json) if r.get("points", 0) > 0)[:300]
    except (ValueError, TypeError):
        return ""


def _notice(kind, text):
    st.session_state["dns_notice"] = (kind, text)


def _show_notice():
    message = st.session_state.pop("dns_notice", None)
    if message:
        getattr(st, message[0])(message[1])


def render(who):
    """`who(mac, hostname)` returns a friendly device name. Notices use their own session key so they
    never swallow the messages of other tabs."""
    st.subheader("Phishing / malicious-domain monitor")
    st.caption(
        "Encrypted chat messages cannot be read from the network, so this cannot see a phishing link being **sent**. "
        "It watches the moment a phone **looks up or connects to** a domain (DNS / TLS server name) and scores "
        "the name. Only domain names are used; page content and passwords are never visible or stored. "
        "Blind spots: Private DNS / DoH, VPN, mobile data, QUIC, and links opened on another device.")

    state = sensor_state()
    blocklist = get_blocklist()
    s1, s2, s3, s4 = st.columns(4)
    s1.metric("DNS/SNI sensor", state["state"], help=state["detail"])
    s2.metric("Method", state["method"] or "-")
    s3.metric("Lookups seen", state["queries"] if state["state"] == "Live" else "-",
              help="All lookups processed since the collector started (most are normal sites).")
    s4.metric("Blocklist entries", f"{len(blocklist):,}",
              help="Domains + URLs loaded from data/blocklists/. The built-in heuristics work without any list.")
    if state["state"] == "Live":
        st.success(state["detail"])
    elif state["state"] == "Unavailable":
        st.error(f"No sensor could start. {state['detail']} Open **Setup** below.")
    else:
        st.warning("The sensor runs inside the background collector. Start it in the **Live Bandwidth** tab "
                   "(\"Start collector\"), then open **Setup** below if it reports Unavailable.")
    _show_notice()

    @st.fragment(run_every="5s")
    def recent_panel():
        st.markdown("**Recent suspicious lookups**  ·  `source = dns-monitor` alerts appear in *Alerts & Reports*")
        window = st.selectbox("Show", ["Last hour", "Last 24 hours", "Last 7 days", "All stored"], index=1,
                              key="dns_window")
        seconds = {"Last hour": 3600, "Last 24 hours": 86400, "Last 7 days": 604800, "All stored": None}[window]
        rows = get_dns_observations(300, 30, utc_since(seconds) if seconds else None)
        if not rows:
            st.info("No suspicious lookups in this period. Normal sites score below 30 and are not stored. "
                    "To see the pipeline work, open the lab test domain (see the blocklist section) from a phone "
                    "on the hotspot, or use the simulated lookup below.")
            return
        frame = pd.DataFrame([{
            "Last seen": _local(r["last_seen"]), "Device": who(r["mac"], r["hostname"]) if r["mac"] else r["client_ip"],
            "Client IP": r["client_ip"], "Domain": r["domain"], "Score": r["score"],
            "Severity": SEVERITY_ICON.get(r["severity"], r["severity"]),
            "Listed": "yes" if r["blocklisted"] else "", "Why": _why(r["reasons_json"]),
            "Lookups": r["hits"], "Via": "SNI" if r["method"] == "sni" else "DNS"} for r in rows])
        st.dataframe(frame, hide_index=True, use_container_width=True)
        st.caption(f"Score {ALERT_MIN_SCORE}+ raises an alert (30-{ALERT_MIN_SCORE - 1} is recorded only). Scores are clues, "
                   "not proof: a high score means *look at this*, not *this person was phished*.")

    recent_panel()

    with st.expander("Mark a domain as safe / remove a false alarm"):
        recent = [r["domain"] for r in get_dns_observations(100, 30)]
        a1, a2 = st.columns([3, 2])
        picked = a1.selectbox("From recent lookups", [""] + sorted(set(recent)), key="dns_pick")
        typed = a2.text_input("...or type a domain", key="dns_allow_typed", placeholder="portal.myuniversity.edu")
        note = st.text_input("Note (optional)", key="dns_allow_note", placeholder="campus portal")
        domain = (typed or picked).strip()
        if st.button("Add to domain allow-list", disabled=not domain):
            try:
                added = add_domain_allow(domain, note)
                removed = delete_dns_observations_for_domain(added)
                _notice("success", f"{added} will no longer be scored (subdomains too). Cleared {removed} stored lookup(s).")
                st.rerun()
            except ValueError as exc:
                st.error(str(exc))
        allowed = get_domain_allowlist()
        if allowed:
            st.dataframe(pd.DataFrame(allowed)[["domain", "note", "created_at"]], hide_index=True,
                         use_container_width=True)
            remove = st.multiselect("Remove from allow-list", [r["domain"] for r in allowed], key="dns_allow_remove")
            if st.button("Remove selected", disabled=not remove):
                for item in remove:
                    remove_domain_allow(item)
                st.rerun()
        else:
            st.caption("The domain allow-list is empty.")

    st.markdown("**Link checker**  ·  paste a link or domain; it is analysed as text and **never opened**")
    link = st.text_input("Link or domain", key="url_check_input",
                         placeholder="https://secure-paypal-login.example.top/verify  (defanged hxxp / [.] is fine)")
    lookup_age = st.checkbox("Also look up how old the domain is (sends the domain name to rdap.org; needs internet)",
                             key="url_check_age")
    if st.button("Check link", disabled=not link.strip()):
        try:
            age, age_error = (rdap_age_days(link.split("//")[-1].split("/")[0].split("@")[-1].split(":")[0])
                              if lookup_age else (None, ""))
            result = check_url(link, allowlist={r["domain"] for r in get_domain_allowlist()}, age_days=age)
            st.session_state["url_result"] = (result, age, age_error, lookup_age)
        except ValueError as exc:
            st.session_state.pop("url_result", None)
            st.error(str(exc))
    if "url_result" in st.session_state:
        result, age, age_error, asked_age = st.session_state["url_result"]
        r1, r2, r3 = st.columns(3)
        r1.metric("Verdict", result["verdict"])
        r2.metric("Score", f"{result['score']} / 100")
        r3.metric("Host", result["host"] or "-")
        st.progress(result["score"] / 100)
        if result["score"] >= 70:
            st.error("Do not open this link or enter anything on it.")
        elif result["score"] >= ALERT_MIN_SCORE:
            st.warning("Suspicious. Do not enter passwords or codes; confirm with the sender another way.")
        elif result["score"] >= 30:
            st.info("Some indicators. Be careful, but nothing conclusive.")
        else:
            st.success("No indicators found. This does not prove the link is safe.")
        if asked_age and age is None:
            st.caption(f"Domain age not available: {age_error}")
        elif age is not None:
            st.caption(f"Domain age: {age} day(s) (RDAP).")
        st.dataframe(pd.DataFrame([{"Points": r["points"], "Reason": r["reason"]} for r in result["reasons"]]),
                     hide_index=True, use_container_width=True)
        st.caption(f"Registrable domain: `{result['registrable'] or '-'}`"
                   + (f" · listed in `{result['blocklist_source']}`" if result["blocklisted"] else " · not in your blocklists"))

    with st.expander("Blocklists and brand list"):
        st.markdown(f"Feed files go in `{BLOCKLIST_DIR.relative_to(BLOCKLIST_DIR.parents[1])}/`; they are reloaded when they change. "
                    "Nothing is downloaded by the project; fetch free feeds yourself (OpenPhish, URLhaus, PhishTank - "
                    "see the README in that folder).")
        if blocklist.sources:
            st.dataframe(pd.DataFrame([{
                "File": s["file"], "Domains": s["domains"], "URLs": s["urls"],
                "Modified": datetime.fromtimestamp(s["modified"]).strftime("%Y-%m-%d %H:%M")} for s in blocklist.sources]),
                hide_index=True, use_container_width=True)
        else:
            st.info("No blocklist files loaded. Heuristic scoring still works.")
        st.markdown(f"Extra protected names (your university, local banks): edit `data/{BRANDS_FILE.name}`.")
        st.markdown("**Safe demo:** open `http://phish-test.lab.test` in a phone browser on the hotspot. The page will not load "
                    "(`.test` can never exist) but the lookup is listed in `lab_test.txt`, so you should see an alert here.")
        if st.button("Send a simulated lookup (no phone needed)", key="dns_sim"):
            result = score_domain("phish-test.lab.test")
            if result["score"] < ALERT_MIN_SCORE:
                result = score_domain("paypal-secure-login.xyz")
            event = build_event("10.42.0.250", "", "", "simulated phone", result["host"], result, "dns",
                                datetime.now(timezone.utc).isoformat(timespec="seconds"))
            event["source"] = "simulation"
            event["description"] = "[Simulation] " + event["description"]
            save_security_event(event)
            _notice("success", f"Saved a simulated alert for {result['host']} (source = simulation; "
                               "removed by 'Delete simulation events').")
            st.rerun()

    with st.expander("Setup: turn the sensor on"):
        st.markdown("The collector starts the sensor automatically (`--dns-source auto`): **Scapy** if it has capture "
                    "permission, otherwise the **dnsmasq log**. Pick one:")
        st.markdown("**A. Scapy sensor (sees DNS and TLS names).** Needs the same permission as packet capture:")
        st.code(SETCAP, language="bash")
        st.caption("Restart the collector afterwards. If the conda Python fails to start after setcap, undo with "
                   "`sudo setcap -r \"$(readlink -f \"$(which python3)\")\"` and run the collector with sudo instead.")
        st.markdown("**B. dnsmasq log (needs no root for the collector).** Makes the hotspot's DNS server log lookups:")
        st.code(log_setup_commands(DEFAULT_LOG), language="bash")
        try:
            stat = os.stat(DEFAULT_LOG)
            readable = os.access(DEFAULT_LOG, os.R_OK)
            st.caption(f"`{DEFAULT_LOG}`: {'readable' if readable else 'NOT readable by this user'}, {stat.st_size:,} bytes, "
                       f"modified {datetime.fromtimestamp(stat.st_mtime).strftime('%H:%M:%S')}.")
        except OSError:
            st.caption(f"`{DEFAULT_LOG}` does not exist yet.")
        st.warning("A DNS log records which sites each phone looks up. Use it only on a lab network, tell the people "
                   "who connect, and delete the log when the demo is over. Terminal: "
                   "`python -m monitoring.collector --interface wlan0 --dns-source both`")
