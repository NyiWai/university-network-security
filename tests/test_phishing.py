import json
import os
import socket
import ssl
import struct
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import core.database as database
from core import db_tools
from detector import phishing
from detector.phishing import (
    Blocklist, analyze, check_url, get_blocklist, load_blocklists, parse_link, refang, registrable_domain,
    score_domain, osa_distance, rdap_age_days, is_ignorable,
)
from monitoring import collector, dns_monitor
from monitoring.dns_monitor import (
    DnsMonitor, LogTail, extract_sni, parse_dnsmasq_line, parse_scapy_packet, sensor_state, build_event,
)

NOW = datetime(2026, 12, 14, 5, 0, 0, tzinfo=timezone.utc)
NOW_ISO = NOW.isoformat(timespec="seconds")
NO_LIST = Blocklist()


class TempDb(unittest.TestCase):
    def setUp(self):
        self._orig = database.DB_PATH
        self._tmp = tempfile.TemporaryDirectory()
        database.DB_PATH = Path(self._tmp.name) / "t.db"
        database.initialize_database()

    def tearDown(self):
        database.DB_PATH = self._orig
        self._tmp.cleanup()


def score(domain, **kw):
    return score_domain(domain, blocklist=kw.pop("blocklist", NO_LIST), **kw)


class HelperTests(unittest.TestCase):
    def test_registrable_domain_handles_two_part_suffixes(self):
        self.assertEqual(registrable_domain("a.b.example.com"), "example.com")
        self.assertEqual(registrable_domain("login.bank.co.id"), "bank.co.id")
        self.assertEqual(registrable_domain("example.com"), "example.com")

    def test_edit_distance_counts_swaps_once(self):
        self.assertEqual(osa_distance("microsoft", "mircosoft"), 1)
        self.assertEqual(osa_distance("paypal", "paypal"), 0)
        self.assertEqual(osa_distance("facebook", "facebok"), 1)

    def test_refang_and_parse(self):
        self.assertEqual(refang("hxxps://evil[.]example[.]test/x"), "https://evil.example.test/x")
        info = parse_link("https://user:pw@Evil.Example.test:8443/a/b?c=1")
        self.assertEqual((info["host"], info["port"], info["userinfo"], info["path"]),
                         ("evil.example.test", 8443, True, "/a/b"))
        self.assertFalse(parse_link("example.com/login")["explicit_scheme"])
        with self.assertRaises(ValueError):
            parse_link("   ")
        with self.assertRaises(ValueError):
            parse_link("http://")

    def test_ignorable_names(self):
        for name in ("1.0.42.10.in-addr.arpa", "printer.local", "localhost", "_dns.resolver.arpa", "10.42.0.1",
                     "router.lan", "singlelabel"):
            self.assertTrue(is_ignorable(name), name)
        self.assertFalse(is_ignorable("example.com"))


class ScoringTests(unittest.TestCase):
    LEGIT = ["google.com", "mail.google.com", "www.google.co.id", "facebook.com", "graph.facebook.com",
             "login.microsoftonline.com", "apple-dns.net", "pineapple.com", "github.com", "wikipedia.org",
             "stackoverflow.com", "d111111abcdef8.cloudfront.net", "fbcdn.net", "whatsapp.net", "telegram.org",
             "t.me", "example.com", "university.edu", "my-login-page.herokuapp.com", "myclass.github.io",
             "pool.ntp.org", "connectivitycheck.gstatic.com", "play.googleapis.com", "bit.ly"]

    def test_common_legitimate_domains_score_zero_or_low(self):
        for domain in self.LEGIT:
            result = score(domain)
            self.assertLess(result["score"], phishing.ALERT_MIN_SCORE, f"{domain}: {result['reasons']}")

    def test_obvious_phishing_names_alert(self):
        for domain in ("paypal-secure-login.xyz", "faceb00k-login.com", "login.microsoftonline.com.evil.top",
                       "netflix-account-update.click", "kbzpay-bonus.top", "amazon.com.evil.ru", "paypa1.com",
                       "xn--pypal-4ve.com", "instagram-help.support", "appleid-verify.com", "gmai1.com"):
            result = score(domain)
            self.assertGreaterEqual(result["score"], phishing.ALERT_MIN_SCORE, f"{domain}: {result['reasons']}")
            self.assertIn(result["severity"], {"MEDIUM", "HIGH"})

    def test_brand_on_free_hosting_alerts_but_plain_free_hosting_does_not(self):
        self.assertGreaterEqual(score("secure-paypal.herokuapp.com")["score"], 45)
        self.assertGreaterEqual(score("paypal-login.github.io")["score"], 45)
        self.assertLess(score("my-portfolio.github.io")["score"], 30)

    def test_common_word_brands_need_extra_evidence(self):
        self.assertLess(score("apple-farm.com")["score"], 45)
        self.assertLess(score("zoom-lens.com")["score"], 45)
        self.assertGreaterEqual(score("apple-verify.com")["score"], 45)
        self.assertGreaterEqual(score("amazon-gift-claim.top")["score"], 45)

    def test_lookalike_characters_are_explained(self):
        result = score("faceb00k.com")
        self.assertTrue(any("look-alike" in r["reason"] for r in result["reasons"]))

    def test_random_name_is_recorded_but_not_alerted(self):
        result = score("a8f3k2j9x7q1w5z0.com")
        self.assertTrue(phishing.RECORD_MIN_SCORE <= result["score"] < phishing.ALERT_MIN_SCORE)

    def test_domain_age_adds_to_score(self):
        base = score("secure-account-help.top")["score"]
        self.assertGreater(score("secure-account-help.top", age_days=2)["score"], base)
        self.assertEqual(score("secure-account-help.top", age_days=4000)["score"], base)

    def test_allowlist_wins_over_everything_including_subdomains(self):
        self.assertEqual(score("paypa1.com", allowlist={"paypa1.com"})["score"], 0)
        self.assertEqual(score("x.paypa1.com", allowlist={"paypa1.com"})["score"], 0)
        bl = Blocklist()
        bl.domains["paypa1.com"] = "feed.txt"
        self.assertEqual(score("paypa1.com", blocklist=bl, allowlist={"paypa1.com"})["score"], 0)

    def test_extra_brands_file_protects_a_university(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "brands.txt"
            path.write_text("myuniversity: myuni | myuniversity.edu\n", encoding="utf-8")
            brands = phishing.get_brands(path)
            self.assertGreaterEqual(analyze("myuniversity-login.top", blocklist=NO_LIST, brands=brands)["score"], 45)
            self.assertEqual(analyze("portal.myuniversity.edu", blocklist=NO_LIST, brands=brands)["score"], 0)
            self.assertGreaterEqual(analyze("myuni-wifi-verify.com", blocklist=NO_LIST, brands=brands)["score"], 45)

    def test_severity_bands(self):
        self.assertEqual(phishing.severity_for(95), "HIGH")
        self.assertEqual(phishing.severity_for(50), "MEDIUM")
        self.assertEqual(phishing.severity_for(32), "LOW")
        self.assertEqual(phishing.severity_for(5), "INFO")


class UrlCheckTests(unittest.TestCase):
    def test_userinfo_trick_is_high(self):
        result = check_url("https://paypal.com@evil.xyz/login", blocklist=NO_LIST)
        self.assertEqual(result["host"], "evil.xyz")
        self.assertGreaterEqual(result["score"], 70)

    def test_defanged_link_is_understood(self):
        result = check_url("hxxps://secure-bank[.]top/verify", blocklist=NO_LIST)
        self.assertEqual(result["host"], "secure-bank.top")
        self.assertGreater(result["score"], 20)

    def test_non_web_schemes_are_flagged(self):
        self.assertGreaterEqual(check_url("javascript:alert(1)", blocklist=NO_LIST)["score"], 70)

    def test_shortener_only_counts_in_url_mode(self):
        self.assertEqual(score("bit.ly")["score"], 0)
        self.assertGreaterEqual(check_url("https://bit.ly/3abc", blocklist=NO_LIST)["score"], 20)

    def test_brand_page_on_free_hosting_path(self):
        self.assertGreaterEqual(check_url("https://sites.google.com/view/paypal-login", blocklist=NO_LIST)["score"], 45)
        self.assertEqual(check_url("https://sites.google.com/view/my-class-notes", blocklist=NO_LIST)["score"], 0)

    def test_raw_ip_and_port(self):
        result = check_url("http://203.0.113.9:8080/login", blocklist=NO_LIST)
        self.assertGreaterEqual(result["score"], 35)

    def test_official_site_search_page_is_clean(self):
        self.assertEqual(check_url("https://www.google.com/search?q=paypal", blocklist=NO_LIST)["score"], 0)

    def test_rdap_age_parses_and_reports_errors(self):
        reg = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat().replace("+00:00", "Z")
        body = json.dumps({"events": [{"eventAction": "registration", "eventDate": reg}]}).encode()
        days, err = rdap_age_days("a.example.com", opener=lambda url, t: body)
        self.assertEqual((days, err), (10, ""))
        def boom(url, t):
            raise OSError("no internet")
        days, err = rdap_age_days("example.com", opener=boom)
        self.assertIsNone(days)
        self.assertIn("no internet", err)


class BlocklistTests(unittest.TestCase):
    def make(self, files):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for name, text in files.items():
            (Path(tmp.name) / name).write_text(text, encoding="utf-8")
        return Path(tmp.name)

    def test_parses_all_supported_formats(self):
        directory = self.make({
            "plain.txt": "# comment\nbad-one.test\n\n*.bad-two.test\n",
            "hosts.hosts": "0.0.0.0 bad-three.test\n127.0.0.1 localhost\n",
            "openphish.txt": "https://bad-four.test/login.php\nhttps://bad-five.test/\n",
            "phishtank.csv": 'phish_id,url,phish_detail_url\n1,"https://bad-six.test/a/b",http://x\n',
            "README.txt": "bad-readme.test\n",
        })
        bl = load_blocklists(directory)
        for domain in ("bad-one.test", "bad-two.test", "bad-three.test", "bad-four.test", "bad-five.test",
                       "bad-six.test"):
            self.assertIsNotNone(bl.match_domain(domain), domain)
        self.assertIsNone(bl.match_domain("bad-readme.test"))
        self.assertIsNone(bl.match_domain("localhost"))
        self.assertIsNotNone(bl.match_url("https://bad-four.test/login.php"))
        self.assertEqual({s["file"] for s in bl.sources}, {"plain.txt", "hosts.hosts", "openphish.txt", "phishtank.csv"})

    def test_subdomains_of_blocked_domain_match_but_not_the_reverse(self):
        directory = self.make({"a.txt": "evil.test\n"})
        bl = load_blocklists(directory)
        self.assertIsNotNone(bl.match_domain("login.evil.test"))
        self.assertIsNone(bl.match_domain("notevil.test"))
        self.assertIsNone(bl.match_domain("test"))

    def test_url_on_shared_host_does_not_block_whole_host(self):
        directory = self.make({"feed.txt": "https://sites.google.com/view/badpage\n"
                                           "https://someone.herokuapp.com/phish\n"
                                           "https://www.google.com/amp/evil\n"})
        bl = load_blocklists(directory)
        self.assertIsNone(bl.match_domain("sites.google.com"))
        self.assertIsNone(bl.match_domain("someone.herokuapp.com"))
        self.assertIsNone(bl.match_domain("www.google.com"))
        self.assertIsNotNone(bl.match_url("https://sites.google.com/view/badpage"))

    def test_blocklisted_domain_scores_high_with_source(self):
        directory = self.make({"urlhaus.txt": "totally-new-domain-xyz.test\n"})
        result = score_domain("a.totally-new-domain-xyz.test", blocklist=load_blocklists(directory))
        self.assertTrue(result["blocklisted"])
        self.assertEqual(result["blocklist_source"], "urlhaus.txt")
        self.assertGreaterEqual(result["score"], 90)
        self.assertEqual(result["severity"], "HIGH")

    def test_cache_reloads_when_a_file_changes(self):
        directory = self.make({"a.txt": "one.test\n"})
        first = get_blocklist(directory)
        self.assertIsNotNone(first.match_domain("one.test"))
        self.assertIs(get_blocklist(directory), first)
        time.sleep(0.01)
        (directory / "b.txt").write_text("two.test\n", encoding="utf-8")
        self.assertIsNotNone(get_blocklist(directory).match_domain("two.test"))

    def test_missing_directory_is_empty(self):
        self.assertEqual(len(load_blocklists("/nonexistent/dir")), 0)

    def test_bundled_lab_test_list_loads(self):
        bl = load_blocklists(phishing.BLOCKLIST_DIR)
        self.assertIsNotNone(bl.match_domain("phish-test.lab.test"))
        self.assertGreaterEqual(score_domain("phish-test.lab.test", blocklist=bl)["score"], 90)


class DatabaseTests(TempDb):
    def test_allowlist_roundtrip_and_validation(self):
        self.assertEqual(database.add_domain_allow(" Example.EDU. ", "campus"), "example.edu")
        self.assertEqual([r["domain"] for r in database.get_domain_allowlist()], ["example.edu"])
        with self.assertRaises(ValueError):
            database.add_domain_allow("not a domain")
        with self.assertRaises(ValueError):
            database.add_domain_allow("https://x.com/path")
        self.assertEqual(database.remove_domain_allow("example.edu"), 1)
        self.assertEqual(database.get_domain_allowlist(), [])

    def test_observation_alert_cooldown_and_hits(self):
        kw = dict(score=80, severity="HIGH", registrable="evil.test")
        t0 = NOW_ISO
        self.assertTrue(database.record_dns_observation("10.42.0.88", "evil.test", now=t0, **kw))
        self.assertFalse(database.record_dns_observation("10.42.0.88", "evil.test", now=(NOW + timedelta(minutes=5)).isoformat(timespec="seconds"), hits=3, **kw))
        self.assertTrue(database.record_dns_observation("10.42.0.88", "evil.test", now=(NOW + timedelta(minutes=31)).isoformat(timespec="seconds"), **kw))
        # different client is its own pair
        self.assertTrue(database.record_dns_observation("10.42.0.99", "evil.test", now=t0, **kw))
        rows = database.get_dns_observations()
        self.assertEqual(len(rows), 2)
        row = next(r for r in rows if r["client_ip"] == "10.42.0.88")
        self.assertEqual(row["hits"], 5)

    def test_low_score_is_recorded_without_alert(self):
        self.assertFalse(database.record_dns_observation("10.42.0.5", "meh.test", score=32, severity="LOW", now=NOW_ISO))
        self.assertEqual(len(database.get_dns_observations(min_score=30)), 1)

    def test_find_client_and_clear_group(self):
        database.update_wifi_client_usage([{"mac": "c2:bc:23:e3:37:5a", "rx_bytes": 1, "tx_bytes": 1}], "wlan0",
                                          {"c2:bc:23:e3:37:5a": "10.42.0.88"}, {"c2:bc:23:e3:37:5a": "Redmi"})
        self.assertEqual(database.find_client_by_ip("10.42.0.88"), ("c2:bc:23:e3:37:5a", "Redmi"))
        self.assertEqual(database.find_client_by_ip("10.9.9.9"), ("", ""))
        database.record_dns_observation("10.42.0.88", "evil.test", score=80, severity="HIGH", now=NOW_ISO)
        _backup, deleted = db_tools.clear_data(["dns_observations"])
        self.assertEqual(deleted["dns_observations"], 1)
        self.assertEqual(database.get_dns_observations(), [])
        self.assertEqual(database.delete_dns_observations_for_domain("x.test"), 0)


class ParsingTests(unittest.TestCase):
    def test_dnsmasq_lines(self):
        line = "Dec 14 12:00:01 dnsmasq[1234]: query[A] Faceb00k-Login.example.test. from 10.42.0.88"
        self.assertEqual(parse_dnsmasq_line(line), ("10.42.0.88", "faceb00k-login.example.test"))
        self.assertEqual(parse_dnsmasq_line("dnsmasq[1]: query[AAAA] x.test from fe80::1"), ("fe80::1", "x.test"))
        self.assertIsNone(parse_dnsmasq_line("dnsmasq[1]: query[PTR] 1.0.42.10.in-addr.arpa from 10.42.0.88"))
        self.assertIsNone(parse_dnsmasq_line("dnsmasq[1]: reply x.test is 1.2.3.4"))
        self.assertIsNone(parse_dnsmasq_line("garbage"))

    def test_extract_sni_from_a_real_client_hello(self):
        ctx = ssl.create_default_context()
        inb, outb = ssl.MemoryBIO(), ssl.MemoryBIO()
        obj = ctx.wrap_bio(inb, outb, server_hostname="login.Example-Phish.test")
        try:
            obj.do_handshake()
        except ssl.SSLWantReadError:
            pass
        hello = outb.read()
        self.assertEqual(extract_sni(hello), "login.example-phish.test")
        for cut in (0, 3, 6, 45, 80):
            self.assertIsNone(extract_sni(hello[:cut]))      # cut-off records never raise
        extract_sni(hello[:200])
        self.assertIsNone(extract_sni(b"GET / HTTP/1.1\r\n"))
        self.assertIsNone(extract_sni(os.urandom(300)))

    def test_scapy_packet_parsing(self):
        from scapy.all import DNS, DNSQR, IP, TCP, UDP, Raw, ICMP
        query = IP(src="10.42.0.88", dst="10.42.0.1") / UDP(sport=5353, dport=53) / DNS(rd=1, qd=DNSQR(qname="Evil.Test."))
        self.assertEqual(parse_scapy_packet(query), ("10.42.0.88", "evil.test", "dns"))
        response = IP(src="10.42.0.1", dst="10.42.0.88") / UDP(sport=53, dport=5353) / DNS(qr=1, qd=DNSQR(qname="evil.test"))
        self.assertIsNone(parse_scapy_packet(response))
        ptr = IP(src="10.42.0.88") / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname="1.0.42.10.in-addr.arpa", qtype="PTR"))
        self.assertIsNone(parse_scapy_packet(ptr))
        icmp = IP() / ICMP() / query
        self.assertIsNone(parse_scapy_packet(icmp))
        ctx = ssl.create_default_context()
        inb, outb = ssl.MemoryBIO(), ssl.MemoryBIO()
        obj = ctx.wrap_bio(inb, outb, server_hostname="sni.example.test")
        try:
            obj.do_handshake()
        except ssl.SSLWantReadError:
            pass
        tls = IP(src="10.42.0.88", dst="203.0.113.5") / TCP(sport=40000, dport=443, flags="PA") / Raw(outb.read())
        self.assertEqual(parse_scapy_packet(tls), ("10.42.0.88", "sni.example.test", "sni"))
        self.assertIsNone(parse_scapy_packet(IP() / TCP(dport=80) / Raw(b"GET /")))


class LogTailTests(unittest.TestCase):
    def test_follow_rotation_truncation_and_partial_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "q.log"
            tail = LogTail(str(path))
            self.assertEqual(tail.read_new(), [])
            self.assertTrue(tail.error)                      # missing file is reported, not raised
            path.write_text("old one\nold two\n")
            self.assertEqual(tail.read_new(), [])            # starts at the end: history is not replayed
            self.assertEqual(tail.error, "")
            with open(path, "a") as f:
                f.write("new one\nnew tw")
            self.assertEqual(tail.read_new(), ["new one"])   # incomplete line waits
            with open(path, "a") as f:
                f.write("o\n")
            self.assertEqual(tail.read_new(), ["new two"])
            path.write_text("x\n")                           # truncated (shorter than before)
            self.assertEqual(tail.read_new(), ["x"])
            path.rename(Path(tmp) / "q.log.1")               # rotated
            path.write_text("fresh\n")
            self.assertEqual(tail.read_new(), ["fresh"])


class FakeSensor:
    def __init__(self, items=(), fail=None):
        self.items, self.fail, self.error, self.filtered, self.stopped = list(items), fail, "", True, False

    def start(self):
        if self.fail:
            raise self.fail

    def drain(self):
        items, self.items = self.items, []
        return items

    def stop(self):
        self.stopped = True


class MonitorTests(TempDb):
    def monitor(self, **kw):
        kw.setdefault("blocklist_getter", lambda: NO_LIST)
        kw.setdefault("capture_ok", True)
        return DnsMonitor(**kw)

    def test_process_raises_one_alert_with_device_name_and_cooldown(self):
        database.update_wifi_client_usage([{"mac": "c2:bc:23:e3:37:5a", "rx_bytes": 1, "tx_bytes": 1}], "wlan0",
                                          {"c2:bc:23:e3:37:5a": "10.42.0.88"}, {"c2:bc:23:e3:37:5a": "Redmi-Note-12"})
        database.set_device_label("c2:bc:23:e3:37:5a", "Aye's phone")
        mon = self.monitor()
        lookups = [("10.42.0.88", "paypal-secure-login.xyz", "dns")] * 3 + [("10.42.0.88", "example.com", "dns"),
                                                                           ("10.42.0.88", "1.0.42.10.in-addr.arpa", "dns")]
        events = mon.process(lookups, now=NOW_ISO)
        self.assertEqual(len(events), 1)
        event = events[0]
        self.assertEqual((event["source"], event["src_ip"], event["event_type"]), ("dns-monitor", "10.42.0.88", "Suspicious domain lookup"))
        self.assertIn("Aye's phone", event["description"])
        self.assertIn("paypal-secure-login.xyz", event["description"])
        self.assertIn("not who sent the link", event["description"])
        self.assertEqual(json.loads(event["features_json"])["domain"], "paypal-secure-login.xyz")
        stored = database.get_security_events()
        self.assertEqual(len(stored), 1)
        self.assertEqual(database.get_dns_observations()[0]["hits"], 3)
        self.assertEqual(mon.queries, 5)
        self.assertEqual(mon.process(lookups[:1], now=(NOW + timedelta(minutes=2)).isoformat(timespec="seconds")), [])
        self.assertEqual(len(mon.process(lookups[:1], now=(NOW + timedelta(minutes=45)).isoformat(timespec="seconds"))), 1)

    def test_blocklist_hit_is_known_phishing_high(self):
        bl = Blocklist()
        bl.domains["evil-new.test"] = "openphish.txt"
        mon = self.monitor(blocklist_getter=lambda: bl)
        event = mon.process([("10.42.0.7", "evil-new.test", "sni")], now=NOW_ISO)[0]
        self.assertEqual((event["event_type"], event["severity"]), ("Known phishing/malicious domain", "HIGH"))
        self.assertIn("TLS connection (SNI)", event["description"])
        self.assertIn("openphish.txt", event["description"])

    def test_allowlisted_and_low_scores_do_not_alert(self):
        database.add_domain_allow("paypa1.com")
        mon = self.monitor()
        self.assertEqual(mon.process([("10.42.0.7", "paypa1.com", "dns"), ("10.42.0.7", "a8f3k2j9x7q1w5z0.com", "dns")], now=NOW_ISO), [])
        self.assertEqual([r["domain"] for r in database.get_dns_observations()], ["a8f3k2j9x7q1w5z0.com"])
        self.assertEqual(database.get_security_events(), [])

    def test_unknown_client_is_still_reported_by_ip(self):
        event = self.monitor().process([("10.42.0.200", "paypal-secure-login.xyz", "dns")], now=NOW_ISO)[0]
        self.assertIn("10.42.0.200", event["description"])

    def test_start_auto_prefers_scapy_then_falls_back_to_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "q.log"
            log.write_text("")
            ok = self.monitor(source="auto", log_path=str(log), scapy_factory=lambda: FakeSensor())
            self.assertEqual(ok.start()["method"], "scapy")
            self.assertIsNone(ok.tail)
            nopriv = self.monitor(source="auto", log_path=str(log), capture_ok=False, scapy_factory=lambda: FakeSensor())
            state = nopriv.start()
            self.assertEqual(state["method"], "log")
            self.assertTrue(state["active"])
            self.assertIn("no capture privilege", state["detail"])
            both = self.monitor(source="both", log_path=str(log), scapy_factory=lambda: FakeSensor())
            self.assertEqual(both.start()["method"], "scapy+log")
            broken = self.monitor(source="auto", log_path=str(log) + ".missing",
                                  scapy_factory=lambda: FakeSensor(fail=RuntimeError("boom")))
            state = broken.start()
            self.assertFalse(state["active"])
            self.assertIn("boom", state["detail"])
            self.assertIn("not found", state["detail"])
            self.assertFalse(self.monitor(source="off").start()["active"])
            with self.assertRaises(ValueError):
                DnsMonitor(source="nope")

    def test_poll_reads_log_and_scapy_and_stop(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "q.log"
            log.write_text("history\n")
            sensor = FakeSensor([("10.42.0.2", "netflix-account-update.click", "sni")])
            mon = self.monitor(source="both", log_path=str(log), scapy_factory=lambda: sensor)
            self.assertTrue(mon.start()["active"])
            with open(log, "a") as handle:
                handle.write("Dec 14 12:00:01 dnsmasq[9]: query[A] paypal-secure-login.xyz from 10.42.0.88\n")
                handle.write("Dec 14 12:00:02 dnsmasq[9]: query[A] google.com from 10.42.0.88\n")
            events = mon.poll(now=NOW_ISO)
            self.assertEqual(sorted(e["src_ip"] for e in events), ["10.42.0.2", "10.42.0.88"])
            mon.stop()
            self.assertTrue(sensor.stopped)

    def test_sensor_state_and_status_row(self):
        self.assertEqual(sensor_state()["state"], "Not running")
        mon = self.monitor(source="log", log_path="/nonexistent/q.log")
        mon.start()
        dns_monitor.report_status(mon, "wlan0", 3.0, started_at=NOW_ISO)
        state = sensor_state()
        self.assertEqual(state["state"], "Unavailable")
        self.assertIn("not found", state["detail"])
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "q.log"
            log.write_text("")
            live = self.monitor(source="log", log_path=str(log))
            live.start()
            dns_monitor.report_status(live, "wlan0", 3.0, started_at=NOW_ISO)
            self.assertEqual(sensor_state()["state"], "Live")
            later = datetime.now(timezone.utc) + timedelta(minutes=2)
            self.assertEqual(sensor_state(now=later)["state"], "Not running")

    def test_event_builder_never_claims_to_know_the_sender(self):
        result = score("paypal-secure-login.xyz")
        event = build_event("10.42.0.1", "", "", "", "paypal-secure-login.xyz", result, "dns", NOW_ISO)
        self.assertNotIn("sent you", event["description"])
        self.assertIn("who sent the link", event["description"])


class CollectorIntegrationTests(TempDb):
    def test_collector_loop_processes_dns_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "q.log"
            log.write_text("")
            lines = ["Dec 14 12:00:01 dnsmasq[9]: query[A] paypal-secure-login.xyz from 10.42.0.88\n"]

            def fake_sample(interface, with_deltas=False):
                with open(log, "a") as handle:
                    handle.writelines(lines)
                lines.clear()
                return [], None, []

            with mock.patch.object(collector, "sample_stations", fake_sample):
                collector.run("wlan0", interval=0.2, max_loops=3, baseline=False, dns_source="log", dns_log=str(log))
            events = [e for e in database.get_security_events() if e["source"] == "dns-monitor"]
            self.assertEqual(len(events), 1)
            row = database.get_collector_status("dns")
            self.assertEqual(row["interface"], "log")
            self.assertEqual(row["pid"], 0)           # reset when the collector stops
            self.assertGreaterEqual(row["samples"], 1)

    def test_dns_source_off_does_not_break_collector(self):
        with mock.patch.object(collector, "sample_stations", lambda *a, **k: ([], None, [])):
            collector.run("wlan0", interval=0.2, max_loops=1, baseline=False, dns_source="off")
        self.assertEqual(database.get_collector_status("dns")["interface"], "off")


@unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0, "needs root to sniff the loopback interface")
class RealSnifferTests(unittest.TestCase):
    def test_sniffer_sees_dns_query_and_client_hello_on_loopback(self):
        sensor = dns_monitor.ScapySensor("lo", ignore_ips=set())
        try:
            sensor.start()
        except Exception as exc:
            self.skipTest(f"cannot sniff here: {exc}")
        try:
            query = struct.pack(">HHHHHH", 7, 0x0100, 1, 0, 0, 0) + b"".join(
                bytes([len(p)]) + p.encode() for p in "paypa1-login.test".split(".")) + b"\0" + struct.pack(">HH", 1, 1)
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(query, ("127.0.0.1", 53))
            time.sleep(1.0)
            seen = {(name, method) for _ip, name, method in sensor.drain()}
            self.assertIn(("paypa1-login.test", "dns"), seen)
        finally:
            sensor.stop()


if __name__ == "__main__":
    unittest.main()
