"""Phishing / malicious-domain scoring.

What this can and cannot do
---------------------------
A network sensor cannot read encrypted chat messages, so it cannot see a link
being *sent*. It can see the moment a device *looks up* the domain (DNS query)
or starts a TLS connection to it (SNI). This module scores that domain name.

Layers (all offline, nothing is fetched unless the caller asks for domain age):

1. Blocklists   - domain/URL feeds the user drops into ``data/blocklists/``
                  (OpenPhish, URLhaus, PhishTank exports, hosts files, plain lists).
2. Heuristics   - brand look-alikes, brand names in subdomains, odd characters,
                  scam keywords, risky TLDs, random-looking names, raw IPs, free
                  hosting abuse, URL tricks (``user@host``, shorteners ...).
3. Domain age   - optional RDAP lookup (``rdap_age_days``), URL checker only.

The result of ``analyze`` is a plain dict so it can be stored, shown and tested.
Scores are clues, not proof: expect some false alarms and some misses.
"""
from __future__ import annotations

import json
import math
import re
from collections import Counter
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
BLOCKLIST_DIR = DATA_DIR / "blocklists"
BRANDS_FILE = DATA_DIR / "brands.txt"

ALERT_MIN_SCORE = 45      # MEDIUM and above raise an alert event
RECORD_MIN_SCORE = 30     # LOW and above are remembered for the dashboard
BLOCKLIST_SCORE = 95

# --------------------------------------------------------------------------- data

# brand -> (aliases used when matching names, official registrable domains)
BRANDS = {
    "facebook": (("facebook", "fb", "messenger"), {"facebook.com", "fb.com", "fbcdn.net", "facebook.net", "messenger.com",
                                                   "fb.me", "fbsbx.com", "fb.watch"}),
    "instagram": (("instagram",), {"instagram.com", "cdninstagram.com", "instagr.am"}),
    "whatsapp": (("whatsapp",), {"whatsapp.com", "whatsapp.net", "wa.me"}),
    "google": (("google", "gmail"), {"google.com", "gmail.com", "googleapis.com", "gstatic.com", "googleusercontent.com",
                                     "googlevideo.com", "youtube.com", "ytimg.com", "ggpht.com", "googletagmanager.com",
                                     "google-analytics.com", "googlesyndication.com", "doubleclick.net", "goo.gl",
                                     "withgoogle.com", "googleadservices.com", "gvt1.com", "gvt2.com", "youtu.be",
                                     "android.com", "chromium.org", "blogger.com", "firebaseio.com"}),
    "youtube": (("youtube",), {"youtube.com", "youtu.be", "ytimg.com", "googlevideo.com"}),
    "microsoft": (("microsoft", "outlook", "office365", "onedrive", "hotmail"),
                  {"microsoft.com", "live.com", "office.com", "office365.com", "microsoftonline.com", "outlook.com",
                   "hotmail.com", "msn.com", "bing.com", "skype.com", "windows.com", "windowsupdate.com",
                   "msftconnecttest.com", "msedge.net", "azure.com", "sharepoint.com", "onedrive.com", "xbox.com",
                   "xboxlive.com", "s-microsoft.com", "office.net", "msauth.net", "msftauth.net", "linkedin.com",
                   "visualstudio.com", "microsoftstore.com", "windows.net.nsatc.net"}),
    "apple": (("apple", "appleid", "icloud"), {"apple.com", "icloud.com", "icloud-content.com", "apple-dns.net",
                                               "mzstatic.com", "cdn-apple.com", "aaplimg.com", "apple.news",
                                               "apple-cloudkit.com", "itunes.com", "me.com"}),
    "paypal": (("paypal",), {"paypal.com", "paypalobjects.com", "paypal.me", "braintreegateway.com"}),
    "amazon": (("amazon",), {"amazon.com", "amazonaws.com", "amazon.co.uk", "amazon.de", "amazon.co.jp", "amazon.in",
                             "primevideo.com", "media-amazon.com", "ssl-images-amazon.com", "amazonvideo.com",
                             "amazontrust.com", "a2z.com"}),
    "netflix": (("netflix",), {"netflix.com", "nflxvideo.net", "nflximg.net", "nflxso.net", "nflxext.com"}),
    "linkedin": (("linkedin",), {"linkedin.com", "licdn.com"}),
    "twitter": (("twitter",), {"twitter.com", "x.com", "twimg.com", "t.co"}),
    "telegram": (("telegram",), {"telegram.org", "t.me", "telegram.me", "telesco.pe", "cdn-telegram.org"}),
    "tiktok": (("tiktok",), {"tiktok.com", "tiktokcdn.com", "tiktokv.com", "byteoversea.com", "ibytedtos.com",
                             "musical.ly", "tiktokcdn-us.com"}),
    "discord": (("discord",), {"discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media"}),
    "steam": (("steam", "steamcommunity"), {"steampowered.com", "steamcommunity.com", "steamstatic.com",
                                            "steamcontent.com", "steamgames.com"}),
    "binance": (("binance",), {"binance.com", "binance.us", "bnbstatic.com"}),
    "coinbase": (("coinbase",), {"coinbase.com", "coinbase-cdn.com"}),
    "dropbox": (("dropbox",), {"dropbox.com", "dropboxstatic.com", "dropboxapi.com", "dropbox.tech"}),
    "zoom": (("zoom",), {"zoom.us", "zoom.com", "zoomgov.com"}),
    "adobe": (("adobe",), {"adobe.com", "adobe.io", "adobelogin.com", "typekit.net", "adobedtm.com"}),
    "docusign": (("docusign",), {"docusign.com", "docusign.net"}),
    "github": (("github",), {"github.com", "githubusercontent.com", "githubassets.com"}),
    # Local / regional examples. Check these against the official sites and extend
    # data/brands.txt with your university and local banks.
    "kbzpay": (("kbzpay", "kbz", "kpay"), {"kbzpay.com", "kbzbank.com"}),
    "wavemoney": (("wavemoney", "wavepay"), {"wavemoney.com.mm", "wavemoney.io"}),
    "ayapay": (("ayapay", "ayabank"), {"ayapay.com", "ayabank.com"}),
    "cbpay": (("cbpay", "cbbank"), {"cbbank.com.mm", "cbpay.com.mm"}),
}

# Brands that exist on many country domains (google.co.id, amazon.com.au ...).
CC_BRANDS = {"google", "amazon", "microsoft", "apple", "youtube"}
CC_SUFFIX = re.compile(r"^(?:com?\.)?[a-z]{2}$")
BAD_CC = {"tk", "ml", "ga", "cf", "gq", "cc", "ws", "su", "pw"}

# Aliases that are also ordinary words: a bare match is only weak evidence.
COMMON_WORD_ALIASES = {"apple", "steam", "zoom", "amazon", "discord", "adobe", "outlook", "kbz", "fb"}

# Big infrastructure names that are not impersonation targets but should not be scored.
TRUSTED_INFRA = {
    "cloudflare.com", "cloudflare.net", "akamai.net", "akamaiedge.net", "akamaihd.net", "edgekey.net", "fastly.net",
    "cloudfront.net", "azureedge.net", "amazonaws.com", "windows.net", "trafficmanager.net", "gstatic.com",
    "mozilla.org", "mozilla.com", "mozilla.net", "firefox.com", "ubuntu.com", "debian.org", "kali.org", "archlinux.org",
    "python.org", "pypi.org", "pythonhosted.org", "npmjs.org", "npmjs.com", "wikipedia.org", "wikimedia.org",
    "digicert.com", "letsencrypt.org", "sectigo.com", "globalsign.com", "ocsp.apple.com", "pki.goog", "lencr.org",
    "ntp.org", "pool.ntp.org", "opendns.com", "quad9.net",
}

# Sites anyone can publish a page on. Never trusted, even if the brand owns the name.
FREE_HOSTING = {
    "web.app", "firebaseapp.com", "pages.dev", "workers.dev", "github.io", "gitlab.io", "netlify.app", "vercel.app",
    "herokuapp.com", "glitch.me", "weebly.com", "wixsite.com", "blogspot.com", "000webhostapp.com", "repl.co",
    "onrender.com", "framer.website", "carrd.co", "godaddysites.com", "webflow.io", "surge.sh", "ngrok.io",
    "ngrok-free.app", "trycloudflare.com", "duckdns.org", "no-ip.org", "ddns.net", "sites.google.com",
    "wordpress.com", "tumblr.com", "mystrikingly.com", "yolasite.com", "jimdofree.com", "weeblysite.com",
    "azurewebsites.net", "r2.dev", "myshopify.com", "bubbleapps.io", "typedream.app", "notion.site",
}

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "shorturl.at", "ow.ly", "goo.gl",
              "buff.ly", "tiny.cc", "rebrand.ly", "s.id", "v.gd", "lnkd.in", "bl.ink", "short.io", "t.ly", "x.co"}

RISKY_TLDS = {"xyz", "top", "click", "icu", "tk", "ml", "ga", "cf", "gq", "zip", "mov", "work", "support", "rest",
              "buzz", "cfd", "sbs", "cyou", "monster", "loan", "download", "country", "stream", "gdn", "bid", "win",
              "men", "party", "review", "trade", "webcam", "date", "racing", "accountant", "science", "cam", "link",
              "fit", "quest", "lol", "bar", "bond", "kim", "ru.com", "pw", "su"}

KEYWORDS = {"login", "signin", "verify", "verification", "secure", "security", "account", "update", "confirm", "wallet",
            "password", "billing", "support", "helpdesk", "recover", "recovery", "unlock", "otp", "gift", "bonus",
            "prize", "giveaway", "claim", "suspended", "validate", "authenticate", "webmail", "banking", "invoice",
            "refund", "reward", "winner", "kyc", "2fa"}

MULTI_SUFFIX = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "edu.au", "co.id", "ac.id", "or.id",
                "go.id", "web.id", "com.mm", "net.mm", "org.mm", "edu.mm", "co.jp", "ne.jp", "or.jp", "com.sg",
                "co.in", "net.in", "org.in", "com.my", "com.br", "com.cn", "co.th", "ac.th", "in.th", "com.hk",
                "co.nz", "co.za", "com.tr", "com.ph", "com.vn", "com.bd", "com.pk", "co.kr", "com.tw", "com.mx",
                "com.ar", "com.ua", "com.ru", "co.il", "com.sa", "com.eg", "com.ng", "co.ke", "com.np", "com.lk",
                "ru.com", "us.com", "eu.org", "uk.com", "eu.com", "cn.com"}

IGNORE_SUFFIXES = (".arpa", ".local", ".lan", ".home", ".internal", ".localdomain", ".localhost", ".intranet",
                   ".home.arpa", ".corp", ".private", ".invalid", ".example", ".onion")

# Look-alike characters (Cyrillic/Greek/others) -> ASCII
CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j", "ӏ": "l", "ѕ": "s",
    "ԁ": "d", "ɡ": "g", "һ": "h", "ԛ": "q", "ԝ": "w", "в": "b", "к": "k", "м": "m", "н": "h", "т": "t",
    "ο": "o", "α": "a", "ν": "v", "ρ": "p", "τ": "t", "ι": "i", "κ": "k", "υ": "u", "χ": "x", "ε": "e",
    "ɑ": "a", "ǝ": "e", "ℓ": "l", "ı": "i", "ɩ": "i", "à": "a", "á": "a", "â": "a", "ä": "a", "é": "e", "è": "e",
    "ê": "e", "ë": "e", "í": "i", "ì": "i", "ï": "i", "ó": "o", "ò": "o", "ö": "o", "ô": "o", "ú": "u", "ù": "u",
    "ü": "u", "ñ": "n", "ç": "c",
}
LEET = str.maketrans({"0": "o", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "@": "a"})


# ------------------------------------------------------------------ small helpers

def osa_distance(a, b):
    """Edit distance counting a swap of two neighbouring letters as one edit."""
    la, lb = len(a), len(b)
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[la][lb]


def shannon_entropy(text):
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum(c / total * math.log2(c / total) for c in counts.values())


def refang(text):
    """Undo the 'defanged' spelling people use when sharing bad links (hxxp, [.])."""
    text = text.strip().strip("<>\"' ")
    for old, new in (("hxxps", "https"), ("hxxp", "http"), ("hXXp", "http"), ("[://]", "://"), ("[:]", ":"),
                     ("[.]", "."), ("(.)", "."), ("[dot]", "."), ("(dot)", "."), ("{.}", ".")):
        text = text.replace(old, new)
    return text


def is_ip(host):
    try:
        ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def to_unicode_host(host):
    """Decode punycode labels so look-alike characters become visible."""
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = label.encode("ascii").decode("idna")
            except (UnicodeError, ValueError):
                pass
        labels.append(label)
    return ".".join(labels)


def registrable_domain(host):
    labels = [x for x in host.split(".") if x]
    if len(labels) <= 2:
        return ".".join(labels)
    if ".".join(labels[-2:]) in MULTI_SUFFIX:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def split_registrable(host):
    """(subdomain labels, registrable label, suffix) for a hostname."""
    labels = [x for x in host.split(".") if x]
    if len(labels) <= 1:
        return [], (labels[0] if labels else ""), ""
    reg = registrable_domain(host).split(".")
    suffix = ".".join(reg[1:])
    return labels[:len(labels) - len(reg)], reg[0], suffix


def free_hosting_root(host):
    """The free-hosting domain this host sits on (e.g. 'herokuapp.com'), or ''."""
    labels = host.split(".")
    for i in range(len(labels) - 1):
        candidate = ".".join(labels[i:])
        if candidate in FREE_HOSTING:
            return candidate
    return ""


def is_ignorable(domain):
    """Names that are never worth scoring (reverse lookups, local names, service records)."""
    d = domain.strip(".").lower()
    if not d or "." not in d or d.split(".")[0].startswith("_"):
        return True
    return d.endswith(IGNORE_SUFFIXES) or is_ip(d)


def parse_link(text):
    """Return a dict describing a link or bare domain. Raises ValueError for empty input."""
    raw = refang(text or "")
    if not raw:
        raise ValueError("Enter a link or domain name.")
    lowered = raw.lower()
    if lowered.startswith(("javascript:", "data:", "vbscript:", "file:")):
        return {"raw": raw, "scheme": lowered.split(":", 1)[0], "host": "", "path": "", "query": "", "port": None,
                "userinfo": False, "username": "", "explicit_scheme": True, "unsafe_scheme": True}
    explicit = "://" in raw
    candidate = raw if explicit else "//" + raw
    try:
        parts = urlsplit(candidate)
        host = (parts.hostname or "").strip(".").lower()
        port = parts.port
    except ValueError as exc:
        raise ValueError(f"Could not read that as a link: {exc}") from exc
    if not host:
        raise ValueError("No host name found in that text.")
    scheme = (parts.scheme or "").lower() if explicit else ""
    return {"raw": raw, "scheme": scheme, "host": host, "path": parts.path or "", "query": parts.query or "",
            "port": port, "userinfo": parts.username is not None, "username": parts.username or "",
            "explicit_scheme": explicit, "unsafe_scheme": False}


def _variants(label):
    """Spellings a look-alike might be hiding: confusable letters, leetspeak, rn->m, vv->w."""
    base = "".join(CONFUSABLES.get(c, c) for c in label.lower())
    forms = {base, base.replace("rn", "m"), base.replace("vv", "w")}
    out = set()
    for form in forms:
        translated = form.translate(LEET)
        out.add(translated.replace("1", "l"))
        out.add(translated.replace("1", "i"))
    return out


def looks_random(label):
    """Cheap 'generated name' check: long, high variety, few vowels or letters mixed with digits."""
    letters = re.sub(r"[^a-z0-9]", "", label.lower())
    if len(letters) < 10:
        return False
    vowels = sum(c in "aeiou" for c in letters) / len(letters)
    digits = sum(c.isdigit() for c in letters)
    mixed = digits >= 3 and digits < len(letters) - 2
    return shannon_entropy(letters) >= 3.3 and (vowels < 0.25 or mixed)


# --------------------------------------------------------------------- brand data

_brand_cache = {"key": None, "value": None}


def _load_extra_brands(path=BRANDS_FILE):
    """data/brands.txt lines: `name: alias1 alias2 | official1.com official2.com` (aliases optional)."""
    extra = {}
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError:
        return extra
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        name, rest = line.split(":", 1)
        name = re.sub(r"[^a-z0-9]", "", name.lower())
        aliases_part, _, domains_part = rest.partition("|")
        aliases = tuple(dict.fromkeys([name] + [re.sub(r"[^a-z0-9]", "", a.lower()) for a in aliases_part.split()]))
        domains = {d.strip().lower().strip(".") for d in domains_part.split() if "." in d}
        if name and domains:
            extra[name] = (tuple(a for a in aliases if a), domains)
    return extra


def get_brands(path=BRANDS_FILE):
    """Built-in brands plus the user's data/brands.txt (reloaded when the file changes)."""
    try:
        stamp = Path(path).stat().st_mtime
    except OSError:
        stamp = None
    if _brand_cache["key"] == (str(path), stamp):
        return _brand_cache["value"]
    merged = {k: (v[0], set(v[1])) for k, v in BRANDS.items()}
    for name, (aliases, domains) in _load_extra_brands(path).items():
        if name in merged:
            merged[name] = (tuple(dict.fromkeys(merged[name][0] + aliases)), merged[name][1] | domains)
        else:
            merged[name] = (aliases, domains)
    _brand_cache.update(key=(str(path), stamp), value=merged)
    return merged


def _is_official(registrable, brands):
    """(brand, True) when the registrable domain belongs to a known brand or trusted infrastructure."""
    if registrable in FREE_HOSTING:
        return None
    for name, (_aliases, domains) in brands.items():
        if registrable in domains:
            return name
    if registrable in TRUSTED_INFRA or ".".join(registrable.split(".")[-2:]) in TRUSTED_INFRA:
        return "trusted-infrastructure"
    label = registrable.split(".")[0]
    suffix = ".".join(registrable.split(".")[1:])
    if label in CC_BRANDS and CC_SUFFIX.match(suffix) and suffix.split(".")[-1] not in BAD_CC:
        return label
    return None


# ------------------------------------------------------------------- blocklists

_HOSTS_PREFIXES = {"0.0.0.0", "127.0.0.1", "::", "::1", "0", "127.0.1.1"}
_DOMAIN_RE = re.compile(r"^(?=.{3,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")
_URL_RE = re.compile(r"https?://[^\s,\"'<>]+", re.IGNORECASE)
_LIST_SUFFIXES = {".txt", ".csv", ".list", ".hosts", ".lst", ".dat"}
MAX_BLOCKLIST_ENTRIES = 3_000_000


def normalize_url(url):
    """Lower-case scheme/host, drop the fragment and trailing slash, so feed entries compare equal."""
    try:
        parts = urlsplit(url.strip())
        host = (parts.hostname or "").lower().strip(".")
        if not host:
            return ""
        netloc = host + (f":{parts.port}" if parts.port else "")
        path = parts.path.rstrip("/") or ""
        return f"{parts.scheme.lower()}://{netloc}{path}" + (f"?{parts.query}" if parts.query else "")
    except ValueError:
        return ""


class Blocklist:
    """Domains and URLs loaded from feed files. Matching is exact; a blocked domain also blocks its subdomains."""

    def __init__(self):
        self.domains = {}     # domain -> source file
        self.urls = {}        # normalized url -> source file
        self.sources = []     # {"file", "domains", "urls", "modified"}
        self.signature = ()

    def __len__(self):
        return len(self.domains) + len(self.urls)

    def match_domain(self, domain):
        labels = [x for x in domain.lower().strip(".").split(".") if x]
        for i in range(len(labels) - 1):
            candidate = ".".join(labels[i:])
            if candidate in self.domains:
                return candidate, self.domains[candidate]
        return None

    def match_url(self, url):
        key = normalize_url(url)
        return (key, self.urls[key]) if key and key in self.urls else None


def _parse_list_line(line):
    """Yield ('domain'|'url', value) entries from one line of a feed file."""
    line = line.strip()
    if not line or line[0] in "#!;[" or line.lower().startswith(("phish_id", "url,", "\"url\"")):
        return
    urls = _URL_RE.findall(line)
    if urls:
        for url in urls[:1]:
            try:
                parts = urlsplit(url)
                host = (parts.hostname or "").lower().strip(".")
            except ValueError:
                continue
            if not host:
                continue
            if (parts.path in ("", "/")) and not parts.query:
                yield "domain", host
            else:
                yield "url", normalize_url(url)
                yield "host-from-url", host
        return
    parts = line.split()
    token = parts[1] if len(parts) >= 2 and parts[0] in _HOSTS_PREFIXES else parts[0]
    token = token.split("#", 1)[0].lower().lstrip("*.").strip(".")
    token = token.split("/", 1)[0].split(":", 1)[0]
    if token and _DOMAIN_RE.match(token) and not is_ip(token):
        yield "domain", token


def load_blocklists(directory=BLOCKLIST_DIR):
    blocklist = Blocklist()
    directory = Path(directory)
    if not directory.is_dir():
        return blocklist
    signature = []
    for path in sorted(directory.iterdir()):
        if not path.is_file() or path.suffix.lower() not in _LIST_SUFFIXES or path.name.lower().startswith("readme"):
            continue
        stat = path.stat()
        signature.append((path.name, stat.st_mtime_ns, stat.st_size))
        domains = urls = 0
        try:
            with open(path, encoding="utf-8", errors="ignore") as handle:
                for line in handle:
                    if len(blocklist) >= MAX_BLOCKLIST_ENTRIES:
                        break
                    for kind, value in _parse_list_line(line):
                        if kind == "domain":
                            if value not in blocklist.domains:
                                blocklist.domains[value] = path.name
                                domains += 1
                        elif kind == "url":
                            if value and value not in blocklist.urls:
                                blocklist.urls[value] = path.name
                                urls += 1
                        elif kind == "host-from-url":
                            # A phishing URL on its own domain blocks that domain. A URL on a shared host
                            # (free hosting, a big brand) must not block the whole host.
                            reg = registrable_domain(value)
                            if (reg not in FREE_HOSTING and value not in FREE_HOSTING and reg not in TRUSTED_INFRA
                                    and _is_official(reg, get_brands()) is None and value not in blocklist.domains):
                                blocklist.domains[value] = path.name
                                domains += 1
        except OSError:
            continue
        blocklist.sources.append({"file": path.name, "domains": domains, "urls": urls,
                                  "modified": stat.st_mtime})
    blocklist.signature = tuple(signature)
    return blocklist


_blocklist_cache = {"dir": None, "sig": None, "value": None}


def _directory_signature(directory):
    directory = Path(directory)
    if not directory.is_dir():
        return ()
    sig = []
    for path in sorted(directory.iterdir()):
        if path.is_file() and path.suffix.lower() in _LIST_SUFFIXES and not path.name.lower().startswith("readme"):
            stat = path.stat()
            sig.append((path.name, stat.st_mtime_ns, stat.st_size))
    return tuple(sig)


def get_blocklist(directory=BLOCKLIST_DIR):
    """Cached blocklist; reloaded automatically when a feed file changes."""
    directory = str(directory)
    sig = _directory_signature(directory)
    if _blocklist_cache["dir"] == directory and _blocklist_cache["sig"] == sig:
        return _blocklist_cache["value"]
    value = load_blocklists(directory)
    _blocklist_cache.update(dir=directory, sig=sig, value=value)
    return value


# --------------------------------------------------------------------- analysis

def _tokens(text):
    return [t for t in re.split(r"[-_.]+", text) if t]


def _brand_in_label(label, brands, *, allow_short_substring=False, has_keyword=False):
    """Best brand look-alike match in one DNS label: (brand, kind, how, alias) or None."""
    variants = _variants(label)
    original = label.lower()
    best = None
    for brand, (aliases, _domains) in brands.items():
        for alias in aliases:
            for variant in variants:
                tokens = _tokens(variant)
                if alias in tokens:
                    how = "exact" if variant == original else "lookalike-characters"
                    return brand, "exact", how, alias
                if len(alias) >= 6 and alias in variant:
                    best = best or (brand, "contains", "contains", alias)
                elif len(alias) < 6 and alias in variant and has_keyword and allow_short_substring:
                    best = best or (brand, "contains", "contains", alias)
                if len(alias) >= 6:
                    for token in tokens:
                        if abs(len(token) - len(alias)) <= 1 and token != alias and osa_distance(token, alias) == 1:
                            best = best or (brand, "typo", f"close to '{alias}'", alias)
    return best


def _count_keywords(texts):
    found = []
    for text in texts:
        tokens = set(_tokens(text.lower()))
        for word in KEYWORDS:
            if word in found:
                continue
            if word in tokens or (len(word) >= 6 and word in text.lower()):
                found.append(word)
    return found


def severity_for(score):
    if score >= 70:
        return "HIGH"
    if score >= ALERT_MIN_SCORE:
        return "MEDIUM"
    if score >= RECORD_MIN_SCORE:
        return "LOW"
    return "INFO"


def verdict_for(score):
    if score >= 70:
        return "Likely phishing / malicious"
    if score >= ALERT_MIN_SCORE:
        return "Suspicious"
    if score >= RECORD_MIN_SCORE:
        return "Low suspicion"
    return "No indicators found"


def analyze(target, mode="dns", blocklist=None, allowlist=(), age_days=None, brands=None):
    """Score a domain (mode='dns') or a full link (mode='url').

    Returns a dict: input, host, registrable, score (0-100), severity, verdict,
    blocklisted, blocklist_source, allowlisted, official, reasons [{points, reason}].
    """
    brands = brands or get_brands()
    reasons = []

    def add(points, text):
        reasons.append({"points": int(points), "reason": text})

    info = parse_link(target)
    result = {"input": (target or "").strip(), "host": info["host"], "registrable": "", "score": 0,
              "severity": "INFO", "verdict": verdict_for(0), "blocklisted": False, "blocklist_source": "",
              "allowlisted": False, "official": "", "reasons": reasons, "mode": mode}

    if info["unsafe_scheme"]:
        add(90, f"'{info['scheme']}:' is not a normal web link; it can run code or hide content")
        return _finish(result)

    host = info["host"]
    unicode_host = to_unicode_host(host)
    free_root = free_hosting_root(host)
    registrable = free_root or registrable_domain(host)
    result["registrable"] = registrable

    allow = {a.lower().strip(".") for a in allowlist}
    for i in range(len(host.split(".")) - 1):
        if ".".join(host.split(".")[i:]) in allow:
            result["allowlisted"] = True
            add(0, "Domain is on your allow-list")
            return _finish(result)

    blocklist = blocklist if blocklist is not None else get_blocklist()
    hit = blocklist.match_domain(host) if blocklist else None
    if hit:
        result["blocklisted"], result["blocklist_source"] = True, hit[1]
        add(BLOCKLIST_SCORE, f"Domain '{hit[0]}' is in blocklist file {hit[1]}")
    elif mode == "url" and blocklist:
        url_hit = blocklist.match_url(info["raw"] if info["explicit_scheme"] else "http://" + info["raw"])
        if url_hit:
            result["blocklisted"], result["blocklist_source"] = True, url_hit[1]
            add(BLOCKLIST_SCORE, f"This exact URL is in blocklist file {url_hit[1]}")

    if is_ip(host):
        add(35, "The link uses a raw IP address instead of a domain name")
        if mode == "url" and info["userinfo"]:
            add(30, "The link contains 'name@host', which hides the real destination")
        return _finish(result, brands=brands)

    on_free_hosting = bool(free_root)
    official = None if on_free_hosting else _is_official(registrable, brands)
    result["official"] = official or ""
    if official and not result["blocklisted"] and not (mode == "url" and info["userinfo"]):
        add(0, f"Official or trusted domain ({official})")
        return _finish(result)

    subdomains, reg_label, suffix = split_registrable(unicode_host)
    if on_free_hosting:  # the free-hosting site is the "registrable" part; the user's page name is the subdomain
        subdomains = [x for x in unicode_host[: -len(free_root)].strip(".").split(".") if x]
        reg_label, suffix = free_root.split(".")[0], ".".join(free_root.split(".")[1:])
    tld = suffix.split(".")[-1] if suffix else ""
    sub_text = ".".join(subdomains)
    reg_keywords = _count_keywords([reg_label] + subdomains)

    if any(label.startswith("xn--") for label in host.split(".")) or any(ord(c) > 127 for c in unicode_host):
        add(25, "Uses punycode / non-Latin characters, a common look-alike trick")

    # Brand impersonation in the registrable label
    brand_hit = False
    if not on_free_hosting:
        match = _brand_in_label(reg_label, brands, allow_short_substring=True, has_keyword=bool(reg_keywords))
        if match:
            brand, kind, how, alias = match
            brand_hit = True
            if kind == "typo":
                add(50, f"Looks like a misspelling of '{brand}' ({how})")
            elif kind == "contains":
                add(45 if len(alias) >= 6 else 40, f"Name contains the brand '{brand}' but is not its official domain")
            elif alias in COMMON_WORD_ALIASES and how == "exact":
                add(35, f"Name contains '{alias}' (a brand, but also an ordinary word); not its official domain")
            else:
                text = f"Name uses the brand '{brand}' but is not its official domain"
                if how == "lookalike-characters":
                    text += " (look-alike characters such as 0/o, 1/l, rn/m)"
                add(50, text)

    # Brand in the subdomain part of an unrelated domain (paypal.com.evil.xyz) or on free hosting
    sub_match = None
    for label in subdomains:
        sub_match = _brand_in_label(label, brands, allow_short_substring=True, has_keyword=bool(reg_keywords))
        if sub_match:
            break
    if sub_match:
        brand = sub_match[0]
        brand_hit = True
        if on_free_hosting:
            add(40, f"Brand name '{brand}' on a free hosting site (anyone can publish there)")
        else:
            add(50, f"Brand name '{brand}' placed in the subdomain of an unrelated domain")

    if reg_keywords:
        each = 12 if brand_hit else 8
        add(min(30 if brand_hit else 24, each * len(reg_keywords)), "Scam-style words in the name: " + ", ".join(reg_keywords[:4]))

    if tld in RISKY_TLDS or suffix in RISKY_TLDS:
        add(12, f"Top-level domain '.{suffix or tld}' is often abused")
    if not on_free_hosting and looks_random(reg_label):
        add(22, "Name looks randomly generated")
    if reg_label and sum(c.isdigit() for c in reg_label) / max(1, len(reg_label)) >= 0.3 and len(reg_label) >= 8:
        add(8, "Many digits in the name")
    if reg_label.count("-") >= 3:
        add(10, "Many hyphens in the name")
    if len(subdomains) >= 3:
        add(8, f"Deep subdomain chain ({len(subdomains)} levels)")
    if len(host) > 45:
        add(6, "Very long host name")

    if age_days is not None:
        if age_days < 7:
            add(30, f"Domain was registered only {age_days} day(s) ago")
        elif age_days < 30:
            add(20, f"Domain was registered {age_days} days ago")
        elif age_days < 90:
            add(8, f"Domain is fairly new ({age_days} days)")

    if mode == "url":
        _url_extras(info, result, brands, registrable, add)

    return _finish(result, brands=brands)


def _url_extras(info, result, brands, registrable, add):
    host, path, query = info["host"], info["path"].lower(), info["query"].lower()
    if info["userinfo"]:
        add(30, "The link contains 'name@host', which hides the real destination")
        if "." in info["username"]:
            add(20, "The part before '@' looks like a domain name, which is a classic disguise")
    if registrable in SHORTENERS or host in SHORTENERS:
        add(20, "Link shortener: the real destination is hidden until you open it")
    if info["explicit_scheme"] and info["scheme"] == "http":
        add(8, "Plain http: the page is not encrypted")
    if info["port"] not in (None, 80, 443):
        add(10, f"Unusual port {info['port']}")
    if len(info["raw"]) > 100:
        add(5, "Very long link")
    words = _count_keywords([path.replace("/", "-"), query.replace("&", "-").replace("=", "-")])
    if words:
        add(min(16, 8 * len(words)), "Scam-style words in the path: " + ", ".join(words[:3]))
    if re.search(r"(?:^|[?&])(?:url|redirect|redir|next|target|continue|goto)=https?", query):
        add(10, "Redirects to another address")
    if _official_not(registrable, brands) or registrable in FREE_HOSTING:
        for brand, (aliases, _d) in brands.items():
            if any(len(a) >= 5 and a in path + query for a in aliases):
                if registrable in FREE_HOSTING:
                    add(40, f"Brand name '{brand}' in a page on a free hosting site (anyone can publish there)")
                else:
                    add(20, f"Brand name '{brand}' appears in the path of a different site")
                break


def _official_not(registrable, brands):
    return _is_official(registrable, brands) is None


def _finish(result, brands=None):
    score = max(0, min(100, sum(r["points"] for r in result["reasons"])))
    if result["blocklisted"]:
        score = max(score, BLOCKLIST_SCORE)
    result["score"] = score
    result["severity"] = severity_for(score)
    result["verdict"] = verdict_for(score)
    result["reasons"] = [r for r in result["reasons"] if r["points"] > 0 or len(result["reasons"]) == 1] \
        if score else result["reasons"]
    return result


def score_domain(domain, **kwargs):
    return analyze(domain, mode="dns", **kwargs)


def check_url(url, **kwargs):
    return analyze(url, mode="url", **kwargs)


def reasons_text(result, limit=3):
    parts = [r["reason"] for r in result["reasons"] if r["points"] > 0][:limit]
    return "; ".join(parts)


def reasons_json(result):
    return json.dumps(result["reasons"], ensure_ascii=False)


def rdap_age_days(domain, timeout=4.0, opener=None):
    """Optional: age of the domain in days via RDAP (needs internet). Returns (days or None, error text)."""
    import urllib.request
    from datetime import datetime, timezone
    opener = opener or (lambda url, t: urllib.request.urlopen(url, timeout=t).read())
    try:
        body = opener(f"https://rdap.org/domain/{registrable_domain(domain)}", timeout)
        data = json.loads(body)
        for event in data.get("events", []):
            if event.get("eventAction") == "registration":
                registered = datetime.fromisoformat(event["eventDate"].replace("Z", "+00:00"))
                return max(0, (datetime.now(timezone.utc) - registered).days), ""
        return None, "No registration date in the RDAP answer."
    except Exception as exc:  # no internet, rate limit, unknown TLD
        return None, f"{type(exc).__name__}: {exc}"
