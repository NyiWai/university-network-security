Blocklist feeds for the phishing / malicious-domain monitor
============================================================
Put feed files in this folder (.txt .csv .list .hosts). The dashboard and the
collector reload them automatically when a file changes. Nothing is downloaded
by the project itself, so you stay in control of what is loaded.

Accepted formats (one entry per line, '#' starts a comment):
  - plain domains:            bad-example.test
  - hosts files:              0.0.0.0 bad-example.test
  - URL lists:                https://bad-example.test/login.php
  - PhishTank / OpenPhish / URLhaus exports (the first http(s) URL on each line is used)

A bare domain blocks that domain and its subdomains. A URL on its own domain
blocks that domain; a URL on a shared host (free hosting, a big brand) is kept
as an exact-URL entry only, so the whole host is not blocked.

Where to get free feeds (download them yourself, on a network you are allowed to use):
  OpenPhish community feed   https://openphish.com/feed.txt
  URLhaus (abuse.ch) text    https://urlhaus.abuse.ch/downloads/text/
  PhishTank                  https://phishtank.org/developer_info.php  (free key needed)

Save each as its own file, e.g. openphish.txt, urlhaus.txt. Check each feed's
terms of use before sharing it.
