#!/usr/bin/env python3
"""PhishGuard - Educational Phishing URL Detector (Python version).
Analyzes a URL as text only. It NEVER opens or visits the URL.
Usage:
  python phishguard.py                 # interactive mode
  python phishguard.py <url>           # analyze one URL
  python phishguard.py --history       # show saved scans
  python phishguard.py --clear         # clear history
"""
import json, re, sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit, parse_qs

SUSPICIOUS_KEYWORDS = ["login", "verify", "verification", "account", "password", "update",
                       "secure", "banking", "confirm", "payment", "signin"]
LONG_URL_THRESHOLD = 75
MAX_SUBDOMAINS = 3
IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
COMMON_MULTI_TLD = ["co.uk", "com.au", "co.in", "com.br", "co.jp", "org.uk", "gov.in"]
HISTORY_FILE = Path.home() / ".phishguard_history.json"


def normalize_url(raw):
    t = raw.strip()
    if not t:
        return ""
    return t if re.match(r"^[a-zA-Z][a-zA-Z\d+\-.]*://", t) else "https://" + t


def parse_url(raw):
    n = normalize_url(raw)
    if not n:
        return None
    try:
        u = urlsplit(n)
        host = (u.hostname or "")
        _ = u.port  # raises on invalid port
    except ValueError:
        return None
    if u.scheme.lower() not in ("http", "https"):
        return None
    if not host or re.search(r"\s", host) or ("." not in host and not IPV4.match(host)):
        return None
    return u


def count_subdomains(host):
    if IPV4.match(host):
        return 0
    parts = re.sub(r"^www\.", "", host).split(".")
    base = 3 if any(host.endswith("." + t) for t in COMMON_MULTI_TLD) else 2
    return max(0, len(parts) - base)


def level_from_score(score):
    return "LOW" if score <= 30 else "MEDIUM" if score <= 60 else "HIGH"


def analyze_url(raw):
    u = parse_url(raw)
    if not u:
        return None
    full = u.geturl()
    host = u.hostname
    port = u.port
    ind, pos = [], []

    if u.scheme == "http":
        ind.append(("Insecure HTTP connection", "Traffic is not encrypted. HTTPS alone does not prove safety.", 20))
    else:
        pos.append("Uses HTTPS (encryption only - not proof of safety)")

    if IPV4.match(host):
        ind.append(("Hostname is an IP address", f"Legitimate services normally use a domain name, not {host}.", 25))
    else:
        pos.append("Uses a domain name rather than a raw IP address")

    if len(full) > LONG_URL_THRESHOLD:
        ind.append(("Unusually long URL", f"{len(full)} characters, above the {LONG_URL_THRESHOLD} threshold.", 15))

    subs = count_subdomains(host)
    if subs > MAX_SUBDOMAINS:
        ind.append(("Excessive subdomains", f"{subs} subdomain levels detected (more than {MAX_SUBDOMAINS}).", 10))

    lower = full.lower()
    found = [w for w in SUSPICIOUS_KEYWORDS if w in lower]
    if found:
        ind.append((f"Suspicious keyword{'s' if len(found) > 1 else ''}: {', '.join(found)}",
                    "Keywords alone do not make a URL malicious.", min(len(found) * 5, 15)))

    cr = []
    if "@" in full: cr.append("contains '@', which can hide the real destination")
    if host.count("-") > 2: cr.append("excessive hyphens in the hostname")
    if host.count(".") > 4: cr.append("excessive dots in the hostname")
    if re.search(r"%[0-9a-f]{2}", full, re.I): cr.append("percent-encoded characters")
    if re.search(r"[^\w\-./:?=&%#@~+,;$!*'()\[\]]", full, re.ASCII): cr.append("unusual symbols or non-ASCII characters")
    if cr:
        ind.append(("Suspicious character patterns", "; ".join(cr) + ".", 10))

    hr = []
    if not IPV4.match(host):
        if len(host) > 30: hr.append("very long hostname")
        if re.search(r"\d{3,}", host): hr.append("long digit sequences in the hostname")
        if "xn--" in host: hr.append("punycode hostname (possible look-alike domain)")
        if re.search(r"(secure|login|verify|account|bank)[-.]", host): hr.append("brand-bait words inside the hostname")
        if port and port not in (80, 443): hr.append(f"non-standard port {port}")
    if hr:
        ind.append(("Suspicious hostname structure", "; ".join(hr) + ".", 10))

    score = min(100, sum(p for _, _, p in ind))
    level = level_from_score(score)
    summary = {
        "LOW": "Few suspicious indicators found. Potential risk appears low, but stay careful.",
        "MEDIUM": "Some characteristics require caution. Verify the site before entering data.",
        "HIGH": "Multiple suspicious characteristics found. Avoid entering credentials here.",
    }[level]
    return {
        "url": raw.strip(), "normalizedUrl": full, "score": score, "level": level, "summary": summary,
        "indicators": [{"label": l, "detail": d, "points": p} for l, d, p in ind],
        "positives": pos,
        "details": {
            "protocol": u.scheme.upper(), "hostname": host,
            "port": str(port or (443 if u.scheme == "https" else 80)),
            "path": u.path or "/", "queryParams": len(parse_qs(u.query, keep_blank_values=True)),
            "subdomains": subs, "length": len(full),
        },
        "createdAt": datetime.now(timezone.utc).isoformat(),
    }


def load_history():
    try:
        return json.loads(HISTORY_FILE.read_text(encoding="utf-8"))
    except Exception:
        return []


def save_history(items):
    HISTORY_FILE.write_text(json.dumps(items[:100], indent=2, ensure_ascii=False), encoding="utf-8")


COLORS = {"LOW": "\033[92m", "MEDIUM": "\033[93m", "HIGH": "\033[91m"}
RESET = "\033[0m"


def print_result(r):
    c = COLORS[r["level"]]
    bar = "#" * (r["score"] // 5) + "-" * (20 - r["score"] // 5)
    print(f"\nURL:    {r['normalizedUrl']}")
    print(f"Score:  {c}[{bar}] {r['score']}/100  {r['level']} RISK{RESET}")
    print(f"        {r['summary']}")
    if r["indicators"]:
        print("\nFindings:")
        for i in r["indicators"]:
            print(f"  (+{i['points']:>2}) {i['label']}\n         {i['detail']}")
    if r["positives"]:
        print("\nPositive signs:")
        for p in r["positives"]:
            print(f"  + {p}")
    print("\nURL details:")
    for k, v in r["details"].items():
        print(f"  {k:<12} {v}")
    print("\nDisclaimer: educational tool only - not a guarantee of safety. The URL was never opened.\n")


def scan(raw):
    r = analyze_url(raw)
    if not r:
        print("Invalid URL. Enter a valid URL such as https://example.com")
        return
    print_result(r)
    save_history([r] + load_history())


def show_history():
    items = load_history()
    if not items:
        print("No scans saved yet.")
        return
    for r in items:
        print(f"{r['createdAt'][:19]}  {r['level']:<6} {r['score']:>3}  {r['normalizedUrl']}")


def main():
    args = sys.argv[1:]
    if args == ["--history"]:
        return show_history()
    if args == ["--clear"]:
        save_history([]); return print("History cleared.")
    if args:
        return scan(args[0])
    print("PhishGuard - Educational Phishing URL Detector (type 'history', 'clear' or 'exit')")
    while True:
        try:
            raw = input("\nURL> ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if raw in ("exit", "quit"): break
        if raw == "history": show_history(); continue
        if raw == "clear": save_history([]); print("History cleared."); continue
        if not raw: print("Enter a URL first."); continue
        scan(raw)


if __name__ == "__main__":
    main()
