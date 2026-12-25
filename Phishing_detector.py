"""Rule-based phishing URL detector.

Checks a URL for common phishing indicators and returns
a risk score with the reasons behind it. No network
requests are made and the URL is never visited.
"""

import argparse
import ipaddress
import re
from urllib.parse import urlparse

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rb.gy"}
SUSPICIOUS_TLDS = {".zip", ".mov", ".xyz", ".top", ".click", ".loan", ".work"}
KEYWORDS = ["login", "verify", "secure", "account", "update",
            "confirm", "password", "banking", "signin", "wallet"]
BRANDS = ["paypal", "microsoft", "google", "apple", "amazon",
          "facebook", "instagram", "netflix", "binance"]

def check_url(url):
    if "://" not in url:
        url = "http://" + url
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    full = url.lower()
    score, reasons = 0, []

    def flag(points, reason):
        nonlocal score
        score += points
        reasons.append(reason)

    if parsed.scheme != "https":
        flag(15, "Does not use HTTPS")
    try:
        ipaddress.ip_address(host)
        flag(30, "Host is a raw IP address, not a domain")
    except ValueError:
        pass
    if "@" in parsed.netloc:
        flag(25, "Contains @, which can hide the real destination")
    if host in SHORTENERS:
        flag(20, "Uses a URL shortener, hiding the destination")
    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        flag(15, "Uses a TLD often abused for phishing")
    if host.count("-") >= 2:
        flag(10, "Domain contains multiple hyphens")
    if host.count(".") >= 3:
        flag(10, "Unusually many subdomains")
    if len(url) > 75:
        flag(10, "URL is unusually long")
    found = [w for w in KEYWORDS if w in full]
    if found:
        flag(10, "Contains urgency keywords: " + ", ".join(found))
    for brand in BRANDS:
        if brand in host and not host.endswith(brand + ".com"):
            flag(30, f"Brand name '{brand}' in a domain that is not {brand}.com")
    if re.search(r"\d{4,}", host):
        flag(10, "Domain contains a long number sequence")

    score = min(score, 100)
    verdict = "HIGH RISK" if score >= 50 else "SUSPICIOUS" if score >= 25 else "LOW RISK"
    return score, verdict, reasons

def report(url):
    score, verdict, reasons = check_url(url)
    print(f"\nURL: {url}\nRisk score: {score}/100\nVerdict: {verdict}")
    for reason in reasons:
        print(f"  - {reason}")
    if not reasons:
        print("  - No common phishing indicators found")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Check URLs for phishing indicators")
    parser.add_argument("--url", help="Single URL to check")
    parser.add_argument("--file", help="Text file with one URL per line")
    args = parser.parse_args()

    if args.url:
        report(args.url)
    elif args.file:
        with open(args.file) as f:
            for line in f:
                if line.strip():
                    report(line.strip())
    else:
        parser.print_help()
