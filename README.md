# Phishing URL Detector

A Python command-line tool that checks a URL for common phishing
indicators and returns a risk score from 0 to 100, with the reasons
behind the score. It never visits the URL and makes no network
requests, so suspicious links can be inspected safely.

## Why I built this

Phishing links are one of the most common ways attackers steal
credentials. As an aspiring SOC analyst, I wanted a small, explainable
tool that shows *why* a URL looks suspicious, the same way an analyst
would triage a reported email link.

## What it checks

- Missing HTTPS
- Raw IP address used instead of a domain name
- `@` symbol hiding the real destination
- Known URL shorteners (bit.ly, tinyurl.com, etc.)
- TLDs frequently abused for phishing (.xyz, .top, .click, etc.)
- Multiple hyphens or excessive subdomains
- Unusually long URLs
- Urgency keywords such as `login`, `verify`, `secure`, `password`
- Brand names (PayPal, Microsoft, Google, etc.) appearing in domains
  that do not belong to that brand
- Long number sequences in the domain

## Usage

Check a single URL:

```bash
python Phishing_detector.py --url "http://paypal-secure-login.xyz/verify"
```

Check many URLs from a text file, one per line:

```bash
python Phishing_detector.py --file urls.txt
```

## Example output

```text
URL: http://paypal-secure-login.xyz/verify
Risk score: 80/100
Verdict: HIGH RISK
    - Does not use HTTPS
    - Uses a TLD often abused for phishing
    - Domain contains multiple hyphens
    - Contains urgency keywords: login, verify, secure
    - Brand name 'paypal' in a domain that is not paypal.com
```

Verdicts: **LOW RISK** (0-24), **SUSPICIOUS** (25-49),
**HIGH RISK** (50-100).

## Limitations

This is a rule-based triage aid, not a guarantee. A low score does not
prove a URL is safe, and a high score does not prove it is malicious.
It does not check domain age, DNS records, page content, or threat
intelligence feeds.

## Roadmap

- Domain age and DNS checks
- Comparison against a labelled dataset (e.g. PhishTank)
- A machine learning model trained on extracted URL features

## Author

Nicholas Okunwe | github.com/osazuwamiracle
