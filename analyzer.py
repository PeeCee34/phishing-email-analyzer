#!/usr/bin/env python3
"""Phishing email analyzer.

Triages a suspicious .eml file the way a Tier 1 SOC analyst would:
sender identity, SPF/DKIM/DMARC results, URL domains, lookalike
domains, and urgency language. Local files only, no network calls.
"""

import re
import sys
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path

URGENCY_PHRASES = [
    "verify your account",
    "within 24 hours",
    "account will be suspended",
    "account has been locked",
    "act now",
    "immediate action",
    "confirm your identity",
    "unusual activity",
    "click here",
    "password expires",
]

KNOWN_BRANDS = ["paypal", "microsoft", "apple", "amazon", "google", "netflix", "chase"]


def domain_of(address: str) -> str:
    _, addr = parseaddr(address or "")
    return addr.rsplit("@", 1)[-1].lower() if "@" in addr else ""


def auth_results(msg) -> dict:
    """Pull spf/dkim/dmarc verdicts out of Authentication-Results headers."""
    results = {}
    for header in msg.get_all("Authentication-Results", []):
        for mech in ("spf", "dkim", "dmarc"):
            match = re.search(rf"\b{mech}=(\w+)", header, re.IGNORECASE)
            if match:
                results[mech] = match.group(1).lower()
    return results


def body_text(msg) -> str:
    if msg.is_multipart():
        parts = []
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                try:
                    parts.append(part.get_content())
                except Exception:
                    pass
        return "\n".join(parts)
    try:
        return msg.get_content()
    except Exception:
        return ""


def extract_urls(text: str) -> list:
    return re.findall(r"https?://[^\s\"'<>]+", text)


def url_domain(url: str) -> str:
    match = re.match(r"https?://([^/:]+)", url)
    return match.group(1).lower() if match else ""


def lookalike_signals(domain: str) -> list:
    signals = []
    if re.search(r"\d", domain.split(".")[0]):
        signals.append(f"digits inside domain name: {domain}")
    for brand in KNOWN_BRANDS:
        if brand in domain and not domain.endswith(f"{brand}.com"):
            signals.append(f"brand name '{brand}' inside unrelated domain: {domain}")
    if domain.count("-") >= 2:
        signals.append(f"multiple hyphens in domain: {domain}")
    return signals


def analyze(path: str) -> tuple:
    msg = BytesParser(policy=policy.default).parsebytes(Path(path).read_bytes())
    indicators = []
    score = 0

    from_header = msg["From"] or ""
    display_name, _ = parseaddr(from_header)
    sender_domain = domain_of(from_header)
    reply_domain = domain_of(msg["Reply-To"] or "")

    # Authentication results
    auth = auth_results(msg)
    for mech in ("spf", "dkim", "dmarc"):
        verdict = auth.get(mech, "missing")
        if verdict == "fail":
            indicators.append(f"{mech.upper()}: fail")
            score += 20
        elif verdict == "missing":
            indicators.append(f"{mech.upper()}: no result in headers")
            score += 5

    # Display name vs domain
    for brand in KNOWN_BRANDS:
        if brand in display_name.lower() and brand not in sender_domain:
            indicators.append(
                f'Display name suggests "{display_name}" but sending domain is {sender_domain}'
            )
            score += 20

    # Reply-To mismatch
    if reply_domain and reply_domain != sender_domain:
        indicators.append(f"Reply-To domain {reply_domain} differs from sender {sender_domain}")
        score += 10

    # Lookalike sender domain
    for signal in lookalike_signals(sender_domain):
        indicators.append(f"Lookalike signal: {signal}")
        score += 10

    # URLs
    text = body_text(msg)
    for url in extract_urls(text):
        dom = url_domain(url)
        if dom and sender_domain and not dom.endswith(sender_domain):
            indicators.append(f"URL domain does not match sender domain: {dom}")
            score += 10
        for signal in lookalike_signals(dom):
            indicators.append(f"Lookalike signal: {signal}")
            score += 5

    # Urgency language
    lowered = text.lower()
    found = [p for p in URGENCY_PHRASES if p in lowered]
    if found:
        indicators.append("Urgency language found: " + ", ".join(f'"{p}"' for p in found))
        score += 5 * len(found)

    score = min(score, 100)
    if score >= 50:
        verdict = "MALICIOUS"
    elif score >= 25:
        verdict = "SUSPICIOUS"
    else:
        verdict = "LIKELY LEGITIMATE"
    return verdict, score, indicators


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: python3 analyzer.py <email.eml>")
        return 1
    verdict, score, indicators = analyze(sys.argv[1])
    print(f"Verdict: {verdict} (score {score}/100)")
    print("Indicators:")
    if not indicators:
        print("- None. Authentication passed and no spoofing signals found.")
    for indicator in indicators:
        print(f"- {indicator}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
