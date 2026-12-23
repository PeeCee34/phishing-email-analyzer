# Phishing Email Analyzer

A Python tool that triages a suspicious email the way a Tier 1 SOC analyst would: it checks the sender domain against the display name, reads SPF, DKIM, and DMARC results from the headers, extracts URLs, and flags lookalike domains and urgency language. It prints a verdict with the indicators behind it.

Built by Pore Camara, cybersecurity student at Columbus State Community College, as part of a hands-on security lab series.

## What it checks:
- Display name vs actual sending domain mismatch
- SPF, DKIM, and DMARC authentication results in the headers
- Reply-To domain different from the From domain
- URLs in the body, and whether link domains match the sender domain
- Lookalike domains: digits swapped for letters, extra hyphens, brand names buried in subdomains
- Urgency language designed to make the reader act before thinking

## How to run it:
```bash
python3 analyzer.py samples/phishing_sample.eml
python3 analyzer.py samples/legit_sample.eml
```

Save any email as a .eml file and pass it in. Nothing leaves your machine: the tool reads local files only and makes no network calls.

## Sample output:
```
Verdict: MALICIOUS (score 85/100)
Indicators:
- SPF: fail
- DKIM: fail
- DMARC: fail
- Display name suggests "PayPal" but sending domain is paypa1-secure.example
- URL domain does not match sender domain: paypa1-secure.example
- Urgency language found: "verify your account", "within 24 hours"
```

## What I learned:
- Authentication results tell a story: one failure can be a misconfiguration, three failures plus a lookalike domain is a spoof.
- The display name is decoration. The domain is identity.
- Verifying before trusting is a habit, not a tool.

## What I would improve:
- Live DNS lookups for SPF and DMARC records
- A simple web page to paste headers and see the verdict
- Attachment checks: file type, double extensions, macro warnings

## License:
Copyright (c) 2026 Pore Camara. All rights reserved. This code is shared publicly for portfolio and educational viewing. No permission is granted to copy, modify, or redistribute it without written consent from the author.
