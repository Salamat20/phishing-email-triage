# Phishing Email Triage Tool

A Python command-line tool that reads a saved email (`.eml`) and scores it for common phishing indicators, then gives a **LOW / MEDIUM / HIGH** risk verdict. It automates the first-pass checks a SOC analyst runs on a reported phishing email.

Built with the Python standard library only: no installs, accounts or API keys.

## What it checks

| Check | What it looks for | Points |
|---|---|---|
| Sender | Reply-To domain differs from From | +2 |
| Sender | Return-Path domain differs from From | +1 |
| Sender | Lookalike domain (a digit between letters, e.g. `examp1ebank`) | +2 |
| Authentication | SPF not `pass` | +2 |
| Authentication | DKIM not `pass` | +1 |
| Authentication | DMARC not `pass` | +3 |
| Content | Urgency or pressure language ("suspended", "verify your", "within 24 hours") | +2 |
| Links | Link to a raw IP address | +3 |
| Links | Link shortener that hides the destination | +2 |
| Links | Unencrypted `http://` link | +1 |
| Attachments | Risky file types (`.html`, `.exe`, `.js`, `.iso`, `.docm`, …) | +3 |

**Verdict:** 0–2 = LOW · 3–7 = MEDIUM · 8+ = HIGH

## Usage

```bash
python3 triage.py samples/phish.eml
```

Requires Python 3.9 or newer.

## Sample results

The `samples/` folder holds two safe test emails. They use made-up `.test` domains and a reserved documentation IP address (203.0.113.0/24), so nothing in them is real.

**Phishing-style sample: score 22, HIGH**

```
============================================================
Subject: URGENT: Your account has been suspended
From:    Example Bank Security <security@examp1ebank-support.test>
------------------------------------------------------------
  [+2] Reply-To domain (freemail.test) differs from From domain (examp1ebank-support.test)
  [+1] Return-Path domain (mailer.example.net) differs from From domain (examp1ebank-support.test)
  [+2] Sender domain may be a lookalike: examp1ebank-support.test
  [+2] SPF result: fail
  [+1] DKIM result: none
  [+3] DMARC result: fail
  [+2] Urgent or pressure language: urgent, immediately, suspended, verify your, unusual activity, within 24 hours, account will be closed
  [+3] Link points to a raw IP address: http://203.0.113.45/login
  [+1] Unencrypted (http) link: http://203.0.113.45/login
  [+2] Link shortener hides the real destination: https://bit.ly/example-verify
  [+3] Risky attachment type: invoice.html
------------------------------------------------------------
Risk score: 22
Verdict:    HIGH - likely phishing, escalate and do not click
============================================================
```

**Clean sample: score 0, LOW**

```
Risk score: 0
Verdict:    LOW - no strong phishing indicators
```

## How it works

- Parses the email with Python's built-in `email` library (headers, body and attachments).
- Extracts sender domains with `email.utils.parseaddr` and compares them.
- Reads the `Authentication-Results` header with regular expressions to find SPF, DKIM and DMARC results.
- Finds URLs in the body and inspects each host with `urllib.parse`.
- Walks attachments with `iter_attachments()` and checks file extensions.
- Each check returns `(points, reason)` findings, which are summed into the score.

## Limitations and next steps

- **Rule-based scoring:** the point values are my judgment, not tuned on real data. Next step: test against a labeled phishing dataset and adjust weights to reduce false positives.
- **Lookalike detection is simple:** it only catches digit swaps. Next step: compare sender domains to a list of trusted brands using edit distance.
- **No threat intelligence:** next step: check URLs and file hashes against a reputation service (for example VirusTotal) and map findings to MITRE ATT&CK T1566 (Phishing).
- **HTML links:** link text vs. real destination (`<a href>` mismatch) isn't checked yet.

## Safety

Only analyze emails you're allowed to handle. Never open attachments or click links from real suspicious emails; this tool reads them as text without executing anything.

## Skills shown

Python · email header analysis · SPF/DKIM/DMARC · phishing indicator triage · regular expressions · security automation
