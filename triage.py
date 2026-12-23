"""Phishing email triage: scores a .eml file for common phishing indicators."""
import re
import sys
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from urllib.parse import urlparse

URGENCY_PHRASES = [
    "urgent", "immediately", "suspended", "verify your", "unusual activity",
    "within 24 hours", "account will be closed", "confirm your password",
]
URL_PATTERN = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
IP_PATTERN = re.compile(r"\d{1,3}(\.\d{1,3}){3}")
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rebrand.ly"}
RISKY_EXTENSIONS = (".exe", ".js", ".vbs", ".scr", ".bat", ".cmd", ".lnk",
                    ".html", ".htm", ".iso", ".zip", ".docm", ".xlsm")


def load_email(path):
    """Read a .eml file and return it as an email message object."""
    with open(path, "rb") as f:
        return BytesParser(policy=policy.default).parse(f)


def get_domain(header_value):
    """Pull the domain out of an address header, e.g. 'Bank <a@bank.test>' -> 'bank.test'."""
    name, addr = parseaddr(str(header_value or ""))
    return addr.split("@")[-1].lower() if "@" in addr else ""


def get_body_text(msg):
    """Return the readable text of the email (plain text preferred)."""
    part = msg.get_body(preferencelist=("plain", "html"))
    return part.get_content() if part else ""


def check_sender(msg):
    """Compare sender domains and look for lookalike spelling."""
    findings = []
    from_dom = get_domain(msg["From"])
    reply_dom = get_domain(msg["Reply-To"])
    return_dom = get_domain(msg["Return-Path"])

    if reply_dom and reply_dom != from_dom:
        findings.append((2, f"Reply-To domain ({reply_dom}) differs from From domain ({from_dom})"))
    if return_dom and return_dom != from_dom:
        findings.append((1, f"Return-Path domain ({return_dom}) differs from From domain ({from_dom})"))
    # A digit squeezed between letters (examp1e, micr0soft) is a common lookalike trick
    if re.search(r"[a-z][0-9][a-z]", from_dom):
        findings.append((2, f"Sender domain may be a lookalike: {from_dom}"))
    return findings


def check_auth(msg):
    """Read SPF, DKIM and DMARC results from the Authentication-Results header."""
    findings = []
    results = str(msg.get("Authentication-Results", "")).lower()
    if not results:
        return [(1, "No Authentication-Results header")]

    for mechanism, points in (("spf", 2), ("dkim", 1), ("dmarc", 3)):
        match = re.search(rf"\b{mechanism}=(\w+)", results)
        status = match.group(1) if match else "missing"
        if status != "pass":
            findings.append((points, f"{mechanism.upper()} result: {status}"))
    return findings


def check_content(msg):
    """Look for pressure or urgency language in the subject and body."""
    text = (str(msg["Subject"] or "") + " " + get_body_text(msg)).lower()
    hits = [p for p in URGENCY_PHRASES if p in text]
    if hits:
        return [(2, "Urgent or pressure language: " + ", ".join(hits))]
    return []


def check_links(msg):
    """Flag links that hide or disguise where they really go."""
    findings = []
    for url in sorted(set(URL_PATTERN.findall(get_body_text(msg)))):
        host = (urlparse(url).hostname or "").lower()
        if IP_PATTERN.fullmatch(host):
            findings.append((3, f"Link points to a raw IP address: {url}"))
        elif host in SHORTENERS:
            findings.append((2, f"Link shortener hides the real destination: {url}"))
        if url.lower().startswith("http://"):
            findings.append((1, f"Unencrypted (http) link: {url}"))
    return findings


def check_attachments(msg):
    """Flag attachment types often used to deliver malware or fake login pages."""
    findings = []
    for part in msg.iter_attachments():
        name = part.get_filename() or ""
        if name.lower().endswith(RISKY_EXTENSIONS):
            findings.append((3, f"Risky attachment type: {name}"))
    return findings


def verdict(score):
    """Turn the total score into a risk level."""
    if score >= 8:
        return "HIGH - likely phishing, escalate and do not click"
    if score >= 3:
        return "MEDIUM - suspicious, review before acting"
    return "LOW - no strong phishing indicators"


def main():
    if len(sys.argv) != 2:
        print("Usage: python3 triage.py <email.eml>")
        sys.exit(1)

    msg = load_email(sys.argv[1])
    findings = (check_sender(msg) + check_auth(msg) + check_content(msg)
                + check_links(msg) + check_attachments(msg))
    score = sum(points for points, reason in findings)

    print("=" * 60)
    print(f"Subject: {msg['Subject']}")
    print(f"From:    {msg['From']}")
    print("-" * 60)
    if findings:
        for points, reason in findings:
            print(f"  [+{points}] {reason}")
    else:
        print("  No indicators found.")
    print("-" * 60)
    print(f"Risk score: {score}")
    print(f"Verdict:    {verdict(score)}")
    print("=" * 60)


if __name__ == "__main__":
    main()
