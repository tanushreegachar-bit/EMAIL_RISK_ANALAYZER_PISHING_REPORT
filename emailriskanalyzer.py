import re
from email import message_from_string
from urllib.parse import urlparse

# -----------------------------
# Phishing Indicators
# -----------------------------

URGENT_KEYWORDS = [
    "urgent", "immediately", "verify your account",
    "click here", "update your password",
    "limited time", "suspended", "confirm now",
    "login now", "security alert", "act now"
]

TRUSTED_DOMAINS = [
    "google.com",
    "microsoft.com",
    "amazon.com",
    "paypal.com"
]


def parse_email(raw_email):
    """Parse email into headers and body."""
    msg = message_from_string(raw_email)

    headers = {}
    for key in msg.keys():
        headers[key] = msg.get(key)

    body = ""

    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                payload = part.get_payload(decode=True)
                if payload:
                    body += payload.decode(errors="ignore")
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            body = payload.decode(errors="ignore")
        else:
            body = msg.get_payload()

    return headers, body


def check_headers(headers):
    """Check SPF/DKIM/Return-Path."""
    score = 0
    report = []

    spf = headers.get("Received-SPF", "")
    dkim = headers.get("DKIM-Signature", "")
    return_path = headers.get("Return-Path", "")

    if not spf:
        report.append("❌ SPF record missing")
        score += 20
    elif "fail" in spf.lower():
        report.append("❌ SPF validation FAILED")
        score += 30
    else:
        report.append("✅ SPF appears valid")

    if not dkim:
        report.append("❌ DKIM signature missing")
        score += 20
    else:
        report.append("✅ DKIM signature present")

    if not return_path:
        report.append("❌ Return-Path missing")
        score += 10
    else:
        report.append(f"Return-Path: {return_path}")

    return score, report


def scan_links(body):
    """Scan URLs."""
    score = 0
    report = []

    urls = re.findall(r'https?://[^\s]+', body)

    if not urls:
        report.append("No URLs detected.")

    for url in urls:
        domain = urlparse(url).netloc.lower()

        trusted = any(domain.endswith(d) for d in TRUSTED_DOMAINS)

        if trusted:
            report.append(f"Trusted URL: {url}")
        else:
            report.append(f"⚠ Suspicious URL: {url}")
            score += 20

    return score, report


def scan_keywords(body):
    """Find phishing keywords."""
    score = 0
    report = []

    text = body.lower()

    for keyword in URGENT_KEYWORDS:
        if keyword in text:
            report.append(f"⚠ Urgent keyword found: {keyword}")
            score += 5

    score = min(score, 30)

    return score, report


def calculate_risk(score):
    if score >= 70:
        return "HIGH"
    elif score >= 40:
        return "MEDIUM"
    else:
        return "LOW"


def audit_email(raw_email):
    headers, body = parse_email(raw_email)

    total_score = 0

    print("=" * 60)
    print("EMAIL SECURITY AUDIT REPORT")
    print("=" * 60)

    h_score, h_report = check_headers(headers)
    total_score += h_score

    l_score, l_report = scan_links(body)
    total_score += l_score

    k_score, k_report = scan_keywords(body)
    total_score += k_score

    print("\nHEADER ANALYSIS")
    for item in h_report:
        print("-", item)

    print("\nLINK ANALYSIS")
    for item in l_report:
        print("-", item)

    print("\nBODY ANALYSIS")
    for item in k_report:
        print("-", item)

    print("\n" + "=" * 60)
    print(f"Risk Score : {total_score}/100")
    print(f"Threat Level: {calculate_risk(total_score)}")
    print("=" * 60)


if __name__ == "__main__":

    with open("sample_email.txt", "r", encoding="utf-8") as f:
        email_data = f.read()

    audit_email(email_data)