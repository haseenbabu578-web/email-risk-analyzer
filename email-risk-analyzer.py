import csv
import re
from urllib.parse import urlparse


URGENT_KEYWORDS = [
    "immediately",
    "account suspended",
    "final warning",
    "urgent",
    "frozen",
    "expires today",
    "action required",
]

SENSITIVE_KEYWORDS = [
    "password",
    "otp",
    "bank details",
    "atm pin",
    "credentials",
]

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "cutt.ly",
}

LOOKALIKE_PATTERNS = [
    (r"paypa1", "paypa1 (imitates paypal.com)"),
    (r"amaz0n", "amaz0n (imitates amazon.com)"),
    (r"g00gle", "g00gle (imitates google.com)"),
    (r"micr0soft", "micr0soft (imitates microsoft.com)"),
    (r"app1e", "app1e (imitates apple.com)"),
]

RISKY_EXTENSIONS = (".exe", ".bat", ".scr", ".js", ".vbs", ".html", ".zip")

URL_REGEX = re.compile(r"https?://[^\s,\"']+", re.IGNORECASE)
IP_HOST_REGEX = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def analyze_links(text: str) -> tuple[int, list[str]]:
    """Extract URLs with regex and flag shortened, raw-IP, or brand-impersonating links."""
    score = 0
    reasons = []
    urls = URL_REGEX.findall(text)

    if urls:
        reasons.append(f"Contains link(s): {', '.join(urls)}")

    for url in urls:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()

        if host in SHORTENER_DOMAINS:
            score += 3
            reasons.append(f"Shortened link detected ({host})")

        if IP_HOST_REGEX.match(host):
            score += 4
            reasons.append(f"Raw IP address used in URL ({host})")

        for pattern, label in LOOKALIKE_PATTERNS:
            if re.search(pattern, host):
                score += 4
                reasons.append(f"Domain imitates a known brand: {label}")

    return score, reasons


def analyze_email(row: dict) -> dict:
    """Evaluate a single email dictionary and return risk score, label, and reasons."""
    subject = row["subject"]
    body = row["body"]
    attachment = row["attachment"].strip()
    full_text = f"{subject} {body}"
    lower_text = full_text.lower()

    score = 0
    reasons = []

    # 1. Check urgent / pressure language
    found_urgent = [kw for kw in URGENT_KEYWORDS if kw in lower_text]
    if found_urgent:
        score += 2 * len(found_urgent)
        reasons.append(f"Urgent/threatening wording: {', '.join(found_urgent)}")

    # 2. Check requests for passwords, OTPs, or bank details
    found_sensitive = [kw for kw in SENSITIVE_KEYWORDS if kw in lower_text]
    if found_sensitive:
        score += 3 * len(found_sensitive)
        reasons.append(f"Requests sensitive info: {', '.join(found_sensitive)}")

    # 3. Check attachments
    if attachment and attachment.lower() != "none":
        if attachment.lower().endswith(RISKY_EXTENSIONS):
            score += 3
            reasons.append(f"High-risk attachment present ({attachment})")
        else:
            score += 1
            reasons.append(f"Attachment present ({attachment})")

    # 4. Extract and inspect links via regex
    link_score, link_reasons = analyze_links(full_text)
    score += link_score
    reasons.extend(link_reasons)

    # 5. Assign Risk Label
    if score >= 6:
        label = "High"
    elif score >= 3:
        label = "Medium"
    else:
        label = "Low"

    if not reasons:
        reasons.append("No suspicious indicators detected")

    return {
        "id": row["id"],
        "subject": subject,
        "expected": row["expected_label"],
        "predicted": label,
        "score": score,
        "reasons": reasons,
    }


def main():
    results = []
    with open("sample_emails.csv", mode="r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            results.append(analyze_email(row))

    print("=" * 75)
    print("EMAIL RISK ANALYZER REPORT")
    print("=" * 75)
    for res in results:
        match_status = "MATCH" if res["expected"] == res["predicted"] else "MISMATCH"
        print(
            f"Email #{res['id']} | Subject: {res['subject']}\n"
            f"  Score: {res['score']} | Predicted: {res['predicted']} | "
            f"Expected: {res['expected']} ({match_status})\n"
            f"  Reasons: {'; '.join(res['reasons'])}\n"
        )


if __name__ == "__main__":
    main()