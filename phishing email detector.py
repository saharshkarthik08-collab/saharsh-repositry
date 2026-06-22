import re
import sqlite3
from urllib.parse import urlparse

# -----------------------------
# Database Setup (for known bad domains)
# -----------------------------
def setup_database():
    conn = sqlite3.connect("phishing_detector.db")
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS bad_domains (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT UNIQUE
        )
    """)
    # Add some sample malicious domains
    cursor.executemany("INSERT OR IGNORE INTO bad_domains(domain) VALUES (?)",
                       [("paypa1.com",), ("micros0ft-support.ru",), ("freegift.click",)])
    conn.commit()
    conn.close()

# -----------------------------
# Email Analyzer
# -----------------------------
class PhishingDetector:
    def __init__(self):
        self.suspicious_keywords = [
            "urgent", "verify", "limited time", "winner", "password", "account suspended"
        ]

    def analyze_email(self, subject, body, sender):
        score = 0
        reasons = []

        # Check suspicious keywords
        for word in self.suspicious_keywords:
            if word.lower() in body.lower() or word.lower() in subject.lower():
                score += 20
                reasons.append(f"Keyword detected: {word}")

        # Extract URLs
        urls = re.findall(r'https?://[^\s]+', body)
        for url in urls:
            domain = urlparse(url).netloc
            if self.is_bad_domain(domain):
                score += 40
                reasons.append(f"Malicious domain detected: {domain}")
            elif self.looks_suspicious(domain):
                score += 20
                reasons.append(f"Suspicious domain format: {domain}")

        # Sender mismatch check
        if "paypal" in subject.lower() and "paypal.com" not in sender.lower():
            score += 30
            reasons.append("Sender domain mismatch with claimed organization")

        # Risk level
        if score >= 60:
            risk = "Dangerous"
        elif score >= 30:
            risk = "Suspicious"
        else:
            risk = "Safe"

        return {"risk": risk, "score": score, "reasons": reasons}

    def is_bad_domain(self, domain):
        conn = sqlite3.connect("phishing_detector.db")
        cursor = conn.cursor()
        cursor.execute("SELECT domain FROM bad_domains WHERE domain=?", (domain,))
        result = cursor.fetchone()
        conn.close()
        return result is not None

    def looks_suspicious(self, domain):
        # Simple heuristic: numbers replacing letters, unusual TLDs
        return bool(re.search(r"[0-9]", domain)) or domain.endswith(".ru") or domain.endswith(".click")

# -----------------------------
# Demo Run
# -----------------------------
if __name__ == "__main__":
    setup_database()
    detector = PhishingDetector()

    # Example email
    subject = "URGENT: Verify your PayPal account"
    body = """
    Dear user,
    Your account has been suspended. Please verify immediately:
    https://paypa1.com/login
    """
    sender = "support@randommail.ru"

    result = detector.analyze_email(subject, body, sender)

    print("Risk Level:", result["risk"])
    print("Score:", result["score"])
    print("Reasons:")
    for r in result["reasons"]:
        print("-", r)
