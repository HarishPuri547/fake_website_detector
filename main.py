from urllib.parse import urlparse
from datetime import datetime
import whois

print("Type 'exit' to quit\n")

while True:
    url = input("URL (exit to quit): ").strip()

    if url.lower() == "exit":
        break

    # -----------------------------
    # BASIC SANITY CHECK
    # -----------------------------
    if "." not in url:
        print("Invalid URL format\n")
        continue

    # normalize
    url = url.lower()

    # -----------------------------
    # URL PARSING
    # -----------------------------
    try:
        parsed = urlparse(url)
        domain = parsed.netloc
        path = parsed.path
    except Exception as e:
        print("URL parsing failed\n")
        continue

    if not domain:
        print("Invalid URL (no domain found)\n")
        continue

    # -----------------------------
    # INIT
    # -----------------------------
    risk = 0
    reasons = []

    print("DOMAIN:", domain)
    print("PATH:", path)

    # -----------------------------
    # EXTENSION CHECK
    # -----------------------------
    extension = domain.split(".")[-1]
    bad_extensions = ["xyz", "top", "click", "online", "site"]

    if extension in bad_extensions:
        risk += 30
        reasons.append(f"Suspicious extension .{extension}")

    # -----------------------------
    # DANGER WORDS IN DOMAIN
    # -----------------------------
    danger_words = ["login", "verify", "secure", "account", "update"]

    for word in danger_words:
        if word in domain:
            risk += 20
            reasons.append(f"Danger word in domain: {word}")

    # -----------------------------
    # HYPHEN CHECK
    # -----------------------------
    if domain.count("-") > 2:
        risk += 10
        reasons.append("Too many hyphens in domain")

    # -----------------------------
    # DOMAIN LENGTH CHECK
    # -----------------------------
    if len(domain) > 30:
        risk += 10
        reasons.append("Domain name unusually long")

    # -----------------------------
    # HTTPS CHECK (NEGATIVE SIGNAL)
    # -----------------------------
    if not url.startswith("https://"):
        risk += 25
        reasons.append("HTTPS not used")

    # -----------------------------
    # DOMAIN AGE (WHOIS) – SAFE MODE
    # -----------------------------
    creation_date = None

    try:
        w = whois.whois(domain)
        creation_date = w.creation_date
    except Exception:
        reasons.append("WHOIS lookup failed")

    if isinstance(creation_date, list):
        creation_date = creation_date[0]

    if creation_date:
        age_days = (datetime.now() - creation_date).days
        print("Creation date:", creation_date)

        if age_days < 30:
            risk += 40
            reasons.append("Domain very new (<30 days)")
        elif age_days < 180:
            risk += 20
            reasons.append("Domain relatively new (<6 months)")
    else:
        reasons.append("Domain age unknown")

    # -----------------------------
    # FINAL CLASSIFICATION
    # -----------------------------
    if risk <= 30:
        status = "SAFE ✅"
    elif risk <= 60:
        status = "SUSPICIOUS ⚠️"
    else:
        status = "HIGH RISK ❌"

    # -----------------------------
    # OUTPUT
    # -----------------------------
    print("\nSTATUS:", status)
    print("RISK SCORE:", risk)

    if reasons:
        print("REASONS:")
        for r in reasons:
            print("-", r)

    print("\n" + "-" * 50 + "\n")
