import re
from urllib.parse import urlparse
from collections import defaultdict

def locate_evidence(email_text: str, phrase: str) -> str:
    """
    Returns a human-readable location of where a phrase appears
    """
    lines = email_text.splitlines()

    for i, line in enumerate(lines):
        if phrase.lower() in line.lower():
            if i == 0 or "subject:" in line.lower():
                return "Subject line"
            elif "from:" in line.lower() or "to:" in line.lower():
                return "Email header"
            else:
                return f"Email body (line {i + 1})"

    return "Email body"



# --------------------------------------------------
# TECHNIQUE DICTIONARY
# --------------------------------------------------
PHISHING_TECHNIQUES = {
    "urgent": ["urgency"],
    "immediately": ["urgency"],
    "act now": ["urgency"],
    "final warning": ["urgency"],
    "within 24 hours": ["urgency"],

    "account suspended": ["fear", "account_threat"],
    "unusual activity": ["fear"],
    "unauthorized": ["fear"],
    "permanent suspension": ["fear"],

    "security team": ["authority"],
    "it support": ["authority"],
    "billing department": ["authority"],
    "microsoft security": ["authority"],

    "verify your account": ["credential_harvesting"],
    "confirm your identity": ["credential_harvesting"],
    "sign in": ["credential_harvesting"],

    "dear user": ["generic_greeting"],
    "dear customer": ["generic_greeting"],

    "for your safety": ["social_engineering"],
    "to protect your account": ["social_engineering"],

    "are you available": ["bec"],
    "quick favor": ["bec"],
}


# --------------------------------------------------
# TECHNIQUE WEIGHTS (CORE OF STEP 3)
# --------------------------------------------------
TECHNIQUE_WEIGHTS = {
    "urgency": 10,
    "fear": 15,
    "authority": 10,
    "credential_harvesting": 30,
    "generic_greeting": 5,
    "social_engineering": 10,
    "url_obfuscation": 20,
    "suspicious_link": 20,
    "psychological_pressure": 10,
    "bec": 30,
    "account_threat": 15,
}


def normalize_url(url: str) -> str:
    return (
        url.replace("[.]", ".")
           .replace("(.)", ".")
           .replace("hxxp://", "http://")
           .replace("hxxps://", "https://")
    )


def analyze_email(text: str) -> dict:
    techniques = defaultdict(int)
    evidence = defaultdict(list)

    if not text:
        return {
            "score": 0,
            "techniques": {},
            "evidence": {},
            "score_breakdown": {}
        }

    lower = text.lower()

    # --------------------------------------------------
    # DICTIONARY-BASED DETECTION
    # --------------------------------------------------
    for phrase, tags in PHISHING_TECHNIQUES.items():
        if phrase in lower:
            for tag in tags:
                techniques[tag] += 1
                location = locate_evidence(text, phrase)
                evidence[tag].append(f"{phrase} ({location})")


    # --------------------------------------------------
    # URL OBFUSCATION
    # --------------------------------------------------
    if "[.]" in text or "(.)" in text or "hxxp" in lower:
        techniques["url_obfuscation"] += 1
        evidence["url_obfuscation"].append("obfuscated URL format")


    # --------------------------------------------------
    # URL ANALYSIS
    # --------------------------------------------------
    raw_urls = re.findall(r"(https?://[^\s]+)", text)
    if "[.]" in text or "(.)" in text:
        raw_urls.append("OBFUSCATED_URL")

    for u in raw_urls:
        if u == "OBFUSCATED_URL":
            techniques["suspicious_link"] += 1
            evidence["suspicious_link"].append("obfuscated phishing link")
            continue

        try:
            domain = urlparse(normalize_url(u)).netloc.lower()
            if any(x in domain for x in ["login", "secure", "verify"]):
                techniques["suspicious_link"] += 1
                evidence["suspicious_link"].append(f"{domain} (Email body)")
        except ValueError:
            pass

    # --------------------------------------------------
    # PSYCHOLOGICAL PRESSURE
    # --------------------------------------------------
    if sum(1 for c in text if c.isupper()) > 40:
        techniques["psychological_pressure"] += 1
        evidence["psychological_pressure"].append("excessive capital letters")

    # --------------------------------------------------
    # SCORE CALCULATION (STEP 3 CORE)
    # --------------------------------------------------
    score = 0
    score_breakdown = {}

    for technique, count in techniques.items():
        weight = TECHNIQUE_WEIGHTS.get(technique, 5)
        contribution = count * weight
        score += contribution
        score_breakdown[technique] = {
            "count": count,
            "weight": weight,
            "contribution": contribution
        }

    return {
        "score": min(score, 100),
        "techniques": dict(techniques),
        "evidence": dict(evidence),
        "score_breakdown": score_breakdown
    }
