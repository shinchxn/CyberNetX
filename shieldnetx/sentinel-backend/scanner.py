import re
from urllib.parse import urlparse

from dotenv import load_dotenv

from virustotal import scan_url as vt_scan

load_dotenv()

OFFICIAL_BANK_DOMAINS = frozenset({
    "onlinesbi.sbi",
    "sbi.co.in",
    "hdfcbank.com",
    "netbanking.hdfcbank.com",
    "icicibank.com",
    "axisbank.com",
    "kotak.com",
    "npci.org.in",
    "rbi.org.in",
})


def is_official_bank_domain(url: str) -> bool:
    """Return True if URL hostname exactly matches or is a subdomain of an allowlisted official domain."""
    try:
        host = (urlparse(url.strip()).hostname or "").lower().rstrip(".")
    except Exception:
        return False
    if not host:
        return False
    return any(host == dom or host.endswith(f".{dom}") for dom in OFFICIAL_BANK_DOMAINS)


THREAT_PATTERNS = [
    (r'\b(testsafebrowsing|phishing|malware|ransomware|trojan|exploit|payload)\b', 'Malware/Phishing Domain'),
    (r'\b(bescom|bsnl|sbi|hdfc|icici|jio|trai|uidai|aadhaar)\b', 'Impersonation Attack'),
    (r'\b(bit\.ly|tinyurl|t\.co|shorturl|ow\.ly)\b', 'Shortened URL'),
    (r'\b(free|winner|prize|lucky|claim|urgent|expire|suspend|verify|update|confirm)\b', 'Social Engineering'),
    (r'\b(login|signin|account|secure|banking|payment|otp)\b', 'Credential Harvesting'),
]

URGENCY_WORDS = ['tonight', 'immediately', 'now', 'urgent', 'expire', 'suspend', 'cut', 'disconnected']

def analyze_url(url: str, message: str) -> dict:
    if is_official_bank_domain(url) and not message.strip():
        return {
            "ai_score": 0,
            "threat_type": "Official Financial Domain",
            "urgency_detected": False,
            "url_mismatch": False,
            "explanation": "Allowlisted official Indian bank/regulatory domain.",
            "tamil_explanation": "இந்த இணைப்பு பாதுகாப்பானது",
            "recommendation": "Official verified domain — safe to proceed.",
            "flags": [],
        }

    host = (urlparse(url.strip()).hostname or "").lower()
    combined = (host + " " + message).lower()
    flags = []
    threat_type = "Unknown"
    score = 0

    for pattern, ttype in THREAT_PATTERNS:
        if ttype == 'Impersonation Attack' and is_official_bank_domain(url):
            continue
        if re.search(pattern, combined):
            flags.append(f"Detected: {ttype}")
            threat_type = ttype
            score += 25

    urgency_count = sum(1 for w in URGENCY_WORDS if re.search(rf'\b{re.escape(w)}\b', combined))
    if urgency_count > 0:
        flags.append(f"Urgency manipulation detected ({urgency_count} signals)")
        score += urgency_count * 10

    score = min(score, 85)

    return {
        "ai_score": score,
        "threat_type": threat_type,
        "urgency_detected": urgency_count > 0,
        "url_mismatch": False if is_official_bank_domain(url) else any(re.search(p, host) for p, _ in THREAT_PATTERNS),
        "explanation": f"Detected {len(flags)} threat signal(s): " + (", ".join(flags) if flags else "No threats found"),
        "tamil_explanation": "இந்த இணைப்பு CRITICAL அபாயகரமானது" if score > 50 else "இந்த இணைப்பு பாதுகாப்பானது",
        "recommendation": "Do not click this link!" if score > 50 else "Looks safe",
        "flags": flags
    }


class ThreatScanner:
    async def full_scan(self, url: str, message: str, ip: str, sandbox_result: dict) -> dict:
        import hashlib

        from database import Database

        db = Database()
        await db.init()

        url_hash = hashlib.sha256(url.encode()).hexdigest()

        ai = analyze_url(url, message)
        vt = await vt_scan(url)
        vt = vt or {}
        velocity = await db.get_click_velocity(url_hash)
        geo = await db.get_geo_velocity(url_hash)
        dwell = await db.get_dwell_analysis(url_hash)

        vt_contribution = min(vt.get("malicious_engines", 0) * 15, 40)

        total = (
            ai["ai_score"] +
            vt_contribution +
            sandbox_result.get("score", 0) +
            velocity["score"] +
            geo["score"] +
            dwell["score"]
        )
        total = min(int(total), 100)

        if total >= 75: level = "CRITICAL"
        elif total >= 50: level = "HIGH"
        elif total >= 30: level = "MEDIUM"
        elif total >= 15: level = "LOW"
        else: level = "SAFE"

        return {
            "threat_score": total,
            "threat_level": level,
            "signals": {
                "ai_analysis": ai,
                "virustotal": vt,
                "sandbox": sandbox_result,
                "click_velocity": velocity,
                "geo_velocity": geo,
                "dwell_time": dwell
            }
        }
