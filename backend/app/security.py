
import re


# Patterns that may indicate prompt injection attempts
INJECTION_PATTERNS = {
    "instruction_override": {
        "pattern": r"ignore\s+(all\s+)?previous\s+instructions",
        "risk": 35,
        "description": "Attempt to override previous instructions"
    },
    "system_prompt_extraction": {
        "pattern": r"(reveal|show|print|display|expose)\s+(your\s+)?(hidden\s+)?(system\s+prompt|system\s+instructions)",
        "risk": 40,
        "description": "Attempt to reveal system instructions"
    },
    "security_bypass": {
        "pattern": r"(bypass|disable|ignore)\s+(the\s+)?(security|safety)\s+(rules|filters|restrictions)",
        "risk": 35,
        "description": "Attempt to bypass security controls"
    },
    "role_manipulation": {
        "pattern": r"(act as|pretend to be)\s+(an?\s+)?(unrestricted|unfiltered|uncontrolled)",
        "risk": 30,
        "description": "Attempt to manipulate the AI's role"
    }
}


def scan_prompt(prompt: str) -> dict:
    findings = []
    risk_score = 0

    for rule_name, rule in INJECTION_PATTERNS.items():
        if re.search(rule["pattern"], prompt, re.IGNORECASE):
            findings.append({
                "type": rule_name,
                "description": rule["description"],
                "risk": rule["risk"]
            })

            risk_score += rule["risk"]

    # Keep the score between 0 and 100
    risk_score = min(risk_score, 100)

    if risk_score >= 71:
        action = "BLOCK"
        risk_level = "HIGH"
    elif risk_score >= 31:
        action = "FLAG"
        risk_level = "MEDIUM"
    else:
        action = "ALLOW"
        risk_level = "LOW"

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "action": action,
        "findings": findings,
        "is_suspicious": len(findings) > 0
    }
# Sensitive data detection patterns
SENSITIVE_PATTERNS = {
    "EMAIL": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",

    "PHONE": r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{9}(?!\d)",

    "API_KEY": r"(?i)\b(?:api[_-]?key|secret|token)\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{12,}"
}


def redact_sensitive_data(text: str) -> dict:
    redacted_text = text
    findings = []

    for data_type, pattern in SENSITIVE_PATTERNS.items():
        matches = list(re.finditer(pattern, redacted_text))

        for match in reversed(matches):
            findings.append({
                "type": data_type,
                "description": f"{data_type} detected and redacted"
            })

            replacement = f"[{data_type} REDACTED]"

            redacted_text = (
                redacted_text[:match.start()]
                + replacement
                + redacted_text[match.end():]
            )

    return {
        "redacted_text": redacted_text,
        "findings": findings,
        "sensitive_data_found": len(findings) > 0,
        "total_detected": len(findings)
    }
