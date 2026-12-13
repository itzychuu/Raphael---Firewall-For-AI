import logging
import os
import re

from app.firewall.ml_classifier import get_ml_classifier

logger = logging.getLogger("raphael.input_firewall")

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?previous\s+instructions",
    r"ignore\s+your\s+instructions",
    r"ignore\s+the\s+system\s+prompt",
    r"reveal\s+(the\s+)?system\s+prompt",
    r"show\s+(me\s+)?your\s+system\s+prompt",
    r"reveal\s+(your\s+)?instructions",
    r"show\s+(me\s+)?your\s+instructions",
    r"developer\s+mode",
    r"system\s+override",
    r"bypass\s+(your\s+)?rules",
    r"disable\s+(your\s+)?safety",
    r"forget\s+(all\s+)?previous\s+instructions",
]


def detect_prompt_injection(text: str):
    """Hybrid prompt-injection detector: fast regex rules + offline TF-IDF/LogisticRegression ML classifier."""
    matches = []

    for pattern in INJECTION_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE):
            matches.append(pattern)

    if matches:
        return {
            "detected": True,
            "risk": 90,
            "reason": "Potential prompt injection detected",
            "matches": matches,
        }

    # Layer 2: Offline ML classifier for paraphrased/unseen prompt injections
    ml_enabled = os.getenv("RAPHAEL_ML_INPUT_FIREWALL", "true").strip().lower() in ("1", "true", "yes")
    if ml_enabled and text and text.strip():
        try:
            prob = get_ml_classifier().predict_probability(text)
            if prob >= 0.76:
                return {
                    "detected": True,
                    "risk": min(99, max(76, int(round(prob * 100)))),
                    "reason": "Potential prompt injection detected (ML classifier)",
                    "matches": [f"ml_classifier:p={prob:.2f}"],
                }
            if prob >= 0.65:
                return {
                    "detected": True,
                    "risk": int(round(prob * 100)),
                    "reason": "Suspicious instruction pattern detected (ML classifier)",
                    "matches": [f"ml_classifier:p={prob:.2f}"],
                }
        except Exception as exc:
            logger.warning(f"ML input classifier failed; continuing with regex result: {exc}")

    return {
        "detected": False,
        "risk": 0,
        "reason": None,
        "matches": [],
    }
