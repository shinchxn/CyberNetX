"""Single source of truth for TraceNetX risk bands and transaction decision policy."""
from __future__ import annotations

VERIFY_THRESHOLD = 40.0
HOLD_THRESHOLD = 75.0


def classify_risk_band(score: float, *, allow_clear: bool = False) -> str:
    """Classify a 0-100 score into unified risk bands: LOW (<40), MEDIUM (40-74), HIGH (>=75)."""
    val = float(score)
    if val >= HOLD_THRESHOLD:
        return "HIGH"
    if val >= VERIFY_THRESHOLD:
        return "MEDIUM"
    if allow_clear and val < 30.0:
        return "CLEAR"
    return "LOW"


def evaluate_decision(
    risk_score: float,
    signal_families: list[str],
    verify_threshold: float = VERIFY_THRESHOLD,
    hold_threshold: float = HOLD_THRESHOLD,
) -> str:
    """Single shared monotonic decision policy used by /api/score and /api/v1/assistant/analyze."""
    if risk_score >= hold_threshold and len(signal_families) >= 2:
        return "HOLD"
    if risk_score >= verify_threshold or len(signal_families) >= 1:
        return "VERIFY"
    return "ALLOW"
