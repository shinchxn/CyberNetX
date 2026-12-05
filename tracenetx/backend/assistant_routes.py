"""V2 Assistant, Threat-Intel Bridge, and Investigator Feedback routes.

Uses thread-safe in-memory watchlist and disposition stores so tests and
deployments work with zero external Redis/Neo4j dependency.
"""
import math
import os
import secrets
import time
from typing import Any, Literal

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field, field_validator

from state_store import get_state_store

router = APIRouter(tags=["v2-assistant-security"])


def get_account_override(account_id: str) -> dict[str, Any] | None:
    """Return live persistent watchlist/feedback override for an account if present."""
    return get_state_store().get_account_override(account_id)


def _expected_api_key() -> str:
    return os.environ.get("API_KEY") or os.environ.get("TRACENETX_API_KEY") or ""


def require_api_key(x_api_key: str | None = Header(default=None, alias="X-API-Key")) -> str:
    """Fail-closed constant-time X-API-Key validation."""
    expected = _expected_api_key()
    if not expected or not x_api_key or not secrets.compare_digest(x_api_key, expected):
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key")
    return x_api_key


def _is_authenticated_request(x_api_key: str | None) -> bool:
    expected = _expected_api_key()
    return bool(expected and x_api_key and secrets.compare_digest(x_api_key, expected))


class AssistantAnalyzeRequest(BaseModel):
    user_role: Literal["retail_customer", "merchant", "investigator", "compliance_officer"]
    context_type: Literal[
        "standard_transfer",
        "first_time_account",
        "high_value_transfer",
        "known_trusted_recipient",
        "suspicious_recipient",
        "merchant_transaction",
    ] = "standard_transfer"
    payload: dict[str, Any] = Field(default_factory=dict)
    risk_tolerance: Literal["strict", "standard", "relaxed"] = "standard"

    @field_validator("payload")
    @classmethod
    def _validate_payload_amount(cls, v: dict[str, Any]) -> dict[str, Any]:
        if "amount" in v and v["amount"] is not None:
            try:
                amt = float(v["amount"])
            except (TypeError, ValueError) as e:
                raise ValueError("payload.amount must be a valid finite number") from e
            if not math.isfinite(amt) or amt <= 0:
                raise ValueError("payload.amount must be > 0")
        return v


class InvestigateRequest(BaseModel):
    source: str = Field(min_length=1)
    threat_score: float = Field(ge=0, le=100)
    indicator_type: str = "payee"
    indicator_value: str = Field(min_length=1)
    domain: str | None = None
    ip: str | None = None


class FeedbackRequest(BaseModel):
    case_id: str = Field(min_length=1)
    account_id: str = Field(min_length=1)
    disposition: Literal["TRUE_FRAUD", "FALSE_POSITIVE", "ESCALATE"]


def _apply_context_policy(
    context_type: str,
    risk_score: float,
    amount: float,
    signal_families: list[str],
    hold_threshold: float,
    verify_threshold: float,
    sender_rec: dict[str, Any] | None,
    receiver_rec: dict[str, Any] | None,
    wl_hit: dict[str, Any] | None,
    rationale: list[str],
    known_pair: bool = False,
    is_verified_merchant_hub: bool = False,
) -> tuple[float, float, float, list[str], float]:
    """Apply context_type-specific risk adjustments, thresholds, and signal families."""
    ctx = context_type.strip().lower()
    applied: list[str] = []

    base_score = risk_score
    if ctx == "first_time_account":
        applied.append("cold_start_safeguard")
        if len(signal_families) <= 1 and not wl_hit:
            risk_score = max(0.0, risk_score * 0.72)
            rationale.append("Cold-start safeguard: isolated Z-score spike dampened; requires >=2 corroborated families for HOLD.")
    elif ctx == "high_value_transfer":
        applied.append("high_value_threshold_tightening")
        verify_threshold = max(15.0, verify_threshold - 15.0)
        hold_threshold = max(55.0, hold_threshold - 10.0)
        if amount >= 25000:
            applied.append("high_value_amount_escalation")
            risk_score = min(100.0, risk_score + 26.0)
            rationale.append(f"High-value transfer safeguard triggered for amount {amount:.2f}.")
    elif ctx == "known_trusted_recipient":
        if wl_hit or len(signal_families) >= 2:
            applied.append("trusted_relationship_overridden_by_risk_signals")
            rationale.append("Trusted-recipient dampening bypassed due to active watchlist or multi-family risk signals.")
        elif not known_pair:
            applied.append("trusted_relationship_not_verified_in_ledger")
            rationale.append("Caller claimed trusted recipient, but no prior clean relationship exists in active ledger.")
        else:
            applied.append("trusted_relationship_dampening")
            risk_score = max(0.0, risk_score * 0.55 - 8.0)
            verify_threshold += 12.0
            hold_threshold += 10.0
            if risk_score < verify_threshold and signal_families == ["ml_behavioral_risk"]:
                signal_families.clear()
            rationale.append("Established trusted-recipient relationship verified in ledger reduced baseline friction.")
    elif ctx == "suspicious_recipient":
        applied.append("suspicious_recipient_escalation")
        signal_families.append("suspicious_recipient")
        risk_score = min(100.0, max(risk_score, 45.0) + 25.0)
        rationale.append("Recipient flagged under suspicious_recipient context; elevated risk and added signal family.")
    elif ctx == "merchant_transaction":
        applied.append("merchant_hub_evaluation")
        rec_flags = set((receiver_rec or {}).get("flags") or [])
        rec_role = str((receiver_rec or {}).get("role", "") or "").lower()
        shell_indicators = {"shell", "fake_merchant", "mule", "structuring", "layering"}
        has_shell_corroboration = bool(
            (rec_flags & shell_indicators)
            or "shell" in rec_role
            or "mule" in rec_role
            or wl_hit
        )
        if has_shell_corroboration:
            applied.append("merchant_shell_entity_alert")
            signal_families.append("merchant_shell_risk")
            risk_score = min(100.0, risk_score + 12.0)
            rationale.append("Merchant evaluation detected shell/mule structural flags or watchlist hit.")
        elif is_verified_merchant_hub:
            applied.append("merchant_hub_false_positive_guard")
            risk_score = min(68.0, max(0.0, risk_score * 0.70))
            rationale.append("Legitimate merchant hub safeguard: verified hub fan-in damped without pass-through/watchlist corroboration.")
        else:
            applied.append("merchant_hub_unverified")
            rationale.append("Merchant context claimed without verified hub history in ledger; baseline risk retained.")
    else:
        applied.append("standard_baseline_evaluation")

    return round(risk_score, 2), hold_threshold, verify_threshold, applied, round(risk_score - base_score, 2)


def _tailor_recommended_action(decision: str, user_role: str) -> str:
    """Return role-tailored guidance for retail_customer, investigator/compliance_officer, or merchant."""
    role = user_role.strip().lower()
    if role == "retail_customer":
        if decision == "HOLD":
            return (
                "Warning: Stop this payment immediately — multiple fraud signals matched. "
                "Do not share OTPs or screen-sharing codes; verify the recipient through a trusted phone number."
            )
        if decision == "VERIFY":
            return (
                "Step-up MFA required: complete OTP or biometric verification and double-check "
                "the recipient name before approving this transfer."
            )
        return "Payment looks normal. Proceed with standard account notifications enabled."

    if role in {"investigator", "compliance_officer"}:
        if decision == "HOLD":
            return (
                "HOLD payment: trace full upstream/downstream fund chain, verify STR/FIR evidence "
                "against the transaction ledger, and record formal analyst disposition."
            )
        if decision == "VERIFY":
            return (
                "Escalate to step-up verification: inspect graph trail, STR/FIR matches, "
                "and counterparty history before clearing."
            )
        return "Low risk: allow under standard compliance monitoring and audit logging."

    if role == "merchant":
        if decision == "HOLD":
            return (
                "Pause merchant settlement and hold disbursement; review buyer/counterparty "
                "chargeback and shell-entity indicators."
            )
        if decision == "VERIFY":
            return "Require step-up buyer/OTP verification prior to order fulfillment or payout."
        return "Proceed with standard merchant settlement."

    if decision == "HOLD":
        return "Block payment and escalate to human fraud investigator (human approval required for freeze)."
    if decision == "VERIFY":
        return "Trigger step-up verification (OTP / biometric / payee confirmation) before proceeding."
    return "Proceed with standard monitoring."


@router.post("/api/v1/assistant/analyze")
def assistant_analyze(
    req: AssistantAnalyzeRequest,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
):
    """Context-aware dynamic fraud assistant with >=2 signal-family HOLD policy and server-side privilege separation."""
    t0 = time.perf_counter()
    from policy import evaluate_decision
    from scoring import _load_ledger_stats, _load_scores, decide

    store = get_state_store()
    is_privileged = _is_authenticated_request(x_api_key) and req.user_role in {"investigator", "compliance_officer"}

    scores = _load_scores()
    ledger_stats = _load_ledger_stats()
    sender_id = str(req.payload.get("sender_id", "") or "")
    receiver_id = str(req.payload.get("receiver_id", "") or req.payload.get("account_id", "") or "")
    receiver_upi = str(req.payload.get("receiver_upi", "") or "")
    amount = float(req.payload.get("amount", 100.0) or 100.0)

    sender_rec = scores.get(sender_id)
    receiver_rec = scores.get(receiver_id)
    base = decide(sender_rec, receiver_rec, amount)

    risk_score = float(base["risk_score"])
    signal_families = list(base.get("signal_families", []))
    if risk_score >= 40:
        signal_families.append("ml_behavioral_risk")
    if base.get("reasons") and (
        (sender_rec and sender_rec.get("flags")) or (receiver_rec and receiver_rec.get("flags"))
    ):
        signal_families.append("graph_behavioral_flags")
    if sender_rec and float(sender_rec.get("risk_score", 0)) >= 40 and receiver_rec and float(receiver_rec.get("risk_score", 0)) >= 40:
        signal_families.append("bilateral_account_risk")

    wl_hit = (
        store.get_watchlist(receiver_id)
        or store.get_watchlist(receiver_upi)
        or store.get_watchlist(str(req.payload.get("domain", "") or ""))
        or store.get_watchlist(str(req.payload.get("ip", "") or ""))
    )
    if wl_hit:
        signal_families.append("shieldnetx_watchlist")
        threat = float(wl_hit.get("threat_score", 75))
        risk_score = max(risk_score, threat)
        if threat >= 75.0 or wl_hit.get("confirmed_fraud"):
            signal_families.append("ml_behavioral_risk")

    hold_threshold = 65.0 if req.risk_tolerance == "strict" else (85.0 if req.risk_tolerance == "relaxed" else 75.0)
    verify_threshold = 30.0 if req.risk_tolerance == "strict" else (50.0 if req.risk_tolerance == "relaxed" else 40.0)
    rationale = list(base.get("reasons", []))

    known_pair = (sender_id, receiver_id) in ledger_stats.get("known_pairs", set())
    is_verified_merchant_hub = (
        receiver_id in ledger_stats.get("merchant_hubs", set())
        or str((receiver_rec or {}).get("role", "") or "").upper() == "LEGIT_MERCHANT"
    )

    risk_score, hold_threshold, verify_threshold, context_applied, score_delta = _apply_context_policy(
        req.context_type,
        risk_score,
        amount,
        signal_families,
        hold_threshold,
        verify_threshold,
        sender_rec,
        receiver_rec,
        wl_hit,
        rationale,
        known_pair=known_pair,
        is_verified_merchant_hub=is_verified_merchant_hub,
    )

    signal_families = list(dict.fromkeys(signal_families))

    # Legitimate merchant hub safeguard: never escalate to HOLD without shell/watchlist corroboration
    if req.context_type == "merchant_transaction" and "merchant_hub_false_positive_guard" in context_applied:
        decision = "VERIFY" if risk_score >= verify_threshold else "ALLOW"
    elif req.context_type == "first_time_account" and len(signal_families) <= 1 and not wl_hit:
        decision = "VERIFY" if (risk_score >= verify_threshold or len(signal_families) >= 1) else "ALLOW"
    else:
        decision = evaluate_decision(
            risk_score,
            signal_families,
            verify_threshold=verify_threshold,
            hold_threshold=hold_threshold,
        )

    recommended_action = _tailor_recommended_action(decision, req.user_role)

    if wl_hit:
        rationale.append("Matched active threat-intelligence watchlist indicator.")
    if not rationale:
        rationale.append("No elevated risk signals detected in active dataset or watchlist.")

    decision_delta_explanation = (
        f"Context '{req.context_type}' applied {context_applied} (score delta {score_delta:+.2f}; "
        f"thresholds verify>={verify_threshold:.0f}, hold>={hold_threshold:.0f}) -> {decision}."
    )

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    response: dict[str, Any] = {
        "decision": decision,
        "risk_score": round(risk_score, 2),
        "signal_families": signal_families,
        "context_applied": context_applied,
        "decision_delta_explanation": decision_delta_explanation,
        "user_role": req.user_role,
        "context_type": req.context_type,
        "rationale": rationale,
        "recommended_action": recommended_action,
        "latency_ms": latency_ms,
    }
    if is_privileged:
        response["evidence_refs"] = [r for r in [sender_id, receiver_id] if r]
        response["watchlist_hit_details"] = wl_hit
    return response


@router.post("/api/investigate")
def investigate_seed(req: InvestigateRequest, _key: str = Depends(require_api_key)):
    """Seed Threat-Intel payee/indicator into persistent SQLite watchlist."""
    get_state_store().upsert_watchlist(
        indicator=req.indicator_value,
        source=req.source,
        threat_score=req.threat_score,
        indicator_type=req.indicator_type,
        domain=req.domain,
        ip=req.ip,
    )
    return {
        "status": "seeded",
        "indicator": req.indicator_value,
        "watchlist_active": True,
    }


@router.post("/api/v1/feedback")
def record_feedback(req: FeedbackRequest, _key: str = Depends(require_api_key)):
    """Record investigator disposition and update persistent SQLite watchlist."""
    get_state_store().record_disposition(
        case_id=req.case_id,
        account_id=req.account_id,
        disposition=req.disposition,
    )
    return {
        "status": "recorded",
        "account_id": req.account_id,
        "disposition": req.disposition,
    }
