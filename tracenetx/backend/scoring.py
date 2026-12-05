"""POST /api/score: per-transaction Allow / Verify / Hold decision with reasons.

Scores the sender and receiver from the trained pipeline's per-account results
(account-level, not a transaction-level model).
"""
import math
import os
import threading

from fastapi import APIRouter
from pydantic import BaseModel, Field

from policy import HOLD_THRESHOLD as HOLD_AT
from policy import VERIFY_THRESHOLD as VERIFY_AT
from policy import evaluate_decision

router = APIRouter(prefix="/api", tags=["scoring"])

_cache = {"key": None, "scores": {}, "stats": {}}
_lock = threading.Lock()


class Txn(BaseModel):
    sender_id: str = Field(min_length=1)
    receiver_id: str = Field(min_length=1)
    amount: float = Field(gt=0)


def _compute_ledger_stats(df) -> dict:
    """Extract per-account baselines, known pairs, and hub flags from active ledger."""
    import pandas as pd

    if df.empty:
        return {"baselines": {}, "known_pairs": set(), "merchant_hubs": set()}

    d = df.copy()
    d["amount"] = pd.to_numeric(d["amount"], errors="coerce").fillna(0.0)
    out_grp = d.groupby("sender_id")["amount"].agg(["mean", "std", "count"]).to_dict("index")
    in_deg = d.groupby("receiver_id")["sender_id"].nunique().to_dict()
    in_amt = d.groupby("receiver_id")["amount"].sum().to_dict()
    out_amt = d.groupby("sender_id")["amount"].sum().to_dict()

    known_pairs = set(zip(d["sender_id"].astype(str), d["receiver_id"].astype(str)))
    merchant_hubs = {
        str(acc) for acc, deg in in_deg.items()
        if deg >= 3 and (out_amt.get(acc, 0.0) / max(in_amt.get(acc, 1.0), 1.0)) <= 0.35
    }
    baselines = {}
    for acc, row in out_grp.items():
        std_val = float(row["std"]) if row["std"] == row["std"] else 0.0
        baselines[str(acc)] = {
            "mean_out": float(row["mean"]),
            "std_out": std_val,
            "tx_count": int(row["count"]),
        }
    return {"baselines": baselines, "known_pairs": known_pairs, "merchant_hubs": merchant_hubs}


def _load_ledger_stats() -> dict:
    _load_scores()
    with _lock:
        return dict(_cache.get("stats") or {"baselines": {}, "known_pairs": set(), "merchant_hubs": set()})


def _load_scores():
    import pandas as pd

    from dataset_manager import dataset_manager
    from ml_pipeline import ml_pipeline

    path = str(dataset_manager.get_active_path())
    key = (path, os.path.getmtime(path))
    with _lock:
        if _cache["key"] != key:
            df = pd.read_csv(path)
            results = ml_pipeline.predict(df)
            _cache["scores"] = {r["account_id"]: r for r in results}
            _cache["stats"] = _compute_ledger_stats(df)
            _cache["key"] = key
        return _cache["scores"]


def decide(sender, receiver, amount):
    s = float((sender or {}).get("risk_score", 0))
    r = float((receiver or {}).get("risk_score", 0))
    account_risk = max(s, r)
    flags = list((sender or {}).get("flags", [])) + list((receiver or {}).get("flags", []))
    both_elevated = s >= VERIFY_AT and r >= VERIFY_AT
    confirmed_fraud = bool((sender or {}).get("confirmed_fraud") or (receiver or {}).get("confirmed_fraud"))

    stats = _cache.get("stats") or {}
    baselines = stats.get("baselines") or {}
    known_pairs = stats.get("known_pairs") or set()
    s_id = str((sender or {}).get("account_id", "") or "")
    r_id = str((receiver or {}).get("account_id", "") or "")
    s_base = baselines.get(s_id)

    amount_zscore = 0.0
    if s_base and s_base["std_out"] > 0:
        amount_zscore = (float(amount) - s_base["mean_out"]) / s_base["std_out"]

    unseen_payee = bool(s_id and r_id and known_pairs and (s_id, r_id) not in known_pairs)
    is_cold_start = not sender or not receiver

    tx_risk = account_risk
    amount_boost = 0.0
    if amount >= 10_000_000:
        amount_boost = min(48.0, 28.0 + 10.0 * math.log10(max(amount / 10_000_000.0, 1.0)))
    elif amount >= 500_000:
        amount_boost = 14.0
    elif amount >= 50_000 and unseen_payee:
        amount_boost = 6.0

    if amount_zscore >= 3.0 and amount >= 10_000:
        amount_boost = max(amount_boost, min(20.0, amount_zscore * 3.0))

    if amount <= 50 and not confirmed_fraud and not both_elevated and account_risk >= HOLD_AT:
        tx_risk = 55.0
    else:
        tx_risk = min(100.0, tx_risk + amount_boost)

    driver, drv = ("receiver", receiver) if r >= s else ("sender", sender)
    reasons = []
    if drv:
        reasons.append(f"{driver} {drv.get('account_id')} scored {drv.get('risk_score')} ({drv.get('risk_level')})")
        if drv.get("shap_explanation"):
            reasons.append(str(drv["shap_explanation"]))
    reasons += [str(f) for f in flags]
    if amount >= 10_000_000:
        reasons.append(f"Extreme transaction amount anomaly ({amount:,.2f}).")
    if amount >= 10_000_000 or (amount_zscore >= 3.0 and amount >= 10_000):
        reasons.append(f"Amount Z-score spike ({amount_zscore:.2f} sigma above sender baseline).")
    if tx_risk < account_risk:
        reasons.append("Transaction-level micro-amount safeguard: downgraded auto-Hold to Verify.")
    if is_cold_start:
        reasons.append("account with no history treated as neutral")
    signal_families = []
    if account_risk >= VERIFY_AT:
        signal_families.append("ml_behavioral_risk")
    if flags and (account_risk >= VERIFY_AT or any("override" in str(f).lower() for f in flags)):
        signal_families.append("graph_behavioral_flags")
    if both_elevated:
        signal_families.append("bilateral_account_risk")
    if amount >= 10_000_000 or (amount_zscore >= 3.0 and amount >= 10_000):
        signal_families.append("extreme_amount_anomaly")
    if is_cold_start and amount >= 500_000:
        signal_families.append("cold_start_high_value")

    decision = evaluate_decision(tx_risk, signal_families, verify_threshold=VERIFY_AT, hold_threshold=HOLD_AT).title()
    iso_score = float((drv or {}).get("iso_score", 0.0))

    return {
        "decision": decision,
        "risk_score": round(tx_risk, 2),
        "account_risk_score": round(account_risk, 2),
        "tx_risk_score": round(tx_risk, 2),
        "amount_zscore": round(amount_zscore, 2),
        "behavioral_score": float((drv or {}).get("ml_score", tx_risk)),
        "anomaly_score": round(iso_score, 4),
        "ring_score": round(float((drv or {}).get("graph_score") or 0.0), 2),
        "signal_families": signal_families,
        "driver": driver,
        "reasons": reasons,
    }



def _apply_override(account_id: str, rec):
    try:
        from assistant_routes import get_account_override
        ov = get_account_override(account_id)
    except Exception:
        ov = None
    if not ov:
        return rec
    if ov.get("cleared"):
        return {
            "account_id": account_id,
            "risk_score": 5.0,
            "risk_level": "CLEAR",
            "flags": [],
            "shap_explanation": "Cleared by investigator disposition (FALSE_POSITIVE)",
        }
    base = dict(rec) if rec else {"account_id": account_id, "risk_score": 0.0, "risk_level": "CLEAR", "flags": []}
    base["risk_score"] = max(float(base.get("risk_score", 0.0)), float(ov.get("threat_score", 95.0)))
    base["risk_level"] = "CRITICAL" if base["risk_score"] >= 85 else "HIGH"
    flags = list(base.get("flags", []))
    flags.append(f"Live override ({ov.get('source', 'feedback')})")
    base["flags"] = flags
    return base


@router.post("/score")
def score(txn: Txn):
    scores = _load_scores()
    sender_rec = _apply_override(txn.sender_id, scores.get(txn.sender_id))
    receiver_rec = _apply_override(txn.receiver_id, scores.get(txn.receiver_id))
    out = decide(sender_rec, receiver_rec, txn.amount)
    try:
        from response_engine import response_engine
        out["graduated_response"] = response_engine.get_graduated_response(out["risk_score"])
    except Exception:
        out["graduated_response"] = None
    out["transaction"] = txn.model_dump()
    return out
