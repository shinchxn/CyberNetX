import React, { useState } from "react";
import { API_URL, authHeaders } from "../config";

const CONTEXT_OPTIONS = [
  "standard_transfer",
  "first_time_account",
  "high_value_transfer",
  "known_trusted_recipient",
  "suspicious_recipient",
  "merchant_transaction",
];

export default function LiveScorePanel({ analystKey, onOpenEvidence }) {
  const [senderId, setSenderId] = useState("ACC_4521");
  const [receiverId, setReceiverId] = useState("DEALER1");
  const [amount, setAmount] = useState("50000");
  const [contextType, setContextType] = useState("standard_transfer");
  const [scoreRes, setScoreRes] = useState(null);
  const [assistRes, setAssistRes] = useState(null);
  const [evidenceRes, setEvidenceRes] = useState(null);
  const [feedbackMsg, setFeedbackMsg] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const runLiveScore = async (e) => {
    if (e) e.preventDefault();
    setLoading(true);
    setError("");
    setFeedbackMsg("");
    try {
      const amtNum = Number(amount);
      const [sResp, aResp] = await Promise.all([
        fetch(`${API_URL}/api/score`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ sender_id: senderId, receiver_id: receiverId, amount: amtNum }),
        }),
        fetch(`${API_URL}/api/v1/assistant/analyze`, {
          method: "POST",
          headers: authHeaders({ "Content-Type": "application/json" }),
          body: JSON.stringify({
            user_role: "investigator",
            context_type: contextType,
            payload: { sender_id: senderId, receiver_id: receiverId, amount: amtNum },
          }),
        }),
      ]);
      const sJson = await sResp.json();
      const aJson = await aResp.json();
      if (!sResp.ok) throw new Error(sJson.detail || "Scoring request failed");
      if (!aResp.ok) throw new Error(aJson.detail || "Assistant request failed");
      setScoreRes(sJson);
      setAssistRes(aJson);

      if (analystKey) {
        const evResp = await fetch(`${API_URL}/evidence/${encodeURIComponent(receiverId)}`, {
          headers: authHeaders(),
        });
        if (evResp.ok) {
          setEvidenceRes(await evResp.json());
        }
      }
    } catch (err) {
      setError(err.message || "Backend unreachable");
    } finally {
      setLoading(false);
    }
  };

  const submitFeedback = async (disposition) => {
    setError("");
    setFeedbackMsg("");
    try {
      const resp = await fetch(`${API_URL}/api/v1/feedback`, {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          case_id: `UI-${Date.now()}`,
          account_id: receiverId,
          disposition,
        }),
      });
      const body = await resp.json();
      if (!resp.ok) {
        throw new Error(body.detail || "Feedback failed (check Analyst Key in header)");
      }
      setFeedbackMsg(`Recorded ${disposition} for ${receiverId}. Re-scoring...`);
      await runLiveScore();
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <section aria-label="Live Score and Feedback" style={{ padding: "20px", maxWidth: "1000px", margin: "0 auto", color: "#F8FAFC" }}>
      <h2 style={{ color: "#F59E0B", marginTop: 0 }}>Live Transaction Scoring &amp; Analyst Feedback</h2>
      <form onSubmit={runLiveScore} style={{ display: "flex", flexWrap: "wrap", gap: "10px", marginBottom: "16px", alignItems: "flex-end" }}>
        <div>
          <label htmlFor="live-sender" style={{ display: "block", fontSize: "0.75em", color: "#94A3B8" }}>Sender Account</label>
          <input id="live-sender" value={senderId} onChange={(e) => setSenderId(e.target.value)} style={{ padding: "6px 10px", background: "#111827", color: "#F8FAFC", border: "1px solid #334155", borderRadius: "4px" }} />
        </div>
        <div>
          <label htmlFor="live-receiver" style={{ display: "block", fontSize: "0.75em", color: "#94A3B8" }}>Receiver Account</label>
          <input id="live-receiver" value={receiverId} onChange={(e) => setReceiverId(e.target.value)} style={{ padding: "6px 10px", background: "#111827", color: "#F8FAFC", border: "1px solid #334155", borderRadius: "4px" }} />
        </div>
        <div>
          <label htmlFor="live-amount" style={{ display: "block", fontSize: "0.75em", color: "#94A3B8" }}>Amount (INR)</label>
          <input id="live-amount" type="number" min="1" value={amount} onChange={(e) => setAmount(e.target.value)} style={{ padding: "6px 10px", width: "130px", background: "#111827", color: "#F8FAFC", border: "1px solid #334155", borderRadius: "4px" }} />
        </div>
        <div>
          <label htmlFor="live-context" style={{ display: "block", fontSize: "0.75em", color: "#94A3B8" }}>Context</label>
          <select id="live-context" value={contextType} onChange={(e) => setContextType(e.target.value)} style={{ padding: "6px 10px", background: "#111827", color: "#F8FAFC", border: "1px solid #334155", borderRadius: "4px" }}>
            {CONTEXT_OPTIONS.map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
        </div>
        <button type="submit" disabled={loading} style={{ padding: "7px 14px", background: "#F59E0B", color: "#0A0E1A", border: "none", borderRadius: "4px", fontWeight: 700, cursor: "pointer" }}>
          {loading ? "Scoring..." : "Score Transaction"}
        </button>
      </form>

      {error && <div role="alert" style={{ padding: "10px", background: "#7F1D1D", border: "1px solid #EF4444", borderRadius: "4px", marginBottom: "12px" }}>{error}</div>}
      {feedbackMsg && <div role="status" style={{ padding: "10px", background: "#064E3B", border: "1px solid #10B981", borderRadius: "4px", marginBottom: "12px" }}>{feedbackMsg}</div>}

      {scoreRes && assistRes && (
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(280px, 1fr))", gap: "14px" }}>
          <div style={{ background: "#111827", border: "1px solid #1E293B", borderRadius: "6px", padding: "14px" }}>
            <div style={{ fontSize: "0.8em", color: "#94A3B8" }}>POST /api/score &amp; Assistant Policy</div>
            <div style={{ fontSize: "1.4em", fontWeight: 700, margin: "6px 0", color: assistRes.decision === "HOLD" ? "#EF4444" : assistRes.decision === "VERIFY" ? "#F59E0B" : "#10B981" }}>
              {assistRes.decision} ({scoreRes.risk_score}/100)
            </div>
            <div style={{ fontSize: "0.82em", color: "#CBD5E1", marginBottom: "8px" }}>
              Signal Families: {(assistRes.signal_families || []).join(", ") || "None"}
            </div>
            <ul style={{ margin: "0 0 10px 18px", padding: 0, fontSize: "0.8em", color: "#94A3B8" }}>
              {(scoreRes.reasons || []).slice(0, 4).map((r, i) => <li key={i}>{r}</li>)}
            </ul>
            {evidenceRes && evidenceRes.verification && (
              <div style={{ fontSize: "0.8em", color: evidenceRes.verification.verified ? "#10B981" : "#EF4444" }}>
                Evidence Status: {evidenceRes.verification.verified ? `Verified (${evidenceRes.verification.checked_citations} citations)` : "Mismatch detected"}
              </div>
            )}
          </div>

          <div style={{ background: "#111827", border: "1px solid #1E293B", borderRadius: "6px", padding: "14px" }}>
            <div style={{ fontSize: "0.8em", color: "#94A3B8", marginBottom: "8px" }}>Human Analyst Disposition (requires Analyst Key)</div>
            <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", marginBottom: "10px" }}>
              <button type="button" onClick={() => submitFeedback("TRUE_FRAUD")} style={{ padding: "7px 12px", background: "#DC2626", color: "#FFF", border: "none", borderRadius: "4px", fontWeight: 600, cursor: "pointer" }}>
                Confirm Fraud (TRUE_FRAUD)
              </button>
              <button type="button" onClick={() => submitFeedback("FALSE_POSITIVE")} style={{ padding: "7px 12px", background: "#059669", color: "#FFF", border: "none", borderRadius: "4px", fontWeight: 600, cursor: "pointer" }}>
                False Positive (FALSE_POSITIVE)
              </button>
              {onOpenEvidence && (
                <button type="button" onClick={() => onOpenEvidence(receiverId)} style={{ padding: "7px 12px", background: "#1E293B", color: "#E2E8F0", border: "1px solid #334155", borderRadius: "4px", cursor: "pointer" }}>
                  Open Full Evidence
                </button>
              )}
            </div>
            <div style={{ fontSize: "0.78em", color: "#94A3B8" }}>{assistRes.recommended_action}</div>
          </div>
        </div>
      )}
    </section>
  );
}
