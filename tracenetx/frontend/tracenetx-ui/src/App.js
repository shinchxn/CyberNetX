import React, { useState, useEffect } from "react";
import SpiderMap from "./SpiderMap";
import Sidebar from "./Sidebar";
import AlertSystem from "./AlertSystem";
import PathFinder from "./PathFinder";
import Dashboard from "./Dashboard";
import CityMap from "./CityMap";
import Dataset from "./Dataset";
import Investigation from "./Investigation";
import SoaRanking from "./SoaRanking";
import MlAnalysisTab from "./components/MlAnalysisTab";
import IntelligenceTab from "./components/IntelligenceTab";
import TemporalTab from "./components/TemporalTab";
import EvidenceTab from "./components/EvidenceTab";
import LiveScorePanel from "./components/LiveScorePanel";
import { API_URL, authHeaders, getAnalystKey, setAnalystKey } from "./config";
import { COLORS } from "./components/uiPrimitives";
import "./App.css";

function App() {
  const [analystKey, setAnalystKeyState] = useState(() => getAnalystKey());
  const [backendError, setBackendError] = useState("");
  const [graphData, setGraphData] = useState({ nodes: [], edges: [] });
  const [activeDatasetId, setActiveDatasetId] = useState("demo");
  const [selectedNode, setSelectedNode] = useState(null);
  const [filters, setFilters] = useState({ ip: "", phone: "", city: "", case_id: "" });
  const [loading, setLoading] = useState(true);
  const [organizedLayout, setOrganizedLayout] = useState(true);
  const [activeTab, setActiveTab] = useState("map");
  const [soaStats, setSoaStats] = useState(null);   // real-data KPIs, shown in the header only on the Mule Ranking tab
  const [exporting, setExporting] = useState(false);
  const [mlData, setMlData] = useState(null);
  const [mlLoading, setMlLoading] = useState(false);
  const [intelData, setIntelData] = useState(null);
  const [intelLoading, setIntelLoading] = useState(false);
  const [evidenceData, setEvidenceData] = useState(null);
  const [evidenceLoading, setEvidenceLoading] = useState(false);
  const [temporalData, setTemporalData] = useState(null);
  const [temporalLoading, setTemporalLoading] = useState(false);
  const [validationData, setValidationData] = useState(null);
  const [validationLoading, setValidationLoading] = useState(false);
  const [dataVersion, setDataVersion] = useState(0);

  const fetchGraph = async (activeFilters = {}) => {
    setLoading(true);
    setBackendError("");
    try {
      const hasFilter = activeFilters.ip || activeFilters.phone || activeFilters.city;
      let url = `${API_URL}/graph`;
      const params = new URLSearchParams();
      if (activeFilters.case_id) params.append("case_id", activeFilters.case_id);
      if (hasFilter) {
        if (activeFilters.ip) params.append("ip", activeFilters.ip);
        if (activeFilters.phone) params.append("phone", activeFilters.phone);
        if (activeFilters.city) params.append("city", activeFilters.city);
        url = `${API_URL}/filter`;
      }
      const query = params.toString();
      const res = await fetch(query ? url + "?" + query : url);
      if (!res.ok) throw new Error(`Backend returned HTTP ${res.status}`);
      const data = await res.json();
      setGraphData({ nodes: data.nodes || [], edges: data.edges || [] });
    } catch (e) {
      console.error(e);
      setBackendError(`Backend unreachable at ${API_URL}. Start TraceNetX backend on port 8001 and retry.`);
    }
    setLoading(false);
  };

  const fetchAccount = async (id) => {
    const res = await fetch(`${API_URL}/account/` + id);
    const data = await res.json();
    setSelectedNode(data);
  };

  const fetchML = async () => {
    setMlLoading(true);
    try {
      const res = await fetch(`${API_URL}/ml/analyze`);
      const data = await res.json();
      setMlData(data);
    } catch (e) { console.error(e); }
    setMlLoading(false);
  };

  const fetchIntelligence = async () => {
    setIntelLoading(true);
    try {
      const res = await fetch(`${API_URL}/intelligence/full`);
      const data = await res.json();
      setIntelData(data);
    } catch (e) { console.error(e); }
    setIntelLoading(false);
  };

  const fetchEvidence = async (accountId) => {
    setEvidenceLoading(true);
    try {
      const res = await fetch(`${API_URL}/evidence/` + accountId, { headers: authHeaders() });
      const data = await res.json();
      setEvidenceData(data);
    } catch (e) { console.error(e); }
    setEvidenceLoading(false);
  };

  const fetchTemporal = async () => {
    setTemporalLoading(true);
    try {
      const res = await fetch(`${API_URL}/temporal/analyze`);
      const data = await res.json();
      setTemporalData(data);
    } catch (e) { console.error(e); }
    setTemporalLoading(false);
  };

  const fetchValidation = async () => {
    setValidationLoading(true);
    try {
      const res = await fetch(`${API_URL}/ml/real-data-validation`);
      const data = await res.json();
      setValidationData(data);
    } catch (e) { console.error(e); }
    setValidationLoading(false);
  };

  const handleFilter = (f) => {
    const newFilters = { ...f, case_id: filters.case_id };
    setFilters(newFilters);
    fetchGraph(newFilters);
  };

  const handleExport = async () => {
    setExporting(true);
    try {
      const res = await fetch(`${API_URL}/export`, { headers: authHeaders() });
      if (!res.ok) throw new Error(`Export failed: ${res.status}`);
      const csv = await res.text();
      const blob = new Blob([csv], { type: "text/csv" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "tracenetx_v2_flagged_accounts.csv";
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      console.error(e);
      alert("Export failed — check console for details.");
    }
    setExporting(false);
  };

  const handleTabSwitch = (tab) => {
    setActiveTab(tab);
    if (tab === "ml" && !mlData) fetchML();
    if (tab === "intelligence" && !intelData) fetchIntelligence();
    if (tab === "temporal" && !temporalData) fetchTemporal();
    if (tab === "validation" && !validationData) fetchValidation();
  };

  const handleDatasetActivated = async () => {
    setMlData(null);
    setIntelData(null);
    setTemporalData(null);
    setValidationData(null);
    setGraphData({ nodes: [], edges: [] });
    try {
      const res = await fetch(`${API_URL}/dataset/list`);
      const data = await res.json();
      setActiveDatasetId(data.active || "demo");
    } catch (e) { console.error(e); }
    setDataVersion(v => v + 1);
    fetchGraph();
    fetchML(); fetchIntelligence(); fetchTemporal();
  };

  useEffect(() => { fetchGraph(); }, []);

  const medRiskCount = (graphData.nodes || []).filter(n => n.risk && n.risk.level === "MEDIUM").length;
  const totalAmount = (graphData.edges || []).reduce((s, e) => s + (e.amount || 0), 0);

  return (
    <div className="app" style={{ fontFamily: "'Inter', 'IBM Plex Sans', sans-serif", background: COLORS.navy, minHeight: "100vh" }}>
      <AlertSystem />

      {/* HEADER */}
      <header style={{
        background: "#080C16",
        borderBottom: `1px solid ${COLORS.navyBorder}`,
        padding: "0 24px",
        height: "56px",
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
        position: "sticky",
        top: 0,
        zIndex: 100,
      }}>
        <div style={{ display: "flex", alignItems: "center", gap: "14px" }}>
          <div style={{
            width: "32px", height: "32px", borderRadius: "6px",
            background: "linear-gradient(135deg, #C9A84C22, #C9A84C44)",
            border: "1px solid #C9A84C55",
            display: "flex", alignItems: "center", justifyContent: "center",
            fontSize: "16px"
          }}>🕸</div>
          <div>
            <div style={{ display: "flex", alignItems: "baseline", gap: "8px" }}>
              <h1 style={{ margin: 0, color: COLORS.gold, fontWeight: "700", fontSize: "1em", letterSpacing: "0.5px" }}>TraceNetX</h1>
              <span style={{ color: COLORS.gold, fontFamily: "'IBM Plex Mono', monospace", fontSize: "0.68em", fontWeight: "600" }}>v2.0</span>
            </div>
            <div style={{ color: COLORS.textMuted, fontSize: "0.68em", letterSpacing: "0.3px" }}>Mule Account Intelligence & Criminal Network Disruption</div>
          </div>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
          <label htmlFor="analyst-key-input" className="sr-only">Analyst Key</label>
          <input
            id="analyst-key-input"
            type="password"
            aria-label="Analyst Key (X-API-Key)"
            placeholder="Analyst Key (session)"
            value={analystKey}
            onChange={(e) => { setAnalystKeyState(e.target.value); setAnalystKey(e.target.value); }}
            style={{
              background: "#0F172A", border: `1px solid ${COLORS.navyBorder}`, color: COLORS.text,
              padding: "4px 8px", borderRadius: "4px", fontSize: "0.72em", width: "150px",
              fontFamily: "'IBM Plex Mono', monospace",
            }}
          />
          <span style={{
            background: "transparent", border: `1px solid ${COLORS.navyBorder}`,
            color: COLORS.textMuted, padding: "4px 10px", borderRadius: "4px",
            fontSize: "0.68em", fontFamily: "'IBM Plex Mono', monospace", letterSpacing: "1px"
          }}>PS-FIN-03</span>
        </div>
      </header>

      {/* STATS + NAV BAR */}
      {backendError && (
        <div role="alert" style={{ background: "#7F1D1D", color: "#FEE2E2", padding: "8px 24px", fontSize: "0.8em", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <span>{backendError}</span>
          <button type="button" onClick={() => fetchGraph(filters)} style={{ background: "#EF4444", color: "#FFF", border: "none", borderRadius: "4px", padding: "4px 10px", cursor: "pointer" }}>Retry</button>
        </div>
      )}
      <div style={{
        background: "#0A0E1A",
        borderBottom: `1px solid ${COLORS.navyBorder}`,
        padding: "0 24px",
        display: "flex",
        alignItems: "center",
        gap: "0",
        height: "48px",
      }}>
        {(activeTab === "soa" && soaStats && soaStats.available ? [
          { label: "Statement Holders", value: soaStats.holders, color: COLORS.text },
          { label: "Transactions", value: soaStats.transactions.toLocaleString("en-IN"), color: COLORS.text },
          { label: "Priority Tier", value: soaStats.flagged, color: COLORS.critical },
          { label: "Linked Pairs", value: (soaStats.linked_pairs || []).length, color: COLORS.medium },
          { label: "Value", value: `₹${(soaStats.volume / 1e7).toFixed(1)} Cr`, color: COLORS.gold },
        ] : [
          { label: "Total Accounts", value: graphData.nodes.length, color: COLORS.text },
          { label: "Transactions", value: graphData.edges.length, color: COLORS.text },
          { label: "Flagged", value: (graphData.nodes || []).filter(n => n.risk && (n.risk.level === "HIGH" || n.risk.level === "CRITICAL")).length, color: COLORS.critical },
          { label: "Medium Risk", value: medRiskCount, color: COLORS.medium },
          { label: "Total Amount", value: `₹${(totalAmount / 100000).toFixed(1)}L`, color: COLORS.gold },
        ]).map((s, i) => (
          <div key={i} style={{
            padding: "0 20px",
            borderRight: `1px solid ${COLORS.navyBorder}`,
            display: "flex", flexDirection: "column", justifyContent: "center", height: "100%"
          }}>
            <div style={{ color: COLORS.textMuted, fontSize: "0.6em", letterSpacing: "1px", textTransform: "uppercase", fontFamily: "'IBM Plex Mono', monospace" }}>{s.label}</div>
            <div style={{ color: s.color, fontSize: "1em", fontWeight: "700", fontFamily: "'IBM Plex Mono', monospace", lineHeight: 1.2 }}>{s.value}</div>
          </div>
        ))}

        <nav aria-label="Primary navigation" style={{ display: "flex", alignItems: "center", gap: "2px", marginLeft: "auto", height: "100%" }}>
          {[
            ["map", "🕸 Spider Map"],
            ["score", "⚡ Live Score"],
            ["ml", "🤖 ML Analysis"],
            ["intelligence", "🧠 Intelligence"],
            ["temporal", "⏱ Temporal"],
            ["investigation", "🎯 Investigation"],
            ["soa", "🏦 Mule Ranking"],
            // ["validation", "🔬 Model Validation"], // hidden post-BOI, re-enable if needed
            ["dataset", "📁 Dataset"],
            ["dashboard", "📊 Dashboard"],
            ["citymap", "🗺 City Map"],
          ].map(([id, label]) => (
            <button key={id} aria-current={activeTab === id ? "page" : undefined} onClick={() => handleTabSwitch(id)} style={{
              padding: "0 16px",
              height: "100%",
              background: activeTab === id ? "#C9A84C12" : "transparent",
              border: "none",
              borderBottom: activeTab === id ? `2px solid ${COLORS.gold}` : "2px solid transparent",
              color: activeTab === id ? COLORS.gold : COLORS.textMuted,
              cursor: "pointer",
              fontSize: "0.7em",
              fontWeight: activeTab === id ? "600" : "400",
              letterSpacing: "0.3px",
              transition: "all 0.15s ease",
              whiteSpace: "nowrap",
            }}>{label}</button>
          ))}
        </nav>

        <button onClick={handleExport} disabled={exporting} style={{
          marginLeft: "8px",
          padding: "5px 10px",
          background: exporting ? "transparent" : "#C9A84C18",
          border: `1px solid ${COLORS.gold}55`,
          color: COLORS.gold,
          borderRadius: "4px",
          cursor: "pointer",
          fontSize: "0.72em",
          fontFamily: "'IBM Plex Mono', monospace",
          fontWeight: "600",
          letterSpacing: "0.5px",
          whiteSpace: "nowrap",
        }}>{exporting ? "EXPORTING..." : "EXPORT CSV"}</button>
      </div>

      <div id="main-content" tabIndex={-1} className="main">

        {activeTab === "map" && (
          <>
            <div className="left-panel">
              <div className="filter-panel">
                <h3>Filters</h3>
                <input aria-label="IP Address" placeholder="IP Address" onChange={e => handleFilter({ ...filters, ip: e.target.value })} />
                <input aria-label="Phone Number" placeholder="Phone Number" onChange={e => handleFilter({ ...filters, phone: e.target.value })} />
                <input aria-label="City" placeholder="City" onChange={e => handleFilter({ ...filters, city: e.target.value })} />
                <button className="btn-reset" onClick={() => { setFilters({ ip: "", phone: "", city: "", case_id: filters.case_id }); fetchGraph({ case_id: filters.case_id }); }}>Reset Filters</button>
              </div>
              <div className="legend">
                {(graphData.nodes || []).some(n => n.role && n.role !== "MULE") ? (
                  <>
                    <h3>Role Legend</h3>
                    {[["#FF2D2D", "Criminal / Dealer"], ["#FFA000", "Recruiter"], ["#FFD600", "Hawala / Shell"], ["#FF6B00", "Crypto exit"], ["#00C853", "Mule account"]].map(([c, l]) => (
                      <div className="legend-item" key={l}><span className="dot" style={{ background: c }}></span>{l}</div>
                    ))}
                  </>
                ) : (
                  <>
                    <h3>Risk Legend</h3>
                <div className="legend-item"><span className="dot critical"></span>Critical</div>
                <div className="legend-item"><span className="dot high"></span>High Risk</div>
                <div className="legend-item"><span className="dot medium"></span>Medium Risk</div>
                <div className="legend-item"><span className="dot clear"></span>Safe</div>
                  </>
                )}
                <div className="legend-item" style={{ marginTop: "8px", paddingTop: "8px", borderTop: "1px solid #222", display: "flex", alignItems: "center", gap: "8px" }}>
                  <span style={{ display: "inline-flex", alignItems: "center", justifyContent: "center", width: "18px", height: "18px", borderRadius: "50%", background: "#FF2D2D", color: "#fff", fontSize: "10px", fontWeight: "bold" }}>3</span>
                  <span style={{ color: "#FF6B6B", fontSize: "0.85em" }}>Victim complaints filed</span>
                </div>
                <div className="legend-item" style={{ marginTop: "8px", paddingTop: "8px", borderTop: "1px solid #222", display: "flex", alignItems: "center", gap: "8px" }}>
                  <span style={{ display: "inline-block", width: "28px", height: "0", borderTop: "2px dashed #C9A84C", verticalAlign: "middle" }}></span>
                  <span style={{ color: "#C9A84C", fontSize: "0.85em" }}>Cash Transfer</span>
                </div>
              </div>
              <PathFinder nodes={graphData.nodes} />
            </div>
            <div className="map-area">
              {loading ? <div className="loading">Analyzing money trail...</div> : (
                <div style={{ position: "relative", width: "100%", height: "100%" }}>
                  <button onClick={() => setOrganizedLayout(v => !v)} style={{
                    position: "absolute", top: "12px", right: "12px", zIndex: 10,
                    padding: "6px 14px",
                    background: "transparent",
                    border: `1px solid #00C853`,
                    color: "#00C853",
                    borderRadius: "4px", cursor: "pointer",
                    fontFamily: "'IBM Plex Mono', monospace", fontWeight: "600", fontSize: "0.72em",
                    letterSpacing: "1px", backdropFilter: "blur(4px)",
                  }}>
                    {organizedLayout ? "RAW VIEW" : "ORGANIZE"}
                  </button>
                  <SpiderMap graphData={graphData} onNodeClick={fetchAccount} organized={organizedLayout} />
                </div>
              )}
            </div>
            <div className="right-panel">
              <Sidebar selectedNode={selectedNode} />
              {selectedNode && (
                <div style={{ padding: "10px" }}>
                  <button onClick={() => { fetchEvidence(selectedNode.account?.id); setActiveTab("evidence"); }} style={{
                    width: "100%", padding: "10px",
                    background: "#FF2D2D18", border: "1px solid #FF2D2D55",
                    color: COLORS.critical, borderRadius: "4px", cursor: "pointer",
                    fontWeight: "700", marginTop: "10px", fontSize: "0.8em",
                    fontFamily: "'IBM Plex Mono', monospace", letterSpacing: "0.5px",
                  }}>GENERATE EVIDENCE PACKAGE</button>
                </div>
              )}
            </div>
          </>
        )}

        {activeTab === "ml" && (
          <MlAnalysisTab
            mlLoading={mlLoading}
            mlData={mlData}
            onOpenEvidence={(id) => { fetchEvidence(id); setActiveTab("evidence"); }}
          />
        )}

        {activeTab === "intelligence" && (
          <IntelligenceTab intelLoading={intelLoading} intelData={intelData} />
        )}

        {activeTab === "temporal" && (
          <TemporalTab temporalLoading={temporalLoading} temporalData={temporalData} />
        )}

        {activeTab === "validation" && (
          <div style={{ flex: 1, overflowY: "auto", padding: "24px", background: COLORS.navy }}>
            <div style={{ marginBottom: "24px" }}>
              <div style={{ color: COLORS.gold, fontFamily: "'IBM Plex Mono', monospace", fontSize: "0.7em", letterSpacing: "2px", marginBottom: "4px" }}>MODEL VALIDATION LAYER</div>
              <h2 style={{ color: COLORS.text, fontSize: "1.3em", fontWeight: "700", margin: 0 }}>Real Bank Data Validation</h2>
              <p style={{ color: COLORS.textMuted, fontSize: "0.8em", margin: "6px 0 0" }}>Independent validation on the real Bank of India dataset — leak-free 5-fold CV · SHAP feature attribution</p>
            </div>

            {validationLoading && <div className="loading">Running validation on real BOI dataset (this may take a moment)...</div>}

            {validationData && validationData.status === "unavailable" && (
              <div style={{ background: COLORS.navyCard, border: `1px solid ${COLORS.critical}88`, borderRadius: "6px", padding: "16px 20px", color: COLORS.critical, fontSize: "0.85em" }}>
                {validationData.message}
              </div>
            )}

            {validationData && validationData.status === "validated" && (
              <>
                {/* Dataset stats row */}
                <div style={{ display: "flex", gap: "12px", marginBottom: "20px", flexWrap: "wrap" }}>
                  {[
                    { label: "Real Accounts", value: validationData.dataset.total_accounts.toLocaleString(), color: COLORS.text },
                    { label: "Confirmed Mules", value: validationData.dataset.confirmed_mules, color: COLORS.critical },
                    { label: "Positive Rate", value: `${validationData.dataset.positive_rate_pct}%`, color: COLORS.medium },
                    { label: "Features Used", value: `${validationData.dataset.feature_count_used} / ${validationData.dataset.feature_count_total_provided}`, color: COLORS.gold },
                    { label: "Mean AUC-ROC", value: validationData.cross_validation.mean_auc_roc, color: COLORS.low },
                  ].map((s, i) => (
                    <div key={i} style={{ background: COLORS.navyCard, border: `1px solid ${COLORS.navyBorder}`, borderRadius: "6px", padding: "12px 18px", minWidth: "140px" }}>
                      <div style={{ color: COLORS.textMuted, fontSize: "0.6em", letterSpacing: "1px", textTransform: "uppercase", fontFamily: "'IBM Plex Mono', monospace" }}>{s.label}</div>
                      <div style={{ color: s.color, fontSize: "1.3em", fontWeight: "700", fontFamily: "'IBM Plex Mono', monospace" }}>{s.value}</div>
                    </div>
                  ))}
                </div>

                {/* Leakage investigation narrative */}
                <div style={{ background: COLORS.navyCard, border: `1px solid ${COLORS.navyBorder}`, borderLeft: `3px solid ${COLORS.gold}`, borderRadius: "6px", padding: "18px 20px", marginBottom: "20px" }}>
                  <div style={{ color: COLORS.gold, fontWeight: "700", fontSize: "0.85em", marginBottom: "10px", fontFamily: "'IBM Plex Mono', monospace" }}>⚠ LABEL LEAKAGE INVESTIGATION</div>
                  <p style={{ color: COLORS.textDim, fontSize: "0.82em", lineHeight: "1.6", margin: "0 0 12px" }}>{validationData.leakage_investigation.summary}</p>
                  <div style={{ display: "flex", gap: "24px", flexWrap: "wrap" }}>
                    <div>
                      <div style={{ color: COLORS.textMuted, fontSize: "0.65em", letterSpacing: "1px", fontFamily: "'IBM Plex Mono', monospace" }}>WORST OFFENDER</div>
                      <div style={{ color: COLORS.critical, fontSize: "0.85em", fontFamily: "'IBM Plex Mono', monospace", fontWeight: "700" }}>
                        {validationData.leakage_investigation.worst_offender.feature} ({validationData.leakage_investigation.worst_offender.variable_name}) — {(validationData.leakage_investigation.worst_offender.correlation_with_target * 100).toFixed(0)}% correlation
                      </div>
                    </div>
                    <div>
                      <div style={{ color: COLORS.textMuted, fontSize: "0.65em", letterSpacing: "1px", fontFamily: "'IBM Plex Mono', monospace" }}>AUC BEFORE / AFTER FIX</div>
                      <div style={{ fontSize: "0.85em", fontFamily: "'IBM Plex Mono', monospace", fontWeight: "700" }}>
                        <span style={{ color: COLORS.critical }}>{validationData.leakage_investigation.auc_before_fix}</span>
                        <span style={{ color: COLORS.textMuted }}> → </span>
                        <span style={{ color: COLORS.low }}>{validationData.leakage_investigation.auc_after_fix}</span>
                      </div>
                    </div>
                    <div>
                      <div style={{ color: COLORS.textMuted, fontSize: "0.65em", letterSpacing: "1px", fontFamily: "'IBM Plex Mono', monospace" }}>FIELDS EXCLUDED</div>
                      <div style={{ color: COLORS.text, fontSize: "0.85em", fontFamily: "'IBM Plex Mono', monospace", fontWeight: "700" }}>{validationData.leakage_investigation.excluded_features.length}</div>
                    </div>
                  </div>
                </div>

                {/* Per-fold CV results */}
                <div style={{ marginBottom: "20px" }}>
                  <div style={{ color: COLORS.textMuted, fontSize: "0.65em", letterSpacing: "1px", fontFamily: "'IBM Plex Mono', monospace", marginBottom: "10px" }}>STRATIFIED 5-FOLD CROSS-VALIDATION</div>
                  <div style={{ display: "flex", gap: "10px", flexWrap: "wrap" }}>
                    {validationData.cross_validation.folds.map((f) => (
                      <div key={f.fold} style={{ background: COLORS.navyCard, border: `1px solid ${COLORS.navyBorder}`, borderRadius: "6px", padding: "12px 16px", minWidth: "150px" }}>
                        <div style={{ color: COLORS.gold, fontSize: "0.72em", fontFamily: "'IBM Plex Mono', monospace", fontWeight: "700", marginBottom: "6px" }}>FOLD {f.fold}</div>
                        <div style={{ color: COLORS.text, fontSize: "0.78em", fontFamily: "'IBM Plex Mono', monospace" }}>AUC {f.auc_roc}</div>
                        <div style={{ color: COLORS.textDim, fontSize: "0.72em", fontFamily: "'IBM Plex Mono', monospace" }}>P {f.precision} · R {f.recall} · F1 {f.f1_score}</div>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Calibration: Brier score + ECE */}
                {validationData.calibration && (
                  <div style={{ marginBottom: "20px" }}>
                    <div style={{ color: COLORS.textMuted, fontSize: "0.65em", letterSpacing: "1px", fontFamily: "'IBM Plex Mono', monospace", marginBottom: "10px" }}>PROBABILITY CALIBRATION</div>
                    <div style={{ display: "flex", gap: "10px", flexWrap: "wrap", marginBottom: "10px" }}>
                      <div style={{ background: COLORS.navyCard, border: `1px solid ${COLORS.navyBorder}`, borderRadius: "6px", padding: "12px 16px", minWidth: "180px" }}>
                        <div style={{ color: COLORS.gold, fontSize: "0.72em", fontFamily: "'IBM Plex Mono', monospace", fontWeight: "700", marginBottom: "6px" }}>MEAN BRIER SCORE</div>
                        <div style={{ color: COLORS.low, fontSize: "1.1em", fontFamily: "'IBM Plex Mono', monospace", fontWeight: "700" }}>{validationData.calibration.mean_brier_score}</div>
                        <div style={{ color: COLORS.textDim, fontSize: "0.68em", fontFamily: "'IBM Plex Mono', monospace" }}>vs 0.25 naive baseline</div>
                      </div>
                      <div style={{ background: COLORS.navyCard, border: `1px solid ${COLORS.navyBorder}`, borderRadius: "6px", padding: "12px 16px", minWidth: "180px" }}>
                        <div style={{ color: COLORS.gold, fontSize: "0.72em", fontFamily: "'IBM Plex Mono', monospace", fontWeight: "700", marginBottom: "6px" }}>MEAN ECE</div>
                        <div style={{ color: COLORS.low, fontSize: "1.1em", fontFamily: "'IBM Plex Mono', monospace", fontWeight: "700" }}>{validationData.calibration.mean_expected_calibration_error}</div>
                        <div style={{ color: COLORS.textDim, fontSize: "0.68em", fontFamily: "'IBM Plex Mono', monospace" }}>expected calibration error</div>
                      </div>
                    </div>
                    <p style={{ color: COLORS.textDim, fontSize: "0.78em", lineHeight: "1.6", margin: 0 }}>{validationData.calibration.interpretation}</p>
                  </div>
                )}
                {/* Nested cross-validation */}
                <div style={{ marginBottom: "20px" }}>
                  <div style={{ color: COLORS.textMuted, fontSize: "0.65em", letterSpacing: "1px", fontFamily: "'IBM Plex Mono', monospace", marginBottom: "10px" }}>NESTED CROSS-VALIDATION</div>
                  <div style={{ display: "flex", gap: "10px", flexWrap: "wrap", marginBottom: "10px" }}>
                    <div style={{ background: COLORS.navyCard, border: `1px solid ${COLORS.navyBorder}`, borderRadius: "6px", padding: "12px 16px", minWidth: "150px" }}>
                      <div style={{ color: COLORS.gold, fontSize: "0.72em", fontFamily: "'IBM Plex Mono', monospace", fontWeight: "700", marginBottom: "6px" }}>AUC-ROC</div>
                      <div style={{ color: COLORS.text, fontSize: "1.1em", fontFamily: "'IBM Plex Mono', monospace", fontWeight: "700" }}>0.9907</div>
                      <div style={{ color: COLORS.textDim, fontSize: "0.68em", fontFamily: "'IBM Plex Mono', monospace" }}>±0.0131 · 25 outer evals</div>
                    </div>
                    <div style={{ background: COLORS.navyCard, border: `1px solid ${COLORS.navyBorder}`, borderRadius: "6px", padding: "12px 16px", minWidth: "150px" }}>
                      <div style={{ color: COLORS.gold, fontSize: "0.72em", fontFamily: "'IBM Plex Mono', monospace", fontWeight: "700", marginBottom: "6px" }}>PRECISION</div>
                      <div style={{ color: COLORS.text, fontSize: "1.1em", fontFamily: "'IBM Plex Mono', monospace", fontWeight: "700" }}>0.8804</div>
                      <div style={{ color: COLORS.textDim, fontSize: "0.68em", fontFamily: "'IBM Plex Mono', monospace" }}>±0.0747</div>
                    </div>
                    <div style={{ background: COLORS.navyCard, border: `1px solid ${COLORS.navyBorder}`, borderRadius: "6px", padding: "12px 16px", minWidth: "150px" }}>
                      <div style={{ color: COLORS.gold, fontSize: "0.72em", fontFamily: "'IBM Plex Mono', monospace", fontWeight: "700", marginBottom: "6px" }}>RECALL</div>
                      <div style={{ color: COLORS.text, fontSize: "1.1em", fontFamily: "'IBM Plex Mono', monospace", fontWeight: "700" }}>0.7310</div>
                      <div style={{ color: COLORS.textDim, fontSize: "0.68em", fontFamily: "'IBM Plex Mono', monospace" }}>±0.0951</div>
                    </div>
                    <div style={{ background: COLORS.navyCard, border: `1px solid ${COLORS.navyBorder}`, borderRadius: "6px", padding: "12px 16px", minWidth: "150px" }}>
                      <div style={{ color: COLORS.gold, fontSize: "0.72em", fontFamily: "'IBM Plex Mono', monospace", fontWeight: "700", marginBottom: "6px" }}>F1 SCORE</div>
                      <div style={{ color: COLORS.text, fontSize: "1.1em", fontFamily: "'IBM Plex Mono', monospace", fontWeight: "700" }}>0.7926</div>
                      <div style={{ color: COLORS.textDim, fontSize: "0.68em", fontFamily: "'IBM Plex Mono', monospace" }}>±0.0572</div>
                    </div>
                  </div>
                  <p style={{ color: COLORS.textDim, fontSize: "0.78em", lineHeight: "1.6", margin: 0 }}>
                    5 repeats × 5 outer × 3 inner folds (25 outer evaluations), sigmoid-calibrated XGBoost, F1-optimal decision threshold selected on inner out-of-fold predictions only. Mean AUC-ROC closely matches the standard 5-fold CV above, confirming the reported performance is genuine and not inflated by implicit hyperparameter tuning against the same data used for evaluation.
                  </p>
                </div>
                {/* SHAP top features on real data */}
                <div>
                  <div style={{ color: COLORS.textMuted, fontSize: "0.65em", letterSpacing: "1px", fontFamily: "'IBM Plex Mono', monospace", marginBottom: "10px" }}>TOP SHAP FEATURES — REAL BOI VARIABLES</div>
                  <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
                    {validationData.shap_top_features.map((f, i) => (
                      <div key={i} style={{ display: "flex", alignItems: "center", gap: "10px" }}>
                        <span style={{ color: COLORS.textDim, fontSize: "0.72em", fontFamily: "'IBM Plex Mono', monospace", minWidth: "220px" }}>{f.feature}</span>
                        <div style={{ flex: 1, background: COLORS.navyAccent, borderRadius: "3px", height: "8px", position: "relative" }}>
                          <div style={{
                            width: `${Math.min(100, (f.mean_abs_shap_impact / validationData.shap_top_features[0].mean_abs_shap_impact) * 100)}%`,
                            background: COLORS.gold, height: "100%", borderRadius: "3px"
                          }} />
                        </div>
                        <span style={{ color: COLORS.gold, fontSize: "0.7em", fontFamily: "'IBM Plex Mono', monospace", minWidth: "50px" }}>{f.mean_abs_shap_impact}</span>
                      </div>
                    ))}
                  </div>
                </div>

                <p style={{ color: COLORS.textMuted, fontSize: "0.72em", fontStyle: "italic", marginTop: "24px", lineHeight: "1.6" }}>{validationData.note}</p>
              </>
            )}
          </div>
        )}

        {activeTab === "evidence" && (
          <EvidenceTab
            evidenceLoading={evidenceLoading}
            evidenceData={evidenceData}
            onBack={() => setActiveTab("ml")}
          />
        )}

        {activeTab === "score" && (
          <div style={{ flex: 1, overflowY: "auto" }}>
            <LiveScorePanel analystKey={analystKey} onOpenEvidence={(id) => { fetchEvidence(id); setActiveTab("evidence"); }} />
          </div>
        )}

        {activeTab === "investigation" && <Investigation refreshKey={dataVersion} onOpenEvidence={(id) => { fetchEvidence(id); setActiveTab("evidence"); }} />}
        {activeTab === "soa" && <div style={{ flex: 1, overflowY: "auto" }}><SoaRanking onStats={setSoaStats} /></div>}
        {activeTab === "dataset" && <Dataset onViewMLAnalysis={() => handleTabSwitch("ml")} onDatasetActivated={handleDatasetActivated} />}
        {activeTab === "dashboard" && <div style={{ flex: 1, overflowY: "auto" }}><Dashboard key={dataVersion} /></div>}
        {activeTab === "citymap" && <div style={{ flex: 1 }}><CityMap key={activeDatasetId} graphData={graphData} onCityClick={(city) => {
  setActiveTab("map");
  const newFilters = { ip: "", phone: "", city: city, case_id: filters.case_id };
  setFilters(newFilters);
  fetchGraph(newFilters);
}} /></div>}
      </div>
      <footer style={{
        background: "#0A0E1A",
        borderTop: `1px solid ${COLORS.navyBorder}`,
        padding: "8px 24px",
        display: "flex",
        justifyContent: "space-between",
        alignItems: "center",
        fontSize: "0.7em",
        color: COLORS.textMuted,
        fontFamily: "'IBM Plex Mono', monospace",
      }}>
        <span>TraceNetX v2.0 · Human-in-the-Loop Financial Fraud Intelligence</span>
        <span>WCAG 2.1 AA · DPDP Act 2023 &amp; RBI Governance Aligned</span>
      </footer>
    </div>
  );
}

export default App;
