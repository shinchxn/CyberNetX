# CyberNetX (`ShieldNetX` + `TraceNetX`) — Technical Solution Blueprint

**Domain:** Intelligent Financial Fraud & Risk Detection Network  
**Team:** Team OMEGA 404 (Shravan Khanal C, Tamizharasan R, Sree Sai L)  
**Architecture Pattern:** Dual-Path ("Fast-Slow") Modular Monolith with Isolated Async Graph Worker  

---

## 1. Executive Summary

**CyberNetX** unifies pre-click consumer scam defense (`ShieldNetX`) with a real-time, explainable behavioral and temporal graph risk network (`TraceNetX`) in a closed **DETECT -> TRACE -> ACT** loop.

Instead of waiting for post-facto 1930/NCRP complaints—or stalling live payment authorization with unbounded multi-hop graph queries—CyberNetX isolates execution into two synchronized speeds:
1. **Synchronous Hot Path (`POST /api/score`, `<50 ms` p99):** Evaluates rolling account baselines, 1–2-hop entity counters, `ShieldNetX` payee watchlists, and precomputed ring-risk scores from fast memory (Redis, with automatic in-memory fallback) using YAML rules + Isolation Forest + calibrated XGBoost/LightGBM + exact TreeSHAP attributions.
2. **Asynchronous Cold Path (`<2 s` loop):** Updates a degree-capped directed transaction graph (`Neo4j` with automatic in-memory `NetworkX` fallback), runs a **Bounded 1–4 Hop Temporal Fund-Flow Tracer** and **Gated Louvain Community Risk Propagation** with **FRAUDAR hub damping**, and writes `ring_risk_score` back into Redis so subsequent mule hops and non-ShieldNetX victims are protected synchronously.

Every investigator case is gated by a **Deterministic Evidence Verifier** that programmatically cross-checks **100%** of cited `tx_id`, `account_id`, `upi_id`, `timestamp`, and `amount` values against the active ledger—eliminating generative hallucinations.

---

## 2. End-to-End Dual-Path Architecture

```mermaid
flowchart LR
    subgraph PreClick["ShieldNetX (Pre-Click Sensor)"]
        CLIENT["Chrome MV3 Extension<br/>+ Android Default Link Handler"]
        SENTINEL["Sentinel FastAPI (:8000)<br/>6 Signal Families + Ghost Sandbox + APK Analyzer"]
    end

    subgraph Bridge["Threat-Intel Bridge"]
        INV["POST /api/investigate<br/>(X-API-Key Protected · 2s Circuit Breaker)"]
    end

    subgraph HotPath["TraceNetX Synchronous Hot Path (<50ms p99)"]
        API["POST /api/score & /api/v1/assistant/analyze (:8001)<br/>Pydantic v2 Validation + 3-Tier Policy Engine"]
        ML["Hybrid Scorer<br/>YAML Rules + Isolation Forest + Calibrated XGB/LGBM + TreeSHAP"]
        REDIS[("Redis / In-Memory Fallback<br/>Rolling Baselines · 1–2 Hop Counters · Watchlist · Ring Risk")]
    end

    subgraph ColdPath["TraceNetX Asynchronous Cold Path (<2s Loop)"]
        GRAPH["Neo4j / In-Memory NetworkX Fallback<br/>(24h Sliding Window · Degree Cap <= 30)"]
        TRACER["Bounded 1–4 Hop Temporal Tracer<br/>(Delta t <= 60m · +/-15% Skim Band)"]
        LOUVAIN["Gated Louvain + FRAUDAR Hub Damping<br/>(Hop & Time Exponential Decay)"]
        VERIFIER["Deterministic Evidence Verifier<br/>(100% Ledger Citation Check)"]
    end

    subgraph Action["Investigator Workbench (:3002)"]
        UI["React + HTML5 Canvas SpiderMap + Recharts<br/>Ranked Dealer Queue · Verified STR/FIR · Feedback Loop"]
    end

    CLIENT -->|URL Only| SENTINEL
    SENTINEL -->|Threat Score >= 70| INV
    INV -->|Seed Payee Watchlist| REDIS
    INV -->|Seed Graph Node| GRAPH

    API <-->|Single Pipelined Lookup| REDIS
    API --> ML
    ML -->|ALLOW / VERIFY / HOLD + TreeSHAP| API
    API -->|Async Edge Update| GRAPH

    GRAPH --> TRACER
    GRAPH --> LOUVAIN
    TRACER -->|Write ring_risk_score| REDIS
    LOUVAIN -->|Write cluster_risk| REDIS
    TRACER --> VERIFIER
    LOUVAIN --> VERIFIER
    VERIFIER -->|100% Verified Case| UI
    UI -->|POST /api/v1/feedback| REDIS
```

---

## 3. Component Deep Dive

### 3.1 Pre-Click Sensor & Threat-Intel Bridge (`ShieldNetX`)
* **Privacy-First Capture:** Intercepts URLs and APK downloads via Chrome MV3 (`declarativeNetRequest`) and Android intent filters. Processes URLs/metadata only—never reads chat bodies, contacts, OTPs, or PINs.
* **6 Independent Signal Families (`scanner.py` & `sandbox.py`):**
  1. Regex & heuristic phishing patterns
  2. WHOIS / RDAP domain age & registrar risk
  3. Certificate Transparency (CT) log anomalies
  4. DNS / ASN reputation
  5. **Ghost Sandbox (`sandbox.py`):** Headless Playwright inspection with SSRF IP pinning blocking RFC1918, loopback, and cloud-metadata IP ranges
  6. **APK Analyzer (`:8010`):** Static manifest/permission analysis backed by Gemini -> Ollama -> deterministic rule fallback
* **Bridge (`POST /api/investigate`):** When `threat_score >= 70`, Sentinel dispatches an opt-in guardian alert (`guardian.py`) and fires a non-blocking `POST /api/investigate` (2-second timeout) carrying extracted payee indicators (`payee_upi`, `account_id`, `phone`, `domain`, `ip`) to `TraceNetX`.

### 3.2 Synchronous Hot Path (`tracenetx/backend/scoring.py`)
Designed to stay strictly under **$50\text{ ms}$ p99** on CPU:
1. **Single Pipelined Lookup:** Fetches sender rolling baselines (mean/std amount, 1h velocity, pass-through ratio), 1–2-hop entity counters, `ShieldNetX` watchlist flags, and Cold-Path `ring_risk_score` in one Redis pipeline (transparently falling back to an in-memory store if Redis is unavailable).
2. **Cold-Start Safeguard:** Accounts with fewer than 5 historical transactions fall back to cohort medians rather than producing artificial Z-score spikes.
3. **Hybrid Scoring (`ml_pipeline.py`):** Loads serialized model artifacts once at boot (`nthread=1` for single-row inference):
   * **Deterministic Rules (`rules.yaml`):** Velocity spikes, structuring bands, and watchlist hits.
   * **Isolation Forest:** Unsupervised behavioral anomaly score.
   * **Calibrated XGBoost + LightGBM (`max_depth <= 6`):** Isotonic-calibrated fraud probability.
   * **Exact TreeSHAP:** Computed natively in C++ (`pred_contribs=True`) for top-5 human-readable feature attributions.
4. **3-Tier Contextual Policy (`ALLOW` / `VERIFY` / `HOLD`):**
   * **`ALLOW`:** Calibrated risk $< 0.30$ and no watchlist/ring hit.
   * **`VERIFY` (Step-Up MFA):** Calibrated risk in $[0.30, 0.70)$ **or** only 1 signal family triggered (prevents false blocks on shared family devices or public Wi-Fi).
   * **`HOLD`:** Calibrated risk $\ge 0.70$ **AND** corroboration from $\ge 2$ independent signal families (e.g., `shieldnetx_watchlist` + `cold_path_ring_risk` + `behavioral_anomaly`).

### 3.3 Asynchronous Cold Path (`tracenetx/backend/graph_intelligence.py` & `graph.py`)
Runs outside the payment authorization critical path to prevent tail-latency spikes:
* **Dual-Backend Graph Engine (`graph.py`):** Connects to Neo4j (`bolt://localhost:7687`) when available and automatically falls back to an in-memory `networkx.DiGraph` loaded from `transactions.csv` when offline.
* **Bounded 1–4 Hop Temporal Fund-Flow Tracer:**
  * **Depth Bound:** $1 \le h \le 4$ hops.
  * **Temporal Bound:** Monotonic timestamps with $\Delta t \le 60\text{ minutes}$ between consecutive hops.
  * **Amount Conservation (Skim Band):** Each hop amount must fall within $\pm 15\%$ of the prior hop to capture mule commission skims while pruning unrelated transfers.
  * **Super-Node Protection:** Intermediate nodes with degree $> 30$ are skipped/damped so high-volume merchants cannot stall traversal.
* **FRAUDAR Hub Damping & Gated Louvain Risk Propagation:**
  * High-degree hubs are damped by:
    $$w_{\text{hub}} = \frac{1}{\log(2 + \text{degree})}$$
  * Community risk propagates only from high-confidence sources ($R_{\text{source}} > 0.70$) with hop ($\Delta h$) and time ($\Delta t$) exponential decay:
    $$R_{\text{next}} = R_{\text{current}} \times \alpha^{\Delta h} \times e^{-\gamma \Delta t}$$
  * Updated `ring_risk_score` and `ring_cluster_id` are written back to Redis, creating **herd immunity** for subsequent hops and non-ShieldNetX users.

### 3.4 Deterministic Evidence Verifier (`tracenetx/backend/response_engine.py`)
CyberNetX does **not** use an LLM to fabricate SAR/STR narratives. Instead, `response_engine.py` assembles structured **STR (FIU-IND)** and **FIR** packages from deterministic templates and runs `verify_evidence(case, ledger)`:
* Asserts **100%** of cited `tx_id`, `account_id`, `upi_id`, `timestamp`, and `amount` values exist in the active ledger.
* Any mismatch sets `verified: false` and flags the discrepancy before rendering. Validated cases display a **`100% Verified`** badge in the Investigator Workbench.

---

## 4. Validation & Leakage Discipline

| Evaluation Track | Dataset | Methodology & Guardrails | Key Metrics |
| :--- | :--- | :--- | :--- |
| **Real-Data Account Validation (Private BOI)** | BOI CyberShield 2026 (9,082 accounts, 81 confirmed mules; private, non-bundled) | Stripped post-investigation leakage columns (`F3898–F3915`); stratified 5-fold CV with strict inner-fold OOF meta-blending (`StandardScaler` + `SMOTE` fitted solely inside training folds); **cannot be independently re-run from this public repo** | **AUPRC:** `0.93` \| **ROC-AUC:** `0.996` \| **Precision:** `0.97` \| **Recall:** `0.81` |
| **Bundled Reproducible OOF Benchmark** | Deterministic ~2.5% prevalence benchmark derived from tracked `transactions.csv` (`seed=42`) | Runs automatically offline via `real_validation.py` / `GET /ml/real-data-validation` when `BOI_DATASET_PATH` is absent; proves leak-free OOF stacking, confusion matrix, ECE, and PR-curve end-to-end (**not** claimed as equivalent to live production bank accuracy) | Outputs `dataset_provenance="public_reproducible_benchmark"`, `confusion_matrix`, `pr_curve`, `auprc`, `roc_auc` |
| **Synthetic Live Demo Network** | `tracenetx/backend/transactions.csv` (21 accounts, 42 transactions) | Clearly labeled synthetic dealer-convergence graph for live reverse-tracing and verified STR/FIR demos | Dealer ranked **#1** (`98/100` ML risk) with exact SHAP & bounded chain |
| **Streaming Benchmarks (Planned — v3)** | PaySim & IBM AMLworld `HI-Small` (not bundled) | Planned chronological 60/20/20 split; PaySim `oldbalance*`/`newbalance*` stripped; AMLworld post-window tail rows stripped | Rules vs. Tabular ML vs. Hybrid PR-AUC lift |

---

## 5. Production Upgrade Seams (v2 MVP -> v3 Enterprise)

The v2 Modular Monolith preserves clean interfaces so every layer scales past $1,000\text{ TPS}$ without rewriting domain logic:
* **Event Bus:** Redis Streams -> Apache Kafka / Redpanda (`tx.raw`, `tx.scored`, `graph.updates`, `alerts.ring`).
* **Stateful Streaming:** In-process rolling baselines -> Apache Flink.
* **Graph Store:** NetworkX / Neo4j Community -> Memgraph HA + FlowScope / Multi-PNA micro-batching.
* **Regulatory Adapters:** Pluggable connectors for **RBIH MuleHunter.AI**, **DPIP Smart Registry**, and **FIU-IND FINnet**.