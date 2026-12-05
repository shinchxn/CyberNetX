# CyberNetX (`ShieldNetX` + `TraceNetX`) — Intelligent Financial Fraud & Risk Detection Network

[![CI](https://github.com/shinchxn/CyberNetX/actions/workflows/ci.yml/badge.svg)](https://github.com/shinchxn/CyberNetX/actions/workflows/ci.yml)
[![Accessibility](https://img.shields.io/badge/UI-WCAG%202.1%20AA-purple)](#9-security-privacy--accessibility)

**Category:** Financial Fraud & Risk Detection Network  
**Core Loop:** **DETECT · TRACE · ACT**  
**Live Demo UI:** [https://tracenetx-ten.vercel.app/](https://tracenetx-ten.vercel.app/)

---

## Table of Contents
1. [Chosen Vertical & Problem Statement](#1-chosen-vertical--problem-statement)
2. [Approach & Context-Aware Decision Logic](#2-approach--context-aware-decision-logic)
3. [System Architecture & Service Map](#3-system-architecture--service-map)
4. [Requirement → Implementation Mapping](#4-requirement--implementation-mapping)
5. [Repository Structure](#5-repository-structure)
6. [How the Solution Works (Quick Start & Live Demo Flow)](#6-how-the-solution-works-quick-start--live-demo-flow)
7. [Validation, Datasets & Benchmarks](#7-validation-datasets--benchmarks)
8. [Testing & Verification](#8-testing--verification)
9. [Security, Privacy & Accessibility](#9-security-privacy--accessibility)
10. [Assumptions Made, Scope Boundaries & Roadmap](#10-assumptions-made-scope-boundaries--roadmap)
11. [Additional Documentation](#11-additional-documentation)

---

## 1. Problem Domain & Threat Landscape

In India, digital payment and cyber-scam losses reached **₹19,813 crore across 21.77 lakh complaints in 2025** and **₹10,178 crore across 12.71 lakh complaints in Jan–Jun 2026** (~7,000 victims and ₹56 crore lost daily, per I4C/NCRP data), with only **~2%** of reported losses returned to victims.

### Why Existing Approaches Fail
* **Post-Facto Reaction:** Banks learn of a scam only after a 1930/NCRP complaint, by which time stolen funds have hopped across 3–4 disposable mule accounts.
* **Isolated Transaction Rules:** Per-transaction thresholds generate 85–95% false-positive alert queues while missing coordinated multi-account layering rings and Authorized Push Payment (APP) scams.
* **Graph Latency & Super-Node Collapse:** Running unbounded multi-hop graph queries synchronously inside payment authorization breaches $<100\text{ ms}$ SLAs and stalls on high-degree merchant hubs (super-nodes).
* **Unverifiable Black-Box Alerts:** Static blocklists and ungrounded generative summaries cannot pass RBI, FIU-IND, or model-risk audit standards.

**CyberNetX** closes the full loop as a **context-aware financial security assistant** that pairs **pre-click scam prevention (`ShieldNetX`)** with a **Dual-Path ("Fast-Slow") behavioral and temporal graph risk engine (`TraceNetX`)**.

---

## 2. Approach & Context-Aware Decision Logic

CyberNetX operates on a closed **DETECT → TRACE → ACT** loop engineered around four core principles:

### 2.1 Pre-Click Detection & Threat-Intel Bridge (`ShieldNetX`)
* Intercepts suspicious URLs and downloaded APKs via a **Chrome MV3 extension** and **Android default link handler**.
* Evaluates **6 independent signal families**: regex/AI heuristics, WHOIS/RDAP domain age, Certificate Transparency (CT) logs, DNS/ASN reputation, an isolated **Ghost Sandbox** (Playwright HTML/JS inspection), and an **APK Analyzer** (Gemini / Ollama with deterministic rule fallback).
* Inspects **URLs only** (never reads chat bodies, contacts, OTPs, or PINs). When `threat_score >= 70`, it dispatches an opt-in guardian alert and asynchronously seeds extracted scammer payee indicators (UPI ID, account ID, phone, domain, IP) to `TraceNetX` via `POST /api/investigate` (2-second circuit-broken timeout).

### 2.2 Dual-Path ("Fast-Slow") Risk Engine (`TraceNetX`)
* **Synchronous Scoring Path (`POST /api/score`, `<50 ms` p99 target):** Executes an in-memory lookup (with SQLite `state_store.py` persistence) to fetch rolling account baselines (amount Z-score, recent velocity, pass-through ratio), payee watchlists, and graph risk scores. Scores transactions in memory using **transaction-level amount/baseline/velocity features + Isolation Forest + XGBoost/LightGBM/RandomForest** via `policy.evaluate_decision()`, and emits **TreeSHAP** (XGBoost) top-K feature attributions.
* **Graph Intelligence Path:** Updates the directed transaction graph (`NetworkX` DiGraph fallback, with optional `Neo4j` driver) and runs:
  * **Bounded 1–4 Hop Temporal Fund-Flow Tracer (NetworkX):** Enforces monotonic timestamps ($\Delta t \le 60\text{ min}$ between consecutive hops), an amount-conservation skim band ($\pm 15\%$), and an intermediate node degree cap ($\le 30$).
  * **Community Detection & FRAUDAR Hub Damping:** Down-weights high-degree merchant hubs by $w_{\text{hub}} = \frac{1}{\log(2 + \text{degree})}$ and propagates risk with hop and time decay (`graph_intelligence.py`).
  * **Herd-Immunity Write-Back:** Persists flagged payees and confirmed fraud dispositions in `state_store.py` (SQLite) + in-memory cache so subsequent transfers to the same ring are intercepted synchronously.

### 2.3 Context-Aware 3-Tier Policy (`ALLOW` / `VERIFY` / `HOLD`)
| Decision Tier | Risk Band / Condition | Action Taken | False-Positive Safeguard |
| :--- | :--- | :--- | :--- |
| **`ALLOW`** | Low risk ($< 0.30$), clean graph | Approve & log asynchronously | Cold-start accounts fall back to cohort medians rather than spiking Z-scores |
| **`VERIFY`** | Medium risk ($0.30 - 0.70$) **or** single-signal hit | Trigger Step-Up MFA / user confirmation | Prevents false guilt-by-association blocks on shared family devices or public Wi-Fi |
| **`HOLD`** | High risk ($\ge 0.70$) **AND** $\ge 2$ independent signal families corroborated | Hold for human investigator review + emit TreeSHAP & graph trail | Hard holds require multi-signal agreement; human analysts approve account freezes |

### 2.4 Zero-Hallucination Evidence (`Deterministic Evidence Verifier`)
Before emitting any **STR (FIU-IND)** or **FIR** evidence package (`GET /evidence/{account_id}`), a deterministic Python verifier (`response_engine.py`) programmatically asserts that **100%** of cited `tx_id`, `account_id`, `upi_id`, `timestamp`, and `amount` values exist in the active ledger, surfacing a `100% Verified` badge in the Investigator Workbench.

---

## 3. System Architecture & Service Map

```mermaid
flowchart LR
    subgraph PreClick["ShieldNetX (Pre-Click Sensor)"]
        CLIENT["Android Default Link Handler<br/>+ Chrome MV3 Extension"]
        SENTINEL["Sentinel FastAPI (:8000)<br/>6 Signal Families + Ghost Sandbox + APK Analyzer"]
    end

    subgraph Bridge["Threat-Intel Bridge"]
        INV["POST /api/investigate<br/>(UPI ID, Account, Phone, Domain, IP)"]
    end

    subgraph HotPath["TraceNetX Scoring Path (<50ms p99)"]
        SCORE["POST /api/score & /api/v1/assistant/analyze (:8001)<br/>Policy + Isolation Forest + XGBoost/LightGBM/RF + TreeSHAP"]
        STORE[("SQLite StateStore + In-Memory Cache<br/>Rolling Baselines, Watchlists & Dispositions")]
    end

    subgraph ColdPath["TraceNetX Graph Engine"]
        GRAPH["NetworkX DiGraph Fallback (Optional Neo4j)<br/>(Bounded 1–4 Hop Temporal Tracer · Δt ≤ 60m · ±15% Band · Hub Cap ≤ 30)"]
        COMM["Community Risk Propagation + FRAUDAR Hub Damping"]
        VERIFIER["Deterministic Evidence Verifier<br/>(100% ID/Amount/Timestamp Ledger Check)"]
    end

    subgraph Action["Investigator Workbench & Action"]
        UI["React + Interactive Spider Map + Recharts (:3002)<br/>Ranked Dealer Leads · Verified STR/FIR Export · Feedback Loop"]
    end

    CLIENT -->|URL Only| SENTINEL
    SENTINEL -->|Threat Score >= 70| INV
    INV -->|Seed High-Risk Payee| GRAPH
    INV -->|Immediate Watchlist Flag| STORE

    SCORE <-->|In-Memory + SQLite Lookup| STORE
    SCORE -->|ALLOW / VERIFY / HOLD| UI
    SCORE -->|Update Graph State| GRAPH

    GRAPH --> COMM
    COMM -->|Update Ring Risk| STORE
    GRAPH --> VERIFIER
    COMM --> VERIFIER
    VERIFIER -->|100% Verified Case| UI
    UI -->|Confirm Fraud / False Positive| STORE
```

### Service & Port Allocation (Conflict-Free)
| Service | Directory | Port | Runtime / Stack | Fallback / Resilience |
| :--- | :--- | :---: | :--- | :--- |
| **ShieldNetX Sentinel** | `shieldnetx/sentinel-backend/` | `8000` | Python / FastAPI + Playwright | 2s circuit-broken bridge to `:8001` |
| **TraceNetX Core & Scoring** | `tracenetx/backend/` | `8001` | Python / FastAPI + XGBoost/LightGBM/RF/IsoForest + TreeSHAP | SQLite `state_store.py` + in-memory cache |
| **Malware Sandbox Proxy** | `shieldnetx/malware-sandbox/` | `8005` | Python / FastAPI | Isolated URL/payload verdict proxy |
| **Mobile Backend** | `shieldnetx/mobile-backend/` | `8006` | Python / FastAPI | 11-signal URL scanner + APK router |
| **APK Analyzer** | `shieldnetx/apk-analysis/backend/` | `8010` | Python / FastAPI | Gemini → Ollama → deterministic rule fallback |
| **Investigator Workbench UI** | `tracenetx/frontend/tracenetx-ui/` | `3002` | React + Spider Map + Recharts | WCAG 2.1 AA landmarks & text fallback |
| **Neo4j** *(Optional)* | Optional graph DB (`NEO4J_URI`) | `7687` | Neo4j Community | Automatic in-memory `NetworkX` fallback |

---

## 4. Requirement → Implementation Mapping

Multi-rail transaction normalization spans **payment gateways, wallets, banking platforms, and merchants** (UPI, IMPS, NEFT, cards, and wallet rails).

| Problem Statement Requirement | CyberNetX Implementation | Exact File / Endpoint |
| :--- | :--- | :--- |
| **Identity Theft** | Identity & entity-link fusion across shared device, IP, phone, and UPI attributes | `tracenetx/backend/graph_intelligence.py` (`GET /intelligence/identity-fusion`) |
| **Account Takeovers (ATO)** | Per-account behavioral profile & sudden velocity/amount Z-score deviation | `tracenetx/backend/baseline.py`, `scoring.py` (`GET /baseline/deviation`, `POST /api/score`) |
| **Coordinated Transactions** | Community risk propagation & FRAUDAR hub damping across linked rings | `tracenetx/backend/graph_intelligence.py` (`GET /intelligence/community`, `GET /intelligence/coordination`) |
| **Fake Merchants** | Shell/fake merchant role classification & scam-pattern detection | `tracenetx/backend/roles.py`, `scam_detection.py` (`POST /scam/analyze`) |
| **Money Laundering** | Bounded 1–4 hop temporal chain tracing ($\Delta t \le 60\text{ min}$, $\pm 15\%$ skim band) | `tracenetx/backend/trail.py`, `graph_intelligence.py` (`GET /intelligence/reverse-chain/{id}`) |
| **Dynamic Context-Aware Assistant** | Contextual risk evaluation returning `ALLOW`/`VERIFY`/`HOLD`, TreeSHAP rationale, and next action | `tracenetx/backend/assistant_routes.py` (`POST /api/v1/assistant/analyze`) |
| **Low-Latency Per-Transaction Scoring** | $<50\text{ ms}$ p99 in-memory lookup + pre-loaded ensemble + `policy.evaluate_decision()` | `tracenetx/backend/scoring.py` (`POST /api/score`, measured `11.957 ms` avg / `19.457 ms` p99 at `N=200`) |
| **Pre-Click Phishing & APK Prevention** | 6-signal URL scoring, Ghost Sandbox (Playwright + SSRF guard), APK analysis, guardian alerts | `shieldnetx/sentinel-backend/main.py` (`POST /scan`) |
| **Threat-Intel Bridge & Herd Immunity** | Payee seeding from ShieldNetX into TraceNetX watchlist & graph | `tracenetx/backend/assistant_routes.py` (`POST /api/investigate`) |
| **Connected Transaction Graph Analysis** | Directed account/transfer graph with Neo4j + automatic in-memory NetworkX/pandas fallback | `tracenetx/backend/graph.py`, `graph_intelligence.py` (`GET /graph`, `GET /path`) |
| **Unusual Temporal Patterns** | Isolation Forest anomaly scoring + temporal sequence analyzer | `tracenetx/backend/ml_pipeline.py`, `lstm_temporal.py` (`GET /temporal/analyze`) |
| **Explainable AI & Evidence Verification** | Exact TreeSHAP attributions + 100% ledger-checked STR/FIR evidence packages | `tracenetx/backend/graph_evidence.py`, `response_engine.py` (`GET /evidence/{id}`) |
| **Alert Prioritization & Visualization** | Ranked ring/dealer queue, interactive HTML5 Canvas Spider Map, city flow map | `tracenetx/frontend/tracenetx-ui/src/`, `GET /alerts`, `GET /investigation/priority` |
| **Human-in-the-Loop Feedback & Adaptation** | Analyst `TRUE_FRAUD` / `FALSE_POSITIVE` disposition updating watchlist live + dataset upload | `tracenetx/backend/assistant_routes.py` (`POST /api/v1/feedback`, `POST /dataset/upload`) |
| **False-Positive Minimization** | Multi-signal $\ge 2$ corroboration for `HOLD`, leak-free 5-fold CV, AUPRC validation | `tracenetx/backend/real_validation.py` (`GET /ml/real-data-validation`) |

### Suggested Stack Alignment

| Suggested Stack Component | CyberNetX v2 Implementation & Design Choice |
| :--- | :--- |
| **Real-Time Anomaly Detection** | Isolation Forest + temporal sequence analyzer (`ml_pipeline.py`, `lstm_temporal.py`) |
| **Risk Scoring Engine** | XGBoost/LightGBM/RandomForest + behavioral/graph fusion + unified 3-tier `ALLOW`/`VERIFY`/`HOLD` policy (`policy.py`, `scoring.py`, `assistant_routes.py`, measured `11.957 ms` avg / `19.457 ms` p99 at `N=200`) |
| **Graph Neural Networks / Graph Intelligence** | Bounded 1–4 hop temporal graph (`NetworkX`) + FRAUDAR hub damping + graph-feature fusion (explicitly chosen in v2 for `<50 ms` CPU SLA & TreeSHAP auditability; pluggable Multi-PNA/FraudGT GNN path planned for v3 `>1,000 TPS`) |

---

## 5. Repository Structure

```text
CyberNetX/
├── .env.example                          # Placeholder environment config (zero secrets)
├── .gitignore                            # Excludes data/, artifacts/*.joblib, .env, *.bak, node_modules/
├── .github/workflows/                    # Automated CI (pytest + lint on push to main)
├── README.md                             # Project overview, logic, quick start & mapping
├── SECURITY.md                           # Threat model, auth/SSRF/CORS controls & DPDP/RBI alignment
├── docs/
│   ├── SOLUTION.md                       # Detailed Dual-Path architecture & engineering spec
│   ├── API_CONTRACTS.md                  # REST endpoint schemas, auth, idempotency & error envelopes
│   ├── ADRS.md                           # Architecture Decision Records (ADR-001 through ADR-005)
│   └── ACCESSIBILITY.md                  # WCAG 2.1 AA compliance & keyboard/screen-reader audit
├── shieldnetx/
│   ├── sentinel-backend/                 # (:8000) Pre-click 6-signal API, Ghost Sandbox & Guardian
│   ├── malware-sandbox/                  # (:8005) Isolated URL/payload verdict proxy
│   ├── apk-analysis/backend/             # (:8010) Gemini -> Ollama -> Rule fallback APK analyzer
│   ├── shieldnetx-extension/             # Chrome MV3 pre-click link interceptor
│   └── demo-phishing-page/               # Local simulated phishing page for live demo
├── tracenetx/
│   ├── backend/                          # (:8001) Hot Path, Cold Path, ML, Graph & Evidence Verifier
│   │   ├── main.py                       # FastAPI app & route definitions
│   │   ├── scoring.py                    # <50 ms in-memory scorer & 3-tier ALLOW/VERIFY/HOLD policy
│   │   ├── ml_pipeline.py                # Pre-loaded XGBoost/LightGBM/IsoForest + exact TreeSHAP
│   │   ├── graph.py                      # Neo4j driver with automatic NetworkX DiGraph fallback
│   │   ├── graph_intelligence.py         # Bounded 1–4 hop temporal tracer & Gated Louvain
│   │   ├── response_engine.py            # STR/FIR generator + 100% Deterministic Evidence Verifier
│   │   ├── real_validation.py            # BOI CyberShield 2026 leak-free 5-fold CV validation
│   │   ├── transactions.csv              # Tracked 21-account / 42-transaction synthetic demo graph
│   │   ├── requirements.txt              # Pinned Python dependencies
│   │   └── tests/                        # Automated pytest suite (API, graph, security, verifier)
│   └── frontend/tracenetx-ui/            # (:3002) Accessible React Investigator Workbench
└── shieldnetx/sentinel-android/          # Android default link handler client
```

---

## 6. How the Solution Works (Quick Start & Live Demo Flow)

### Prerequisites
* **Python 3.10+** and **Node.js 18+**
* **Redis** *(Planned / Optional v3)* and **Neo4j** *(Optional)* — v2 uses SQLite (`state_store.py`) + in-memory cache + `NetworkX` fallback so local runs and CI work with zero external services.

### Step-by-Step Local Setup
```bash
# 1. Clone the repository (single main branch)
git clone https://github.com/shinchxn/CyberNetX.git
cd CyberNetX

# 2. Configure environment variables
cp .env.example .env

# 3. Start TraceNetX Backend (:8001)
cd tracenetx/backend
pip install -r requirements.txt
uvicorn main:app --host 0.0.0.0 --port 8001
```

In separate terminals:
```bash
# 4. Start ShieldNetX Sentinel (:8000)
cd shieldnetx/sentinel-backend
pip install -r requirements.txt
uvicorn main:app --host 0.0.0.0 --port 8000

# 5. Start Investigator Workbench UI (:3002)
cd tracenetx/frontend/tracenetx-ui
npm install
REACT_APP_API_URL=http://localhost:8001 PORT=3002 npm start
```

### 90-Second End-to-End Demo Walkthrough
1. **Block Pre-Click (`ShieldNetX`):** Open a simulated phishing link in Chrome. `ShieldNetX` blocks it pre-click, alerts the opt-in guardian, and extracts the scammer's payee UPI ID.
2. **Automatic Seed & Reverse Trace (`POST /api/investigate`):** `ShieldNetX` fires the payee seed to `TraceNetX`. `TraceNetX` runs the bounded 1–4 hop temporal tracer and surfaces the **#1 ranked dealer account**.
3. **Live Herd-Immunity Block (`POST /api/score`):** Send a new transfer from a *different* victim (without ShieldNetX) to a mule in that ring—`TraceNetX` intercepts and returns `HOLD` in **$<50\text{ ms}$** with exact TreeSHAP reasons.
4. **Verified Evidence & Feedback (`Act`):** Open the dealer case in the Investigator Workbench, verify the **`Verified`** badge on the STR/FIR package, and click **Confirm Fraud** (`POST /api/v1/feedback`) to lock the confirmed flag into SQLite `state_store.py`.

---

## 7. Validation, Datasets & Benchmarks

### Real-Data Offline Validation & Reproducible OOF Benchmark
* **Private BOI CyberShield 2026 Dataset (`dataset_provenance = "private_boi_dataset"`):** The BOI CyberShield 2026 metrics (`0.93` AUPRC, `0.996` ROC-AUC, `0.97` precision, `0.81` recall across 9,082 real accounts / 81 confirmed mules, ~0.89% positive rate, 18 Bank-Finalized behavioral variables targeting `FRAUD_TGT`) come from a **private, non-bundled bank dataset** (`BOI_DATASET_PATH`) and **cannot be independently re-run from this public repository**.
* **Bundled Reproducible Simulator Benchmark (`dataset_provenance = "reproducible_synthetic_simulator_benchmark"`):** When `BOI_DATASET_PATH` is absent, `real_validation.py` (`GET /ml/real-data-validation`) automatically runs the leak-free **strict inner-fold out-of-fold (OOF) meta-blending** pipeline (`StandardScaler` + `SMOTE` fitted solely inside each inner/outer training split) on a reproducible synthetic simulator dataset (`seed=42`). Freshly measured output: `auprc = 0.7487`, `roc_auc = 0.9576`, `precision = 0.8065`, `recall = 0.8333` (plus `confusion_matrix`, `false_positive_rate`, `brier_score`, 10-bin `calibration_error`, `pr_curve`, `ablation_class_weight_vs_smote`, and `methodology_notes`). This proves the leak-free OOF stacking pipeline end-to-end and is **not** claimed as equivalent to live production bank accuracy:
  ```bash
  cd tracenetx/backend
  python -c "import json; from real_validation import run_real_validation; print(json.dumps(run_real_validation(), indent=2))"
  ```
* **Leakage Discipline:** Explicitly caught and stripped post-investigation resolution leakage columns (`F3898–F3915`: `FRAUD_SUSPECTED`, `FALSE_POSITIVE`, `OTHER_RESOLUTION`, `UNATTENDED`, `MIN_RESOLVE_DAYS`, `MAX_RESOLVE_DAYS`) which had previously inflated ROC-AUC to `0.9999`.

### Reproducible Offline Latency & Typology Benchmark
Run the self-contained offline benchmark (`N=200` `POST /api/score` requests + synthetic typology ablation, zero external services required):
```bash
cd tracenetx/backend
python benchmark.py
```
* **Measured `POST /api/score` (`N=200`, `x86_64`, 6 CPU, Linux `7.3.6-300.fc45.x86_64`, Python `3.15.2`):** `avg = 11.957 ms`, `p50 = 11.207 ms`, `p95 = 17.384 ms`, `p99 = 19.457 ms`, `throughput = 83.61 RPS`.

### Streaming & Multi-Hop Evaluation Discipline
* **Synthetic Live Demo Network (Clearly Labeled):** `tracenetx/backend/transactions.csv` contains 21 accounts and 42 transactions converging on 1 dealer (ranked #1 at 98/100 ML risk purely from graph and behavioral structure). Used strictly for workflow demonstration—never conflated with real-world accuracy.
* **Public Streaming Benchmarks (Planned — v3):** Planned chronological adapters for **PaySim** (`oldbalance*`/`newbalance*` simulator shortcuts stripped) and **IBM AMLworld HI-Small** (post-window tail leakage rows stripped) for large-scale streaming ablation.

---

## 8. Testing & Verification

Automated tests run locally and on every push to `main` via GitHub Actions:

```bash
# Run single-command 6-step end-to-end demo (zero external Redis/Neo4j required)
cd tracenetx/backend
python demo_flow.py

# Run full backend test suite
cd tracenetx/backend
pytest -v

# Run static code-quality check
ruff check tracenetx/backend shieldnetx/sentinel-backend
```

Test coverage includes **96 backend `pytest` tests** (`85.30%` coverage across `tracenetx/backend/`), **2 `shieldnetx/sentinel-backend` tests**, **2 frontend Jest/RTL + `App.a11y.test.js` suites**, **`0` `ruff` errors**, **`0` `bandit` Medium/High issues**, **`0` `pip-audit` vulnerabilities**, and clean **`CI=true npm run build`**:
* **API Contracts:** `/health`, `POST /api/score` (`11.957 ms` avg / `19.457 ms` p99 at `N=200` via `benchmark.py`), `GET /alerts`, `POST /api/investigate`, `POST /api/v1/assistant/analyze`, `POST /api/v1/feedback`.
* **Policy & Latency:** Verifies $<50\text{ ms}$ Hot-Path scoring, live `POST /api/v1/feedback` adaptation, and the $\ge 2$ signal-family corroboration rule for `HOLD` vs. `VERIFY`.
* **Bounded Graph & Offline Fallback:** Verifies 1–4 hop temporal bounds ($\Delta t \le 60\text{ min}$, $\pm 15\%$ band, degree cap $\le 30$), FRAUDAR hub damping, and NetworkX fallback when Neo4j is stopped.
* **Security & Evidence Verifier:** Verifies fail-closed `X-API-Key` auth (`401`), `429` rate limiting, `5 MB` upload guards, IPv4/IPv6 SSRF IP blocking in `sandbox.py` & `malware-sandbox`, and 100% detection of tampered citations in `response_engine.py`.

---

## 9. Security, Privacy & Accessibility

* **Security Controls (see [`SECURITY.md`](SECURITY.md)):** Env-driven CORS allowlist (no wildcards), constant-time `X-API-Key` validation on bridge/feedback routes, Pydantic v2 strict input validation, parameterized graph queries, SSRF IP pinning blocking RFC1918/loopback/metadata targets in `sandbox.py`, and security response headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`).
* **Privacy & Regulatory Alignment:** Built around **DPDP Act 2023** data minimization (URL-only link inspection; zero chat, contact, OTP, or PIN collection; opt-in guardian alerts) and **RBI / FIU-IND / CERT-In** governance (human-approved freezes, TreeSHAP explainability, 100% deterministically verified STR/FIR exports).
* **Accessibility (WCAG 2.1 AA — see [`docs/ACCESSIBILITY.md`](docs/ACCESSIBILITY.md)):** Semantic HTML5 landmarks (`<header>`, `<nav>`, `<main>`, `<footer>`), skip-to-content link, `role="img"` + screen-reader text fallback for the Spider Map, `aria-label` on interactive controls, `aria-live="polite"` status banners, and visible `:focus-visible` keyboard outlines.

---

## 10. Assumptions Made, Scope Boundaries & Roadmap

### Assumptions Made
1. **Zero-Infrastructure Demo Resilience:** In local/sandbox evaluations where Redis or Neo4j instances are unavailable, TraceNetX transparently falls back to in-memory state (`NetworkX` DiGraph + local cache) so scoring, tracing, and tests remain 100% functional.
2. **Human-in-the-Loop Governance:** Payee flags and `HOLD` recommendations are investigative leads, not autonomous account freezes; a human analyst approves enforcement actions.
3. **Dataset Separation:** Real-world accuracy claims are anchored strictly to the leak-free BOI CyberShield 2026 validation; the 21-account / 42-transaction network is explicitly labeled synthetic demo data.
4. **Regulatory Claim Boundary:** The MVP is architected to support DPDP Act 2023, RBI Fraud Risk Management, and CERT-In controls; formal compliance certification occurs during a Phase 1 bank shadow-mode pilot.

### Implemented Today (v2) vs. Planned (v3) Architecture Roadmap
* **Built & Running Today (v2):** FastAPI + SQLite (`state_store.py`) + in-memory `NetworkX` fallback monolith (`tracenetx/backend`); amount/Z-score/velocity/baseline + XGBoost/LightGBM/RandomForest/IsolationForest scoring with TreeSHAP (XGBoost); rule-based temporal analysis (`lstm_temporal.py` is rule-based, not a trained LSTM); deterministic ledger verification (`verify_evidence()`); and accessible React Investigator Workbench with Live Score/Feedback + session `Analyst Key`.
* **External Tooling Disclosures:** ShieldNetX's Ghost Sandbox requires `playwright install chromium` for headless browser inspection; when `VIRUSTOTAL_API_KEY` is set, scanned URLs are submitted to VirusTotal's external API.

| Component | Status | Notes |
| :--- | :--- | :--- |
| **SQLite StateStore + In-Memory Cache** | **Implemented (v2)** | Durable watchlists, dispositions, and audit logs (`state_store.py`) |
| **NetworkX Graph Fallback & Hub Damping** | **Implemented (v2)** | Bounded 1–4 hop reverse tracing + FRAUDAR hub damping (`graph_intelligence.py`, `graph_evidence.py`) |
| **Redis Feature Store / Kafka Streams** | **Planned (v3)** | Interface seams ready for distributed >1,000 TPS deployments |
| **Gated Louvain / Multi-PNA GNN / YAML Rules** | **Planned (v3)** | v2 uses `graph_intelligence.py` community detection + Python policy (`evaluate_decision`) |
| **Calibrated Meta-Ensemble in Live Scoring** | **Planned (v3)** | OOF LogisticRegression meta-blender runs in `real_validation.py`; live `/api/score` uses `ml_pipeline.py` ensemble + `scoring.py` |
| **Neo4j-Mode Bounded Temporal Cypher** | **Planned (v3)** | Active in-memory `NetworkX` path enforces 1–4 hop, 60-min, 15% skim bounds |
| **Playwright IP Pinning & Live SMS Dispatch** | **Planned (v3)** | `sandbox.py` enforces pre-navigation DNS/SSRF validation (CGNAT + fail-closed DNS); guardian alerts log/mock without carrier SMS |

### Prior Work & Dataset Provenance
TraceNetX v1's initial synthetic network simulator and ML prototype were extended and re-engineered in v2 with leak-free OOF validation, unified transaction-level scoring (`policy.evaluate_decision`), durable SQLite persistence, SSRF/XSS/auth hardening across `tracenetx/` and `shieldnetx/`, deterministic evidence verification, and WCAG 2.1 AA UI improvements.

### Explicit Scope Boundaries
* **In Scope (MVP v2):** Pre-click URL/APK interception (`ShieldNetX`), $<50\text{ ms}$ Hot-Path scoring (`POST /api/score`), context-aware assistant (`POST /api/v1/assistant/analyze`), bounded 1–4 hop temporal tracing + NetworkX fallback, Deterministic Evidence Verifier, accessible Investigator Workbench, and automated CI tests.
* **Out of Scope (v3 Enterprise Roadmap):** Live bank core/NPCI/I4C production integrations, live money movement, Kafka/Flink/Memgraph HA clusters ($>1,000\text{ TPS}$), GNN training (Multi-PNA/FraudGT), autonomous LLM case closure, and ESP32 router-plug hardware.


---

## 11. Additional Documentation
* [System Architecture & Engineering Spec (`docs/SOLUTION.md`)](docs/SOLUTION.md)
* [API Contracts & Error Envelopes (`docs/API_CONTRACTS.md`)](docs/API_CONTRACTS.md)
* [Architecture Decision Records (`docs/ADRS.md`)](docs/ADRS.md)
* [Security Audit & Threat Model (`SECURITY.md`)](SECURITY.md)
* [Accessibility Compliance (`docs/ACCESSIBILITY.md`)](docs/ACCESSIBILITY.md)