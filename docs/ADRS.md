# CyberNetX — Architecture Decision Records (ADRs)

This document records the five primary architectural decisions governing **CyberNetX (`ShieldNetX` + `TraceNetX`)**, including the context, trade-offs, and explicit revisit triggers for v3 enterprise scaling.

---

## ADR-001: Dual-Path ("Fast-Slow") Modular Monolith Over Microservices

* **Status:** Accepted
* **Context:** Enterprise financial-crime platforms frequently combine Go gateways, Apache Kafka, Apache Flink, Memgraph, and ClickHouse. While suitable for multi-thousand TPS deployments with dedicated SRE teams, running distributed streaming clusters inside a local/MVP environment introduces severe operational overhead, port conflicts, and brittle demos. Conversely, running heavy multi-hop graph queries synchronously inside a single FastAPI request handler stalls under Python's GIL and breaches $<100\text{ ms}$ payment authorization SLAs.
* **Decision:** Implement CyberNetX as a **Dual-Path ("Fast-Slow") Modular Monolith** using **FastAPI** for synchronous scoring (`POST /api/score`), **Redis** (with automatic in-memory fallback) for low-latency feature/watchlist lookups, and an **isolated asynchronous Cold-Path worker** for graph updates, multi-hop tracing, and community risk propagation.
* **Consequences:**
  * *Positive:* Achieves $<50\text{ ms}$ p99 synchronous scoring on a single host while keeping repository size small and local/CI startup frictionless.
  * *Negative:* Single-node memory bounds the in-memory graph (~100k–500k active edges).
* **Revisit Trigger:** When sustained production load exceeds $1,000\text{ TPS}$ or the active sliding-window graph exceeds $2\text{M}$ edges, migrate the event bus to Kafka/Redpanda, stateful windows to Apache Flink, and the graph store to Memgraph HA.

---

## ADR-002: Synchronous Hot-Path Lookups vs. Asynchronous Cold-Path Temporal Tracing

* **Status:** Accepted
* **Context:** Unbounded multi-hop graph traversals (3–4+ hops) inside the live payment path collapse when traversing high-degree merchant hubs (super-nodes), causing tail latency to spike past $300\text{ ms}$.
* **Decision:** Split graph intelligence strictly across two execution boundaries:
  1. **Hot Path (Synchronous, $<50\text{ ms}$ p99):** Performs a single pipelined Redis lookup for rolling behavioral baselines, 1–2-hop entity counters, `ShieldNetX` payee watchlists, and precomputed Cold-Path `ring_risk_score`, then scores via YAML rules + Isolation Forest + calibrated XGBoost/LightGBM + exact TreeSHAP.
  2. **Cold Path (Asynchronous, $<2\text{ s}$ loop):** Executes the **Bounded 1–4 Hop Temporal Fund-Flow Tracer** ($\Delta t \le 60\text{ min}$, $\pm 15\%$ amount-conservation skim band, intermediate degree cap $\le 30$) and **Gated Louvain Community Risk Propagation** with **FRAUDAR hub damping**:
     $$w_{\text{hub}} = \frac{1}{\log(2 + \text{degree})}, \qquad R_{\text{next}} = R_{\text{current}} \times \alpha^{\Delta h} \times e^{-\gamma \Delta t}$$
     Updated `ring_risk_score` values are written back to Redis so subsequent hops and non-ShieldNetX victims are intercepted synchronously.
* **Consequences:**
  * *Positive:* Guarantees sub-$50\text{ ms}$ authorization latency even under a 50,000-edge merchant super-node while neutralizing multi-hop mule chains within seconds.
  * *Trade-off:* Hop 1 of a completely novel ring with zero prior behavioral or watchlist signals may pass before the Cold Path flags Hops 2–4 and cash-out legs (explicitly accepted and mitigated by sub-2-second Redis write-back).

---

## ADR-003: Dual-Backend Graph Resilience (Neo4j with Automatic NetworkX Fallback)

* **Status:** Accepted
* **Context:** Requiring a live external Neo4j server and Redis cluster causes automated CI pipelines, lightweight local reviews, and demo environments to fail whenever container services are offline.
* **Decision:** Design `tracenetx/backend/graph_intelligence.py` to connect to Neo4j (`bolt://localhost:7687`) when configured and reachable, while transparently falling back to an in-memory pandas/BFS engine seeded from `transactions.csv` when Neo4j is unavailable. Apply the same automatic in-memory fallback pattern in `scoring.py`.
* **Consequences:**
  * *Positive:* 100% deterministic `pytest` execution in GitHub Actions CI with zero external infrastructure dependencies, and zero single-point-of-failure during live demos.
  * *Negative:* In-memory fallback state is ephemeral across process restarts (acceptable for sandbox/CI; Neo4j/PostgreSQL handle persistence in production).

---

## ADR-004: Zero-LLM Deterministic Evidence Verifier & Exact TreeSHAP Explainability

* **Status:** Accepted
* **Context:** Autonomous LLM agents used for financial-crime triage and SAR drafting risk hallucinating transaction IDs, account numbers, or monetary amounts—an unacceptable failure mode under RBI, FIU-IND, and CERT-In audit standards.
* **Decision:** Exclude LLMs completely from the transaction risk-scoring and evidence-generation critical path.
  * Ground all per-transaction explanations in deterministic **YAML rules** + exact **TreeSHAP** (`pred_contribs=True`) feature attributions + concrete **graph paths**.
  * Gate all STR (FIU-IND) / FIR packages (`response_engine.py`) behind `verify_evidence(case, ledger)`, which programmatically asserts that **100%** of cited `tx_id`, `account_id`, `upi_id`, `timestamp`, and `amount` fields exist in the active ledger before emitting `verified: true`.
* **Consequences:**
  * *Positive:* Eliminates citation hallucinations, keeps explanation latency inside the $<50\text{ ms}$ budget, and provides regulator-ready auditability.
  * *Negative:* Evidence narratives follow structured deterministic templates rather than free-form prose (an intentional compliance advantage).

---

## ADR-005: Leakage-Free Multi-Dataset Evaluation & Multi-Signal Corroboration Policy

* **Status:** Accepted
* **Context:** Fraud datasets suffer from severe class imbalance ($<1\%$ positive rate) and subtle leakage traps: post-investigation resolution fields in real banking datasets (`F3898–F3915` in BOI CyberShield 2026), cancelled-fraud balance shortcuts (`oldbalance*`/`newbalance*`) in PaySim, and post-window tail rows in IBM AMLworld. Additionally, naive graph propagation creates false guilt-by-association blocks on shared family devices or public Wi-Fi.
* **Decision:**
  1. **Evaluation Discipline:** Enforce chronological 60/20/20 splits on streaming benchmarks, strip all leakage columns explicitly in `data_adapters.py`, fit scalers/SMOTE strictly inside training folds, calibrate probabilities via Isotonic Regression, and report **AUPRC / PR-AUC** as the primary metric. Clearly separate real-data offline validation (BOI CyberShield 2026) from the 21-account / 42-transaction synthetic demo network.
  2. **3-Tier Corroboration Policy:** Require **$\ge 2$ independent signal families** before returning `HOLD`. Single-signal anomalies route to `VERIFY` (Step-Up MFA), cold-start accounts ($<5$ prior transactions) fall back to cohort medians, and human investigators approve all account freezes.
* **Consequences:**
  * *Positive:* Defensible real-world metrics (`0.93` AUPRC, `0.996` ROC-AUC on BOI CyberShield 2026) and low customer friction without silent false-positive spikes.
  * *Revisit Trigger:* Revisit per-cohort threshold tuning weekly using investigator disposition feedback (`POST /api/v1/feedback`) and ADWIN feature-drift monitoring in Phase 1 pilots.