# Security Policy & Threat Model — CyberNetX (`ShieldNetX` + `TraceNetX`)

**Scope:** `tracenetx/backend/`, `tracenetx/frontend/tracenetx-ui/`, `shieldnetx/sentinel-backend/`, `shieldnetx/malware-sandbox/`, and `shieldnetx/apk-analysis/`.

---

## 1. Security Architecture & Implemented Controls

CyberNetX is built with defense-in-depth across its pre-click sensor (`ShieldNetX`), real-time scoring Hot Path (`TraceNetX`), and Investigator Workbench UI.

| Security Pillar | Implemented Control | Primary Files |
| :--- | :--- | :--- |
| **Authentication** | Constant-time `X-API-Key` verification (`secrets.compare_digest`) required on protected bridge, disposition, evidence, export, SOA verdict, recent-scans, and APK analysis endpoints (`POST /api/investigate`, `POST /api/v1/feedback`, `GET /evidence/{id}`, `GET /export`, `POST /soa/verdict/{id}`). | `tracenetx/backend/main.py`, `assistant_routes.py`, `soa_api.py` |
| **CORS Restriction** | Strict env-driven `CORS_ORIGINS` allowlist (defaulting to `http://localhost:3002` and the deployed Vercel UI). Wildcard `*` origins are prohibited. | `tracenetx/backend/main.py`, `shieldnetx/sentinel-backend/main.py` |
| **SSRF Protection** | Pre-navigation DNS resolution in the Ghost Sandbox (`sandbox.py`) and malware sandbox (`malware-sandbox/backend/main.py`) with `follow_redirects=False` per-hop validation, blocking loopback (`127.0.0.0/8`), RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), RFC 6598 CGNAT (`100.64.0.0/10`), cloud metadata (`169.254.169.254`), private IPv6, and unresolvable hostnames (fail-closed). | `shieldnetx/sentinel-backend/sandbox.py`, `shieldnetx/malware-sandbox/backend/main.py` |
| **Input Validation** | Strict Pydantic v2 request schemas enforcing positive transaction amounts, valid string bounds, and enumerated dispositions; rejects malformed payloads with `422 Unprocessable Entity`. | `tracenetx/backend/main.py`, `tracenetx/backend/scoring.py` |
| **Injection Prevention** | Parameterized Cypher queries for Neo4j and strict node/edge key typing in the `NetworkX` fallback—zero raw string interpolation of user inputs into database queries. | `tracenetx/backend/graph.py`, `tracenetx/backend/graph_intelligence.py` |
| **Security Headers** | FastAPI middleware injects `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: strict-origin-when-cross-origin` on all HTTP responses. | `tracenetx/backend/main.py`, `shieldnetx/sentinel-backend/main.py` |
| **Secrets Hygiene** | Zero hardcoded credentials, Neo4j passwords, API tokens, or LAN IPs in tracked files. All secrets are injected via `.env` (gitignored) using `.env.example` as a placeholder template. | `.env.example`, `.gitignore` |
| **AI / Evidence Safety** | LLMs are excluded from transaction scoring and STR/FIR evidence drafting. All evidence citations pass through a **100% Deterministic Evidence Verifier** (`verify_evidence()`) against the active ledger. | `tracenetx/backend/response_engine.py` |

---

## 2. Threat Model & Mitigations

| Threat | Attack Vector | Mitigation in CyberNetX |
| :--- | :--- | :--- |
| **SSRF via Phishing URL** | Attacker submits `http://169.254.169.254/latest/meta-data` or `http://127.0.0.1:8001` to `/scan` to probe internal services. | `sandbox.py` resolves hostnames and rejects private, loopback, link-local, and multicast IP ranges before browser navigation. |
| **Unauthorized Watchlist Poisoning** | External caller spams `POST /api/investigate` or `POST /api/v1/feedback` to falsely flag legitimate merchant accounts. | Both routes enforce `X-API-Key` authentication; `HOLD` decisions require $\ge 2$ independent signal families; human analysts approve all account freezes. |
| **Algorithmic DoS (Super-Node Stall)** | Attacker routes funds through a 50,000-edge merchant hub to stall live payment scoring. | Hot Path (`<50 ms`) is isolated from multi-hop graph traversal; Cold Path enforces a strict intermediate degree cap ($\le 30$) and FRAUDAR hub damping. |
| **Data Leakage / PII Exposure** | Unauthorized collection of user messages, OTPs, or banking PINs on mobile/browser clients. | `ShieldNetX` operates strictly at the link-tap level (URL/hashed link only); zero access to chat bodies, contacts, OTPs, or PINs. |
| **Hallucinated Regulatory Filings** | Generative model fabricates a `tx_id` or amount in an STR/FIR draft. | Deterministic template assembly + `verify_evidence()` programmatically asserts 100% citation match against the ledger before marking `verified: true`. |

---

## 3. Privacy & Regulatory Alignment

* **DPDP Act 2023 (Data Minimization & Consent):** `ShieldNetX` inspects URLs only—never reading chat messages, contacts, OTPs, or PINs. Guardian alerts are strictly opt-in.
* **RBI Fraud Risk Management & FIU-IND Governance:** Payee flags are treated as investigative leads rather than autonomous account freezes; human investigators approve enforcement actions; every risk decision logs exact TreeSHAP attributions and model versions.
* **CERT-In Auditability:** Immutable decision, feature, and investigator disposition logs support post-incident reconstruction.
* **External Service Disclosures:** When `VIRUSTOTAL_API_KEY` is configured, `sentinel-backend` submits scanned URLs to VirusTotal's external API. Headless browser inspection requires `playwright install chromium` locally.
* **Scope Note:** Formal regulatory compliance certification is planned for Phase 1 bank shadow-mode pilots.

---

## 4. Reporting a Vulnerability

If you discover a security vulnerability in this repository:
1. **Do not** open a public GitHub issue with exploit details.
2. Contact the maintainers directly via GitHub Security Advisories on `shinchxn/CyberNetX` with steps to reproduce and affected file paths.
3. We aim to acknowledge reports within 48 hours and provide a patched release on `main` promptly.