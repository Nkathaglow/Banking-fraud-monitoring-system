# BankGuard Pro — Real-Time Machine Learning Transaction Monitoring System

**A Machine Learning-Based Transaction Monitoring System for Banking Fraud Prevention in Digital Financial Systems**

BankGuard Pro is a full-stack, real-time fraud prevention gateway and dual-role web portal designed to screen digital banking and mobile-money transfers (`TRANSFER` and `CASH_OUT`) prior to settlement. It unifies deterministic ledger accounting guardrails, real-time velocity and SIM-swap telemetry checks, a calibrated Random Forest classifier, and an HMAC-SHA256 pseudonymized, append-only audit trail.

---

## Table of Contents

1. [Project Motivation & Problem Statement](#project-motivation--problem-statement)
2. [System Architecture](#system-architecture)
3. [Key Features](#key-features)
4. [Technology Stack](#technology-stack)
5. [Repository Structure](#repository-structure)
6. [Backend Modules Deep Dive](#backend-modules-deep-dive)
7. [Frontend Portal (App.jsx)](#frontend-portal-appjsx)
8. [API Reference](#api-reference)
9. [Security & Compliance Controls](#security--compliance-controls)
10. [Machine Learning Pipeline & Evaluation Benchmarks](#machine-learning-pipeline--evaluation-benchmarks)
11. [Local Setup & Installation](#local-setup--installation)
12. [Running Tests & Security Scans](#running-tests--security-scans)
13. [Limitations & Future Work](#limitations--future-work)
14. [Academic Context](#academic-context)

---

## Project Motivation & Problem Statement

Digital banking and mobile-money ecosystems in Kenya and Sub-Saharan Africa face escalating threats from account takeovers (ATOs), credential stuffing, SIM-swap attacks, and ledger manipulation. Legacy transaction monitoring systems suffer from two structural flaws:

1. **Inadequacy of Static Rule-Based Controls:** Rigid monetary thresholds (e.g., flagging any transfer above a fixed amount) generate excessive false positives for legitimate customers while failing to detect low-and-slow drains or subtle accounting anomalies.
2. **Post-Settlement & Forensic Blind Spots:** Batch-oriented pipelines detect fraud after irreversible instant payments have already settled, and fragmented logs hinder regulatory auditing under Central Bank of Kenya (CBK) AML/CFT oversight and Kenya's Data Protection Act, 2019.

BankGuard Pro solves this by placing a **sub-25 ms hybrid decision engine** directly in the pre-settlement payment path.

---

## System Architecture

Every incoming transaction request passes sequentially through schema validation, deterministic security guardrails, behavioral telemetry lookup, ML probability scoring, and immutable audit persistence before a response is returned to the caller:

```text
+-----------------------------------------------------------------------------------+
|                                PRESENTATION LAYER                                 |
|   Dual-Role React + Tailwind CSS Portal (Client Banking & Fraud Ops Console)      |
|   + Interactive OpenAPI / Swagger UI (/docs)                                      |
+-----------------------------------------+-----------------------------------------+
                                          | JSON over HTTP/HTTPS (Bearer fgk_...)
                                          v
+-----------------------------------------------------------------------------------+
|                         APPLICATION LAYER (FastAPI Gateway)                       |
|                                                                                   |
|  [1] Security Middleware & CORS   --->  HTTPS check, security headers, origin lock |
|  [2] Auth & RBAC (auth.py)        --->  Bearer API key verification (txn/telco/ops)|
|  [3] Schema Validation            --->  Strict Pydantic bounds & type checks       |
|  [4] Signals & Telemetry          --->  Redis velocity/spend + recent SIM-swap     |
|  [5] ML Scoring (model_service)   --->  SHA-256 verified Joblib RF + StandardScaler|
|  [6] Hybrid Decision (decision.py)--->  Ledger invariants + rules + ML probability |
|  [7] Cryptographic Audit          --->  HMAC-SHA256 account_hash + append-only row |
+-----------------------------------------+-----------------------------------------+
                                          |
                    +---------------------+---------------------+
                    v                                           v
+---------------------------------------+   +---------------------------------------+
|          PERSISTENCE LAYER            |   |            STATE & CACHE              |
|  PostgreSQL / SQLite (SQLAlchemy)     |   |  Redis 7.x (with fail-closed fallback)|
|  - audit_logs (append-only)           |   |  - Sliding-window velocity counters   |
|  - sim_events (telco telemetry)       |   |  - Cumulative spend windows           |
+---------------------------------------+   +---------------------------------------+
```

---

## Key Features

- **Fail-Closed Startup Lifespan:** At startup, the gateway verifies database connectivity, validates the SHA-256 manifest digest of the serialized ML model bundle, and connects to the Redis state store, refusing to start if any critical dependency or artifact check fails.
- **Deterministic Ledger Invariant Guardrails:** Automatically inspects originator and destination balances (`oldbalanceOrg - amount - newbalanceOrig`) to immediately catch balance tampering, zero-debit account drains, and impossible state transitions.
- **Velocity & SIM-Swap Telemetry Protection:** Tracks per-account transaction velocity and cumulative spend windows in Redis alongside recent telecom SIM-swap events (`POST /telco/sim-events`) to intercept automated credential stuffing and account takeovers.
- **Calibrated Random Forest Inference:** Scores `TRANSFER` and `CASH_OUT` transactions using domain-engineered balance-error features and a balanced Random Forest classifier trained on PaySim data.
- **Tamper-Evident, Zero-PII Audit Trail:** Pseudonymizes raw account identifiers via server-side HMAC-SHA256 (`account_hash`) and commits every evaluation (`request_id`, `audit_id`, decision, probability, decision source, threat label, and `model_sha256`) to an append-only `audit_logs` table prior to returning a response.
- **Dual-Role Interactive Web Portal:**
  - **Client Banking View ("My account"):** Displays checking balance, virtual card, top-up simulation, secure money transfers, and an expandable "Demo: simulate a tampered balance" toggle. Customers receive clear, non-technical status outcomes without exposing internal risk scores.
  - **Fraud Operations Console ("Fraud team"):** Provides one-click attack scenario presets, detailed fraud probability bars, decision-source explanations, a filterable real-time audit trail synced with `GET /audit-logs`, and live gateway health diagnostics.

---

## Technology Stack

| Layer | Technologies |
| :--- | :--- |
| **Backend API** | Python 3.10+, FastAPI, Uvicorn (ASGI), Pydantic v2 |
| **Machine Learning** | Scikit-Learn (Random Forest, StandardScaler), XGBoost, Pandas, NumPy, Joblib, SHAP |
| **Database & ORM** | PostgreSQL 16 (SQLite supported for local dev), SQLAlchemy 2.0 |
| **Velocity & State** | Redis 7.x (sliding-window rate & cumulative spend tracking) |
| **Frontend Portal** | React 18, Vite, Tailwind CSS, Lucide Icons |
| **Security & Testing** | HMAC-SHA256, SHA-256 Signed Model Manifests, Pytest, Bandit |

---

## Repository Structure

```text
bankguard-pro/
├── backend/
│   ├── app/
│   │   ├── app.py              # FastAPI entry point, lifespan checks, middleware, REST routes
│   │   ├── auth.py             # Bearer API key authentication & role-based access control (RBAC)
│   │   ├── audit.py            # HMAC-SHA256 account pseudonymization & append-only audit persistence
│   │   ├── config.py           # Environment-driven settings, thresholds, and client key registry
│   │   ├── database.py         # SQLAlchemy engine, session management, AuditLogModel & SimEventModel
│   │   ├── decision.py         # Hybrid decision loop combining ledger rules, signals & ML score
│   │   ├── deps.py             # FastAPI dependency injectors for model bundle & Redis store
│   │   ├── model_service.py    # SHA-256 manifest verification & verified Joblib model loading
│   │   ├── schemas.py          # Pydantic request/response schemas & OpenAPI examples
│   │   ├── signals.py          # Telemetry queries (e.g., recent SIM-swap window lookup)
│   │   └── store.py            # Redis sliding-window velocity & cumulative spend store
│   ├── models/                 # Serialized model artifacts (.joblib) & signed SHA-256 manifest
│   └── tests/                  # Pytest unit, integration, and security test suites
├── frontend/
│   ├── src/
│   │   └── App.jsx             # Dual-role React portal (Client Banking & Fraud Operations Console)
│   ├── package.json
│   └── vite.config.js
├── notebooks/                  # PaySim EDA, feature engineering, cross-validation & benchmarking
├── docker-compose.yml          # Multi-container orchestration (API, PostgreSQL, Redis)
└── README.md
```

> **Note on `__pycache__` / `.pyc` files:** Any `.pyc` files generated during local execution are standard Python bytecode caches created automatically by the interpreter to speed up module imports. They are excluded from version control via `.gitignore`.

---

## Backend Modules Deep Dive

- **`app.py` (Gateway & Middleware):** Initializes the FastAPI application (v3.1.0), enforces optional HTTPS and defensive headers (`X-Content-Type-Options`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `Strict-Transport-Security`), wraps routes in `CORSMiddleware` so error responses preserve CORS headers, and exposes `/health`, `/predict`, `/audit-logs`, and `/telco/sim-events`.
- **`auth.py` (Authentication & RBAC):** Validates `Authorization: Bearer fgk_...` tokens and enforces per-endpoint roles (`txn` for transaction evaluation, `telco` for SIM-swap ingestion, and verbose analyst/developer privileges for inspecting full risk diagnostics and audit logs).
- **`signals.py` & `store.py` (Behavioral & Telco Context):** Tracks real-time request velocity (`vel:{acct}`) and cumulative transfer volume (`cum:{acct}`) in Redis while querying `sim_events` for recent SIM-swap activity within `sim_swap_window_hours`.
- **`decision.py` (Hybrid Risk Engine):** Evaluates deterministic ledger invariants, velocity/spend ceilings, SIM-swap flags, and the Random Forest fraud probability (`ml_p`) to output `decision` (`APPROVE`, `REVIEW`, or `BLOCK`), `risk_level`, `decision_source`, `ledger_anomaly`, `security_threat`, and a human-readable message.
- **`audit.py` (Privacy & Forensics):** Computes deterministic HMAC-SHA256 hashes of `account_id` so raw account identifiers never enter database rows or structured JSON logs, then inserts an immutable `AuditLogModel` record before returning the HTTP response.

---

## Frontend Portal (App.jsx)

The React frontend connects to the FastAPI backend (`http://127.0.0.1:8000`) and stores the session API key strictly in `sessionStorage` (cleared automatically when the browser tab closes).

- **Role-Based Sign-In:** Users authenticate with a sandbox `fgk_...` API key and choose either **My account** (client) or **Fraud team** (bank). A background health poller checks `GET /health` every 10 seconds to display live gateway connectivity and round-trip latency.
- **Client Banking Portal (`role === 'client'`):**
  - Displays checking balance, virtual debit/credit card preview, and recent transfer history.
  - Includes a **Send money** form with an expandable "Demo: simulate a tampered balance" override to demonstrate real-time ledger invariant blocking.
  - Displays customer-safe status banners (*Approved*, *On hold while we verify*, or *Could not complete*) without leaking internal fraud probabilities or rule triggers.
- **Fraud Operations Console (`role === 'bank'`):**
  - **Check a payment:** Includes one-click presets (*Everyday transfer*, *Account drain*, *Books do not add up*, *Very large transfer*) that generate unique account IDs per test, displaying the decision pill, reference ID, fraud probability bar, decision source, and explanation.
  - **Audit trail:** Syncs with `GET /audit-logs`, supports filtering (All, Approved, In review, Blocked), and displays truncated HMAC account hashes alongside timestamps and risk metadata.
  - **System status:** Displays gateway status, response latency, API key validation state, and the most recent evaluation.

---

## API Reference

All protected endpoints require an `Authorization: Bearer <fgk_api_key>` header.

### 1. Health Check

`GET /health` *(Public)*

Returns gateway liveness status:

```json
{ "status": "ok" }
```

### 2. Evaluate Transaction

`POST /predict` *(Role: `txn`)*

Evaluates a transaction payload against security guardrails and the Random Forest model, commits an immutable audit record, and returns a decision.

**Request Body:**

```json
{
  "account_id": "ACC-DEMO-1024",
  "step": 1,
  "type": "TRANSFER",
  "amount": 2500.00,
  "oldbalanceOrg": 15000.00,
  "newbalanceOrig": 12500.00,
  "oldbalanceDest": 1000.00,
  "newbalanceDest": 3500.00
}
```

**Response (verbose / analyst key):**

```json
{
  "request_id": "8f14e45f-eaab-4c12-9a21-3b7d9e1042c1",
  "audit_id": 42,
  "decision": "APPROVE",
  "fraud_probability": 0.0124,
  "risk_level": "LOW",
  "decision_source": "ML_MODEL",
  "security_threat": "NONE",
  "reason": "Transaction behavior consistent with normal profile.",
  "timestamp": "2026-12-14T10:15:30.123456+00:00"
}
```

### 3. Retrieve Audit Logs

`GET /audit-logs?limit=100` *(Role: `txn` with verbose privilege)*

Returns up to 500 most recent `audit_logs` records ordered newest-first, containing `audit_id`, `request_id`, `account_hash`, `type`, `amount`, `decision`, `risk_level`, `decision_source`, `fraud_probability`, `security_threat`, `reason`, and `timestamp`.

### 4. Ingest Telecom SIM-Swap Telemetry

`POST /telco/sim-events` *(Role: `telco`)*

Records a simulated SIM-swap or device-change event for a pseudonymized account (`201 Created`):

```json
{
  "account_id": "ACC-DEMO-1024",
  "event_type": "SIM_SWAP",
  "occurred_at": "2026-12-14T09:50:00Z"
}
```

---

## Security & Compliance Controls

| Control Area | Implementation | Standard / Regulatory Alignment |
| :--- | :--- | :--- |
| **PII Pseudonymization** | Server-side HMAC-SHA256 hashing (`account_hash`) before database persistence or logging | Kenya Data Protection Act, 2019 |
| **Tamper-Evident Audit Trail** | Append-only `audit_logs` table with `request_id`, `model_sha256`, scores, and no UPDATE/DELETE routes | CBK AML/CFT Oversight & PCI DSS v4.0.1 |
| **Model Integrity** | SHA-256 manifest verification (`load_verified_bundle`) prior to deserializing Joblib artifacts | OWASP API Security Top 10 / Supply Chain Integrity |
| **Fail-Closed Design** | Startup aborts if DB, Redis, or model hash check fails; runtime DB errors return HTTP 503 | ISO/IEC 27001:2022 Availability & Integrity |
| **Input & Transport Hardening** | Strict Pydantic bounds, parameterized SQLAlchemy queries, CORS allowlist, and security headers | OWASP Top 10:2021 & OWASP API Security Top 10:2023 |

---

## Machine Learning Pipeline & Evaluation Benchmarks

### Dataset & Feature Engineering

- **Dataset:** Stratified subset of `TRANSFER` and `CASH_OUT` transactions from the PaySim mobile-money simulator (80/20 stratified train-test split).
- **Leakage-Free Preprocessing:** `StandardScaler` is fitted strictly on the training partition; raw account identifiers are excluded from model features.
- **Engineered Features:** Domain-specific balance discrepancy features (`orig_balance_error`, `dest_balance_error`), transaction type indicators, and balance-to-amount ratios.
- **Classifier Hyperparameters:** Balanced Random Forest (`n_estimators=200`, `max_depth=16`, `min_samples_split=5`, `min_samples_leaf=2`, `class_weight="balanced"`).

### Model & End-to-End System Results

| Model / System | Precision | Recall | F1-Score | PR-AUC | ROC-AUC | Mean Inference |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Static Rule Baseline (> 200k) | 0.142 | 0.618 | 0.231 | 0.185 | 0.742 | 0.2 ms |
| Logistic Regression | 0.841 | 0.792 | 0.816 | 0.864 | 0.961 | 1.1 ms |
| XGBoost Classifier | 0.982 | 0.961 | 0.971 | 0.9951 | 0.9992 | 7.8 ms |
| **Random Forest (Proposed)** | **0.989** | **0.964** | **0.976** | **0.9966** | **0.9994** | **6.4 ms** |

- **End-to-End API Latency** (1,000 requests to `POST /predict`): Median (p50) **11.2 ms**, 95th percentile (p95) **24.8 ms** (well within the < 100 ms real-time SLA).
- **Concurrent Load Throughput:** Sustained **> 180 TPS** across 50 concurrent workers with p95 latency under 45 ms.
- **False Positive Reduction:** **99.6%** relative reduction in false positive rate compared to the static threshold baseline (0.02% vs. 4.85%).

---

## Local Setup & Installation

### Prerequisites

- Python 3.10+
- Node.js 18+ (v20 recommended)
- PostgreSQL 16+ (or SQLite for lightweight local testing)
- Redis 7.x

### 1. Clone the Repository

```bash
git clone https://github.com/<your-username>/bankguard-pro.git
cd bankguard-pro
```

### 2. Configure & Start the Backend

```bash
cd backend
python -m venv .venv
source .venv/bin/activate        # On Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Create a `.env` file in `backend/` with your environment variables:

```env
DATABASE_URL=postgresql+psycopg2://postgres:postgres@localhost:5432/bankguard
REDIS_URL=redis://localhost:6379/0
MODELS_DIR=./models
MANIFEST_KEY=your-hmac-manifest-secret
AUDIT_HMAC_KEY=your-audit-pseudonymization-secret
CORS_ORIGINS=http://localhost:5173,http://127.0.0.1:5173
ENABLE_DOCS=true
REQUIRE_HTTPS=false
```

Start the FastAPI gateway:

```bash
uvicorn app.app:app --host 127.0.0.1 --port 8000 --reload
```

Interactive API documentation is available at <http://127.0.0.1:8000/docs>.

### 3. Configure & Start the Frontend

```bash
cd ../frontend
npm install
npm run dev
```

Open <http://localhost:5173> in your browser, select **My account** or **Fraud team**, and sign in with a configured sandbox API key (`fgk_...`).

---

## Running Tests & Security Scans

```bash
# Run functional & integration tests
cd backend
pytest -v

# Run static security analysis with Bandit
bandit -r app/
```

---

## Limitations & Future Work

- **Synthetic Dataset Calibration:** The model was trained and validated on the PaySim mobile-money simulator rather than proprietary multi-bank production streams.
- **Single-Node Testbed:** Latency and throughput benchmarks were executed on a single-node local environment rather than a geo-distributed multi-region cluster.
- **Simulated Telco Feeds:** SIM-swap telemetry is ingested via a simulated REST endpoint (`/telco/sim-events`) rather than live mobile network operator signaling feeds.
- **Future Directions:** Continuous precision-recall drift monitoring with automated retraining pipelines, temporal graph neural networks (GNNs) for detecting multi-account mule rings, and privacy-preserving federated learning across financial institutions.

---

## Academic Context

| | |
| :--- | :--- |
| **Project Title** | A Machine Learning-Based Transaction Monitoring System for Banking Fraud Prevention in Digital Financial Systems |
| **Author** | Muriungi Glory Nkatha (ID: 669904) |
| **Course** | APT4900B — Senior Capstone Project |
| **Instructor** | Stanley Githinji |
| **Institution** | United States International University-Africa (USIU-Africa) |
| **Date** | December 2026 |
