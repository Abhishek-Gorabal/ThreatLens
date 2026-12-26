# ThreatLens – A Threat Intelligence Platform with Correlation-Based Risk Scoring

**An MCA Academic Project**
Jain College of Engineering, Belagavi
Visvesvaraya Technological University (VTU)
Academic Year: 2026–2027

---

## 1. Project Overview

ThreatLens is a web-based Cyber Threat Intelligence (CTI) platform developed to help SOC analysts collect, investigate, correlate, and prioritize Indicators of Compromise (IOCs).

The platform combines threat intelligence from external sources with internal network and host telemetry. It provides contextual enrichment, correlation-based analysis, machine-learning-assisted anomaly and threat-pattern analysis, explainable risk scoring, and MITRE ATT&CK mapping through a centralized dashboard.

ThreatLens is developed as an academic project focused on reducing alert fatigue and improving the investigation and prioritization of potential cyber threats.

---

## 2. Key Features

1. **Multi-Source Threat Intelligence:** Collects and queries threat data from AlienVault OTX, AbuseIPDB, VirusTotal, Feodo Tracker, and URLhaus, with curated fallback support for offline demonstration mode.
2. **IOC Normalization and Enrichment:** Validates, defangs, and normalizes IPv4/IPv6 addresses, domains, URLs, and file hashes (MD5, SHA-1, SHA-256), consolidating enrichment and reputation metadata.
3. **Telemetry Ingestion and Correlation:** Ingests Suricata EVE JSON logs (one-time import and continuous tailing), host network telemetry, and API-submitted events, correlating them against stored IOCs to identify active threats and affected hosts.
4. **Machine-Learning-Assisted Detection:** Uses Scikit-learn `RandomForestClassifier` and `IsolationForest` models trained on 15 network telemetry features for threat classification and anomaly detection.
5. **Explainable Risk Scoring:** Computes an explainable score from normalized severity, feed confidence, source reliability, temporal recency decay, and local correlation plus ML anomaly evidence.
6. **MITRE ATT&CK Mapping:** Maps classified threat activity across all 14 Enterprise MITRE ATT&CK tactics and supported techniques.
7. **Evaluation Benchmark:** Includes a reproducible 20-indicator benchmark comparing raw feed thresholding against ThreatLens correlation-based risk scoring.
8. **Role-Based Access Control (RBAC):** Enforces JWT bearer authentication (with token-version session revocation) and bcrypt password hashing across `admin`, `analyst`, and read-only `viewer` roles.

---

## 3. System Architecture & Dashboard Preview

### Dashboard Preview

![ThreatLens SOC Dashboard](docs/report/figures/dashboard_screenshot.png)

### Modular System Architecture

![ThreatLens Modular System Architecture](docs/report/figures/chapter4/system_architecture.png)

---

## 4. Risk Scoring

ThreatLens uses a weighted multi-factor scoring model to compute an explainable risk score on a 0–100 scale:

$$
Risk = 100 \times (0.25S + 0.20C + 0.15R + 0.15T + 0.25K)
$$

Where:

- **S:** Normalized severity component combining raw severity tier and vendor reputation.
- **C:** Feed-reported confidence.
- **R:** Source reliability index.
- **T:** Temporal recency decay ($e^{-\lambda \Delta t}$).
- **K:** Combined local telemetry correlation strength and machine-learning anomaly score.

The correlation component blends internal network correlation evidence with the ML anomaly score:

$$
K = 0.7 \times Correlation + 0.3 \times ML
$$

Each risk calculation outputs component breakdowns and human-readable explanations so analysts can audit why an indicator received a given severity tier (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, or `INFORMATIONAL`).

---

## 5. Technology Stack

| Area | Technologies |
|---|---|
| Backend | Python 3.11+, FastAPI, Uvicorn, Pydantic |
| Frontend | React 18, Vite, JavaScript, Recharts, Lucide Icons |
| Styling | Tailwind CSS |
| Persistence | SQLite (WAL mode) with atomic JSON mirrors (default/fallback); optional MongoDB (Motor/PyMongo) |
| Machine Learning | Scikit-learn (`RandomForestClassifier`, `IsolationForest`), NumPy, Joblib |
| Authentication | OAuth2 Bearer JWT (`python-jose`), bcrypt (`passlib`) |
| Threat Intelligence | AlienVault OTX, AbuseIPDB, VirusTotal, Feodo Tracker, URLhaus |
| Security Monitoring | Suricata EVE JSON parser/collector, host network sensor, SSE real-time telemetry stream |
| Testing | Pytest (`pytest-asyncio`, `httpx`), Vitest |

### Persistence Architecture

ThreatLens uses a resilient dual-mode persistence layer (`DatabaseManager` / `ResilientCollection`):

- **Default / Fallback Store:** SQLite in Write-Ahead Logging (`WAL`) mode (`backend/data/threatlens.db`) paired with atomic JSON collection mirrors (`backend/data/*.json`).
- **Optional MongoDB Support:** When `MONGODB_URL` points to an available MongoDB instance, the backend connects asynchronously via Motor; if MongoDB is offline or unconfigured, it automatically falls back to the SQLite WAL + JSON mirror store so the platform remains operational without an external database daemon.

---

## 6. Authentication and Security

ThreatLens enforces authentication using OAuth2 JWT bearer tokens (with per-user `token_version` validation for logout and password-change session revocation), single-use opaque tickets for SSE streams, and bcrypt password hashing.

The application implements three distinct user roles:

- **Administrator (`admin`):** Full system control, including user account management, encrypted CTI API key vault updates, live sensor and Suricata collector lifecycle controls, demo data resets, and all analyst permissions.
- **Analyst (`analyst`):** Investigates indicators, triggers on-demand IOC enrichment and feed syncs, ingests telemetry, runs correlation and risk/ML evaluations, and accesses all SOC dashboards.
- **Viewer (`viewer`):** Read-only access to dashboards, IOCs, telemetry logs, correlation results, scoring weights, and evaluation benchmarks; blocked from mutating operations, auto-seeding actions, and administrative endpoints.

Development quick-login presets and automatic default account seeding are strictly restricted to `ENVIRONMENT=development`. Demo credentials are intentionally omitted from this README and must never be used in production.

### Security and Deployment Notice

- ThreatLens defaults to `ENVIRONMENT=development` for local use.
- Before deploying outside local development, set `ENVIRONMENT=production` (or the target non-development environment name).
- Configure a unique, high-entropy `SECRET_KEY` of at least 32 characters (non-development environments reject missing, whitespace-only, short, or development fallback keys).
- Do not use development demo passwords in production, and leave `DEFAULT_ANALYST_PASSWORD` and `DEFAULT_ADMIN_PASSWORD` unset.
- Provision user accounts securely through administrative user management workflows or directly in the database.
- Store external CTI API keys in environment variables (or the runtime encrypted key vault) and never commit `.env` files to version control.

---

## 7. Installation and Execution

### Prerequisites

- Python 3.11 or a compatible supported version.
- Node.js 18+ and npm.
- Git.
- Optional: MongoDB (not required; SQLite WAL + JSON mirror persistence works out of the box).

### 7.1 Backend Setup

Open a terminal in the project root:

```powershell
cd backend

python -m venv venv

# Windows PowerShell
.\venv\Scripts\Activate.ps1

# Linux / macOS
# source venv/bin/activate

pip install -r requirements.txt

python run.py
```

- **Backend API:** `http://127.0.0.1:8000`
- **Interactive API Docs (Swagger):** `http://127.0.0.1:8000/docs`
- **ReDoc Documentation:** `http://127.0.0.1:8000/redoc`
- **Health Check:** `http://127.0.0.1:8000/health`

### 7.2 Frontend Setup

Open another terminal from the project root:

```powershell
cd frontend

npm install

npm run dev
```

- **Frontend Application:** `http://localhost:5173`

---

## 8. Testing and Evaluation

### Backend Testing

Run the complete backend test suite from the project root:

```powershell
backend\venv\Scripts\python.exe -m pytest backend\tests -q --tb=short
```

**Verified result:**

- **311 backend tests passed.**

Authentication and security tests can be run independently:

```powershell
backend\venv\Scripts\python.exe -m pytest backend\tests\test_auth_security.py -v
```

**Verified result:**

- **14 authentication and security tests passed.**

### Frontend Testing

Frontend unit tests are configured with Vitest (`frontend/src/tests/`) and can be run from the `frontend/` directory:

```powershell
cd frontend
npm test
```

### Evaluation Benchmark

ThreatLens includes a reproducible evaluation benchmark (`backend/app/services/evaluator.py`) over a curated 20-indicator ground-truth dataset (10 malicious indicators and 10 benign/stale/false-alarm indicators), comparing raw confidence thresholding (`confidence >= 50`) against ThreatLens weighted correlation-based scoring (`final_score >= 60`).

| Metric | Baseline (Raw Feed) | ThreatLens |
|---|---:|---:|
| True Positives | 10 | 10 |
| False Positives | 10 | 1 |
| True Negatives | 0 | 9 |
| False Negatives | 0 | 0 |
| Accuracy | 50.00% | 95.00% |
| Precision | 50.00% | 90.91% |
| Recall | 100.00% | 100.00% |
| F1-score | 66.67% | 95.24% |

On this 20-indicator benchmark corpus, ThreatLens achieves a **90.0% reduction in false positives** (`+40.91%` precision improvement and `+28.57%` F1-score improvement). These metrics reflect the curated validation dataset and should not be generalized as guaranteed performance across all production network traffic.

---

## 9. Application Modules

1. **SOC Overview** — Real-time KPIs, severity breakdown, artifact distribution, and CTI provider status.
2. **IOC Investigation** — Indicator search, defanging/normalization, on-demand CTI enrichment, and threat details.
3. **Correlation Matrix** — Cross-referencing IOCs against local telemetry and Suricata events with incident graph context.
4. **Risk Scoring & AI** — Explainable 5-factor risk scoring workbench and ML threat-pattern evaluation.
5. **MITRE ATT&CK Coverage** — Interactive mapping across all 14 Enterprise ATT&CK tactics and techniques.
6. **Network Telemetry** — Live SSE telemetry stream, Suricata EVE JSON import, continuous Suricata monitor, and host sensor controls.
7. **Evaluation Benchmark** — Side-by-side baseline vs. ThreatLens confusion matrix and benchmark breakdown.
8. **System Settings & User Management** — Encrypted CTI API key vault, diagnostics, and admin-only user/role management (`admin`, `analyst`, `viewer`).

---

## 10. Repository Structure

```text
ThreatLens/
├── backend/
│   ├── app/
│   │   ├── api/            # FastAPI routers (auth, users, iocs, correlation, scoring, mitre, telemetry, evaluation, settings)
│   │   ├── data/
│   │   │   └── ml/         # Pre-trained RandomForest & IsolationForest joblib models + metadata
│   │   ├── models/         # Pydantic schemas for users, IOCs, telemetry alerts, correlations, evaluation
│   │   ├── services/
│   │   │   └── cti/        # CTI provider registry, scheduler, encrypted DPAPI/Fernet vault, feed adapters
│   │   ├── utils/          # Security helpers (JWT, bcrypt) and MITRE ATT&CK mappings
│   │   ├── config.py       # Environment-aware Pydantic settings & secret validation
│   │   ├── database.py     # SQLite WAL + JSON mirror ResilientCollection and optional MongoDB manager
│   │   └── main.py         # FastAPI application entrypoint and router mounting
│   ├── scripts/            # Migration utility (migrate_to_mongo.py)
│   ├── tests/              # Pytest backend test suites (311 tests)
│   ├── pytest.ini
│   ├── requirements.txt
│   └── run.py
├── frontend/
│   ├── src/
│   │   ├── api/            # Backend API client
│   │   ├── components/     # Login, Navbar, Sidebar, SuricataImportModal, ChangePasswordModal, UI widgets
│   │   ├── context/        # AuthContext (JWT session & RBAC state)
│   │   ├── pages/          # Dashboard, IOCInvestigation, CorrelationMatrix, RiskScoring, MitreCoverage, TelemetryLogs, EvaluationBenchmark, Settings, UserManagement
│   │   ├── tests/          # Vitest frontend test suites
│   │   └── App.jsx
│   ├── package.json
│   └── vite.config.js
├── docs/
│   ├── report/             # Academic report files and figures (including dashboard & architecture visuals)
│   ├── ARCHITECTURE.md
│   └── EVALUATION_REPORT.md
├── .gitignore
└── README.md
```

---

## 11. Future Enhancements

The following items represent **proposed future enhancements** beyond the currently implemented platform capabilities:

1. **STIX/TAXII Integration** *(Proposed — currently uses provider-specific REST/JSON feed adapters for OTX, AbuseIPDB, VirusTotal, Feodo Tracker, and URLhaus)*: Add standardized STIX 2.1 bundle import/export and TAXII 2.1 feed polling for interoperable CTI exchange.
2. **Database Scalability and Migration** *(Proposed — currently operates with single-worker SQLite WAL + JSON mirrors and optional standalone MongoDB)*: Add multi-worker shared pub/sub and stream-ticket stores, automated schema/data migration tooling, and horizontally scalable MongoDB cluster support.
3. **Improved Machine-Learning Validation Using Larger and More Diverse Datasets** *(Proposed — currently evaluated on a curated 20-indicator benchmark and pre-trained RF/IsolationForest artifacts)*: Validate and retrain models against larger, multi-environment labeled datasets such as full CIC-IDS2017, UNSW-NB15, and real enterprise captures.
4. **Expanded MITRE ATT&CK Coverage** *(Proposed — currently maps keyword-matched indicators across 14 Enterprise tactics using an embedded technique catalog)*: Synchronize dynamically with official MITRE ATT&CK CTI STIX definitions to support full enterprise technique, sub-technique, and mitigation coverage.
5. **Advanced Telemetry Correlation and Additional Network Log Parser Support** *(Proposed — currently supports direct Suricata EVE JSON parsing/tailing, Windows host sensor capture, REST API ingestion, and synthetic telemetry)*: Add native file/stream parsers for Zeek TSV/JSON logs, Sysmon/Windows Event Logs, and syslog formats, alongside multi-stage temporal correlation rules.
6. **Enhanced Threat Intelligence Source Integration** *(Proposed — currently integrates 5 CTI providers)*: Expand connector support to additional open-source and commercial threat feeds (e.g., MISP, MalwareBazaar, ThreatFox, Shodan) with configurable polling schedules and confidence weighting.

---

## 12. Academic Project

ThreatLens is developed as part of the MCA academic curriculum at Jain College of Engineering, Belagavi, affiliated with Visvesvaraya Technological University (VTU).

The project demonstrates the integrated application of threat intelligence collection, indicator normalization, network telemetry correlation, machine learning, explainable risk scoring, security engineering, and full-stack web development.

Additional technical documentation is available in [ARCHITECTURE.md](docs/ARCHITECTURE.md) and [EVALUATION_REPORT.md](docs/EVALUATION_REPORT.md).
