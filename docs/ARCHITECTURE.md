# ThreatLens Architecture Specification

## 1. System Overview
ThreatLens is a modular Threat Intelligence Platform (TIP) tailored for security analysts, academic researchers, and Security Operations Centers (SOC). It transitions security workflows from manual indicator lookups to continuous automated ingestion, contextual enrichment, enterprise telemetry correlation, AI pattern anomaly detection, and explainable risk prioritization.

```
                           +---------------------------+
                           | External CTI Feeds        |
                           | - AlienVault OTX (API/v1) |
                           | - AbuseIPDB (API/v2)      |
                           | - VirusTotal (v3)         |
                           +-------------+-------------+
                                         |
                                         v
                         +---------------+---------------+
                         | Scheduled Ingestion Engine    |
                         | - APScheduler Worker          |
                         +---------------+---------------+
                                         |
                                         v
                         +---------------+---------------+
                         | Normalization & Sanitization  |
                         | - RFC Defanging Parser        |
                         | - Unified IOCItem Schema      |
                         +---------------+---------------+
                                         |
                                         v
                         +---------------+---------------+
                         | Contextual Enrichment Engine  |
                         | - Malware Family Classifier   |
                         | - GeoIP & ASN Correlator      |
                         +-------+---------------+-------+
                                 |               |
       +-------------------------+               +--------------------------+
       |                                                                    |
       v                                                                    v
+------+----------------------+                              +--------------+-------------+
| Telemetry Correlation Engine|                              | MITRE ATT&CK Mapping Layer |
| - Zeek Conn/DNS/HTTP Logs   |                              | - 14 Enterprise Tactics    |
| - Firewall & EDR Events     |                              | - Enterprise Techniques    |
| - Link Graph Topology       |                              +--------------+-------------+
+------+----------------------+                                             |
       |                                                                    |
       +-------------------------+               +--------------------------+
                                 |               |
                                 v               v
                         +---------------+---------------+
                         | AI / ML Anomaly Detector      |
                         | - Scikit-Learn IsolationForest|
                         +---------------+---------------+
                                         |
                                         v
                         +---------------+---------------+
                         | Weighted Explainable Scorer   |
                         | - S, C, R, T, K Factor Matrix |
                         +---------------+---------------+
                                         |
                                         v
                         +---------------+---------------+
                         | FastAPI Asynchronous REST API |
                         | - OpenAPI 3.0 /docs           |
                         | - Dual Storage (Mongo / Memory|
                         +---------------+---------------+
                                         |
                                         v
                         +---------------+---------------+
                         | React.js + Vite SOC Dashboard |
                         | - Dark SOC Command Center     |
                         | - Interactive Formula Sliders |
                         | - Academic Evaluation Matrix  |
                         +-------------------------------+
```

## 2. Risk Scoring Mathematical Formalism

$$\text{Risk Score} = 100 \times \left( w_s \cdot S + w_c \cdot C + w_r \cdot R + w_t \cdot T + w_k \cdot K \right)$$

1. **Normalized Severity ($S \in [0, 1]$)**: Blends baseline CVSS severity weight with vendor reputation score:
   $$S = 0.6 \cdot S_{\text{base}} + 0.4 \cdot \frac{\text{Reputation}}{100}$$
2. **Confidence Factor ($C \in [0, 1]$)**: Normalized reported confidence from the reporting threat intelligence feed.
3. **Source Reliability Weight ($R \in [0, 1]$)**:
   - VirusTotal: $0.95$
   - AbuseIPDB: $0.90$
   - AlienVault OTX: $0.85$
   - Curated / Fallback: $0.75$
4. **Temporal Recency Decay ($T \in [0, 1]$)**: Exponential decay function based on days $\Delta t$ elapsed since sighting:
   $$T = \exp(-\lambda \cdot \Delta t), \quad \lambda = 0.05$$
5. **Local Network Correlation ($K \in [0, 1]$)**:
   $$K = 0.7 \cdot \frac{\text{Correlation Strength}}{100} + 0.3 \cdot \frac{\text{ML Anomaly Score}}{100}$$

## 3. Storage Layer Resilience
The database layer (`backend/app/database.py`) features dual-mode persistence:
- **Production Mode**: Connects asynchronously to MongoDB via `motor` when a MongoDB instance is accessible on `MONGODB_URL`.
- **Resilient Fallback Mode**: If MongoDB is not running (e.g. in standalone testing or portable academic viva environments), the system seamlessly switches to a thread-safe in-memory collection layer matching the Motor collection async API. Zero downtime, zero crashes.
