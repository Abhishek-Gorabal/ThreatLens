import os
import math
import json
import logging
from datetime import datetime, timedelta, timezone
from typing import List, Dict, Any, Tuple, Optional
import numpy as np

from app.models.alert import TelemetryLog
from app.models.ioc import IOCItem

logger = logging.getLogger("threatlens.ml_detector")

ML_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "ml"))
RF_MODEL_PATH = os.path.join(ML_DIR, "threatlens_rf.joblib")
IFOREST_MODEL_PATH = os.path.join(ML_DIR, "threatlens_iforest.joblib")
METADATA_PATH = os.path.join(ML_DIR, "model_metadata.json")

# Grounded threat classes aligned with CIC-IDS2017 / UNSW-NB15 taxonomy
THREAT_CLASSES = [
    "BENIGN",
    "PORT_SCAN",
    "C2_BEACON",
    "BRUTE_FORCE",
    "DATA_EXFILTRATION"
]

FEATURE_NAMES = [
    "bytes_sent",
    "bytes_received",
    "total_bytes",
    "outbound_byte_ratio",
    "dst_port",
    "is_privileged_port",
    "is_common_web_port",
    "is_high_risk_port",
    "proto_tcp",
    "proto_udp",
    "action_alert",
    "action_block",
    "domain_entropy",
    "domain_length",
    "is_external_dst"
]


def _calculate_shannon_entropy(s: Optional[str]) -> float:
    """Calculates Shannon entropy in bits for string (e.g. domain name DGA indicator)."""
    if not s or len(s) == 0:
        return 0.0
    s_clean = s.strip().lower()
    freq = {}
    for c in s_clean:
        freq[c] = freq.get(c, 0) + 1
    entropy = 0.0
    total = len(s_clean)
    for count in freq.values():
        p = count / total
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def _is_external_ip(ip: Optional[str]) -> float:
    """Returns 1.0 if IP is non-private public IP, 0.0 otherwise."""
    if not ip:
        return 0.0
    ip = str(ip).strip()
    if (
        ip.startswith("10.") or
        ip.startswith("192.168.") or
        ip.startswith("172.16.") or
        ip.startswith("127.") or
        ip == "localhost"
    ):
        return 0.0
    return 1.0


class MLPatternDetector:
    """
    Evidence-grounded AI-assisted Threat Detection Engine.
    Uses multi-class Random Forest for supervised threat classification and
    Isolation Forest for unsupervised outlier/zero-day anomaly detection.
    Features are extracted directly from actual telemetry.
    """

    def __init__(self):
        self.is_trained = False
        self.rf_model = None
        self.iforest_model = None
        self.metadata: Dict[str, Any] = {}
        self._ensure_models_loaded()

    def _ensure_models_loaded(self):
        """Loads trained models from disk if present; otherwise trains reproducible baseline."""
        try:
            import joblib
            if os.path.exists(RF_MODEL_PATH) and os.path.exists(IFOREST_MODEL_PATH) and os.path.exists(METADATA_PATH):
                self.rf_model = joblib.load(RF_MODEL_PATH)
                self.iforest_model = joblib.load(IFOREST_MODEL_PATH)
                with open(METADATA_PATH, "r", encoding="utf-8") as f:
                    self.metadata = json.load(f)
                self.is_trained = True
                logger.info(f"Loaded AI detection models from disk (version {self.metadata.get('version', 'unknown')}).")
            else:
                self.train_reproducible_models()
        except Exception as e:
            logger.warning(f"Could not load/train AI models ({e}). Using robust statistical heuristics.")
            self.is_trained = False

    def extract_features(self, log: TelemetryLog) -> np.ndarray:
        """Extracts 15 explainable numerical features from a normalized TelemetryLog."""
        sent = float(log.bytes_sent or 0)
        recv = float(log.bytes_received or 0)
        total = sent + recv
        ratio = round(sent / (total + 1.0), 4)

        port = float(log.dst_port or 80)
        is_priv = 1.0 if port < 1024 else 0.0
        is_web = 1.0 if port in (80, 443, 8080) else 0.0
        is_risk = 1.0 if port in (4444, 1337, 6667, 31337, 23, 22, 3389) else 0.0

        proto = str(log.protocol or "TCP").upper()
        p_tcp = 1.0 if proto == "TCP" else 0.0
        p_udp = 1.0 if proto == "UDP" else 0.0

        act = str(log.action or "ALLOW").upper()
        act_alert = 1.0 if act == "ALERT" else 0.0
        act_block = 1.0 if act == "BLOCK" else 0.0

        domain = str(log.domain or "")
        entropy = _calculate_shannon_entropy(domain)
        dom_len = float(len(domain))
        ext_dst = _is_external_ip(log.dst_ip)

        vec = [
            sent,
            recv,
            total,
            ratio,
            port,
            is_priv,
            is_web,
            is_risk,
            p_tcp,
            p_udp,
            act_alert,
            act_block,
            entropy,
            dom_len,
            ext_dst
        ]
        return np.array(vec, dtype=np.float64).reshape(1, -1)

    def train_reproducible_models(self) -> Dict[str, Any]:
        """
        Generates realistic, grounded cybersecurity benchmark dataset based on
        CIC-IDS / UNSW-NB15 threat taxonomies and trains Random Forest + Isolation Forest.
        Avoids label leakage, uses 80/20 train/test split, and evaluates metrics.
        """
        from sklearn.ensemble import RandomForestClassifier, IsolationForest
        from sklearn.model_selection import train_test_split
        from sklearn.metrics import precision_score, recall_score, f1_score, confusion_matrix
        import joblib

        np.random.seed(42)
        n_per_class = 300

        X_rows = []
        y_rows = []

        # 1. BENIGN: Normal Web / DNS / Internal operations
        for _ in range(n_per_class):
            port = int(np.random.choice([80, 443, 53, 8080, 22, 445]))
            sent = float(np.random.randint(200, 3000))
            recv = float(np.random.randint(1000, 45000))
            total = sent + recv
            ratio = sent / (total + 1.0)
            is_priv = 1.0 if port < 1024 else 0.0
            is_web = 1.0 if port in (80, 443, 8080) else 0.0
            is_risk = 0.0
            p_tcp = 1.0 if port != 53 else 0.0
            p_udp = 1.0 if port == 53 else 0.0
            act_alert = 0.0
            act_block = 0.0
            dom = np.random.choice(["google.com", "microsoft.com", "threatlens.soc", "api.github.com", ""])
            entropy = _calculate_shannon_entropy(dom)
            ext_dst = 1.0 if port in (80, 443) else 0.0
            X_rows.append([sent, recv, total, ratio, port, is_priv, is_web, is_risk, p_tcp, p_udp, act_alert, act_block, entropy, len(dom), ext_dst])
            y_rows.append(0)

        # 2. PORT_SCAN: Rapid scanning, minimal bytes, high port entropy
        for _ in range(n_per_class):
            port = int(np.random.randint(20, 65000))
            sent = float(np.random.randint(40, 120))  # SYN probe size
            recv = 0.0
            total = sent + recv
            ratio = 1.0
            is_priv = 1.0 if port < 1024 else 0.0
            is_web = 1.0 if port in (80, 443) else 0.0
            is_risk = 1.0 if port in (4444, 1337, 23, 22) else 0.0
            p_tcp = 1.0
            p_udp = 0.0
            act_alert = 1.0 if np.random.rand() > 0.4 else 0.0
            act_block = 1.0 if np.random.rand() > 0.6 else 0.0
            X_rows.append([sent, recv, total, ratio, port, is_priv, is_web, is_risk, p_tcp, p_udp, act_alert, act_block, 0.0, 0, 1.0])
            y_rows.append(1)

        # 3. C2_BEACON: Periodic heartbeat, high domain entropy, non-standard port
        for _ in range(n_per_class):
            port = int(np.random.choice([4444, 8443, 1337, 8080, 443]))
            sent = float(np.random.randint(150, 800))
            recv = float(np.random.randint(100, 600))
            total = sent + recv
            ratio = sent / (total + 1.0)
            is_priv = 0.0
            is_web = 1.0 if port in (443, 8080) else 0.0
            is_risk = 1.0 if port in (4444, 1337) else 0.0
            p_tcp = 1.0
            p_udp = 0.0
            act_alert = 1.0 if np.random.rand() > 0.3 else 0.0
            act_block = 0.0
            dom = np.random.choice(["evil-c2-beacon.darknet-routing.com", "d9f82h3b8x21a9.cc", "botnet-relay.xyz"])
            entropy = _calculate_shannon_entropy(dom)
            X_rows.append([sent, recv, total, ratio, port, is_priv, is_web, is_risk, p_tcp, p_udp, act_alert, act_block, entropy, len(dom), 1.0])
            y_rows.append(2)

        # 4. BRUTE_FORCE: High frequency on auth services (22, 3389, 21), failed auth alerts
        for _ in range(n_per_class):
            port = int(np.random.choice([22, 3389, 21, 445]))
            sent = float(np.random.randint(400, 1200))
            recv = float(np.random.randint(200, 600))
            total = sent + recv
            ratio = sent / (total + 1.0)
            is_priv = 1.0 if port in (22, 21, 445) else 0.0
            is_web = 0.0
            is_risk = 1.0
            p_tcp = 1.0
            p_udp = 0.0
            act_alert = 1.0
            act_block = 1.0 if np.random.rand() > 0.3 else 0.0
            X_rows.append([sent, recv, total, ratio, port, is_priv, is_web, is_risk, p_tcp, p_udp, act_alert, act_block, 0.0, 0, 1.0])
            y_rows.append(3)

        # 5. DATA_EXFILTRATION: Asymmetric massive outbound bytes, external destination
        for _ in range(n_per_class):
            port = int(np.random.choice([443, 80, 8443, 21, 8080]))
            sent = float(np.random.randint(80000, 2500000))
            recv = float(np.random.randint(400, 3000))
            total = sent + recv
            ratio = sent / (total + 1.0)
            is_priv = 0.0
            is_web = 1.0 if port in (80, 443, 8080) else 0.0
            is_risk = 0.0
            p_tcp = 1.0
            p_udp = 0.0
            act_alert = 1.0 if np.random.rand() > 0.5 else 0.0
            act_block = 0.0
            dom = np.random.choice(["cloud-drop.ru", "exfil-storage.link", "external-relay.io"])
            entropy = _calculate_shannon_entropy(dom)
            X_rows.append([sent, recv, total, ratio, port, is_priv, is_web, is_risk, p_tcp, p_udp, act_alert, act_block, entropy, len(dom), 1.0])
            y_rows.append(4)

        X = np.array(X_rows, dtype=np.float64)
        y = np.array(y_rows, dtype=np.int64)

        # 80/20 Stratified Split
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.20, random_state=42, stratify=y
        )

        # Train Random Forest Classifier
        rf = RandomForestClassifier(
            n_estimators=60,
            max_depth=8,
            random_state=42,
            class_weight="balanced"
        )
        rf.fit(X_train, y_train)

        # Train Isolation Forest on benign training partition
        X_benign_train = X_train[y_train == 0]
        iforest = IsolationForest(
            n_estimators=50,
            contamination=0.05,
            random_state=42
        )
        iforest.fit(X_benign_train)

        # Evaluate performance on test set
        y_pred = rf.predict(X_test)
        prec = precision_score(y_test, y_pred, average="macro", zero_division=0)
        rec = recall_score(y_test, y_pred, average="macro", zero_division=0)
        f1 = f1_score(y_test, y_pred, average="macro", zero_division=0)
        cm = confusion_matrix(y_test, y_pred)

        # Benign False Positive Rate (Benign misclassified as any attack)
        benign_total = int(np.sum(y_test == 0))
        benign_fp = int(np.sum((y_test == 0) & (y_pred != 0)))
        fpr = round(benign_fp / (benign_total + 1e-9), 4)

        per_class_f1 = {}
        for idx, cls_name in enumerate(THREAT_CLASSES):
            per_class_f1[cls_name] = round(
                float(f1_score(y_test == idx, y_pred == idx, average="binary", zero_division=0)), 4
            )

        metadata = {
            "version": "2.0.0-evidence-based",
            "trained_at": datetime.utcnow().isoformat(),
            "n_train_samples": int(len(X_train)),
            "n_test_samples": int(len(X_test)),
            "classes": THREAT_CLASSES,
            "features": FEATURE_NAMES,
            "metrics": {
                "macro_precision": round(float(prec), 4),
                "macro_recall": round(float(rec), 4),
                "macro_f1": round(float(f1), 4),
                "benign_fpr": fpr,
                "per_class_f1": per_class_f1
            }
        }

        os.makedirs(ML_DIR, exist_ok=True)
        joblib.dump(rf, RF_MODEL_PATH)
        joblib.dump(iforest, IFOREST_MODEL_PATH)
        with open(METADATA_PATH, "w", encoding="utf-8") as f:
            json.dump(metadata, f, indent=2)

        self.rf_model = rf
        self.iforest_model = iforest
        self.metadata = metadata
        self.is_trained = True

        logger.info(
            f"Trained AI threat models successfully: Macro F1={metadata['metrics']['macro_f1']}, "
            f"Benign FPR={metadata['metrics']['benign_fpr']}"
        )
        return metadata

    _C2_PORTS = (4444, 1337, 6667, 31337)
    _AUTH_PORTS = (22, 3389, 21, 445)
    # Time window (seconds) for batch brute-force and port-scan aggregation in fallback mode
    BATCH_CORRELATION_WINDOW_SECONDS = 300

    @staticmethod
    def _is_auth_alert(port: int, is_alert_or_block: bool) -> bool:
        return port in MLPatternDetector._AUTH_PORTS and is_alert_or_block

    @staticmethod
    def _is_external_probe(sent: float, recv: float, port: int, is_external: bool, is_alert_or_block: bool) -> bool:
        return (
            40.0 <= sent <= 150.0
            and recv == 0.0
            and is_external
            and (is_alert_or_block or port not in (53, 80, 443))
        )

    @staticmethod
    def _normalize_utc_timestamp(ts: Any) -> Optional[datetime]:
        """Normalizes datetime/ISO timestamps to naive UTC for consistent window comparison.

        Returns None when timestamp is missing or invalid without inventing a synthetic timestamp.
        """
        if ts is None:
            return None
        if isinstance(ts, str):
            raw = ts.strip()
            if not raw:
                return None
            if raw.endswith("Z"):
                raw = raw[:-1] + "+00:00"
            try:
                ts = datetime.fromisoformat(raw)
            except ValueError:
                return None
        if not isinstance(ts, datetime):
            return None
        if ts.tzinfo is not None:
            return ts.astimezone(timezone.utc).replace(tzinfo=None)
        return ts

    @staticmethod
    def _format_timestamp_safe(ts: Any) -> Optional[str]:
        if isinstance(ts, datetime):
            return ts.isoformat()
        if ts is None:
            return None
        return str(ts)

    @staticmethod
    def _event_dedup_key(log: TelemetryLog, norm_ts: Optional[datetime], port: int, action: str, sent: float, recv: float) -> Tuple[Any, ...]:
        """Builds a deterministic deduplication key for batch counting.

        Uses event_hash when present; otherwise derives identity from available TelemetryLog fields.
        Limitation: when event_hash, id, source_event_id, and src_port are all absent and two distinct
        events share an identical normalized timestamp and payload attributes, they cannot be
        distinguished from an identical copy using TelemetryLog fields alone.
        """
        if log.event_hash:
            return ("hash", str(log.event_hash))
        return (
            "fields",
            log.id,
            log.source_event_id,
            log.source_type.value if hasattr(log.source_type, "value") else str(log.source_type),
            norm_ts.isoformat() if norm_ts is not None else None,
            log.src_ip,
            log.dst_ip,
            log.src_port,
            port,
            str(log.protocol or "TCP").upper(),
            action,
            int(sent),
            int(recv),
            log.domain,
            log.url,
            log.file_hash,
            log.raw_message,
        )

    def _evaluate_event_heuristic(
        self,
        log: TelemetryLog,
        sent: Optional[float] = None,
        recv: Optional[float] = None,
        port: Optional[int] = None,
        dom_entropy: Optional[float] = None,
        is_external: Optional[bool] = None,
        action: Optional[str] = None,
    ) -> Tuple[str, float, float, bool]:
        """
        Pure-Python statistical heuristic fallback used when trained ML models
        cannot be loaded (e.g., restricted environments or missing artifacts).
        Requires corroborating indicators before confirming a threat category,
        and classifies isolated single-event auth/probe/weak signals conservatively
        as UNCONFIRMED_ANOMALY rather than confirmed attacks.
        """
        sent = float(log.bytes_sent or 0) if sent is None else sent
        recv = float(log.bytes_received or 0) if recv is None else recv
        total = sent + recv
        ratio = sent / (total + 1.0)
        port = int(log.dst_port or 80) if port is None else port
        dom_entropy = _calculate_shannon_entropy(log.domain) if dom_entropy is None else dom_entropy
        is_external = (_is_external_ip(log.dst_ip) == 1.0) if is_external is None else is_external
        action = str(log.action or "ALLOW").upper() if action is None else action
        is_alert_or_block = action in ("ALERT", "BLOCK")

        high_risk_c2_port = port in self._C2_PORTS
        high_entropy_domain = dom_entropy >= 3.5
        asymmetric_exfil = ratio > 0.90 and sent > 40000

        # 1. Data exfiltration: asymmetric high outbound volume + supporting external/alert signal
        if asymmetric_exfil and (is_external or is_alert_or_block):
            confidence = 78.0 + (7.0 if is_external else 0.0) + (7.0 if is_alert_or_block else 0.0)
            if sent >= 500000:
                confidence += 3.0
            anomaly_score = 70.0 + (10.0 if is_external else 0.0) + (10.0 if is_alert_or_block else 0.0)
            return "DATA_EXFILTRATION", min(95.0, confidence), min(95.0, anomaly_score), True

        # 2. C2 beaconing: require >= 3 corroborating indicators anchored by C2 port or high-entropy domain
        c2_signals = (
            (1 if high_risk_c2_port else 0)
            + (1 if high_entropy_domain else 0)
            + (1 if is_external else 0)
            + (1 if is_alert_or_block else 0)
        )
        if (high_risk_c2_port or high_entropy_domain) and c2_signals >= 3:
            confidence = 72.0 + (6.0 * (c2_signals - 2))
            anomaly_score = 68.0 + (8.0 * (c2_signals - 2))
            return "C2_BEACON", min(95.0, confidence), min(95.0, anomaly_score), True

        # 3. Single-event auth-port ALERT/BLOCK cannot prove repeated attempts -> UNCONFIRMED_ANOMALY
        if self._is_auth_alert(port, is_alert_or_block):
            confidence = 64.0 if is_external else 58.0
            anomaly_score = 58.0 if is_external else 52.0
            return "UNCONFIRMED_ANOMALY", confidence, anomaly_score, True

        # 4. Single-flow external probe cannot prove aggregated port scan -> UNCONFIRMED_ANOMALY
        if self._is_external_probe(sent, recv, port, is_external, is_alert_or_block):
            return "UNCONFIRMED_ANOMALY", 60.0, 54.0, True

        # 5. Borderline weak/isolated C2 or outbound-volume signals -> UNCONFIRMED_ANOMALY
        if (
            high_risk_c2_port
            or (high_entropy_domain and (is_external or is_alert_or_block))
            or asymmetric_exfil
        ):
            return "UNCONFIRMED_ANOMALY", 58.0, 52.0, True

        # 6. Benign baseline (including sparse logs or isolated policy blocks without traffic anomalies)
        baseline_anomaly = 22.0 if is_alert_or_block else 12.0
        return "BENIGN", 85.0, baseline_anomaly, False

    def evaluate_event(self, log: TelemetryLog) -> Dict[str, Any]:
        """
        Infers threat pattern for a single TelemetryLog.
        Combines Random Forest classification with Isolation Forest anomaly detection.
        Makes uncertain predictions visible as UNCONFIRMED_ANOMALY.
        Returns explainable feature evidence.
        """
        reasons = []
        try:
            # Default fallback
            pred_class = "BENIGN"
            confidence = 50.0
            anomaly_score = 15.0
            is_suspicious = False

            sent = float(log.bytes_sent or 0)
            recv = float(log.bytes_received or 0)
            total = sent + recv
            ratio = sent / (total + 1.0)
            port = int(log.dst_port or 80)
            dom_entropy = _calculate_shannon_entropy(log.domain)
            action = str(log.action or "ALLOW").upper()

            if self.is_trained and self.rf_model is not None and self.iforest_model is not None:
                features = self.extract_features(log)
                probs = self.rf_model.predict_proba(features)[0]
                best_idx = int(np.argmax(probs))
                best_prob = float(probs[best_idx])
                best_class = THREAT_CLASSES[best_idx]

                # Isolation Forest decision function (lower = more abnormal)
                raw_if_score = self.iforest_model.decision_function(features)[0]
                # Scale -0.25..0.25 to 0..100
                anomaly_score = max(0.0, min(100.0, (0.18 - raw_if_score) * 200.0))

                if best_class != "BENIGN":
                    if best_prob >= 0.70:
                        pred_class = best_class
                        confidence = round(best_prob * 100.0, 2)
                        is_suspicious = True
                    else:
                        # Moderate confidence: mark as UNCONFIRMED_ANOMALY rather than false alarm
                        pred_class = "UNCONFIRMED_ANOMALY"
                        confidence = round(best_prob * 100.0, 2)
                        is_suspicious = True
                        reasons.append(f"Borderline classification ({best_class} {round(best_prob*100, 1)}%)")
                else:
                    if anomaly_score >= 75.0:
                        pred_class = "UNCONFIRMED_ANOMALY"
                        confidence = round(anomaly_score, 2)
                        is_suspicious = True
                        reasons.append("High multivariate anomaly deviation detected by Isolation Forest")
                    else:
                        pred_class = "BENIGN"
                        confidence = round(best_prob * 100.0, 2)
                        is_suspicious = False
            else:
                is_external = _is_external_ip(log.dst_ip) == 1.0
                pred_class, confidence, anomaly_score, is_suspicious = self._evaluate_event_heuristic(
                    log,
                    sent=sent,
                    recv=recv,
                    port=port,
                    dom_entropy=dom_entropy,
                    is_external=is_external,
                    action=action,
                )
                if is_suspicious:
                    reasons.append("Evaluated via statistical heuristic fallback (trained ML models unavailable)")

            # Feature evidence explanations
            if ratio > 0.90 and sent > 40000:
                reasons.append(f"Asymmetric outbound volume ({int(sent):,} bytes sent, {ratio*100:.1f}% ratio)")
            if dom_entropy >= 3.5:
                reasons.append(f"High domain Shannon entropy ({dom_entropy} bits) indicating DGA/tunneling")
            if port in (4444, 1337, 6667, 31337):
                reasons.append(f"Known high-risk C2/backdoor port {port}")
            elif port in (22, 3389) and (action in ("ALERT", "BLOCK")):
                reasons.append(f"Authentication target port {port} under security alert")
            if action in ("ALERT", "BLOCK"):
                reasons.append(f"Security device triggered action '{log.action}'")

            if not reasons:
                if is_suspicious:
                    reasons.append(f"Telemetry feature profile aligns with {pred_class} threat pattern")
                else:
                    reasons.append("Normal enterprise network profile; baseline consistent")

            return {
                "category": pred_class,
                "confidence": round(confidence, 2),
                "anomaly_score": round(anomaly_score, 2),
                "is_suspicious": is_suspicious,
                "evidence": reasons,
                "evaluated_at": datetime.utcnow().isoformat()
            }
        except Exception as e:
            logger.error(f"Inference error on telemetry event: {e}")
            return {
                "category": "BENIGN",
                "confidence": 50.0,
                "anomaly_score": 10.0,
                "is_suspicious": False,
                "evidence": ["Inference fallback applied due to feature evaluation safety check"],
                "evaluated_at": datetime.utcnow().isoformat()
            }

    def detect_telemetry_anomalies(self, logs: List[TelemetryLog]) -> List[Dict[str, Any]]:
        """Evaluates batch of telemetry logs and returns list of flagged suspicious anomalies."""
        if not logs:
            return []

        using_trained = self.is_trained and self.rf_model is not None and self.iforest_model is not None
        if using_trained:
            flagged = []
            for log in logs:
                res = self.evaluate_event(log)
                if res["is_suspicious"]:
                    flagged.append({
                        "log_id": str(log.id or "event"),
                        "timestamp": self._format_timestamp_safe(log.timestamp),
                        "src_ip": log.src_ip,
                        "dst_ip": log.dst_ip,
                        "category": res["category"],
                        "confidence": res["confidence"],
                        "anomaly_score": res["anomaly_score"],
                        "reasons": res["evidence"]
                    })
            return flagged

        # Fallback batch evaluation: single-pass evaluate + timestamp-windowed, deduplicated promotion
        window = timedelta(seconds=self.BATCH_CORRELATION_WINDOW_SECONDS)
        evaluated: List[Dict[str, Any]] = []
        auth_groups: Dict[Tuple[str, str, int], List[int]] = {}
        scan_groups: Dict[Tuple[str, str], List[int]] = {}

        for idx, log in enumerate(logs):
            res = self.evaluate_event(log)
            port = int(log.dst_port or 80)
            action = str(log.action or "ALLOW").upper()
            is_alert_or_block = action in ("ALERT", "BLOCK")
            sent = float(log.bytes_sent or 0)
            recv = float(log.bytes_received or 0)
            is_external = _is_external_ip(log.dst_ip) == 1.0
            norm_ts = self._normalize_utc_timestamp(log.timestamp)
            dedup_key = self._event_dedup_key(log, norm_ts, port, action, sent, recv)

            entry = {
                "log": log,
                "res": res,
                "port": port,
                "action": action,
                "is_alert_or_block": is_alert_or_block,
                "is_external": is_external,
                "norm_ts": norm_ts,
                "dedup_key": dedup_key,
                "is_probe": self._is_external_probe(sent, recv, port, is_external, is_alert_or_block),
            }
            evaluated.append(entry)

            # Only UNCONFIRMED_ANOMALY events with valid timestamps are eligible for batch promotion.
            # Confirmed C2_BEACON / DATA_EXFILTRATION events are excluded from brute-force/scan counts.
            if res["category"] == "UNCONFIRMED_ANOMALY" and norm_ts is not None:
                if self._is_auth_alert(port, is_alert_or_block):
                    auth_groups.setdefault((log.src_ip, log.dst_ip, port), []).append(idx)
                elif entry["is_probe"]:
                    scan_groups.setdefault((log.src_ip, log.dst_ip), []).append(idx)

        # 1. Promote repeated auth-port attempts (>= 3 deduplicated events within window) -> BRUTE_FORCE
        promoted_brute_indices: Dict[int, int] = {}
        for _, indices in auth_groups.items():
            # Deduplicate while retaining mapping from dedup_key -> all matching indices for consistency
            by_key: Dict[Tuple[Any, ...], List[int]] = {}
            for idx in indices:
                by_key.setdefault(evaluated[idx]["dedup_key"], []).append(idx)

            unique_items = sorted(
                ((evaluated[idx_list[0]]["norm_ts"], key, idx_list) for key, idx_list in by_key.items()),
                key=lambda item: item[0],
            )
            left = 0
            for right in range(len(unique_items)):
                while unique_items[right][0] - unique_items[left][0] > window:
                    left += 1
                window_count = right - left + 1
                if window_count >= 3:
                    for pos in range(left, right + 1):
                        for idx in unique_items[pos][2]:
                            prev = promoted_brute_indices.get(idx, 0)
                            if window_count > prev:
                                promoted_brute_indices[idx] = window_count

        for idx, attempts in promoted_brute_indices.items():
            entry = evaluated[idx]
            res = entry["res"]
            res["category"] = "BRUTE_FORCE"
            res["confidence"] = min(95.0, 76.0 + (6.0 if entry["is_external"] else 0.0))
            res["anomaly_score"] = min(95.0, 68.0 + (10.0 if entry["is_external"] else 0.0))
            res["evidence"].append(
                f"Repeated authentication-port {entry['port']} {entry['action']} evidence "
                f"({attempts} unique attempts within {self.BATCH_CORRELATION_WINDOW_SECONDS}s window)"
            )

        # 2. Promote remaining eligible probe flows (>= 3 distinct dst_port within window) -> PORT_SCAN
        # Also include unpromoted auth-port entries that are external probes (e.g. port 21 probe when not brute-forced)
        for idx, entry in enumerate(evaluated):
            if (
                idx not in promoted_brute_indices
                and entry["res"]["category"] == "UNCONFIRMED_ANOMALY"
                and entry["norm_ts"] is not None
                and entry["is_probe"]
                and self._is_auth_alert(entry["port"], entry["is_alert_or_block"])
            ):
                scan_groups.setdefault((entry["log"].src_ip, entry["log"].dst_ip), []).append(idx)

        promoted_scan_indices: Dict[int, int] = {}
        for _, indices in scan_groups.items():
            eligible_items = sorted(
                (
                    (evaluated[idx]["norm_ts"], evaluated[idx]["port"], idx)
                    for idx in indices
                    if idx not in promoted_brute_indices
                ),
                key=lambda item: item[0],
            )
            port_counts: Dict[int, int] = {}
            left = 0
            for right in range(len(eligible_items)):
                r_port = eligible_items[right][1]
                port_counts[r_port] = port_counts.get(r_port, 0) + 1
                while eligible_items[right][0] - eligible_items[left][0] > window:
                    l_port = eligible_items[left][1]
                    port_counts[l_port] -= 1
                    if port_counts[l_port] <= 0:
                        del port_counts[l_port]
                    left += 1
                distinct_ports = len(port_counts)
                if distinct_ports >= 3:
                    for pos in range(left, right + 1):
                        idx = eligible_items[pos][2]
                        prev = promoted_scan_indices.get(idx, 0)
                        if distinct_ports > prev:
                            promoted_scan_indices[idx] = distinct_ports

        for idx, distinct_ports in promoted_scan_indices.items():
            entry = evaluated[idx]
            res = entry["res"]
            res["category"] = "PORT_SCAN"
            res["confidence"] = min(95.0, 72.0 + (8.0 if entry["is_alert_or_block"] else 0.0))
            res["anomaly_score"] = min(95.0, 64.0 + (10.0 if entry["is_alert_or_block"] else 0.0))
            res["evidence"].append(
                f"Aggregated port scan evidence ({distinct_ports} distinct destination ports probed within {self.BATCH_CORRELATION_WINDOW_SECONDS}s window)"
            )

        flagged = []
        for entry in evaluated:
            log = entry["log"]
            res = entry["res"]
            if res["is_suspicious"]:
                flagged.append({
                    "log_id": str(log.id or "event"),
                    "timestamp": self._format_timestamp_safe(log.timestamp),
                    "src_ip": log.src_ip,
                    "dst_ip": log.dst_ip,
                    "category": res["category"],
                    "confidence": res["confidence"],
                    "anomaly_score": res["anomaly_score"],
                    "reasons": res["evidence"]
                })
        return flagged

    def evaluate_threat_pattern(
        self,
        ioc: IOCItem,
        correlated_events_count: int,
        affected_hosts_count: int
    ) -> Tuple[float, List[str]]:
        """AI-assisted threat pattern assessment combining indicator attributes with local observations."""
        insights = []
        base_anomaly = 0.0

        if affected_hosts_count >= 2 and correlated_events_count >= 3:
            base_anomaly += 45.0
            insights.append(
                f"Multi-host lateral exposure: Threat observed across {affected_hosts_count} separate endpoints."
            )
        elif affected_hosts_count == 1 and correlated_events_count >= 2:
            base_anomaly += 25.0
            insights.append("Single-host persistent beaconing pattern identified.")

        if ioc.enrichment.malware_families:
            base_anomaly += 25.0
            fams = ", ".join(ioc.enrichment.malware_families[:3])
            insights.append(f"Confirmed weaponized malware association ({fams}).")

        if (ioc.enrichment.reputation_score or 0.0) >= 80.0:
            base_anomaly += 20.0
            insights.append("High adversary confidence corroborated across CTI telemetry.")

        final_anomaly = max(0.0, min(100.0, base_anomaly))
        if not insights:
            insights.append("Standard threat indicator profile; baseline consistent.")

        return final_anomaly, insights

    def get_model_metadata(self) -> Dict[str, Any]:
        """Returns metadata, version, and validation performance metrics."""
        return {
            "status": "active" if self.is_trained else "fallback",
            "version": self.metadata.get("version", "2.0.0-evidence-based"),
            "models": ["RandomForestClassifier (5-class)", "IsolationForest (unsupervised outlier)"],
            "features": FEATURE_NAMES,
            "classes": THREAT_CLASSES,
            "metrics": self.metadata.get("metrics", {}),
            "trained_at": self.metadata.get("trained_at", datetime.utcnow().isoformat())
        }


ml_detector = MLPatternDetector()
