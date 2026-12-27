import httpx
import ipaddress
import logging
import math
from typing import List, Dict, Any, Optional
from app.services.cti.base import BaseCTICollector

logger = logging.getLogger("threatlens.cti.abuseipdb")


def _safe_confidence_score(raw: Any, default: Optional[float] = None) -> Optional[float]:
    if raw is None or isinstance(raw, bool):
        return default
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(val):
        return default
    return max(0.0, min(100.0, val))

CURATED_ABUSE_IPS = [
    {
        "value": "194.26.29.112",
        "ioc_type": "ip",
        "source": "AbuseIPDB",
        "threat_category": "SSH Brute-Force / Port Scanning",
        "confidence": 98.0,
        "severity": "HIGH",
        "malware_families": ["SSH-Bruter"],
        "tags": ["brute-force", "ssh", "scanner"],
        "country": "RU",
        "reputation_score": 95.0,
        "last_reported": "2026-11-12T14:30:00Z",
        "is_simulated": False,
        "data_origin": "curated_fallback"
    },
    {
        "value": "45.154.255.88",
        "ioc_type": "ip",
        "source": "AbuseIPDB",
        "threat_category": "Web Exploit / SQL Injection",
        "confidence": 90.0,
        "severity": "CRITICAL",
        "malware_families": ["WebShell-Uploader"],
        "tags": ["sqli", "exploit", "cve-2023"],
        "country": "SC",
        "reputation_score": 91.0,
        "last_reported": "2026-11-13T09:20:00Z",
        "is_simulated": False,
        "data_origin": "curated_fallback"
    },
    {
        "value": "103.145.13.20",
        "ioc_type": "ip",
        "source": "AbuseIPDB",
        "threat_category": "Cryptomining Pool Connection",
        "confidence": 85.0,
        "severity": "MEDIUM",
        "malware_families": ["XMRig"],
        "tags": ["cryptominer", "mining-pool"],
        "country": "IN",
        "reputation_score": 84.0,
        "last_reported": "2026-11-14T18:00:00Z",
        "is_simulated": False,
        "data_origin": "curated_fallback"
    }
]

class AbuseIPDBService(BaseCTICollector):
    def __init__(self, api_key: Optional[str] = None):
        super().__init__(name="AbuseIPDB", source_type="abuseipdb", api_key=api_key)
        self.reliability_weight = 0.90
        self.supports_bulk_feed = False
        self.supports_on_demand_lookup = True
        self.role = "on_demand_lookup"
        self.base_url = "https://api.abuseipdb.com/api/v2"

    async def fetch_indicators(self, limit: int = 50) -> List[Dict[str, Any]]:
        if self.can_query_live():
            try:
                headers = {
                    "Key": self.api_key,
                    "Accept": "application/json"
                }
                params = {"maxAgeInDays": 30, "limit": limit}
                async with httpx.AsyncClient(timeout=10.0) as client:
                    resp = await client.get(f"{self.base_url}/blacklist", headers=headers, params=params)
                    self.last_status_code = resp.status_code
                    if resp.status_code == 200:
                        payload = resp.json()
                        if not isinstance(payload, dict):
                            logger.warning("AbuseIPDB API fetch returned non-dict JSON payload; using curated feed.")
                            return CURATED_ABUSE_IPS[:limit]
                        data = payload.get("data")
                        if data is None:
                            data = []
                        elif not isinstance(data, list):
                            logger.warning("AbuseIPDB API fetch returned non-list 'data' field; using curated feed.")
                            return CURATED_ABUSE_IPS[:limit]
                        results = []
                        for item in data:
                            if not isinstance(item, dict):
                                continue
                            ip_raw = item.get("ipAddress")
                            if not isinstance(ip_raw, str) or not ip_raw.strip():
                                continue
                            try:
                                ip_val = str(ipaddress.ip_address(ip_raw.strip()))
                            except ValueError:
                                continue
                            conf_val = _safe_confidence_score(item.get("abuseConfidenceScore"), default=80.0)
                            if conf_val is None:
                                conf_val = 80.0
                            results.append({
                                "value": ip_val,
                                "ioc_type": "ip",
                                "source": self.name,
                                "threat_category": "Malicious Network Activity",
                                "confidence": conf_val,
                                "severity": "HIGH" if conf_val > 75 else ("MEDIUM" if conf_val > 25 else "LOW"),
                                "malware_families": [],
                                "tags": ["blacklisted", "abuse"],
                                "country": item.get("countryCode"),
                                "reputation_score": conf_val,
                                "last_reported": item.get("lastReportedAt"),
                                "is_simulated": False,
                                "data_origin": "live_api"
                            })
                        self.record_success(len(results))
                        return results[:limit]
                    elif resp.status_code == 429:
                        retry_after = self.parse_retry_after(resp.headers)
                        self.set_cooldown(retry_after, reason="Rate limit exceeded (HTTP 429)", status_code=429)
                    elif resp.status_code in (401, 403):
                        self.record_auth_error(resp.status_code)
                    else:
                        self.last_status_code = resp.status_code
                        self.has_network_error = False
                        logger.warning(f"AbuseIPDB API fetch returned HTTP {resp.status_code}; using curated feed.")
            except Exception as e:
                self.record_network_error(e.__class__.__name__)
                logger.warning(f"AbuseIPDB live API fetch failed ({e.__class__.__name__}); using curated feed.")

        return CURATED_ABUSE_IPS[:limit]

    async def query_indicator(self, value: str, ioc_type: str) -> Optional[Dict[str, Any]]:
        if (ioc_type or "").lower() != "ip":
            return None
        clean_val = (value or "").strip()
        if not clean_val:
            return None
        if self.can_query_live():
            try:
                headers = {"Key": self.api_key, "Accept": "application/json"}
                params = {"ipAddress": clean_val, "maxAgeInDays": 90}
                async with httpx.AsyncClient(timeout=8.0) as client:
                    resp = await client.get(f"{self.base_url}/check", headers=headers, params=params)
                    self.last_status_code = resp.status_code
                    if resp.status_code == 200:
                        payload = resp.json()
                        if not isinstance(payload, dict):
                            logger.warning("AbuseIPDB check returned non-dict JSON payload.")
                            return None
                        raw_d = payload.get("data")
                        if raw_d is not None and not isinstance(raw_d, dict):
                            logger.warning("AbuseIPDB check returned non-dict 'data' field.")
                            return None
                        d = raw_d or {}
                        score = _safe_confidence_score(d.get("abuseConfidenceScore"), default=0.0)
                        if score is None:
                            score = 0.0
                        if score > 0:
                            self.record_success(1)
                        else:
                            self.record_success()
                        if score > 85:
                            sev = "CRITICAL"
                        elif score > 60:
                            sev = "HIGH"
                        elif score > 25:
                            sev = "MEDIUM"
                        elif score > 0:
                            sev = "LOW"
                        else:
                            sev = "INFORMATIONAL"

                        tags = ["abuseipdb", f"score-{score}"]
                        usage_type = d.get("usageType")
                        if isinstance(usage_type, str) and usage_type.strip():
                            tags.append(f"usage:{usage_type.strip()}")

                        return {
                            "value": clean_val,
                            "ioc_type": "ip",
                            "source": self.name,
                            "threat_category": "Reported Hostile Host" if score > 50 else ("Low Confidence Report" if score > 0 else "Benign IP"),
                            "confidence": score,
                            "severity": sev,
                            "malware_families": [],
                            "tags": tags,
                            "country": d.get("countryCode"),
                            "isp": d.get("isp"),
                            "reputation_score": score,
                            "last_reported": d.get("lastReportedAt"),
                            "is_simulated": False,
                            "data_origin": "live_api"
                        }
                    elif resp.status_code == 429:
                        retry_after = self.parse_retry_after(resp.headers)
                        self.set_cooldown(retry_after, reason="Rate limit exceeded (HTTP 429)", status_code=429)
                    elif resp.status_code in (401, 403):
                        self.record_auth_error(resp.status_code)
                    else:
                        self.last_status_code = resp.status_code
                        self.has_network_error = False
                        logger.warning(f"AbuseIPDB check returned HTTP {resp.status_code}; using curated.")
            except Exception as e:
                self.record_network_error(e.__class__.__name__)
                logger.warning(f"AbuseIPDB query check failed ({e.__class__.__name__})")

        try:
            target_ip = str(ipaddress.ip_address(value.strip()))
        except ValueError:
            target_ip = value.strip().lower()
        for item in CURATED_ABUSE_IPS:
            try:
                item_ip = str(ipaddress.ip_address(item["value"].strip()))
            except ValueError:
                item_ip = item["value"].strip().lower()
            if item_ip == target_ip:
                return item
        return None
