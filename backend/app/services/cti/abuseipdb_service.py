import httpx
import logging
from typing import List, Dict, Any, Optional
from app.services.cti.base import BaseCTICollector

logger = logging.getLogger("threatlens.cti.abuseipdb")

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
                        data = resp.json().get("data", [])
                        self.record_success(len(data))
                        results = []
                        for item in data:
                            results.append({
                                "value": item.get("ipAddress"),
                                "ioc_type": "ip",
                                "source": self.name,
                                "threat_category": "Malicious Network Activity",
                                "confidence": float(item.get("abuseConfidenceScore", 80)),
                                "severity": "HIGH" if item.get("abuseConfidenceScore", 0) > 75 else "MEDIUM",
                                "malware_families": ["Reported Abuser"],
                                "tags": ["blacklisted", "abuse"],
                                "country": item.get("countryCode"),
                                "reputation_score": float(item.get("abuseConfidenceScore", 80)),
                                "last_reported": item.get("lastReportedAt"),
                                "is_simulated": False,
                                "data_origin": "live_api"
                            })
                        if results:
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
        if ioc_type != "ip":
            return None
        if self.can_query_live():
            try:
                headers = {"Key": self.api_key, "Accept": "application/json"}
                params = {"ipAddress": value, "maxAgeInDays": 90}
                async with httpx.AsyncClient(timeout=8.0) as client:
                    resp = await client.get(f"{self.base_url}/check", headers=headers, params=params)
                    self.last_status_code = resp.status_code
                    if resp.status_code == 200:
                        self.record_success(1)
                        d = resp.json().get("data", {})
                        score = float(d.get("abuseConfidenceScore", 0))
                        return {
                            "value": value,
                            "ioc_type": "ip",
                            "source": self.name,
                            "threat_category": "Reported Hostile Host" if score > 50 else "Benign IP",
                            "confidence": score,
                            "severity": "CRITICAL" if score > 85 else ("HIGH" if score > 60 else "MEDIUM"),
                            "malware_families": [d.get("usageType", "ISP Host")],
                            "tags": ["abuseipdb", f"score-{score}"],
                            "country": d.get("countryCode"),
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

        for item in CURATED_ABUSE_IPS:
            if item["value"] == value:
                return item
        return None
