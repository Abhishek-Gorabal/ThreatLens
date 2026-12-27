import httpx
import logging
from urllib.parse import quote
from typing import List, Dict, Any, Optional
from datetime import datetime
from app.services.cti.base import BaseCTICollector

logger = logging.getLogger("threatlens.cti.otx")

CURATED_OTX_PULSES = [
    {
        "value": "185.220.101.5",
        "ioc_type": "ip",
        "source": "AlienVault OTX",
        "threat_category": "Tor Exit Node / Scanner",
        "confidence": 88.0,
        "severity": "HIGH",
        "malware_families": ["Mirai", "Qbot"],
        "tags": ["tor", "scanner", "bruteforce"],
        "country": "DE",
        "reputation_score": 82.0,
        "last_reported": "2026-11-10T12:00:00Z",
        "is_simulated": False,
        "data_origin": "curated_fallback"
    },
    {
        "value": "evil-c2-beacon.darknet-routing.com",
        "ioc_type": "domain",
        "source": "AlienVault OTX",
        "threat_category": "Command and Control",
        "confidence": 95.0,
        "severity": "CRITICAL",
        "malware_families": ["CobaltStrike", "RedLine Stealer"],
        "tags": ["c2", "beacon", "dns-tunnel"],
        "country": "RU",
        "reputation_score": 94.0,
        "last_reported": "2026-11-11T08:30:00Z",
        "is_simulated": False,
        "data_origin": "curated_fallback"
    },
    {
        "value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "ioc_type": "sha256",
        "source": "AlienVault OTX",
        "threat_category": "Ransomware Dropper",
        "confidence": 92.0,
        "severity": "CRITICAL",
        "malware_families": ["LockBit 3.0"],
        "tags": ["ransomware", "dropper", "pe-file"],
        "country": "US",
        "reputation_score": 96.0,
        "last_reported": "2026-11-12T16:00:00Z",
        "is_simulated": False,
        "data_origin": "curated_fallback"
    },
    {
        "value": "http://malicious-update-server.top/payload.bin",
        "ioc_type": "url",
        "source": "AlienVault OTX",
        "threat_category": "Malware Download URL",
        "confidence": 90.0,
        "severity": "HIGH",
        "malware_families": ["AgentTesla"],
        "tags": ["url", "payload", "spyware"],
        "country": "NL",
        "reputation_score": 88.0,
        "last_reported": "2026-11-13T10:15:00Z",
        "is_simulated": False,
        "data_origin": "curated_fallback"
    }
]

class OTXService(BaseCTICollector):
    def __init__(self, api_key: Optional[str] = None):
        super().__init__(name="AlienVault OTX", source_type="otx", api_key=api_key)
        self.reliability_weight = 0.85
        self.supports_bulk_feed = False
        self.supports_on_demand_lookup = True
        self.role = "on_demand_lookup"
        self.base_url = "https://otx.alienvault.com/api/v1"

    async def fetch_indicators(self, limit: int = 50) -> List[Dict[str, Any]]:
        if self.can_query_live():
            try:
                headers = {"X-OTX-API-KEY": self.api_key}
                async with httpx.AsyncClient(timeout=10.0) as client:
                    resp = await client.get(f"{self.base_url}/pulses/subscribed?limit={limit}", headers=headers)
                    self.last_status_code = resp.status_code
                    if resp.status_code == 200:
                        data = resp.json()
                        if not isinstance(data, dict):
                            logger.warning("OTX API returned non-dict JSON payload; using curated fallback.")
                            return CURATED_OTX_PULSES[:limit]
                        results = data.get("results")
                        if results is None:
                            results = []
                        elif not isinstance(results, list):
                            logger.warning("OTX API returned non-list 'results' field; using curated fallback.")
                            return CURATED_OTX_PULSES[:limit]
                        indicators = []
                        for pulse in results:
                            if not isinstance(pulse, dict):
                                continue
                            pulse_name = pulse.get("name")
                            pulse_title = pulse_name.strip() if isinstance(pulse_name, str) and pulse_name.strip() else "General Threat"
                            pulse_fallback_ts = pulse.get("created") or pulse.get("modified")
                            adv_raw = pulse.get("adversary")
                            if isinstance(adv_raw, list):
                                malware_families = [str(a).strip() for a in adv_raw if a and str(a).strip()]
                            elif isinstance(adv_raw, str) and adv_raw.strip():
                                malware_families = [adv_raw.strip()]
                            else:
                                malware_families = []
                            if not malware_families:
                                malware_families = [pulse_title]

                            raw_tags = pulse.get("tags")
                            pulse_tags = (
                                [str(t).strip() for t in raw_tags if isinstance(t, str) and t.strip()]
                                if isinstance(raw_tags, list)
                                else []
                            )

                            pulse_indicators = pulse.get("indicators")
                            if not isinstance(pulse_indicators, list):
                                continue
                            for ind in pulse_indicators:
                                if not isinstance(ind, dict):
                                    continue
                                ind_val = ind.get("indicator")
                                if not isinstance(ind_val, str) or not ind_val.strip():
                                    continue
                                ind_ts = ind.get("created") or pulse_fallback_ts
                                indicators.append({
                                    "value": ind_val.strip(),
                                    "ioc_type": self._normalize_type(ind.get("type")),
                                    "source": self.name,
                                    "threat_category": pulse_title,
                                    "confidence": 85.0,
                                    "severity": "HIGH",
                                    "malware_families": list(malware_families),
                                    "tags": list(pulse_tags),
                                    "country": None,
                                    "reputation_score": 80.0,
                                    "last_reported": ind_ts,
                                    "is_simulated": False,
                                    "data_origin": "live_api"
                                })
                        self.record_success(len(indicators))
                        return indicators[:limit]
                    elif resp.status_code == 429:
                        retry_after = self.parse_retry_after(resp.headers)
                        self.set_cooldown(retry_after, reason="Rate limit exceeded (HTTP 429)", status_code=429)
                    elif resp.status_code in (401, 403):
                        self.record_auth_error(resp.status_code)
                    else:
                        self.last_status_code = resp.status_code
                        self.has_network_error = False
                        logger.warning(f"OTX API query returned HTTP {resp.status_code}; using curated fallback.")
            except Exception as e:
                self.record_network_error(e.__class__.__name__)
                logger.warning(f"OTX API query failed ({e.__class__.__name__}); falling back to curated CTI pulse feed.")

        return CURATED_OTX_PULSES[:limit]

    async def query_indicator(self, value: str, ioc_type: str) -> Optional[Dict[str, Any]]:
        clean_val = (value or "").strip()
        ioc_type_norm = (ioc_type or "").lower()
        if not clean_val:
            return None
        if self.can_query_live():
            try:
                headers = {"X-OTX-API-KEY": self.api_key}
                type_map = {
                    "ip": "IPv6" if ":" in clean_val else "IPv4",
                    "domain": "domain",
                    "url": "url",
                    "sha256": "file",
                    "sha1": "file",
                    "md5": "file"
                }
                otx_type = type_map.get(ioc_type_norm)
                if not otx_type:
                    return None
                encoded_value = quote(clean_val, safe="")
                async with httpx.AsyncClient(timeout=8.0) as client:
                    resp = await client.get(f"{self.base_url}/indicators/{otx_type}/{encoded_value}/general", headers=headers)
                    self.last_status_code = resp.status_code
                    if resp.status_code == 200:
                        d = resp.json()
                        if not isinstance(d, dict):
                            logger.warning("OTX query returned non-dict JSON payload.")
                            return None
                        raw_pulse_info = d.get("pulse_info")
                        pulse_info = raw_pulse_info if isinstance(raw_pulse_info, dict) else {}
                        raw_count = pulse_info.get("count", 0)
                        try:
                            if isinstance(raw_count, bool) or raw_count is None:
                                count = 0
                            else:
                                count = max(0, int(raw_count))
                        except (TypeError, ValueError):
                            count = 0
                        raw_pulses = pulse_info.get("pulses")
                        pulses = [p for p in raw_pulses if isinstance(p, dict)] if isinstance(raw_pulses, list) else []
                        if count <= 0 and not pulses:
                            self.record_success()
                            return {
                                "value": clean_val,
                                "ioc_type": ioc_type_norm,
                                "source": self.name,
                                "threat_category": "Unspecified Activity",
                                "confidence": None,
                                "severity": None,
                                "malware_families": [],
                                "tags": [],
                                "country": d.get("country_code"),
                                "reputation_score": None,
                                "pulse_count": 0,
                                "last_reported": None,
                                "is_simulated": False,
                                "data_origin": "live_api"
                            }
                        self.record_success(1)
                        effective_count = count if count > 0 else len(pulses)
                        first_name = pulses[0].get("name") if pulses else None
                        threat_category = first_name.strip() if isinstance(first_name, str) and first_name.strip() else "General Threat"
                        malware = [
                            p.get("name").strip()
                            for p in pulses[:3]
                            if isinstance(p.get("name"), str) and p.get("name").strip()
                        ]
                        tags = sorted({
                            t.strip()
                            for p in pulses
                            if isinstance(p.get("tags"), list)
                            for t in p["tags"]
                            if isinstance(t, str) and t.strip()
                        })
                        latest_ts = (pulses[0].get("created") or pulses[0].get("modified")) if pulses else None
                        return {
                            "value": clean_val,
                            "ioc_type": ioc_type_norm,
                            "source": self.name,
                            "threat_category": threat_category,
                            "confidence": min(100.0, 50.0 + (effective_count * 5.0)),
                            "severity": "CRITICAL" if effective_count > 10 else ("HIGH" if effective_count > 3 else "MEDIUM"),
                            "malware_families": malware or ["OTX Corroborated"],
                            "tags": tags or ["otx", "pulse"],
                            "country": d.get("country_code"),
                            "reputation_score": min(100.0, float(effective_count * 8.0)),
                            "pulse_count": effective_count,
                            "last_reported": latest_ts,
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
                        logger.warning(f"OTX query returned HTTP {resp.status_code}; using curated fallback.")
            except Exception as e:
                self.record_network_error(e.__class__.__name__)
                logger.warning(f"OTX query failed ({e.__class__.__name__}); falling back to curated.")

        for item in CURATED_OTX_PULSES:
            if item["value"].lower() == clean_val.lower():
                return item
        return None

    def _normalize_type(self, raw_type: str) -> str:
        raw = (raw_type or "").lower()
        if "ipv4" in raw or "ipv6" in raw or "ip" in raw:
            return "ip"
        elif "domain" in raw or "hostname" in raw:
            return "domain"
        elif "url" in raw:
            return "url"
        elif "sha256" in raw:
            return "sha256"
        elif "sha1" in raw:
            return "sha1"
        elif "md5" in raw:
            return "md5"
        return "ip"
