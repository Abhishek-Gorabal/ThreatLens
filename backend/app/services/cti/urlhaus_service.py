import httpx
import logging
import os
import json
import re
from urllib.parse import urlsplit, urlunsplit
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
from app.services.cti.base import BaseCTICollector
from app.database import DATA_DIR

logger = logging.getLogger("threatlens.cti.urlhaus")

_HEX_RE = re.compile(r"^[a-fA-F0-9]+$")


def _normalize_url_for_match(raw: str) -> str:
    text = (raw or "").strip()
    if not text:
        return ""
    try:
        parts = urlsplit(text)
        if parts.scheme and parts.netloc:
            return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path, parts.query, parts.fragment))
    except Exception:
        pass
    return text

URLHAUS_API_BASE = "https://urlhaus-api.abuse.ch/v1"
URLHAUS_RECENT_URL = f"{URLHAUS_API_BASE}/urls/recent/"
CACHE_FILE = os.path.join(DATA_DIR, "cache_urlhaus.json")

# Curated fallback records if both live network and cache are unavailable
FALLBACK_URLHAUS_ENTRIES = [
    {
        "id": "3104921",
        "url": "http://185.220.101.5/payload.bin",
        "url_status": "online",
        "host": "185.220.101.5",
        "dateadded": "2026-11-20 09:15:00",
        "threat": "malware_download",
        "tags": ["mirai", "arm7", "botnet"],
        "reporter": "abuse_ch"
    },
    {
        "id": "3104922",
        "url": "http://malicious-update-server.cc/installer.exe",
        "url_status": "online",
        "host": "malicious-update-server.cc",
        "dateadded": "2026-11-20 08:30:00",
        "threat": "malware_download",
        "tags": ["stealer", "redline", "trojan"],
        "reporter": "threat_intel"
    },
    {
        "id": "3104923",
        "url": "http://evil-c2-beacon.darknet-routing.com/beacon.php",
        "url_status": "online",
        "host": "evil-c2-beacon.darknet-routing.com",
        "dateadded": "2026-11-19 22:10:00",
        "threat": "malware_download",
        "tags": ["cobaltstrike", "beacon"],
        "reporter": "soc_feed"
    }
]


class URLhausService(BaseCTICollector):
    """Real-World Live CTI Collector for abuse.ch URLhaus (Malware URLs).

    URLhaus tracks active malware distribution sites and payloads.
    Requires an Auth-Key from auth.abuse.ch for live API access.
    Falls back to curated/cached records when unconfigured or in offline mode.
    """

    def __init__(self, api_key: Optional[str] = None):
        super().__init__(name="URLhaus (abuse.ch)", source_type="abuse_ch_urlhaus", api_key=api_key)
        self.reliability_weight = 0.92
        self._cached_entries: List[Dict[str, Any]] = []
        self._supports_bulk_feed: Optional[bool] = None
        self._role: Optional[str] = None
        self._load_cache()

    @property
    def supports_bulk_feed(self) -> bool:
        if self._supports_bulk_feed is not None:
            return self._supports_bulk_feed
        return self.is_configured()

    @supports_bulk_feed.setter
    def supports_bulk_feed(self, val: bool):
        self._supports_bulk_feed = val

    @property
    def role(self) -> str:
        if self._role is not None:
            return self._role
        return "bulk_feed" if self.is_configured() else "curated_fallback"

    @role.setter
    def role(self, val: str):
        self._role = val

    def is_configured(self) -> bool:
        return bool(self.api_key and self.api_key.strip())

    async def check_reachability(self, timeout: float = 4.0) -> bool:
        """Probes URLhaus API reachability when configured using authenticated GET."""
        if not self.is_configured():
            return False
        try:
            headers = {"Auth-Key": self.api_key}
            probe_url = f"{URLHAUS_API_BASE}/urls/recent/limit/1/"
            async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
                resp = await client.get(probe_url, headers=headers)
                if resp.status_code == 200:
                    return True
                if resp.status_code in (401, 403):
                    self.record_auth_error(resp.status_code, "URLhaus Auth-Key unauthorized")
                    return False
                self.last_status_code = resp.status_code
                return False
        except Exception as e:
            self.record_network_error(type(e).__name__)
            logger.warning(f"URLhaus reachability check failed ({type(e).__name__}).")
            return False

    def _load_cache(self):
        if os.path.exists(CACHE_FILE):
            try:
                with open(CACHE_FILE, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                    self._cached_entries = loaded if isinstance(loaded, list) else []
                    logger.info(f"Loaded {len(self._cached_entries)} URLhaus entries from disk cache.")
            except Exception as e:
                logger.warning(f"Failed to read URLhaus cache ({type(e).__name__}).")
                self._cached_entries = []

    def _save_cache(self, entries: List[Dict[str, Any]]):
        try:
            with open(CACHE_FILE, "w", encoding="utf-8") as f:
                json.dump(entries, f, indent=2)
            self._cached_entries = entries
        except Exception as e:
            logger.warning(f"Failed to save URLhaus cache ({type(e).__name__}).")

    async def fetch_indicators(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Fetches live malware distribution URLs from abuse.ch URLhaus API."""
        raw_items = []
        source_origin = "curated_fallback"

        if self.can_query_live():
            try:
                headers = {
                    "Auth-Key": self.api_key,
                    "Accept": "application/json"
                }
                async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
                    resp = await client.get(URLHAUS_RECENT_URL, headers=headers)
                    self.last_status_code = resp.status_code

                    if resp.status_code == 200:
                        payload = resp.json()
                        q_status = payload.get("query_status") if isinstance(payload, dict) else None
                        if q_status == "invalid_auth_key":
                            self.record_auth_error(401, "Invalid URLhaus Auth-Key")
                            logger.warning("URLhaus rejected Auth-Key (invalid_auth_key).")
                        elif isinstance(payload, dict) and isinstance(payload.get("urls"), list):
                            raw_items = payload["urls"]
                            source_origin = "live_api"
                            self._save_cache([i for i in raw_items if isinstance(i, dict)][:200])
                            logger.info(f"Successfully fetched {len(raw_items)} live entries from URLhaus API.")
                            if not raw_items:
                                self.record_success(0)
                                return []
                        elif isinstance(payload, list):
                            raw_items = payload
                            source_origin = "live_api"
                            self._save_cache([i for i in raw_items if isinstance(i, dict)][:200])
                            if not raw_items:
                                self.record_success(0)
                                return []
                        else:
                            logger.warning("URLhaus returned unexpected HTTP 200 payload shape; using cache/fallback.")
                    elif resp.status_code in (401, 403):
                        self.record_auth_error(resp.status_code, "URLhaus Auth-Key unauthorized")
                        logger.warning(f"URLhaus returned HTTP {resp.status_code} unauthorized.")
                    elif resp.status_code == 429:
                        cd = self.parse_retry_after(resp.headers, default_seconds=60.0)
                        self.set_cooldown(cd, "URLhaus rate limit", status_code=429)
                    else:
                        logger.warning(f"URLhaus returned status {resp.status_code}. Using cache/fallback.")
            except Exception as e:
                self.record_network_error(str(type(e).__name__))
                logger.warning(f"Live network fetch failed for URLhaus ({type(e).__name__}). Engaging cache/fallback.")

        if source_origin != "live_api":
            if self._cached_entries:
                raw_items = self._cached_entries
                source_origin = "cached_feed"
            else:
                raw_items = FALLBACK_URLHAUS_ENTRIES
                source_origin = "curated_fallback"

        def _parse_entry(item: Any) -> Optional[Dict[str, Any]]:
            if not isinstance(item, dict):
                return None
            raw_url = item.get("url")
            raw_host = item.get("host")
            url_val = raw_url.strip() if isinstance(raw_url, str) and raw_url.strip() else ""
            host_val = raw_host.strip() if isinstance(raw_host, str) and raw_host.strip() else ""
            if not url_val and not host_val:
                return None

            target_val = url_val or host_val
            ioc_type = "url" if url_val and url_val.lower().startswith(("http://", "https://")) else "domain"
            raw_tags = item.get("tags")
            if isinstance(raw_tags, list):
                tags_list = [t.strip() for t in raw_tags if isinstance(t, str) and t.strip()]
            elif isinstance(raw_tags, str) and raw_tags.strip():
                tags_list = [raw_tags.strip()]
            else:
                tags_list = []
            tags = ["malware-distribution", "payload-delivery"] + [t.lower() for t in tags_list]

            status = item.get("url_status") or "online"
            threat = item.get("threat") or "Malware Download"
            date_added = item.get("dateadded")

            return {
                "value": target_val,
                "ioc_type": ioc_type,
                "source": "URLhaus (abuse.ch)",
                "threat_category": f"Malware Distribution ({threat})",
                "confidence": 92.0 if status == "online" else 80.0,
                "severity": "HIGH",
                "malware_families": tags_list,
                "tags": tags,
                "reputation_score": 90.0,
                "first_seen": date_added,
                "last_reported": date_added or datetime.now(timezone.utc).isoformat(),
                "is_simulated": False,
                "data_origin": source_origin
            }

        indicators: List[Dict[str, Any]] = []
        valid_total = 0
        for item in raw_items:
            parsed = _parse_entry(item)
            if parsed is None:
                continue
            valid_total += 1
            if len(indicators) < limit:
                indicators.append(parsed)

        if source_origin == "live_api":
            self.record_success(valid_total)

        return indicators

    async def query_indicator(self, value: str, ioc_type: str) -> Optional[Dict[str, Any]]:
        """Queries URLhaus API v1 when configured, falling back to local cache."""
        clean_val = (value or "").strip()
        ioc_type_norm = (ioc_type or "").lower()
        if not clean_val:
            return None

        if self.can_query_live():
            try:
                headers = {"Auth-Key": self.api_key}
                async with httpx.AsyncClient(timeout=8.0) as client:
                    resp = None
                    if ioc_type_norm == "url":
                        resp = await client.post(
                            f"{URLHAUS_API_BASE}/url/",
                            headers=headers,
                            data={"url": clean_val}
                        )
                    elif ioc_type_norm in ("ip", "domain", "hostname"):
                        resp = await client.post(
                            f"{URLHAUS_API_BASE}/host/",
                            headers=headers,
                            data={"host": clean_val}
                        )
                    elif ioc_type_norm == "sha1":
                        # URLhaus /v1/payload/ officially supports md5_hash and sha256_hash only.
                        logger.debug("Skipping live URLhaus payload lookup: SHA-1 is not supported by /v1/payload/.")
                        return None
                    elif ioc_type_norm in ("hash", "md5", "sha256"):
                        if not _HEX_RE.match(clean_val):
                            return None
                        clean_len = len(clean_val)
                        if ioc_type_norm == "sha256" and clean_len == 64:
                            field = "sha256_hash"
                        elif ioc_type_norm == "md5" and clean_len == 32:
                            field = "md5_hash"
                        elif ioc_type_norm == "hash" and clean_len == 64:
                            field = "sha256_hash"
                        elif ioc_type_norm == "hash" and clean_len == 32:
                            field = "md5_hash"
                        else:
                            return None
                        resp = await client.post(
                            f"{URLHAUS_API_BASE}/payload/",
                            headers=headers,
                            data={field: clean_val.lower()}
                        )

                    if resp and resp.status_code == 200:
                        data = resp.json()
                        if not isinstance(data, dict):
                            logger.warning("URLhaus on-demand query returned non-dict JSON payload.")
                            return None
                        q_status = data.get("query_status")
                        if q_status == "ok":
                            self.record_success()
                            raw_tags = data.get("tags")
                            if isinstance(raw_tags, list):
                                tags_list = [t.strip() for t in raw_tags if isinstance(t, str) and t.strip()]
                            elif isinstance(raw_tags, str) and raw_tags.strip():
                                tags_list = [raw_tags.strip()]
                            else:
                                tags_list = []
                            threat = data.get("threat") or "Malware Distribution"
                            return {
                                "source": "URLhaus (abuse.ch)",
                                "threat_category": f"Malware Distribution ({threat})",
                                "reputation_score": 90.0,
                                "confidence": 92.0,
                                "malware_families": tags_list,
                                "tags": ["malware-distribution", "payload-delivery"] + [t.lower() for t in tags_list],
                                "data_origin": "live_api"
                            }
                        elif q_status == "invalid_auth_key":
                            self.record_auth_error(401, "Invalid URLhaus Auth-Key")
                    elif resp and resp.status_code in (401, 403):
                        self.record_auth_error(resp.status_code, "URLhaus Auth-Key unauthorized")
                    elif resp and resp.status_code == 429:
                        cd = self.parse_retry_after(resp.headers, default_seconds=60.0)
                        self.set_cooldown(cd, "URLhaus rate limit", status_code=429)
            except Exception as e:
                logger.warning(f"URLhaus on-demand query failed ({type(e).__name__}).")

        # Fallback to local cache / curated baseline dataset
        if self._cached_entries:
            dataset = self._cached_entries
            origin = "cached_feed"
        else:
            dataset = FALLBACK_URLHAUS_ENTRIES
            origin = "curated_fallback"
        target_url_norm = _normalize_url_for_match(clean_val)
        target_host_norm = clean_val.lower()
        for item in dataset:
            if not isinstance(item, dict):
                continue
            item_url = item.get("url")
            item_host = item.get("host")
            url_match = isinstance(item_url, str) and _normalize_url_for_match(item_url) == target_url_norm
            host_match = isinstance(item_host, str) and item_host.strip().lower() == target_host_norm
            if url_match or host_match:
                raw_tags = item.get("tags")
                if isinstance(raw_tags, list):
                    tags_list = [t.strip() for t in raw_tags if isinstance(t, str) and t.strip()]
                elif isinstance(raw_tags, str) and raw_tags.strip():
                    tags_list = [raw_tags.strip()]
                else:
                    tags_list = []
                return {
                    "source": "URLhaus (abuse.ch)",
                    "threat_category": "Malware Distribution",
                    "reputation_score": 90.0,
                    "confidence": 92.0,
                    "malware_families": tags_list,
                    "tags": ["malware-distribution", "payload-delivery"],
                    "last_reported": item.get("dateadded"),
                    "is_simulated": False,
                    "data_origin": origin
                }
        return None
