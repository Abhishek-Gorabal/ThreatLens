import time
import logging
from abc import ABC, abstractmethod
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

logger = logging.getLogger("threatlens.cti.base")

class BaseCTICollector(ABC):
    def __init__(self, name: str, source_type: str, api_key: Optional[str] = None):
        self.name = name
        self.source_type = source_type
        self.api_key = api_key
        self.reliability_weight: float = 0.85

        # Rate limiting and cooldown tracking using monotonic clock
        self.cooldown_until: Optional[float] = None
        self.cooldown_reason: Optional[str] = None
        self.last_status_code: Optional[int] = None
        self.has_auth_error: bool = False
        self.auth_error_message: Optional[str] = None
        self.has_network_error: bool = False
        self.last_network_error: Optional[str] = None
        self.has_successful_response: bool = False
        self.last_successful_fetch: Optional[str] = None
        self.fresh_indicators_retrieved: int = 0

        # Phase 10 Provider-Aware Capabilities
        self.supports_bulk_feed: bool = False
        self.supports_on_demand_lookup: bool = True
        self.role: str = "on_demand_lookup"

    @abstractmethod
    async def fetch_indicators(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Fetch latest indicators of compromise from CTI source."""
        pass

    @abstractmethod
    async def query_indicator(self, value: str, ioc_type: str) -> Optional[Dict[str, Any]]:
        """Enrich a specific indicator from CTI source."""
        pass

    def is_configured(self) -> bool:
        return bool(self.api_key and self.api_key.strip())

    def is_in_cooldown(self) -> bool:
        if self.cooldown_until is None:
            return False
        if time.monotonic() < self.cooldown_until:
            return True
        self.cooldown_until = None
        self.cooldown_reason = None
        return False

    def cooldown_remaining_seconds(self) -> float:
        if self.cooldown_until is None:
            return 0.0
        rem = self.cooldown_until - time.monotonic()
        if rem <= 0:
            self.cooldown_until = None
            self.cooldown_reason = None
            return 0.0
        return round(rem, 1)

    def set_cooldown(self, seconds: float, reason: str, status_code: Optional[int] = None):
        safe_seconds = float(seconds)
        if safe_seconds <= 0.0:
            # Past dates or zero delta do not activate cooldown
            self.cooldown_until = None
            self.cooldown_reason = None
            self.last_status_code = status_code
            return
        self.cooldown_until = time.monotonic() + safe_seconds
        self.cooldown_reason = reason
        self.last_status_code = status_code
        logger.warning(
            f"[{self.name}] Placed in cooldown for {safe_seconds:.1f}s. "
            f"Reason: {reason} (Status: {status_code})"
        )

    def record_auth_error(self, status_code: int, reason: str = "Authentication rejected"):
        self.has_auth_error = True
        self.last_status_code = status_code
        self.auth_error_message = reason
        self.has_network_error = False
        self.last_network_error = None
        logger.warning(
            f"[{self.name}] Authentication failed with HTTP {status_code}. "
            "Live queries suspended until a valid key is applied."
        )

    def clear_auth_error(self):
        self.has_auth_error = False
        self.auth_error_message = None

    def record_network_error(self, error_name: str):
        self.has_network_error = True
        self.last_network_error = error_name
        self.last_status_code = None
        logger.warning(f"[{self.name}] Network error ({error_name}); marking unreachable.")

    def record_success(self, count: Optional[int] = None):
        self.last_status_code = 200
        self.has_auth_error = False
        self.auth_error_message = None
        self.has_network_error = False
        self.last_network_error = None
        self.has_successful_response = True
        self.last_successful_fetch = datetime.utcnow().isoformat() + "Z"
        if count is not None:
            self.fresh_indicators_retrieved = max(0, int(count))

    def reset_health_state(self):
        """Resets dynamic health tracking when keys are changed or deleted."""
        self.last_status_code = None
        self.has_auth_error = False
        self.auth_error_message = None
        self.has_network_error = False
        self.last_network_error = None
        self.has_successful_response = False
        self.cooldown_until = None
        self.cooldown_reason = None
        self.last_successful_fetch = None
        self.fresh_indicators_retrieved = 0

    def parse_retry_after(self, headers: Any, default_seconds: float = 60.0) -> float:
        """Parses Retry-After header in seconds or HTTP-date format, defaulting safely to default_seconds."""
        if not headers:
            return default_seconds
        try:
            raw = headers.get("Retry-After") or headers.get("retry-after")
            if not raw:
                return default_seconds
            raw_str = str(raw).strip()
            # 1. Numeric seconds
            try:
                val = float(raw_str)
                if val >= 0:
                    return val
                return default_seconds
            except ValueError:
                pass
            # 2. HTTP-date format (RFC 7231)
            try:
                dt = parsedate_to_datetime(raw_str)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                now = datetime.now(timezone.utc)
                delta = (dt - now).total_seconds()
                if delta <= 0:
                    return 0.0  # Past HTTP dates return zero cooldown
                return delta
            except Exception:
                pass
        except Exception:
            pass
        return default_seconds

    def can_query_live(self) -> bool:
        """Returns True only if configured, not in active cooldown, and without auth errors."""
        return self.is_configured() and not self.has_auth_error and not self.is_in_cooldown()

    def get_health_status(self) -> Dict[str, Any]:
        in_cd = self.is_in_cooldown()
        configured = self.is_configured()

        if not configured:
            status_label = "not_configured"
        elif self.has_auth_error:
            status_label = "auth_error"
        elif in_cd:
            status_label = "rate_limited"
        elif self.has_network_error:
            status_label = "unreachable"
        elif self.last_status_code is not None and self.last_status_code >= 500:
            status_label = "service_unavailable"
        elif self.last_status_code is not None and self.last_status_code != 200:
            status_label = "error"
        elif self.has_successful_response and self.last_status_code == 200:
            status_label = "healthy"
        else:
            status_label = "configured"

        # Determine granular Phase 10 display status
        if self.name.startswith("Feodo Tracker"):
            if self.has_successful_response and self.last_status_code == 200 and not self.has_network_error:
                display_status = "Live Active Feed"
            elif self.has_network_error:
                display_status = "Feed Unreachable"
            else:
                display_status = "Live Bulk Feed"
        elif self.has_auth_error or not configured or self.last_status_code in (401, 410):
            display_status = "Auth Required"
        elif self.last_status_code == 429 or in_cd:
            display_status = "Rate Limited"
        elif self.last_status_code == 403:
            display_status = "Access Restricted"
        elif self.has_network_error:
            display_status = "Unreachable"
        elif getattr(self, "supports_bulk_feed", False):
            if self.has_successful_response and self.last_status_code == 200:
                display_status = "Live Active Feed"
            else:
                display_status = "Bulk Feed"
        elif getattr(self, "supports_on_demand_lookup", True):
            display_status = "On-Demand Lookup"
        else:
            display_status = status_label.replace("_", " ").title()

        return {
            "configured": configured,
            "status_label": status_label,
            "display_status": display_status,
            "role": getattr(self, "role", "on_demand_lookup"),
            "supports_bulk_feed": getattr(self, "supports_bulk_feed", False),
            "supports_on_demand_lookup": getattr(self, "supports_on_demand_lookup", True),
            "lookup_mode": "cache_only" if self.name.startswith("Feodo Tracker") else "live_api",
            "has_auth_error": self.has_auth_error,
            "has_network_error": self.has_network_error,
            "last_network_error": self.last_network_error,
            "in_cooldown": in_cd,
            "cooldown_remaining_seconds": self.cooldown_remaining_seconds(),
            "last_status_code": self.last_status_code,
            "last_successful_fetch": self.last_successful_fetch,
            "fresh_indicators_retrieved": self.fresh_indicators_retrieved
        }
