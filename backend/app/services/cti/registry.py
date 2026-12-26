"""
Central CTI Provider Registry for ThreatLens.
Maintains shared singleton collector instances for AlienVault OTX, AbuseIPDB, and VirusTotal.
Ensures dynamic synchronization of API keys across scheduled ingestion and on-demand enrichment.
"""
from typing import Optional, Dict, Any
from app.config import settings
from app.services.cti.otx_service import OTXService
from app.services.cti.abuseipdb_service import AbuseIPDBService
from app.services.cti.virustotal_service import VirusTotalService
from app.services.cti.feodotracker_service import FeodoTrackerService
from app.services.cti.urlhaus_service import URLhausService


_UNCHANGED = object()


class CTIProviderRegistry:
    """Singleton registry holding shared CTI collector adapters."""

    def __init__(self):
        self.otx = OTXService(settings.OTX_API_KEY)
        self.abuseipdb = AbuseIPDBService(settings.ABUSEIPDB_API_KEY)
        self.virustotal = VirusTotalService(settings.VIRUSTOTAL_API_KEY)
        self.feodotracker = FeodoTrackerService()
        self.urlhaus = URLhausService(settings.URLHAUS_AUTH_KEY)

    def apply_keys(
        self,
        otx_key: Any = _UNCHANGED,
        abuseipdb_key: Any = _UNCHANGED,
        virustotal_key: Any = _UNCHANGED,
        urlhaus_key: Any = _UNCHANGED,
        sync_full: bool = False
    ):
        """Atomically updates collector API keys across the shared registry.

        Preserves existing keys for omitted or empty/None arguments during partial updates.
        When sync_full=True (or when keys are explicitly passed as None/empty),
        providers omitted or empty are explicitly cleared to not_configured.
        Clears authentication errors only when a genuinely new, non-empty key is applied.
        """
        # If all explicitly passed keys are None or empty string, treat as full reset
        passed_keys = [k for k in (otx_key, abuseipdb_key, virustotal_key, urlhaus_key) if k is not _UNCHANGED]
        is_explicit_full_clear = bool(passed_keys) and all(not k for k in passed_keys)
        should_sync = sync_full or is_explicit_full_clear

        self._apply_single_provider(self.otx, otx_key, sync_full=should_sync)
        self._apply_single_provider(self.abuseipdb, abuseipdb_key, sync_full=should_sync)
        self._apply_single_provider(self.virustotal, virustotal_key, sync_full=should_sync)
        self._apply_single_provider(self.urlhaus, urlhaus_key, sync_full=should_sync)

    def _apply_single_provider(self, collector: Any, new_key_arg: Any, sync_full: bool):
        if new_key_arg is _UNCHANGED:
            return  # Omitted: preserve existing key and state

        clean_val = str(new_key_arg).strip() if (new_key_arg and isinstance(new_key_arg, str)) else (new_key_arg or None)
        if isinstance(clean_val, str) and not clean_val.strip():
            clean_val = None

        if clean_val:
            # Genuinely new key?
            if clean_val != collector.api_key:
                collector.api_key = clean_val
                collector.clear_auth_error()
                collector.reset_health_state()
            else:
                # Key is unchanged: do NOT clear existing auth error or reset health state!
                pass
        else:
            # new_key_arg is None or empty string
            if sync_full:
                collector.api_key = None
                collector.clear_auth_error()
                collector.reset_health_state()
            else:
                # In a partial update without sync_full, an empty or None value does NOT clear this provider's key!
                pass

    def delete_key(self, provider: str):
        """Explicitly deletes a provider key, resetting it to not_configured."""
        prov = provider.lower()
        if prov in ("otx", "alienvault_otx"):
            self.otx.api_key = None
            self.otx.clear_auth_error()
            self.otx.reset_health_state()
        elif prov in ("abuseipdb", "abuse"):
            self.abuseipdb.api_key = None
            self.abuseipdb.clear_auth_error()
            self.abuseipdb.reset_health_state()
        elif prov in ("virustotal", "vt"):
            self.virustotal.api_key = None
            self.virustotal.clear_auth_error()
            self.virustotal.reset_health_state()
        elif prov in ("urlhaus", "urlhaus_auth_key", "urlhaus_key"):
            self.urlhaus.api_key = None
            self.urlhaus.clear_auth_error()
            self.urlhaus.reset_health_state()

    def get_configured_providers(self) -> Dict[str, bool]:
        """Returns provider configuration status without revealing secrets."""
        return {
            "otx": self.otx.is_configured(),
            "abuseipdb": self.abuseipdb.is_configured(),
            "virustotal": self.virustotal.is_configured(),
            "feodotracker": self.feodotracker.is_configured(),
            "urlhaus": self.urlhaus.is_configured()
        }

    def get_provider_health(self) -> Dict[str, Dict[str, Any]]:
        """Returns safe provider health and cooldown status without credentials."""
        return {
            "otx": self.otx.get_health_status(),
            "abuseipdb": self.abuseipdb.get_health_status(),
            "virustotal": self.virustotal.get_health_status(),
            "feodotracker": self.feodotracker.get_health_status(),
            "urlhaus": self.urlhaus.get_health_status()
        }


# Global singleton instance
cti_registry = CTIProviderRegistry()
