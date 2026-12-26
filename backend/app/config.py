from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import model_validator
from typing import List, Optional
import os

DEV_SECRET_KEY = "threatlens-dev-secret-key-mca-vtu-2026"
DEV_ANALYST_PASSWORD = "threatlens2026"
DEV_ADMIN_PASSWORD = "threatlensAdmin2026"

class Settings(BaseSettings):
    PROJECT_NAME: str = "ThreatLens"
    VERSION: str = "1.0.0"
    API_V1_STR: str = "/api/v1"

    # Security & Environment
    ENVIRONMENT: str = "development"
    SECRET_KEY: Optional[str] = None
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24  # 1 day
    DEFAULT_ANALYST_PASSWORD: Optional[str] = None
    DEFAULT_ADMIN_PASSWORD: Optional[str] = None

    # MongoDB
    MONGODB_URL: str = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
    DATABASE_NAME: str = os.getenv("DATABASE_NAME", "threatlens_db")
    USE_FALLBACK_STORE: bool = True  # Resilient fallback if MongoDB is offline

    # Threat Intelligence API Keys (Default to None / masked)
    OTX_API_KEY: Optional[str] = os.getenv("OTX_API_KEY", "")
    ABUSEIPDB_API_KEY: Optional[str] = os.getenv("ABUSEIPDB_API_KEY", "")
    VIRUSTOTAL_API_KEY: Optional[str] = os.getenv("VIRUSTOTAL_API_KEY", "")
    URLHAUS_AUTH_KEY: Optional[str] = os.getenv("URLHAUS_AUTH_KEY", "")

    # Environment mode
    OFFLINE_DEMO_MODE: bool = os.getenv("OFFLINE_DEMO_MODE", "true").lower() in ("true", "1", "yes")

    # CORS
    BACKEND_CORS_ORIGINS: List[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000"
    ]

    # Risk Scoring Weights
    WEIGHT_SEVERITY: float = 0.25
    WEIGHT_CONFIDENCE: float = 0.20
    WEIGHT_RELIABILITY: float = 0.15
    WEIGHT_RECENCY: float = 0.15
    WEIGHT_CORRELATION: float = 0.25

    # Telemetry Ingestion & Reconciler Settings
    TELEMETRY_BATCH_MAX_LIMIT: int = 500
    CORRELATION_TELEMETRY_SCAN_LIMIT: int = 2000
    ENRICHMENT_CACHE_TTL_SECONDS: int = 86400  # 24 hours
    RECONCILER_INTERVAL_SECONDS: int = 60
    RECONCILER_MAX_ATTEMPTS: int = 3
    RECONCILER_LOCK_TIMEOUT_SECONDS: int = 120

    # Continuous Suricata Collector Settings
    SURICATA_EVE_PATH: str = os.getenv("SURICATA_EVE_PATH", "data/suricata/eve.json")
    SURICATA_COLLECTOR_POLL_INTERVAL: float = float(os.getenv("SURICATA_COLLECTOR_POLL_INTERVAL", "1.5"))

    # CTI Vault Directory Override (Defaults to %LOCALAPPDATA%\ThreatLens\vault)
    THREATLENS_VAULT_DIR: Optional[str] = os.getenv("THREATLENS_VAULT_DIR", None)

    model_config = SettingsConfigDict(env_file=".env", extra="allow")

    @model_validator(mode="after")
    def validate_environment_and_secrets(self):
        env = (self.ENVIRONMENT or "").strip().lower()
        self.ENVIRONMENT = env

        if env == "development":
            # Development mode: assign safe development defaults if not set
            if not self.SECRET_KEY or not self.SECRET_KEY.strip():
                self.SECRET_KEY = DEV_SECRET_KEY
            if self.DEFAULT_ANALYST_PASSWORD is None:
                self.DEFAULT_ANALYST_PASSWORD = DEV_ANALYST_PASSWORD
            if self.DEFAULT_ADMIN_PASSWORD is None:
                self.DEFAULT_ADMIN_PASSWORD = DEV_ADMIN_PASSWORD
            return self

        # Non-development environments (production, staging, or unknown):
        # never assign development fallback credentials or the development SECRET_KEY.
        err_prefix = (
            "Production configuration error"
            if env == "production"
            else f"Configuration error for environment '{env}'"
        )

        secret_key = (self.SECRET_KEY or "").strip()
        if not secret_key or secret_key == DEV_SECRET_KEY:
            raise ValueError(
                f"{err_prefix}: SECRET_KEY must be explicitly set via environment variable "
                "and cannot use the default development key."
            )
        if len(secret_key) < 32:
            raise ValueError(
                f"{err_prefix}: SECRET_KEY must be at least 32 characters long."
            )
        self.SECRET_KEY = secret_key

        # Default demo passwords are development-only and not used outside development.
        if self.DEFAULT_ANALYST_PASSWORD:
            raise ValueError(
                f"{err_prefix}: DEFAULT_ANALYST_PASSWORD is for development only and must not be set."
            )
        if self.DEFAULT_ADMIN_PASSWORD:
            raise ValueError(
                f"{err_prefix}: DEFAULT_ADMIN_PASSWORD is for development only and must not be set."
            )
        self.DEFAULT_ANALYST_PASSWORD = None
        self.DEFAULT_ADMIN_PASSWORD = None
        return self

settings = Settings()
