import asyncio
import logging
from datetime import datetime
from typing import List, Dict, Any, Optional

from pymongo.errors import DuplicateKeyError
from app.config import settings
from app.models.ioc import DataOrigin, ThreatSeverity, IOCItem
from app.services.cti.registry import cti_registry
from app.database import get_collection, build_id_filter, find_existing_ioc, get_ioc_canonical_lock
from app.services.normalization import (
    normalize_raw_indicator,
    canonicalize_ioc_value,
    parse_timestamp_safe,
    _merge_unique_strings,
    ORIGIN_PRECEDENCE,
    GENERIC_THREAT_CATEGORIES,
    merge_ioc_records,
)
from app.services.enrichment import enrich_indicator
from app.services.risk_scorer import (
    calculate_risk_score,
    resolve_preserved_correlation_and_ml,
    recompute_ioc_risk_preserving_state,
    SOURCE_RELIABILITY_MAP,
)
from app.services.mitre_mapper import get_mitre_mapping_for_ioc

logger = logging.getLogger("threatlens.cti.scheduler")


def is_ioc_unchanged(norm: IOCItem, existing: Dict[str, Any]) -> bool:
    """Returns True if an incoming normalized IOC provides no new information compared to existing."""
    # 1. Sources check
    existing_sources = existing.get("sources")
    if not existing_sources:
        existing_sources = [existing.get("source")] if existing.get("source") else []
    existing_sources_lower = {s.lower() for s in existing_sources}
    incoming_sources = norm.sources or ([norm.source] if norm.source else [])
    if any(s.lower() not in existing_sources_lower for s in incoming_sources):
        return False

    # 2. Provenance upgrade check: live_api (3) > curated_fallback (2) > synthetic (1)
    existing_origin = existing.get("data_origin")
    existing_origin_str = existing_origin.value if hasattr(existing_origin, "value") else str(existing_origin or "")
    incoming_origin_str = norm.data_origin.value if hasattr(norm.data_origin, "value") else str(norm.data_origin or "")
    existing_rank = ORIGIN_PRECEDENCE.get(existing_origin_str, 0)
    incoming_rank = ORIGIN_PRECEDENCE.get(incoming_origin_str, 0)
    if incoming_rank > existing_rank:
        return False

    # 3. Confidence increase check (safe against None / missing)
    existing_conf_raw = existing.get("confidence")
    if norm.confidence is not None and (
        existing_conf_raw is None or float(norm.confidence) > float(existing_conf_raw)
    ):
        return False

    existing_enr = existing.get("enrichment") or {}

    # 4. Observation recency & first seen checks
    existing_lr = parse_timestamp_safe(existing_enr.get("last_reported"))
    incoming_lr = norm.enrichment.last_reported
    if incoming_lr is not None and (existing_lr is None or incoming_lr > existing_lr):
        return False

    existing_fs = parse_timestamp_safe(existing_enr.get("first_seen"))
    incoming_fs = norm.enrichment.first_seen
    if incoming_fs is not None and (existing_fs is None or incoming_fs < existing_fs):
        return False

    # 5. Tags and malware families checks
    existing_tags = {t.lower() for t in (existing.get("tags") or [])}
    if any(t.lower() not in existing_tags for t in norm.tags):
        return False

    existing_malware = {m.lower() for m in (existing_enr.get("malware_families") or [])}
    if any(m.lower() not in existing_malware for m in norm.enrichment.malware_families):
        return False

    # 6. Meaningful threat category upgrade check
    existing_cat = str(existing_enr.get("threat_category") or "").strip()
    incoming_cat = str(norm.enrichment.threat_category or "").strip()
    if incoming_cat.lower() not in GENERIC_THREAT_CATEGORIES:
        if existing_cat.lower() in GENERIC_THREAT_CATEGORIES or incoming_cat.lower() != existing_cat.lower():
            return False

    # 7. Reputation score increase check (safe against None / missing)
    existing_rep_raw = existing_enr.get("reputation_score")
    incoming_rep_raw = norm.enrichment.reputation_score
    if incoming_rep_raw is not None and (
        existing_rep_raw is None or float(incoming_rep_raw) > float(existing_rep_raw)
    ):
        return False

    # 8. Total reports increase check
    existing_reports = int(existing_enr.get("total_reports") or 0)
    incoming_reports = int(norm.enrichment.total_reports or 0)
    if incoming_reports > existing_reports:
        return False

    # 9. Enrichment network metadata checks
    for attr in ("country", "asn", "isp"):
        inc_val = getattr(norm.enrichment, attr, None)
        ext_val = existing_enr.get(attr)
        if inc_val and not ext_val:
            return False

    return True


async def process_and_merge_indicator(
    raw: Dict[str, Any],
    iocs_col: Any = None,
    enrich_external: bool = True,
) -> bool:
    """Normalizes, deduplicates, merges, enriches, and persists an indicator.

    Returns True if the indicator was inserted or updated in the database.
    Returns False if the indicator was an unchanged duplicate (0 writes performed).
    """
    if iocs_col is None:
        iocs_col = get_collection("iocs")

    norm = normalize_raw_indicator(raw)
    canon = norm.canonical_value or canonicalize_ioc_value(norm.value, norm.ioc_type)

    async with get_ioc_canonical_lock(canon):
        existing = await find_existing_ioc(iocs_col, norm.value, norm.ioc_type)
        prev_rep = (
            (existing.get("enrichment") or {}).get("reputation_score")
            if isinstance(existing, dict)
            else None
        )

        if existing:
            if is_ioc_unchanged(norm, existing):
                logger.debug(f"Skipping unchanged indicator duplicate: {norm.value}")
                return False

            norm = merge_ioc_records(norm, existing)

        # Enrich externally only when explicitly enabled (disabled during bulk_only feed sync)
        enriched = await enrich_indicator(norm) if enrich_external else norm
        if existing:
            enriched = merge_ioc_records(enriched, existing)
        enriched.canonical_value = enriched.canonical_value or canon
        mitre_refs = get_mitre_mapping_for_ioc(enriched)
        enriched.mitre_mappings = mitre_refs

        correlations_col = get_collection("correlations")
        risk_breakdown = await recompute_ioc_risk_preserving_state(
            ioc_item=enriched,
            existing_doc=existing,
            correlations_col=correlations_col,
            previous_reputation=prev_rep,
        )
        enriched.risk = risk_breakdown
        enriched.severity = risk_breakdown.severity_label
        enriched.updated_at = datetime.utcnow()

        # Never include '_id' in an update $set payload (prevents MongoDB immutable field errors
        # and prevents overwriting existing IDs in JSON storage fallback)
        update_payload = enriched.model_dump(by_alias=True)
        update_payload.pop("_id", None)

        if existing and existing.get("_id"):
            await iocs_col.update_one(
                {"_id": build_id_filter(existing["_id"])},
                {"$set": update_payload},
                upsert=False,
            )
        else:
            try:
                await iocs_col.update_one(
                    {"canonical_value": canon},
                    {"$set": update_payload},
                    upsert=True,
                )
            except DuplicateKeyError:
                raced_existing = await find_existing_ioc(iocs_col, enriched.value, enriched.ioc_type)
                if not raced_existing:
                    raise
                raced_prev_rep = (raced_existing.get("enrichment") or {}).get("reputation_score")
                enriched.risk = None
                enriched = merge_ioc_records(enriched, raced_existing)
                enriched.canonical_value = enriched.canonical_value or canon
                enriched.mitre_mappings = get_mitre_mapping_for_ioc(enriched)
                raced_risk = await recompute_ioc_risk_preserving_state(
                    ioc_item=enriched,
                    existing_doc=raced_existing,
                    correlations_col=correlations_col,
                    previous_reputation=raced_prev_rep,
                )
                enriched.risk = raced_risk
                enriched.severity = raced_risk.severity_label
                enriched.updated_at = datetime.utcnow()
                update_payload = enriched.model_dump(by_alias=True)
                update_payload.pop("_id", None)
                target_filter = (
                    {"_id": build_id_filter(raced_existing["_id"])}
                    if raced_existing.get("_id")
                    else {"value": enriched.value}
                )
                await iocs_col.update_one(
                    target_filter,
                    {"$set": update_payload},
                    upsert=False,
                )

        try:
            from app.services.correlation_engine import correlation_engine
            correlation_engine.fast_matcher.invalidate()
        except Exception:
            pass
        return True


class _StopAwaitable:
    def __init__(self, task: Optional[asyncio.Task], timeout: float):
        self._task = task
        self._timeout = timeout

    def __await__(self):
        async def _wait():
            if self._task and not self._task.done():
                try:
                    await asyncio.wait_for(asyncio.shield(self._task), timeout=self._timeout)
                except (asyncio.CancelledError, asyncio.TimeoutError):
                    pass
                except Exception as e:
                    logger.warning(f"Error during scheduler task cancellation: {e}")
        return _wait().__await__()


class CTIScheduler:
    def __init__(self):
        self.otx = cti_registry.otx
        self.abuseipdb = cti_registry.abuseipdb
        self.virustotal = cti_registry.virustotal
        self.feodotracker = cti_registry.feodotracker
        self.urlhaus = cti_registry.urlhaus
        self.is_running = False
        self.is_collecting = False
        self._task: Optional[asyncio.Task] = None
        self._lock = asyncio.Lock()
        self.cycle_count = 0

    @property
    def lock(self) -> asyncio.Lock:
        return self._lock

    async def run_once(self, limit: int = 25, bypass_lock: bool = False, bulk_only: bool = False) -> int:
        """Run single collection cycle across CTI feeds.

        If bulk_only=True, only providers supporting bulk feeds (Feodo Tracker) are queried,
        strictly avoiding on-demand APIs (AbuseIPDB, VirusTotal, AlienVault OTX) and restricted feeds (URLhaus).
        Guarded by an asyncio lock to prevent overlapping runs.
        """
        if bypass_lock:
            return await self._run_once_internal(limit=limit, bulk_only=bulk_only)

        async with self._lock:
            return await self._run_once_internal(limit=limit, bulk_only=bulk_only)

    async def sync_bulk_feeds(self, limit: int = 50, bypass_lock: bool = False) -> Dict[str, Any]:
        """Performs provider-aware bulk feed synchronization.

        Queries only bulk-feed eligible providers (Feodo Tracker) if reachable.
        Explicitly excludes on-demand lookup APIs and restricted feeds to prevent 429/403 errors.
        """
        if bypass_lock:
            ingested = await self._run_once_internal(limit=limit, bulk_only=True)
        else:
            async with self._lock:
                ingested = await self._run_once_internal(limit=limit, bulk_only=True)

        queried = ["Feodo Tracker (abuse.ch)"]
        restricted = []
        if getattr(self.urlhaus, "is_configured", lambda: False)():
            queried.append("URLhaus (abuse.ch)")
        else:
            restricted.append("URLhaus (abuse.ch)")

        return {
            "status": "success",
            "indicators_updated": ingested,
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "feed_providers_queried": queried,
            "on_demand_providers": ["AbuseIPDB", "VirusTotal", "AlienVault OTX"],
            "restricted_providers": restricted,
            "provider_health": cti_registry.get_provider_health()
        }

    async def _run_once_internal(self, limit: int = 25, bulk_only: bool = False) -> int:
        logger.info(f"Executing CTI intelligence collection cycle (bulk_only={bulk_only})...")
        total_ingested = 0
        self.is_collecting = True
        iocs_col = get_collection("iocs")

        try:
            collectors = [self.otx, self.abuseipdb, self.virustotal, self.feodotracker, self.urlhaus]
            if bulk_only:
                collectors = [c for c in collectors if getattr(c, "supports_bulk_feed", False) is True]

            for col in collectors:
                # Reachability pre-check for bulk collectors
                if bulk_only and hasattr(col, "check_reachability"):
                    try:
                        reachable = await col.check_reachability(timeout=4.0)
                        if not reachable:
                            logger.warning(f"[{col.name}] Live feed endpoint unreachable; skipping bulk sync.")
                            if hasattr(col, "record_network_error"):
                                col.record_network_error("Unreachable")
                            continue
                    except Exception as reach_err:
                        logger.warning(f"[{col.name}] Reachability probe failed: {reach_err}")

                try:
                    raw_indicators = await col.fetch_indicators(limit=limit)
                    for raw in raw_indicators:
                        try:
                            persisted = await process_and_merge_indicator(
                                raw,
                                iocs_col,
                                enrich_external=(not bulk_only),
                            )
                            if persisted:
                                total_ingested += 1
                        except Exception as ind_err:
                            val = raw.get("value") or raw.get("indicator") or "unknown"
                            logger.warning(
                                f"Skipping malformed or failing indicator '{val}' from {col.name}: {ind_err}"
                            )
                            continue
                except Exception as e:
                    logger.error(f"Error during ingestion from {col.name}: {e}")

            self.cycle_count += 1
            if total_ingested > 0:
                try:
                    from app.services.correlation_engine import correlation_engine
                    correlation_engine.fast_matcher.invalidate()
                except Exception:
                    pass
            logger.info(
                f"CTI Ingestion cycle #{self.cycle_count} completed. Ingested/updated {total_ingested} indicators."
            )
            return total_ingested
        finally:
            self.is_collecting = False

    async def start(self, interval_seconds: int = 3600):
        if self.is_running:
            logger.warning("CTIScheduler is already running. Ignoring duplicate start call.")
            return
        self.is_running = True
        try:
            self._task = asyncio.current_task()
        except RuntimeError:
            pass
        logger.info(f"CTI Scheduled worker started. Interval: {interval_seconds}s")
        try:
            if settings.OFFLINE_DEMO_MODE:
                logger.info(
                    "OFFLINE_DEMO_MODE=True: skipping automatic startup and periodic external CTI ingestion."
                )
                while self.is_running:
                    try:
                        await asyncio.sleep(interval_seconds)
                    except asyncio.CancelledError:
                        break
                return

            # 1. Run initial collection cycle inside try/except CancelledError (bulk only)
            await self.run_once(bulk_only=True)
            # 2. Main periodic loop
            while self.is_running:
                try:
                    await asyncio.sleep(interval_seconds)
                    if not self.is_running:
                        break
                    if not settings.OFFLINE_DEMO_MODE:
                        await self.run_once(bulk_only=True)
                except asyncio.CancelledError:
                    break
                except Exception as e:
                    logger.error(f"Scheduler loop encountered error: {e}")
        except asyncio.CancelledError:
            logger.info("CTIScheduler received cancellation request.")
        finally:
            self.is_running = False

    def stop(self, timeout: float = 5.0) -> _StopAwaitable:
        self.is_running = False
        task = self._task
        if task and not task.done():
            task.cancel()
        self._task = None
        return _StopAwaitable(task, timeout)


cti_scheduler = CTIScheduler()
