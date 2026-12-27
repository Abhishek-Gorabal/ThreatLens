import logging
from typing import Optional, List
from datetime import datetime
from app.models.ioc import IOCItem, IOCEnrichment, DataOrigin
from app.services.cti.registry import cti_registry
from app.services.normalization import (
    parse_timestamp_safe,
    _merge_unique_strings,
    _parse_optional_severity,
    max_severity_tier,
    GENERIC_THREAT_CATEGORIES,
    SOURCE_RELIABILITY_MAP,
)
from app.config import settings

logger = logging.getLogger("threatlens.enrichment")

# Shared collector references from central registry
otx_collector = cti_registry.otx
abuse_collector = cti_registry.abuseipdb
vt_collector = cti_registry.virustotal

async def enrich_indicator(ioc: IOCItem, force: bool = False) -> IOCItem:
    """Enriches an IOC item by cross-referencing available CTI adapters and knowledge bases.

    Provides provider failure isolation: continues querying remaining providers if one fails.
    Upgrades data_origin to live_api only if a live provider query successfully returns data.
    """
    # Check if indicator already has comprehensive enrichment and not forced
    if not force and ioc.enrichment.malware_families and (ioc.enrichment.reputation_score or 0) > 0:
        return ioc

    reputation_scores: List[float] = []
    confidence_scores: List[float] = []
    reported_severities = []
    malware_fams: List[str] = list(ioc.enrichment.malware_families or [])
    tags: List[str] = list(ioc.tags or [])
    sources: List[str] = list(ioc.sources or ([ioc.source] if ioc.source else []))
    successful_live_providers: List[str] = []
    cached_hit_providers: List[str] = []

    # 1. Query AbuseIPDB if IP
    if ioc.ioc_type.value == "ip":
        try:
            abuse_data = await abuse_collector.query_indicator(ioc.value, "ip")
            if abuse_data:
                provider_origin = abuse_data.get("data_origin")
                if provider_origin == "live_api" or provider_origin == DataOrigin.LIVE_API:
                    successful_live_providers.append("AbuseIPDB")
                sources.append("AbuseIPDB")
                if abuse_data.get("reputation_score") is not None:
                    reputation_scores.append(float(abuse_data["reputation_score"]))
                if abuse_data.get("confidence") is not None:
                    confidence_scores.append(float(abuse_data["confidence"]))
                if abuse_data.get("severity") is not None:
                    reported_severities.append(abuse_data.get("severity"))
                if abuse_data.get("country") and not ioc.enrichment.country:
                    ioc.enrichment.country = abuse_data["country"]
                if abuse_data.get("last_reported"):
                    ts = parse_timestamp_safe(abuse_data["last_reported"])
                    if ts and (not ioc.enrichment.last_reported or ts > ioc.enrichment.last_reported):
                        ioc.enrichment.last_reported = ts
                tags.extend(abuse_data.get("tags", []))
                for f in abuse_data.get("malware_families", []):
                    malware_fams.append(f)
        except Exception as e:
            logger.warning(f"AbuseIPDB enrichment query failed for indicator: {type(e).__name__}")

    # 2. Query VirusTotal
    try:
        vt_data = await vt_collector.query_indicator(ioc.value, ioc.ioc_type.value)
        if vt_data:
            provider_origin = vt_data.get("data_origin")
            if provider_origin == "live_api" or provider_origin == DataOrigin.LIVE_API:
                successful_live_providers.append("VirusTotal")
            sources.append("VirusTotal")
            if vt_data.get("reputation_score") is not None:
                reputation_scores.append(float(vt_data["reputation_score"]))
            if vt_data.get("confidence") is not None:
                confidence_scores.append(float(vt_data["confidence"]))
            if vt_data.get("severity") is not None:
                reported_severities.append(vt_data.get("severity"))
            tags.extend(vt_data.get("tags", []))
            for f in vt_data.get("malware_families", []):
                malware_fams.append(f)
            if vt_data.get("country") and not ioc.enrichment.country:
                ioc.enrichment.country = vt_data["country"]
            if vt_data.get("last_reported"):
                ts = parse_timestamp_safe(vt_data["last_reported"])
                if ts and (not ioc.enrichment.last_reported or ts > ioc.enrichment.last_reported):
                    ioc.enrichment.last_reported = ts
    except Exception as e:
        logger.warning(f"VirusTotal enrichment query failed for indicator: {type(e).__name__}")

    # 3. Query OTX
    try:
        otx_data = await otx_collector.query_indicator(ioc.value, ioc.ioc_type.value)
        if otx_data:
            provider_origin = otx_data.get("data_origin")
            if provider_origin == "live_api" or provider_origin == DataOrigin.LIVE_API:
                successful_live_providers.append("AlienVault OTX")
            sources.append("AlienVault OTX")
            if otx_data.get("reputation_score") is not None:
                reputation_scores.append(float(otx_data["reputation_score"]))
            if otx_data.get("confidence") is not None:
                confidence_scores.append(float(otx_data["confidence"]))
            if otx_data.get("severity") is not None:
                reported_severities.append(otx_data.get("severity"))
            tags.extend(otx_data.get("tags", []))
            for f in otx_data.get("malware_families", []):
                malware_fams.append(f)
            incoming_cat = str(otx_data.get("threat_category") or "").strip()
            if incoming_cat and incoming_cat.lower() not in GENERIC_THREAT_CATEGORIES:
                ioc.enrichment.threat_category = incoming_cat
            if otx_data.get("last_reported"):
                ts = parse_timestamp_safe(otx_data["last_reported"])
                if ts and (not ioc.enrichment.last_reported or ts > ioc.enrichment.last_reported):
                    ioc.enrichment.last_reported = ts
    except Exception as e:
        logger.warning(f"AlienVault OTX enrichment query failed for indicator: {type(e).__name__}")

    # 4. Query Feodo Tracker if IP (cache/fallback-only lookup)
    if ioc.ioc_type.value == "ip":
        try:
            feodo_data = await cti_registry.feodotracker.query_indicator(ioc.value, "ip")
            if feodo_data:
                provider_origin = feodo_data.get("data_origin")
                if provider_origin == "live_api" or provider_origin == DataOrigin.LIVE_API:
                    successful_live_providers.append("Feodo Tracker (abuse.ch)")
                elif provider_origin == "cached_feed" or provider_origin == DataOrigin.CACHED_FEED:
                    cached_hit_providers.append("Feodo Tracker (abuse.ch)")
                sources.append("Feodo Tracker (abuse.ch)")
                if feodo_data.get("reputation_score") is not None:
                    reputation_scores.append(float(feodo_data["reputation_score"]))
                if feodo_data.get("confidence") is not None:
                    confidence_scores.append(float(feodo_data["confidence"]))
                if feodo_data.get("severity") is not None:
                    reported_severities.append(feodo_data.get("severity"))
                tags.extend(feodo_data.get("tags", []))
                for f in feodo_data.get("malware_families", []):
                    malware_fams.append(f)
                if feodo_data.get("country") and not ioc.enrichment.country:
                    ioc.enrichment.country = feodo_data["country"]
                if feodo_data.get("asn") and not ioc.enrichment.asn:
                    ioc.enrichment.asn = str(feodo_data["asn"])
                if feodo_data.get("isp") and not ioc.enrichment.isp:
                    ioc.enrichment.isp = str(feodo_data["isp"])
        except Exception as e:
            logger.warning(f"Feodo Tracker query failed for indicator: {type(e).__name__}")

    # 5. Query URLhaus
    try:
        urlhaus_data = await cti_registry.urlhaus.query_indicator(ioc.value, ioc.ioc_type.value)
        if urlhaus_data:
            provider_origin = urlhaus_data.get("data_origin")
            if provider_origin == "live_api" or provider_origin == DataOrigin.LIVE_API:
                successful_live_providers.append("URLhaus (abuse.ch)")
            elif provider_origin == "cached_feed" or provider_origin == DataOrigin.CACHED_FEED:
                cached_hit_providers.append("URLhaus (abuse.ch)")
            sources.append("URLhaus (abuse.ch)")
            if urlhaus_data.get("reputation_score") is not None:
                reputation_scores.append(float(urlhaus_data["reputation_score"]))
            if urlhaus_data.get("confidence") is not None:
                confidence_scores.append(float(urlhaus_data["confidence"]))
            if urlhaus_data.get("severity") is not None:
                reported_severities.append(urlhaus_data.get("severity"))
            tags.extend(urlhaus_data.get("tags", []))
            for f in urlhaus_data.get("malware_families", []):
                malware_fams.append(f)
    except Exception as e:
        logger.warning(f"URLhaus query failed for indicator: {type(e).__name__}")

    # Upgrade provenance strictly by evidence hierarchy: live_api > cached_feed > curated_fallback > synthetic
    if successful_live_providers:
        ioc.data_origin = DataOrigin.LIVE_API
        ioc.enrichment.data_origin = DataOrigin.LIVE_API
        ioc.is_simulated = False
        ioc.enrichment.is_simulated = False
    elif cached_hit_providers and ioc.data_origin in (DataOrigin.CURATED_FALLBACK, DataOrigin.SYNTHETIC):
        ioc.data_origin = DataOrigin.CACHED_FEED
        ioc.enrichment.data_origin = DataOrigin.CACHED_FEED
        ioc.is_simulated = False
        ioc.enrichment.is_simulated = False

    # Average provider confidence/reputation when actually reported; preserve existing verified values (or None) otherwise
    if confidence_scores:
        avg_conf = round(sum(confidence_scores) / len(confidence_scores), 2)
        if ioc.confidence is not None:
            ioc.confidence = max(float(ioc.confidence), avg_conf)
        else:
            ioc.confidence = avg_conf

    if reputation_scores:
        avg_rep = round(sum(reputation_scores) / len(reputation_scores), 2)
        if ioc.enrichment.reputation_score is not None:
            ioc.enrichment.reputation_score = max(float(ioc.enrichment.reputation_score), avg_rep)
        else:
            ioc.enrichment.reputation_score = avg_rep

    for raw_sev in reported_severities:
        parsed_sev = _parse_optional_severity(raw_sev)
        if parsed_sev is not None:
            ioc.raw_severity = max_severity_tier(ioc.raw_severity, parsed_sev)

    ioc.sources = _merge_unique_strings(ioc.sources or [], sources)
    if ioc.sources:
        ioc.source = max(ioc.sources, key=lambda s: (SOURCE_RELIABILITY_MAP.get(s, 0.50), s))
    ioc.enrichment.malware_families = _merge_unique_strings(ioc.enrichment.malware_families or [], malware_fams)
    ioc.tags = _merge_unique_strings(ioc.tags or [], tags)
    ioc.updated_at = datetime.utcnow()
    return ioc
