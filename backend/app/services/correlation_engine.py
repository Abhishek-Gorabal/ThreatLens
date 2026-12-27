import logging
import asyncio
import os
import uuid
from typing import List, Dict, Any, Optional, Set, Tuple
from datetime import datetime, timedelta, timezone


def _to_utc_naive(dt: datetime) -> datetime:
    """Normalize a datetime to naive UTC so comparisons and UTC formatting stay consistent."""
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt
from app.models.ioc import IOCItem, IOCType
from app.models.alert import TelemetryLog
from app.models.correlation import CorrelationResult, CorrelatedNode, CorrelatedLink
from app.database import (
    ResilientCollection,
    get_collection,
    build_id_filter,
    find_existing_ioc,
    get_ioc_canonical_lock,
    persist_ioc_and_correlation_atomically,
)
from app.services.ml_detector import ml_detector
from app.services.normalization import canonicalize_ioc_value
from app.services.risk_scorer import calculate_risk_score
from app.config import settings

logger = logging.getLogger("threatlens.correlation")

_CORRELATION_TELEMETRY_PROJECTION = {
    "_id": 1,
    "timestamp": 1,
    "source_type": 1,
    "src_ip": 1,
    "dst_ip": 1,
    "domain": 1,
    "url": 1,
    "file_hash": 1,
    "host_name": 1,
}


class _TelemetryCorrelationIndex:
    """Pre-canonicalized index over a telemetry batch for global correlation.

    Preserves exact semantics of CorrelationEngine.correlate_ioc_with_telemetry():
    - IP: RFC 5952 canonical equality against dst_ip or src_ip (empty string when falsy),
      recording each log position at most once per IP key.
    - Domain: substring match (`ioc_canon in domain_canon`) for logs with truthy `log.domain`.
    - URL: exact or substring match (`url_canon == ioc_canon or ioc_canon in url_canon`)
      for logs with truthy `log.url`, preserving path/query/fragment case.
    - Hash (md5/sha1/sha256): `log.file_hash.strip().lower() == ioc_canon` (no defang clean)
      for logs with truthy `log.file_hash`.
    - Stores ascending positional indices so duplicate telemetry entries and ordering match
      the unindexed linear scan exactly.
    """

    def __init__(self, telemetry_logs: List[TelemetryLog]):
        self.logs = telemetry_logs
        self.ip_index: Dict[str, List[int]] = {}
        self.hash_index: Dict[str, List[int]] = {}
        self.domain_entries: List[Tuple[str, int]] = []
        self.url_entries: List[Tuple[str, int]] = []

        for idx, log in enumerate(telemetry_logs):
            dst_c = canonicalize_ioc_value(log.dst_ip, IOCType.IP) if log.dst_ip else ""
            src_c = canonicalize_ioc_value(log.src_ip, IOCType.IP) if log.src_ip else ""
            self.ip_index.setdefault(dst_c, []).append(idx)
            if src_c != dst_c:
                self.ip_index.setdefault(src_c, []).append(idx)

            if log.domain:
                self.domain_entries.append((canonicalize_ioc_value(log.domain, IOCType.DOMAIN), idx))

            if log.url:
                self.url_entries.append((canonicalize_ioc_value(log.url, IOCType.URL), idx))

            if log.file_hash:
                self.hash_index.setdefault(log.file_hash.strip().lower(), []).append(idx)

    def match_logs(self, ioc_type_value: str, ioc_canon: str) -> List[TelemetryLog]:
        if ioc_type_value == "ip":
            return [self.logs[i] for i in self.ip_index.get(ioc_canon, ())]
        if ioc_type_value == "domain":
            return [self.logs[i] for dom_c, i in self.domain_entries if ioc_canon in dom_c]
        if ioc_type_value == "url":
            return [self.logs[i] for url_c, i in self.url_entries if url_c == ioc_canon or ioc_canon in url_c]
        if ioc_type_value in ("md5", "sha1", "sha256"):
            return [self.logs[i] for i in self.hash_index.get(ioc_canon, ())]
        return []


class IOCFastMatcher:
    """In-memory indexing for O(1) IOC matching during live telemetry ingestion."""
    def __init__(self):
        self.ip_index: Dict[str, IOCItem] = {}
        self.domain_index: Dict[str, IOCItem] = {}
        self.url_index: Dict[str, IOCItem] = {}
        self.hash_index: Dict[str, IOCItem] = {}
        self._last_refresh: Optional[datetime] = None
        self._cached_count: int = -1
        self._lock = asyncio.Lock()

    def invalidate(self):
        """Marks cached IOC matcher state stale so the next correlation call reloads from DB."""
        self._last_refresh = None
        self._cached_count = -1

    async def refresh(self, force: bool = False):
        async with self._lock:
            now = datetime.utcnow()
            iocs_col = get_collection("iocs")
            current_count = await iocs_col.count_documents({})
            if not force and self._last_refresh and current_count == self._cached_count and (now - self._last_refresh).total_seconds() < 30:
                return

            new_ip: Dict[str, IOCItem] = {}
            new_domain: Dict[str, IOCItem] = {}
            new_url: Dict[str, IOCItem] = {}
            new_hash: Dict[str, IOCItem] = {}

            batch_size = 500
            offset = 0
            while True:
                docs = await iocs_col.find().skip(offset).limit(batch_size).to_list(batch_size)
                if not docs:
                    break
                offset += len(docs)

                for d in docs:
                    try:
                        item = IOCItem(**d)
                        t = item.ioc_type.value
                        canon_key = item.canonical_value or canonicalize_ioc_value(item.value, item.ioc_type)
                        if t == "ip":
                            new_ip[canon_key] = item
                        elif t == "domain":
                            new_domain[canon_key] = item
                        elif t == "url":
                            new_url[canon_key] = item
                        elif t in ("md5", "sha1", "sha256"):
                            new_hash[canon_key] = item
                    except Exception as e:
                        logger.warning(f"Error parsing IOC in fast matcher: {e}")

            self.ip_index = new_ip
            self.domain_index = new_domain
            self.url_index = new_url
            self.hash_index = new_hash
            self._last_refresh = now
            self._cached_count = current_count
            logger.info(
                f"IOCFastMatcher refreshed: {len(new_ip)} IPs, {len(new_domain)} domains, "
                f"{len(new_url)} URLs, {len(new_hash)} hashes."
            )

    def match_event(self, log: TelemetryLog) -> List[IOCItem]:
        matches: List[IOCItem] = []
        # Check IP matches
        for ip in [log.dst_ip, log.src_ip]:
            if ip:
                ip_key = canonicalize_ioc_value(ip, IOCType.IP)
                if ip_key in self.ip_index:
                    matches.append(self.ip_index[ip_key])

        # Check Domain matches
        if log.domain:
            d_key = canonicalize_ioc_value(log.domain, IOCType.DOMAIN)
            if d_key in self.domain_index:
                matches.append(self.domain_index[d_key])
            else:
                for k, item in self.domain_index.items():
                    if d_key.endswith("." + k):
                        matches.append(item)

        # Check URL matches (scheme/host canonicalized, path/query case preserved)
        if log.url:
            u_canon = canonicalize_ioc_value(log.url, IOCType.URL)
            if u_canon in self.url_index:
                matches.append(self.url_index[u_canon])
            else:
                for k, item in self.url_index.items():
                    if k in u_canon:
                        matches.append(item)

        # Check Hash matches
        if log.file_hash:
            h_lower = log.file_hash.strip().lower()
            if h_lower in self.hash_index:
                matches.append(self.hash_index[h_lower])

        # Deduplicate matches by IOC value
        unique_matches: Dict[str, IOCItem] = {}
        for m in matches:
            unique_matches[m.value] = m
        return list(unique_matches.values())


class CorrelationEngine:
    def __init__(self):
        self.time_window_hours = 48
        self.fast_matcher = IOCFastMatcher()
        self._ioc_locks: Dict[str, asyncio.Lock] = {}
        self._locks_mutex = asyncio.Lock()

    async def _get_ioc_lock(self, ioc_value: str) -> asyncio.Lock:
        async with self._locks_mutex:
            if ioc_value not in self._ioc_locks:
                self._ioc_locks[ioc_value] = asyncio.Lock()
            return self._ioc_locks[ioc_value]

    async def correlate_ioc_with_telemetry(
        self,
        ioc: IOCItem,
        telemetry_logs: Optional[List[TelemetryLog]] = None,
        telemetry_index: Optional[_TelemetryCorrelationIndex] = None,
    ) -> Optional[CorrelationResult]:
        """Correlates a specific IOC item against recent network and endpoint telemetry."""
        if telemetry_index is not None:
            if telemetry_logs is None:
                telemetry_logs = telemetry_index.logs
        elif telemetry_logs is None:
            telemetry_col = get_collection("telemetry")
            scan_limit = settings.CORRELATION_TELEMETRY_SCAN_LIMIT
            logs_cursor = (
                telemetry_col.find({}, _CORRELATION_TELEMETRY_PROJECTION)
                .sort("timestamp", -1)
                .limit(scan_limit)
            )
            raw_logs = await logs_cursor.to_list(scan_limit)
            telemetry_logs = [TelemetryLog(**log) for log in raw_logs]

        matched_logs: List[TelemetryLog] = []
        affected_hosts = set()
        ioc_canon = canonicalize_ioc_value(ioc.value, ioc.ioc_type)

        if telemetry_index is not None:
            matched_logs = telemetry_index.match_logs(ioc.ioc_type.value, ioc_canon)
            for log in matched_logs:
                if log.host_name:
                    affected_hosts.add(log.host_name)
                elif log.src_ip:
                    affected_hosts.add(f"host-{log.src_ip}")
        else:
            for log in telemetry_logs:
                match = False
                if ioc.ioc_type.value == "ip":
                    dst_c = canonicalize_ioc_value(log.dst_ip, IOCType.IP) if log.dst_ip else ""
                    src_c = canonicalize_ioc_value(log.src_ip, IOCType.IP) if log.src_ip else ""
                    if dst_c == ioc_canon or src_c == ioc_canon:
                        match = True
                elif ioc.ioc_type.value == "domain":
                    if log.domain and ioc_canon in canonicalize_ioc_value(log.domain, IOCType.DOMAIN):
                        match = True
                elif ioc.ioc_type.value == "url":
                    if log.url:
                        url_canon = canonicalize_ioc_value(log.url, IOCType.URL)
                        if url_canon == ioc_canon or ioc_canon in url_canon:
                            match = True
                elif ioc.ioc_type.value in ("md5", "sha1", "sha256"):
                    if log.file_hash and log.file_hash.strip().lower() == ioc_canon:
                        match = True

                if match:
                    matched_logs.append(log)
                    if log.host_name:
                        affected_hosts.add(log.host_name)
                    elif log.src_ip:
                        affected_hosts.add(f"host-{log.src_ip}")

        if not matched_logs:
            return None

        host_count = len(affected_hosts)
        event_count = len(matched_logs)
        correlation_strength = min(100.0, 30.0 + (host_count * 15.0) + (min(event_count, 10) * 4.0))
        ml_anomaly, _ = ml_detector.evaluate_threat_pattern(
            ioc=ioc,
            correlated_events_count=event_count,
            affected_hosts_count=host_count,
        )
        computed_risk = calculate_risk_score(
            ioc_item=ioc,
            correlation_strength=correlation_strength,
            ml_anomaly_score=ml_anomaly,
        )

        # Build Graph Representation
        nodes: List[CorrelatedNode] = []
        links: List[CorrelatedLink] = []

        ioc_node_id = f"ioc_{ioc.value}"
        nodes.append(CorrelatedNode(
            id=ioc_node_id,
            label=f"{ioc.ioc_type.value.upper()}: {ioc.value}",
            node_type="ioc",
            severity=ioc.severity.value,
            details={"source": ioc.source, "confidence": ioc.confidence}
        ))

        for host in affected_hosts:
            host_node_id = f"host_{host}"
            nodes.append(CorrelatedNode(
                id=host_node_id,
                label=f"Host: {host}",
                node_type="host",
                severity="HIGH" if event_count > 3 else "MEDIUM",
                details={"host_name": host}
            ))
            links.append(CorrelatedLink(
                source=ioc_node_id,
                target=host_node_id,
                relationship="communicates_with",
                weight=min(5.0, 1.0 + (event_count * 0.5))
            ))

        mitre_tactics = []
        mitre_techniques = []
        for mapping in ioc.mitre_mappings:
            mitre_tactics.append(mapping.tactic)
            mitre_techniques.append(f"{mapping.technique_id} - {mapping.technique}")
            tech_node_id = f"mitre_{mapping.technique_id}"
            nodes.append(CorrelatedNode(
                id=tech_node_id,
                label=f"ATT&CK {mapping.technique_id}",
                node_type="mitre_technique",
                severity="HIGH",
                details={"technique": mapping.technique, "tactic": mapping.tactic}
            ))
            links.append(CorrelatedLink(
                source=ioc_node_id,
                target=tech_node_id,
                relationship="maps_to",
                weight=2.0
            ))

        min_time = min(_to_utc_naive(l.timestamp) for l in matched_logs)
        max_time = max(_to_utc_naive(l.timestamp) for l in matched_logs)
        incident_id = f"INC-{int(datetime.utcnow().timestamp())}-{ioc.value[:6]}"
        explanation = (
            f"Indicator '{ioc.value}' ({ioc.ioc_type.value}) from {ioc.source} correlated with {event_count} "
            f"local network telemetry events across {host_count} distinct internal endpoint(s) "
            f"between {min_time.strftime('%Y-%m-%d %H:%M')} and {max_time.strftime('%Y-%m-%d %H:%M')} UTC. "
            f"Correlation strength assessed at {correlation_strength:.1f}%."
        )

        result = CorrelationResult(
            incident_id=incident_id,
            title=f"Correlated Threat Activity: {ioc.value} [{ioc.enrichment.threat_category}]",
            ioc_id=str(ioc.id or ioc.value),
            ioc_value=ioc.value,
            ioc_type=ioc.ioc_type.value,
            observed_time_window_start=min_time,
            observed_time_window_end=max_time,
            matched_events_count=event_count,
            matched_telemetry_ids=[str(l.id or f"log-{i}") for i, l in enumerate(matched_logs[:50])],
            affected_hosts=list(affected_hosts),
            correlation_strength=correlation_strength,
            mitre_tactics=list(set(mitre_tactics)),
            mitre_techniques=list(set(mitre_techniques)),
            explanation=explanation,
            risk_score=computed_risk.final_score,
            severity=computed_risk.severity_label.value,
            nodes=nodes,
            links=links,
            is_simulated=ioc.is_simulated or any(l.is_simulated for l in matched_logs)
        )
        return result

    async def _find_existing_correlation(self, correlations_col: Any, ioc: IOCItem) -> Optional[Dict[str, Any]]:
        doc = await correlations_col.find_one({"ioc_value": ioc.value})
        if not doc and ioc.canonical_value and ioc.canonical_value != ioc.value:
            doc = await correlations_col.find_one({"ioc_value": ioc.canonical_value})
        if not doc and ioc.id:
            doc = await correlations_col.find_one({"ioc_id": str(ioc.id)})
        return doc

    async def process_live_telemetry_event(self, log: TelemetryLog) -> List[CorrelationResult]:
        """Correlates a single live telemetry event against IOC fast index, updates graph and recalculates risk atomically."""
        await self.fast_matcher.refresh()
        matched_iocs = self.fast_matcher.match_event(log)

        telemetry_col = get_collection("telemetry")
        iocs_col = get_collection("iocs")
        correlations_col = get_collection("correlations")

        if not matched_iocs:
            if log.event_hash:
                await telemetry_col.update_one(
                    {"event_hash": log.event_hash},
                    {"$set": {"correlation_status": "processed"}}
                )
            elif log.id:
                await telemetry_col.update_one(
                    {"_id": build_id_filter(log.id)},
                    {"$set": {"correlation_status": "processed"}}
                )
            return []

        results: List[CorrelationResult] = []
        log_id_str = str(log.id or log.event_hash or f"telemetry-{int(datetime.utcnow().timestamp())}")

        for cached_ioc in matched_iocs:
            canon = cached_ioc.canonical_value or canonicalize_ioc_value(cached_ioc.value, cached_ioc.ioc_type)
            async with get_ioc_canonical_lock(canon):
                fresh_doc = await find_existing_ioc(iocs_col, cached_ioc.value, cached_ioc.ioc_type)
                ioc = IOCItem(**fresh_doc) if fresh_doc else cached_ioc

                existing_doc = await self._find_existing_correlation(correlations_col, ioc)
                existing = CorrelationResult(**existing_doc) if existing_doc else None

                # Union merge matched telemetry IDs (idempotent, avoids duplicate inflation)
                log_ts = _to_utc_naive(log.timestamp)
                if existing:
                    merged_ids = list(dict.fromkeys(existing.matched_telemetry_ids + [log_id_str]))
                    affected_hosts = set(existing.affected_hosts)
                    earliest_ts = min(_to_utc_naive(existing.observed_time_window_start), log_ts)
                    latest_ts = max(_to_utc_naive(existing.observed_time_window_end), log_ts)
                else:
                    merged_ids = [log_id_str]
                    affected_hosts = set()
                    earliest_ts = log_ts
                    latest_ts = log_ts

                if log.host_name:
                    affected_hosts.add(log.host_name)
                elif log.src_ip:
                    affected_hosts.add(f"host-{log.src_ip}")

                host_count = len(affected_hosts)
                event_count = len(merged_ids)

                correlation_strength = min(100.0, 30.0 + (host_count * 15.0) + (min(event_count, 10) * 4.0))

                ml_anomaly, _ = ml_detector.evaluate_threat_pattern(
                    ioc=ioc,
                    correlated_events_count=event_count,
                    affected_hosts_count=host_count
                )

                new_risk = calculate_risk_score(
                    ioc_item=ioc,
                    correlation_strength=correlation_strength,
                    ml_anomaly_score=ml_anomaly
                )

                # Build nodes and links using authoritative updated risk severity
                nodes: List[CorrelatedNode] = []
                links: List[CorrelatedLink] = []

                ioc_node_id = f"ioc_{ioc.value}"
                nodes.append(CorrelatedNode(
                    id=ioc_node_id,
                    label=f"{ioc.ioc_type.value.upper()}: {ioc.value}",
                    node_type="ioc",
                    severity=new_risk.severity_label.value,
                    details={"source": ioc.source, "confidence": ioc.confidence}
                ))

                for host in affected_hosts:
                    host_node_id = f"host_{host}"
                    nodes.append(CorrelatedNode(
                        id=host_node_id,
                        label=f"Host: {host}",
                        node_type="host",
                        severity="HIGH" if event_count > 3 else "MEDIUM",
                        details={"host_name": host}
                    ))
                    links.append(CorrelatedLink(
                        source=ioc_node_id,
                        target=host_node_id,
                        relationship="communicates_with",
                        weight=min(5.0, 1.0 + (event_count * 0.5))
                    ))

                mitre_tactics = []
                mitre_techniques = []
                for mapping in ioc.mitre_mappings:
                    mitre_tactics.append(mapping.tactic)
                    mitre_techniques.append(f"{mapping.technique_id} - {mapping.technique}")
                    tech_node_id = f"mitre_{mapping.technique_id}"
                    nodes.append(CorrelatedNode(
                        id=tech_node_id,
                        label=f"ATT&CK {mapping.technique_id}",
                        node_type="mitre_technique",
                        severity="HIGH",
                        details={"technique": mapping.technique, "tactic": mapping.tactic}
                    ))
                    links.append(CorrelatedLink(
                        source=ioc_node_id,
                        target=tech_node_id,
                        relationship="maps_to",
                        weight=2.0
                    ))

                incident_id = existing.incident_id if existing else f"INC-{int(datetime.utcnow().timestamp())}-{ioc.value[:6]}"
                explanation = (
                    f"Indicator '{ioc.value}' ({ioc.ioc_type.value}) from {ioc.source} correlated with {event_count} "
                    f"local network telemetry events across {host_count} distinct internal endpoint(s) "
                    f"between {earliest_ts.strftime('%Y-%m-%d %H:%M')} and {latest_ts.strftime('%Y-%m-%d %H:%M')} UTC. "
                    f"Correlation strength assessed at {correlation_strength:.1f}%."
                )

                result = CorrelationResult(
                    incident_id=incident_id,
                    title=f"Correlated Threat Activity: {ioc.value} [{ioc.enrichment.threat_category}]",
                    ioc_id=str(ioc.id or ioc.value),
                    ioc_value=ioc.value,
                    ioc_type=ioc.ioc_type.value,
                    observed_time_window_start=earliest_ts,
                    observed_time_window_end=latest_ts,
                    matched_events_count=event_count,
                    matched_telemetry_ids=merged_ids[:50],
                    affected_hosts=list(affected_hosts),
                    correlation_strength=correlation_strength,
                    mitre_tactics=list(set(mitre_tactics)),
                    mitre_techniques=list(set(mitre_techniques)),
                    explanation=explanation,
                    risk_score=new_risk.final_score,
                    severity=new_risk.severity_label.value,
                    nodes=nodes,
                    links=links,
                    is_simulated=ioc.is_simulated or log.is_simulated
                )

                if existing and existing.id:
                    result.id = str(existing.id)
                update_payload = result.model_dump(by_alias=True)
                update_payload.pop("_id", None)

                ioc_filter = {"_id": build_id_filter(fresh_doc["_id"])} if fresh_doc and fresh_doc.get("_id") else {"value": ioc.value}
                corr_filter = {"_id": build_id_filter(existing.id)} if existing and existing.id else {"ioc_value": ioc.value}
                saved_corr_id = await persist_ioc_and_correlation_atomically(
                    iocs_col=iocs_col,
                    ioc_filter=ioc_filter,
                    ioc_set={
                        "risk": new_risk.model_dump(mode="json"),
                        "severity": new_risk.severity_label.value,
                        "updated_at": datetime.utcnow(),
                    },
                    corr_col=correlations_col,
                    corr_filter=corr_filter,
                    corr_set=update_payload,
                )
                if not result.id and saved_corr_id:
                    result.id = saved_corr_id
                results.append(result)

        if log.event_hash:
            await telemetry_col.update_one(
                {"event_hash": log.event_hash},
                {"$set": {"correlation_status": "processed"}}
            )
        elif log.id:
            await telemetry_col.update_one(
                {"_id": build_id_filter(log.id)},
                {"$set": {"correlation_status": "processed"}}
            )

        return results

    async def run_global_correlation(self) -> List[CorrelationResult]:
        """Runs correlation across all active IOCs (batched) against the recent telemetry scan window."""
        iocs_col = get_collection("iocs")
        results_col = get_collection("correlations")
        telemetry_col = get_collection("telemetry")

        scan_limit = settings.CORRELATION_TELEMETRY_SCAN_LIMIT
        raw_logs = (
            await telemetry_col.find({}, _CORRELATION_TELEMETRY_PROJECTION)
            .sort("timestamp", -1)
            .limit(scan_limit)
            .to_list(scan_limit)
        )
        logs = [TelemetryLog(**l) for l in raw_logs]
        telemetry_index = _TelemetryCorrelationIndex(logs)

        correlated_results: List[CorrelationResult] = []
        any_persisted = False
        batch_size = 200
        offset = 0
        try:
            while True:
                ioc_docs = await iocs_col.find().skip(offset).limit(batch_size).to_list(batch_size)
                if not ioc_docs:
                    break
                offset += len(ioc_docs)

                for doc in ioc_docs:
                    snapshot_ioc = IOCItem(**doc)
                    canon = snapshot_ioc.canonical_value or canonicalize_ioc_value(snapshot_ioc.value, snapshot_ioc.ioc_type)
                    async with get_ioc_canonical_lock(canon):
                        fresh_doc = await find_existing_ioc(iocs_col, snapshot_ioc.value, snapshot_ioc.ioc_type)
                        ioc = IOCItem(**fresh_doc) if fresh_doc else snapshot_ioc
                        res = await self.correlate_ioc_with_telemetry(
                            ioc,
                            telemetry_logs=logs,
                            telemetry_index=telemetry_index,
                        )
                        if not res:
                            continue

                        existing_corr = await self._find_existing_correlation(results_col, ioc)
                        if existing_corr:
                            existing_obj = CorrelationResult(**existing_corr)
                            if existing_obj.id:
                                res.id = str(existing_obj.id)
                            res.incident_id = existing_obj.incident_id
                            # Preserve any concurrently added telemetry IDs, hosts, or wider observation window
                            merged_ids = list(dict.fromkeys(existing_obj.matched_telemetry_ids + res.matched_telemetry_ids))
                            merged_hosts = list(dict.fromkeys(existing_obj.affected_hosts + res.affected_hosts))
                            res.matched_telemetry_ids = merged_ids[:50]
                            res.affected_hosts = merged_hosts
                            res.matched_events_count = max(len(merged_ids), res.matched_events_count, existing_obj.matched_events_count)
                            res.observed_time_window_start = min(
                                _to_utc_naive(existing_obj.observed_time_window_start),
                                _to_utc_naive(res.observed_time_window_start),
                            )
                            res.observed_time_window_end = max(
                                _to_utc_naive(existing_obj.observed_time_window_end),
                                _to_utc_naive(res.observed_time_window_end),
                            )
                            res.correlation_strength = min(
                                100.0,
                                30.0 + (len(res.affected_hosts) * 15.0) + (min(res.matched_events_count, 10) * 4.0),
                            )
                            res.explanation = (
                                f"Indicator '{ioc.value}' ({ioc.ioc_type.value}) from {ioc.source} correlated with "
                                f"{res.matched_events_count} local network telemetry events across {len(res.affected_hosts)} "
                                f"distinct internal endpoint(s) between {res.observed_time_window_start.strftime('%Y-%m-%d %H:%M')} "
                                f"and {res.observed_time_window_end.strftime('%Y-%m-%d %H:%M')} UTC. "
                                f"Correlation strength assessed at {res.correlation_strength:.1f}%."
                            )

                        ml_anomaly, _ = ml_detector.evaluate_threat_pattern(
                            ioc, res.matched_events_count, len(res.affected_hosts)
                        )
                        new_risk = calculate_risk_score(
                            ioc, correlation_strength=res.correlation_strength, ml_anomaly_score=ml_anomaly
                        )
                        res.risk_score = new_risk.final_score
                        res.severity = new_risk.severity_label.value
                        for node in res.nodes:
                            if node.node_type == "ioc":
                                node.severity = new_risk.severity_label.value

                        update_payload = res.model_dump(by_alias=True)
                        update_payload.pop("_id", None)
                        ioc_filter = {"_id": build_id_filter(fresh_doc["_id"])} if fresh_doc and fresh_doc.get("_id") else {"value": ioc.value}
                        corr_filter = {"_id": build_id_filter(existing_corr["_id"])} if existing_corr and existing_corr.get("_id") else {"ioc_value": res.ioc_value}
                        saved_corr_id = await persist_ioc_and_correlation_atomically(
                            iocs_col=iocs_col,
                            ioc_filter=ioc_filter,
                            ioc_set={
                                "risk": new_risk.model_dump(mode="json"),
                                "severity": new_risk.severity_label.value,
                                "updated_at": datetime.utcnow(),
                            },
                            corr_col=results_col,
                            corr_filter=corr_filter,
                            corr_set=update_payload,
                            flush_mirror=False,
                        )
                        any_persisted = True
                        if not res.id and saved_corr_id:
                            res.id = saved_corr_id
                        correlated_results.append(res)
        finally:
            if any_persisted:
                for col in (iocs_col, results_col):
                    if isinstance(col, ResilientCollection):
                        try:
                            col.sync_json_mirror()
                        except Exception as flush_err:
                            logger.warning(
                                f"Deferred JSON mirror flush failed for collection '{col.name}': {flush_err}"
                            )
        return correlated_results


class _ReconcilerStopAwaitable:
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
                    logger.warning(f"Error during reconciler task cancellation: {e}")
        return _wait().__await__()


class TelemetryReconciler:
    """Background worker reconciling pending and retrying telemetry events with lease fencing and quarantine."""
    def __init__(self):
        self._running = False
        self._task: Optional[asyncio.Task] = None
        self._worker_id = f"reconciler-{os.getpid()}-{uuid.uuid4().hex[:6]}"

    async def start(self, interval_seconds: int = 60):
        if self._running:
            logger.warning("TelemetryReconciler is already running. Ignoring duplicate start call.")
            return
        self._running = True
        try:
            self._task = asyncio.current_task()
        except RuntimeError:
            pass
        logger.info(f"Starting TelemetryReconciler (worker_id={self._worker_id}, interval={interval_seconds}s)...")
        try:
            while self._running:
                try:
                    await self.reconcile_once()
                except asyncio.CancelledError:
                    break
                except Exception as e:
                    logger.error(f"Error in TelemetryReconciler cycle: {e}")
                try:
                    await asyncio.sleep(interval_seconds)
                except asyncio.CancelledError:
                    break
        except asyncio.CancelledError:
            logger.info("TelemetryReconciler received cancellation request.")
        finally:
            self._running = False

    def stop(self, timeout: float = 5.0) -> _ReconcilerStopAwaitable:
        self._running = False
        task = self._task
        if task and not task.done():
            task.cancel()
        self._task = None
        logger.info("TelemetryReconciler stopped.")
        return _ReconcilerStopAwaitable(task, timeout)

    async def reconcile_once(self) -> int:
        telemetry_col = get_collection("telemetry")
        now_utc = datetime.utcnow()
        lease_timeout = timedelta(seconds=settings.RECONCILER_LOCK_TIMEOUT_SECONDS)
        reconciled_count = 0

        # Step 1: Quarantine expired or unclaimed events that have reached or exceeded MAX_ATTEMPTS
        quarantine_filter = {
            "correlation_status": {"$in": ["pending", "retrying"]},
            "correlation_attempts": {"$gte": settings.RECONCILER_MAX_ATTEMPTS},
            "$or": [
                {"claimed_until": None},
                {"claimed_until": {"$lt": now_utc}}
            ]
        }
        cursor = telemetry_col.find(quarantine_filter)
        stale_expired = await cursor.to_list(100) if hasattr(cursor, "to_list") else await cursor
        for item in stale_expired:
            await telemetry_col.update_one(
                {"_id": item["_id"]},
                {
                    "$set": {
                        "correlation_status": "correlation_failed",
                        "correlation_error": f"Exceeded maximum reconciliation attempts ({settings.RECONCILER_MAX_ATTEMPTS})",
                        "claimed_by": None,
                        "claimed_until": None,
                        "lease_token": None
                    }
                }
            )

        # Step 2: Claim and reconcile pending/retrying events within attempt limit
        while self._running:
            now_claim = datetime.utcnow()
            claimed_until = now_claim + lease_timeout
            lease_token = str(uuid.uuid4())
            claimed = await telemetry_col.find_one_and_update(
                filter={
                    "correlation_status": {"$in": ["pending", "retrying"]},
                    "correlation_attempts": {"$lt": settings.RECONCILER_MAX_ATTEMPTS},
                    "$or": [
                        {"claimed_until": None},
                        {"claimed_until": {"$lt": now_claim}}
                    ]
                },
                update={
                    "$set": {
                        "correlation_status": "retrying",
                        "claimed_by": self._worker_id,
                        "claimed_until": claimed_until,
                        "lease_token": lease_token
                    },
                    "$inc": {"correlation_attempts": 1}
                },
                return_document=True
            )

            if not claimed:
                break

            try:
                now_check = datetime.utcnow()
                claim_time = claimed.get("claimed_until")
                if claim_time and claim_time.tzinfo is not None:
                    claim_time = claim_time.replace(tzinfo=None)
                if claimed.get("claimed_by") != self._worker_id or (claim_time and claim_time < now_check):
                    logger.warning(
                        f"Worker {self._worker_id} lease expired before processing event {claimed.get('event_hash')}. "
                        "Discarding stale run."
                    )
                    continue

                log_obj = TelemetryLog(**claimed)
                await correlation_engine.process_live_telemetry_event(log_obj)

                # Lease fencing on completion: only update if lease_token and claimed_by still match
                await telemetry_col.update_one(
                    {
                        "_id": claimed["_id"],
                        "lease_token": lease_token,
                        "claimed_by": self._worker_id
                    },
                    {
                        "$set": {
                            "correlation_status": "processed",
                            "claimed_by": None,
                            "claimed_until": None,
                            "lease_token": None
                        }
                    }
                )
                reconciled_count += 1
            except Exception as err:
                logger.error(f"Failed to reconcile telemetry event {claimed.get('_id')}: {err}")
                attempts = claimed.get("correlation_attempts", 1)
                new_status = "correlation_failed" if attempts >= settings.RECONCILER_MAX_ATTEMPTS else "retrying"
                err_msg = str(err) if attempts >= settings.RECONCILER_MAX_ATTEMPTS else None

                fail_update: Dict[str, Any] = {
                    "correlation_status": new_status,
                    "claimed_by": None,
                    "claimed_until": None,
                    "lease_token": None
                }
                if err_msg:
                    fail_update["correlation_error"] = err_msg

                # Lease fencing on failure: only update if lease_token and claimed_by still match
                await telemetry_col.update_one(
                    {
                        "_id": claimed["_id"],
                        "lease_token": lease_token,
                        "claimed_by": self._worker_id
                    },
                    {"$set": fail_update}
                )
        if reconciled_count > 0:
            try:
                from app.services.telemetry_broadcaster import telemetry_broadcaster
                await telemetry_broadcaster.broadcast({
                    "type": "reconciler_processed",
                    "reconciled_count": reconciled_count
                })
            except Exception as e:
                logger.warning(f"Telemetry reconciler broadcast failed: {e}")
        return reconciled_count


correlation_engine = CorrelationEngine()
telemetry_reconciler = TelemetryReconciler()
