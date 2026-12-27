"""
Phase 1 parity and complexity tests for _TelemetryCorrelationIndex.
Proves exact semantic and output parity between unindexed linear matching and
the pre-canonicalized telemetry index across IPv4, IPv6, domains, URLs, hashes,
duplicates, ordering, truncation, and edge cases.
"""

from datetime import datetime, timedelta, timezone
from typing import List, Optional

import pytest

import app.services.correlation_engine as corr_mod
from app.database import get_collection
from app.models.alert import TelemetryLog, TelemetrySourceType
from app.models.correlation import CorrelationResult
from app.models.ioc import IOCItem, IOCType, MitreReference, ThreatSeverity
from app.services.correlation_engine import CorrelationEngine, _TelemetryCorrelationIndex
from app.services.normalization import canonicalize_ioc_value, normalize_raw_indicator


def _make_log(
    idx: int,
    *,
    log_id: Optional[str] = None,
    src_ip: str = "10.0.0.1",
    dst_ip: str = "8.8.8.8",
    domain: Optional[str] = None,
    url: Optional[str] = None,
    file_hash: Optional[str] = None,
    host_name: Optional[str] = "ws-01",
    is_simulated: bool = False,
    ts: Optional[datetime] = None,
) -> TelemetryLog:
    base_ts = ts or (datetime(2026, 11, 18, 12, 0, 0, tzinfo=timezone.utc) + timedelta(minutes=idx))
    return TelemetryLog(
        _id=log_id,
        timestamp=base_ts,
        source_type=TelemetrySourceType.FIREWALL,
        src_ip=src_ip,
        dst_ip=dst_ip,
        domain=domain,
        url=url,
        file_hash=file_hash,
        host_name=host_name,
        is_simulated=is_simulated,
    )


def _assert_correlation_parity(
    baseline: Optional[CorrelationResult],
    indexed: Optional[CorrelationResult],
) -> None:
    if baseline is None:
        assert indexed is None
        return
    assert indexed is not None

    # Exact deterministic fields
    assert indexed.title == baseline.title
    assert indexed.ioc_id == baseline.ioc_id
    assert indexed.ioc_value == baseline.ioc_value
    assert indexed.ioc_type == baseline.ioc_type
    assert indexed.observed_time_window_start == baseline.observed_time_window_start
    assert indexed.observed_time_window_end == baseline.observed_time_window_end
    assert indexed.matched_events_count == baseline.matched_events_count
    assert indexed.matched_telemetry_ids == baseline.matched_telemetry_ids
    assert indexed.correlation_strength == baseline.correlation_strength
    assert indexed.explanation == baseline.explanation
    assert indexed.risk_score == baseline.risk_score
    assert indexed.severity == baseline.severity
    assert indexed.is_simulated == baseline.is_simulated

    # Set-backed fields (Python set iteration order is randomized)
    assert set(indexed.affected_hosts) == set(baseline.affected_hosts)
    assert set(indexed.mitre_tactics) == set(baseline.mitre_tactics)
    assert set(indexed.mitre_techniques) == set(baseline.mitre_techniques)

    base_nodes = sorted((n.id, n.label, n.node_type, n.severity, tuple(sorted(n.details.items()))) for n in baseline.nodes)
    idx_nodes = sorted((n.id, n.label, n.node_type, n.severity, tuple(sorted(n.details.items()))) for n in indexed.nodes)
    assert idx_nodes == base_nodes

    base_links = sorted((l.source, l.target, l.relationship, l.weight) for l in baseline.links)
    idx_links = sorted((l.source, l.target, l.relationship, l.weight) for l in indexed.links)
    assert idx_links == base_links

    # incident_id embeds int(utc_now.timestamp()), so assert identical suffix after timestamp
    assert indexed.incident_id.split("-", 2)[0] == baseline.incident_id.split("-", 2)[0] == "INC"
    assert indexed.incident_id.split("-", 2)[2] == baseline.incident_id.split("-", 2)[2]


@pytest.fixture
def diverse_logs() -> List[TelemetryLog]:
    md5_val = "d41d8cd98f00b204e9800998ecf8427e"
    sha1_val = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    sha256_val = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    return [
        # IPv4 dst match, src match, and src == dst on same single log
        _make_log(0, log_id="ipv4-dst", src_ip="10.0.0.2", dst_ip="198.51.100.10", host_name="host-a"),
        _make_log(1, log_id="ipv4-src", src_ip="198.51.100.10", dst_ip="10.0.0.3", host_name=None),
        _make_log(2, log_id="ipv4-both", src_ip="198.51.100.10", dst_ip="198.51.100.10", host_name=""),
        _make_log(3, log_id="ipv4-defang", src_ip="10.0.0.4", dst_ip="198[.]51[.]100[.]10", host_name="host-b"),
        # Duplicate telemetry ID and missing IDs (verifies positional log-{i} numbering)
        _make_log(4, log_id="dup-id", src_ip="10.0.0.5", dst_ip="198.51.100.20", host_name="host-dup-1"),
        _make_log(5, log_id="dup-id", src_ip="10.0.0.6", dst_ip="198.51.100.20", host_name="host-dup-2"),
        _make_log(6, log_id=None, src_ip="10.0.0.7", dst_ip="198.51.100.20", host_name="host-noid-1"),
        _make_log(7, log_id=None, src_ip="10.0.0.8", dst_ip="198.51.100.20", host_name="host-noid-2"),
        # IPv6 compressed, expanded, uppercase, and src == dst equivalence
        _make_log(8, log_id="ipv6-exp", src_ip="::1", dst_ip="2001:0DB8:0000:0000:0000:0000:0000:0001", host_name="v6-1"),
        _make_log(9, log_id="ipv6-both", src_ip="2001:0db8::1", dst_ip="2001:db8:0:0::1", host_name="v6-2"),
        # Empty IP fields edge case
        _make_log(10, log_id="empty-ip", src_ip="", dst_ip="", host_name="empty-host"),
        # Domain variations (exact, subdomain, substring, uppercase, trailing dot, empty, whitespace)
        _make_log(11, log_id="dom-exact", domain="EVIL.COM.", host_name="dom-1"),
        _make_log(12, log_id="dom-sub", domain="c2.evil.com", host_name="dom-2"),
        _make_log(13, log_id="dom-substr", domain="notevil.com", host_name="dom-3"),
        _make_log(14, log_id="dom-empty", domain="", host_name="dom-4"),
        _make_log(15, log_id="dom-ws", domain="   ", host_name="dom-5"),
        # URL variations (default ports, case-sensitive path/query, defang, bracketed IPv6, substring)
        _make_log(16, log_id="url-exact-port", url="HTTP://Evil.Example.COM:80/Drop/Payload?ID=AbC", host_name="u-1"),
        _make_log(17, log_id="url-wrong-case", url="http://evil.example.com/drop/payload?id=abc", host_name="u-2"),
        _make_log(18, log_id="url-substr", url="https://cdn.example.com/wrap?next=http://evil.example.com/Drop/Payload?ID=AbC&ok=1", host_name="u-3"),
        _make_log(19, log_id="url-defang", url="hxxp://evil[.]example[.]com/Drop/Payload?ID=AbC", host_name="u-4"),
        _make_log(20, log_id="url-v6", url="HTTPS://[2001:0DB8::1]:443/Stage/Bin", host_name="u-5"),
        # Hashes (uppercase, whitespace padding, simulated flag)
        _make_log(21, log_id="md5-1", file_hash=f"  {md5_val.upper()}  ", host_name="h-1"),
        _make_log(22, log_id="sha1-1", file_hash=sha1_val.upper(), host_name="h-2"),
        _make_log(23, log_id="sha256-1", file_hash=f"\t{sha256_val}\n", host_name="h-3", is_simulated=True),
        # Non-matching benign record with IST aware timestamp
        _make_log(
            24,
            log_id="benign-ist",
            src_ip="10.1.1.1",
            dst_ip="8.8.4.4",
            domain="example.org",
            ts=datetime(2026, 11, 18, 7, 48, 32, tzinfo=timezone(timedelta(hours=5, minutes=30))),
        ),
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "raw_ioc",
    [
        {"value": "198.51.100.10", "ioc_type": "ip", "source": "AbuseIPDB", "confidence": 90.0},
        {"value": "198[.]51[.]100[.]20", "ioc_type": "ip", "source": "AbuseIPDB", "confidence": 85.0},
        {"value": "2001:db8::1", "ioc_type": "ip", "source": "AbuseIPDB", "confidence": 80.0},
        {"value": "203.0.113.99", "ioc_type": "ip", "source": "AbuseIPDB", "confidence": 50.0},  # no match
        {"value": "evil.com", "ioc_type": "domain", "source": "AlienVault OTX", "confidence": 88.0},
        {"value": "not-present.example", "ioc_type": "domain", "source": "AlienVault OTX", "confidence": 40.0},
        {"value": "http://evil.example.com/Drop/Payload?ID=AbC", "ioc_type": "url", "source": "URLhaus (abuse.ch)", "confidence": 92.0},
        {"value": "https://[2001:db8::1]/Stage/Bin", "ioc_type": "url", "source": "URLhaus (abuse.ch)", "confidence": 91.0},
        {"value": "d41d8cd98f00b204e9800998ecf8427e", "ioc_type": "md5", "source": "VirusTotal", "confidence": 95.0},
        {"value": "da39a3ee5e6b4b0d3255bfef95601890afd80709", "ioc_type": "sha1", "source": "VirusTotal", "confidence": 95.0},
        {"value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "ioc_type": "sha256", "source": "VirusTotal", "confidence": 95.0},
    ],
)
async def test_indexed_vs_unindexed_parity_all_ioc_types(diverse_logs, raw_ioc, monkeypatch):
    import app.services.risk_scorer as risk_mod

    fixed_now = datetime(2026, 12, 27, 12, 0, 0)

    class _FrozenDateTime(datetime):
        @classmethod
        def utcnow(cls):
            return fixed_now

    monkeypatch.setattr(risk_mod, "datetime", _FrozenDateTime)

    engine = CorrelationEngine()
    ioc = normalize_raw_indicator(raw_ioc)
    ioc.created_at = fixed_now
    ioc.mitre_mappings = [
        MitreReference(
            tactic="Command and Control",
            tactic_id="TA0011",
            technique="Application Layer Protocol",
            technique_id="T1071",
        )
    ]
    index = _TelemetryCorrelationIndex(diverse_logs)

    baseline = await engine.correlate_ioc_with_telemetry(ioc, telemetry_logs=diverse_logs)
    indexed = await engine.correlate_ioc_with_telemetry(ioc, telemetry_logs=diverse_logs, telemetry_index=index)

    _assert_correlation_parity(baseline, indexed)

    # Extra explicit assertions for key semantic guarantees
    if raw_ioc["value"] == "198.51.100.10":
        assert indexed is not None
        # ipv4-both has src_ip == dst_ip and must be counted once
        assert indexed.matched_events_count == 4
        assert indexed.matched_telemetry_ids == ["ipv4-dst", "ipv4-src", "ipv4-both", "ipv4-defang"]
        assert "host-198.51.100.10" in indexed.affected_hosts
    elif raw_ioc["value"] == "198[.]51[.]100[.]20":
        assert indexed is not None
        # Duplicate IDs and missing IDs preserved in exact positional order
        assert indexed.matched_events_count == 4
        assert indexed.matched_telemetry_ids == ["dup-id", "dup-id", "log-2", "log-3"]
    elif raw_ioc["value"] == "2001:db8::1":
        assert indexed is not None
        assert indexed.matched_events_count == 2
        assert indexed.matched_telemetry_ids == ["ipv6-exp", "ipv6-both"]
    elif raw_ioc["value"] == "evil.com":
        assert indexed is not None
        # Preserves existing substring domain semantics (notevil.com included)
        assert indexed.matched_telemetry_ids == ["dom-exact", "dom-sub", "dom-substr"]
    elif raw_ioc["value"] == "http://evil.example.com/Drop/Payload?ID=AbC":
        assert indexed is not None
        # Preserves URL path/query case sensitivity (url-wrong-case excluded) and substring match
        assert indexed.matched_telemetry_ids == ["url-exact-port", "url-substr", "url-defang"]


@pytest.mark.asyncio
async def test_legacy_empty_ip_and_domain_ioc_parity(diverse_logs):
    """Edge case: raw unvalidated IOC whose canonical value is empty matches identically."""
    engine = CorrelationEngine()
    index = _TelemetryCorrelationIndex(diverse_logs)

    empty_ip_ioc = IOCItem(
        ioc_type=IOCType.IP,
        value="",
        source="Local Observation",
        confidence=50.0,
        severity=ThreatSeverity.LOW,
    )
    empty_dom_ioc = IOCItem(
        ioc_type=IOCType.DOMAIN,
        value="   ",
        source="Local Observation",
        confidence=50.0,
        severity=ThreatSeverity.LOW,
    )

    for ioc in (empty_ip_ioc, empty_dom_ioc):
        baseline = await engine.correlate_ioc_with_telemetry(ioc, telemetry_logs=diverse_logs)
        indexed = await engine.correlate_ioc_with_telemetry(ioc, telemetry_logs=diverse_logs, telemetry_index=index)
        _assert_correlation_parity(baseline, indexed)


@pytest.mark.asyncio
async def test_hash_does_not_defang_clean_log_value():
    """Preserves current behavior: log.file_hash uses strip().lower() without defang_clean."""
    engine = CorrelationEngine()
    md5_val = "d41d8cd98f00b204e9800998ecf8427e"
    logs = [_make_log(0, log_id="h-defang", file_hash="d41d8cd98f00b204e9800998ecf8427e[.]bad")]
    index = _TelemetryCorrelationIndex(logs)
    ioc = normalize_raw_indicator({"value": md5_val, "ioc_type": "md5", "source": "VirusTotal", "confidence": 90.0})

    baseline = await engine.correlate_ioc_with_telemetry(ioc, telemetry_logs=logs)
    indexed = await engine.correlate_ioc_with_telemetry(ioc, telemetry_logs=logs, telemetry_index=index)
    assert baseline is None
    assert indexed is None


@pytest.mark.asyncio
async def test_truncation_over_50_matches_and_ordering_parity():
    """More than 50 matches preserves full event count and first-50 positional IDs."""
    engine = CorrelationEngine()
    logs = [
        _make_log(
            i,
            log_id=None if i % 5 == 0 else f"evt-{i:03d}",
            src_ip="10.0.0.9",
            dst_ip="198.51.100.77" if i % 2 == 0 else "8.8.8.8",
            host_name=f"ws-{i % 4}",
        )
        for i in range(130)
    ]
    index = _TelemetryCorrelationIndex(logs)
    ioc = normalize_raw_indicator({"value": "198.51.100.77", "ioc_type": "ip", "source": "AbuseIPDB", "confidence": 90.0})

    baseline = await engine.correlate_ioc_with_telemetry(ioc, telemetry_logs=logs)
    indexed = await engine.correlate_ioc_with_telemetry(ioc, telemetry_logs=logs, telemetry_index=index)

    _assert_correlation_parity(baseline, indexed)
    assert indexed is not None
    assert indexed.matched_events_count == 65
    assert len(indexed.matched_telemetry_ids) == 50
    assert indexed.matched_telemetry_ids[0] == "log-0"


@pytest.mark.asyncio
async def test_telemetry_index_can_be_passed_without_explicit_logs_list(diverse_logs):
    engine = CorrelationEngine()
    index = _TelemetryCorrelationIndex(diverse_logs)
    ioc = normalize_raw_indicator({"value": "198.51.100.10", "ioc_type": "ip", "source": "AbuseIPDB", "confidence": 90.0})

    baseline = await engine.correlate_ioc_with_telemetry(ioc, telemetry_logs=diverse_logs)
    indexed_only = await engine.correlate_ioc_with_telemetry(ioc, telemetry_index=index)

    _assert_correlation_parity(baseline, indexed_only)


@pytest.mark.asyncio
async def test_run_global_correlation_canonicalization_scales_linearly(monkeypatch):
    """Spy test proving canonicalize_ioc_value is O(I + T), not O(I * T)."""
    iocs_col = get_collection("iocs")
    tel_col = get_collection("telemetry")

    num_iocs = 200
    num_logs = 1000
    ioc_docs = [
        {
            "_id": f"lin-ioc-{i}",
            "value": f"198.18.{i // 250}.{(i % 250) + 1}",
            "ioc_type": "ip",
            "source": "AbuseIPDB",
            "confidence": 80.0,
            "severity": "HIGH",
        }
        for i in range(num_iocs)
    ]
    await iocs_col.insert_many(ioc_docs)

    base_ts = datetime(2026, 11, 18, 0, 0, 0)
    tel_docs = [
        {
            "_id": f"lin-tel-{i}",
            "timestamp": base_ts + timedelta(seconds=i),
            "source_type": "firewall",
            "src_ip": f"10.10.{i // 250}.{(i % 250) + 1}",
            "dst_ip": ioc_docs[0]["value"] if i == 10 else (ioc_docs[1]["value"] if i == 20 else "8.8.8.8"),
            "host_name": f"ws-{i}",
        }
        for i in range(num_logs)
    ]
    await tel_col.insert_many(tel_docs)

    call_count = 0

    def counting_canonicalize(value, ioc_type=None):
        nonlocal call_count
        call_count += 1
        return canonicalize_ioc_value(value, ioc_type)

    monkeypatch.setattr(corr_mod, "canonicalize_ioc_value", counting_canonicalize)

    engine = CorrelationEngine()
    results = await engine.run_global_correlation()

    assert len(results) == 2
    assert {r.ioc_value for r in results} == {ioc_docs[0]["value"], ioc_docs[1]["value"]}
    # Pre-fix O(I * T) would call canonicalize_ioc_value > 400,000 times for 200 IPs x 1,000 logs.
    # Post-fix O(I + T) calls it ~2 * num_logs + ~2 * num_iocs (~2,400-3,000).
    assert call_count < 3500, f"Expected linear canonicalization calls, got {call_count}"
