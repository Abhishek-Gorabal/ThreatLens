"""
ThreatLens — Alert Correlation Provenance Unit Tests
Validates resolve_incident_provenance() in app.api.correlation:

1. Pure live evidence -> LIVE EVIDENCE
2. Pure imported evidence -> IMPORTED EVIDENCE
3. Pure synthetic evidence -> SIMULATED BASELINE
4. Mixed evidence -> MIXED EVIDENCE
5. Empty evidence IDs:
   - is_simulated=False -> PROVENANCE UNKNOWN
   - is_simulated=True -> SIMULATED BASELINE
6. Missing referenced telemetry records -> PROVENANCE UNKNOWN (no partial-claim)
7. is_simulated=True combined with live_capture -> SIMULATED BASELINE (precedence over origin)
8. is_simulated=True combined with imported_file -> SIMULATED BASELINE (precedence over origin)
9. Invalid or missing data_origin:
   - None -> SIMULATED BASELINE
   - invalid string -> PROVENANCE UNKNOWN (never live)
10. Database immutability verification: resolver does not invoke write/update operations.
"""

import pytest
import asyncio
from datetime import datetime
from typing import Dict, Any, List

from app.models.correlation import CorrelationResult
from app.api.correlation import resolve_incident_provenance


class MockCursor:
    def __init__(self, docs: List[Dict[str, Any]]):
        self.docs = docs

    async def to_list(self, length: int = None) -> List[Dict[str, Any]]:
        return self.docs[:length] if length is not None else self.docs


class MockTelemetryCollection:
    """Mock database collection for testing query evaluation and verifying read-only semantics."""
    def __init__(self, docs: List[Dict[str, Any]]):
        self.docs_map = {str(d.get("_id")): d for d in docs}
        self.calls: List[str] = []

    def find(self, query: Dict[str, Any]):
        self.calls.append("find")
        in_ids = query.get("_id", {}).get("$in", [])
        matched = [self.docs_map[str(i)] for i in in_ids if str(i) in self.docs_map]
        return MockCursor(matched)

    async def insert_one(self, *args, **kwargs):
        self.calls.append("insert_one")
        raise RuntimeError("Resolver must not mutate database")

    async def update_one(self, *args, **kwargs):
        self.calls.append("update_one")
        raise RuntimeError("Resolver must not mutate database")

    async def delete_one(self, *args, **kwargs):
        self.calls.append("delete_one")
        raise RuntimeError("Resolver must not mutate database")


def create_incident(incident_id="INC-QA-01", matched_ids=None, is_simulated=False) -> CorrelationResult:
    now = datetime.utcnow()
    return CorrelationResult(
        incident_id=incident_id,
        title=f"Incident {incident_id}",
        ioc_id="ioc-194-26-29-112",
        ioc_value="194.26.29.112",
        ioc_type="ip",
        observed_time_window_start=now,
        observed_time_window_end=now,
        matched_events_count=len(matched_ids) if matched_ids else 0,
        matched_telemetry_ids=matched_ids or [],
        affected_hosts=["workstation-01"],
        correlation_strength=85.0,
        mitre_tactics=["Command and Control"],
        mitre_techniques=["T1071"],
        explanation="QA Test correlation incident",
        risk_score=78.5,
        is_simulated=is_simulated
    )


@pytest.mark.asyncio
async def test_pure_live_evidence():
    col = MockTelemetryCollection([
        {"_id": "doc1", "data_origin": "live_capture", "is_simulated": False}
    ])
    inc = create_incident(matched_ids=["doc1"], is_simulated=False)
    resolved = await resolve_incident_provenance(inc, col)

    assert resolved.provenance == "LIVE EVIDENCE"
    assert resolved.evidence_origins == ["live_capture"]


@pytest.mark.asyncio
async def test_pure_imported_evidence():
    col = MockTelemetryCollection([
        {"_id": "doc1", "data_origin": "imported_file", "is_simulated": False}
    ])
    inc = create_incident(matched_ids=["doc1"], is_simulated=False)
    resolved = await resolve_incident_provenance(inc, col)

    assert resolved.provenance == "IMPORTED EVIDENCE"
    assert resolved.evidence_origins == ["imported_file"]


@pytest.mark.asyncio
async def test_pure_synthetic_evidence():
    col = MockTelemetryCollection([
        {"_id": "doc1", "data_origin": "synthetic_sample", "is_simulated": True}
    ])
    inc = create_incident(matched_ids=["doc1"], is_simulated=True)
    resolved = await resolve_incident_provenance(inc, col)

    assert resolved.provenance == "SIMULATED BASELINE"
    assert resolved.evidence_origins == ["synthetic_sample"]


@pytest.mark.asyncio
async def test_mixed_evidence():
    col = MockTelemetryCollection([
        {"_id": "doc1", "data_origin": "live_capture", "is_simulated": False},
        {"_id": "doc2", "data_origin": "imported_file", "is_simulated": False}
    ])
    inc = create_incident(matched_ids=["doc1", "doc2"], is_simulated=False)
    resolved = await resolve_incident_provenance(inc, col)

    assert resolved.provenance == "MIXED EVIDENCE"
    assert "live_capture" in resolved.evidence_origins
    assert "imported_file" in resolved.evidence_origins


@pytest.mark.asyncio
async def test_empty_evidence_ids():
    col = MockTelemetryCollection([])

    # is_simulated=False -> PROVENANCE UNKNOWN
    inc_real = create_incident(matched_ids=[], is_simulated=False)
    res_real = await resolve_incident_provenance(inc_real, col)
    assert res_real.provenance == "PROVENANCE UNKNOWN"
    assert res_real.evidence_origins == []

    # is_simulated=True -> SIMULATED BASELINE
    inc_sim = create_incident(matched_ids=[], is_simulated=True)
    res_sim = await resolve_incident_provenance(inc_sim, col)
    assert res_sim.provenance == "SIMULATED BASELINE"
    assert res_sim.evidence_origins == ["synthetic_sample"]


@pytest.mark.asyncio
async def test_missing_referenced_telemetry_records():
    col = MockTelemetryCollection([
        {"_id": "doc_exists", "data_origin": "live_capture", "is_simulated": False}
    ])

    # Partial missing -> PROVENANCE UNKNOWN
    inc_partial = create_incident(matched_ids=["doc_exists", "missing_doc_999"], is_simulated=False)
    res_partial = await resolve_incident_provenance(inc_partial, col)
    assert res_partial.provenance == "PROVENANCE UNKNOWN"
    assert res_partial.evidence_origins == []

    # All missing -> PROVENANCE UNKNOWN
    inc_all_missing = create_incident(matched_ids=["missing_doc_123"], is_simulated=False)
    res_all_missing = await resolve_incident_provenance(inc_all_missing, col)
    assert res_all_missing.provenance == "PROVENANCE UNKNOWN"
    assert res_all_missing.evidence_origins == []


@pytest.mark.asyncio
async def test_is_simulated_precedence_over_live_capture():
    # Even if data_origin says live_capture, is_simulated=True MUST override
    col = MockTelemetryCollection([
        {"_id": "doc1", "data_origin": "live_capture", "is_simulated": True}
    ])
    inc = create_incident(matched_ids=["doc1"], is_simulated=False)
    resolved = await resolve_incident_provenance(inc, col)

    assert resolved.provenance == "SIMULATED BASELINE"
    assert resolved.evidence_origins == ["synthetic_sample"]
    assert "live_capture" not in resolved.evidence_origins


@pytest.mark.asyncio
async def test_is_simulated_precedence_over_imported_file():
    # Even if data_origin says imported_file, is_simulated=True MUST override
    col = MockTelemetryCollection([
        {"_id": "doc1", "data_origin": "imported_file", "is_simulated": True}
    ])
    inc = create_incident(matched_ids=["doc1"], is_simulated=False)
    resolved = await resolve_incident_provenance(inc, col)

    assert resolved.provenance == "SIMULATED BASELINE"
    assert resolved.evidence_origins == ["synthetic_sample"]
    assert "imported_file" not in resolved.evidence_origins


@pytest.mark.asyncio
async def test_invalid_or_missing_data_origin():
    # data_origin is None -> treated as synthetic baseline sample
    col1 = MockTelemetryCollection([
        {"_id": "doc1", "data_origin": None, "is_simulated": False}
    ])
    inc1 = create_incident(matched_ids=["doc1"], is_simulated=False)
    res1 = await resolve_incident_provenance(inc1, col1)
    assert res1.provenance == "SIMULATED BASELINE"
    assert "live_capture" not in res1.evidence_origins

    # data_origin is unrecognized string -> PROVENANCE UNKNOWN
    col2 = MockTelemetryCollection([
        {"_id": "doc2", "data_origin": "corrupted_source_xyz", "is_simulated": False}
    ])
    inc2 = create_incident(matched_ids=["doc2"], is_simulated=False)
    res2 = await resolve_incident_provenance(inc2, col2)
    assert res2.provenance == "PROVENANCE UNKNOWN"
    assert "live_capture" not in res2.evidence_origins


@pytest.mark.asyncio
async def test_no_database_mutation():
    col = MockTelemetryCollection([
        {"_id": "doc1", "data_origin": "live_capture", "is_simulated": False}
    ])
    inc = create_incident(matched_ids=["doc1"], is_simulated=False)

    await resolve_incident_provenance(inc, col)

    # Confirm only read operations (find) occurred
    assert col.calls == ["find"]
    assert "insert_one" not in col.calls
    assert "update_one" not in col.calls
    assert "delete_one" not in col.calls
