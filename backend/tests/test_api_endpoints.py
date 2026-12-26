import pytest
import httpx
from datetime import datetime
from app.main import app
from app.utils.security import create_access_token, get_password_hash
from app.database import get_collection

@pytest.fixture
async def seed_sample_iocs():
    """Seeds isolated sample IOCs across all three origin categories to prevent external CTI auto-seeding."""
    iocs_col = get_collection("iocs")
    await iocs_col.insert_many([
        {
            "id": "ioc-seed-curated",
            "value": "194.26.29.112",
            "ioc_type": "ip",
            "source": "AbuseIPDB",
            "confidence": 90.0,
            "severity": "HIGH",
            "data_origin": "curated_fallback",
            "is_simulated": False,
            "created_at": datetime.utcnow()
        },
        {
            "id": "ioc-seed-live",
            "value": "evil-c2.test.com",
            "ioc_type": "domain",
            "source": "AlienVault OTX",
            "confidence": 85.0,
            "severity": "CRITICAL",
            "data_origin": "live_api",
            "is_simulated": False,
            "created_at": datetime.utcnow()
        },
        {
            "id": "ioc-seed-synth",
            "value": "10.0.0.99",
            "ioc_type": "ip",
            "source": "Simulated CTI Feed",
            "confidence": 70.0,
            "severity": "LOW",
            "data_origin": "synthetic",
            "is_simulated": True,
            "created_at": datetime.utcnow()
        }
    ])

@pytest.fixture
async def auth_headers():
    users_col = get_collection("users")
    await users_col.update_one(
        {"username": "analyst"},
        {"$set": {
            "username": "analyst",
            "email": "analyst@threatlens.soc",
            "role": "analyst",
            "hashed_password": get_password_hash("threatlens2026"),
            "is_active": True
        }},
        upsert=True
    )
    token = create_access_token("analyst")
    return {"Authorization": f"Bearer {token}"}

@pytest.mark.asyncio
async def test_api_health_check():
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.get("/health")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "healthy"
        assert data["service"] == "ThreatLens"

@pytest.mark.asyncio
async def test_api_evaluation_benchmark(auth_headers):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.get("/api/v1/evaluation/benchmark", headers=auth_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert "threatlens_metrics" in data
        assert "raw_baseline_metrics" in data
        assert data["sample_size"] > 0

@pytest.mark.asyncio
async def test_api_scoring_calculate(auth_headers):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        payload = {
            "value": "194.26.29.112",
            "ioc_type": "ip",
            "source": "AbuseIPDB",
            "confidence": 90.0,
            "severity": "HIGH",
            "correlation_strength": 75.0
        }
        resp = await client.post("/api/v1/scoring/calculate", json=payload, headers=auth_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert "final_score" in data
        assert "severity_label" in data
        assert len(data["explanation"]) > 0

@pytest.mark.asyncio
async def test_api_mitre_matrix(auth_headers):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.get("/api/v1/mitre/matrix", headers=auth_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert "tactics" in data
        assert "techniques" in data

@pytest.mark.asyncio
async def test_api_iocs_list(auth_headers, seed_sample_iocs):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.get("/api/v1/iocs?limit=10", headers=auth_headers)
        assert resp.status_code == 200
        items = resp.json()
        assert isinstance(items, list)
        assert len(items) > 0

@pytest.mark.asyncio
async def test_api_iocs_summary(auth_headers, seed_sample_iocs):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.get("/api/v1/iocs/summary", headers=auth_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert "total_iocs" in data
        assert "origin_breakdown" in data
        assert "live_api" in data["origin_breakdown"]
        assert "curated_fallback" in data["origin_breakdown"]
        assert "synthetic" in data["origin_breakdown"]

@pytest.mark.asyncio
async def test_api_endpoints_reject_malformed_ioc(auth_headers):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # Test enrich endpoint rejects malformed indicator
        resp_enrich = await client.post("/api/v1/iocs/enrich", json={"value": "malformed@@ioc"}, headers=auth_headers)
        assert resp_enrich.status_code == 400
        assert "Invalid indicator format" in resp_enrich.json().get("detail", "")

        # Test calculate endpoint rejects invalid IP
        resp_calc = await client.post("/api/v1/scoring/calculate", json={"value": "999.999.999.999"}, headers=auth_headers)
        assert resp_calc.status_code == 400
        assert "Invalid indicator format" in resp_calc.json().get("detail", "")

@pytest.mark.asyncio
async def test_api_endpoints_reject_bypass_with_explicit_type(auth_headers):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # Explicit ioc_type MUST NOT bypass validation on enrich endpoint
        resp_enrich = await client.post(
            "/api/v1/iocs/enrich",
            json={"value": "999.999.999.999", "ioc_type": "ip"},
            headers=auth_headers
        )
        assert resp_enrich.status_code == 400
        assert "Invalid indicator format" in resp_enrich.json().get("detail", "")

        # Explicit ioc_type MUST NOT bypass validation on calculate endpoint
        resp_calc = await client.post(
            "/api/v1/scoring/calculate",
            json={"value": "999.999.999.999", "ioc_type": "ip"},
            headers=auth_headers
        )
        assert resp_calc.status_code == 400
        assert "Invalid indicator format" in resp_calc.json().get("detail", "")

        # Invalid URL with out-of-range IP host
        resp_url = await client.post(
            "/api/v1/iocs/enrich",
            json={"value": "http://999.999.999.999/malware", "ioc_type": "url"},
            headers=auth_headers
        )
        assert resp_url.status_code == 400
        assert "Invalid indicator format" in resp_url.json().get("detail", "")

@pytest.mark.asyncio
async def test_api_invalid_ioc_never_persisted(auth_headers):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        invalid_val = "888.888.888.888"
        resp = await client.post(
            "/api/v1/iocs/enrich",
            json={"value": invalid_val, "ioc_type": "ip"},
            headers=auth_headers
        )
        assert resp.status_code == 400

        # Verify invalid indicator was NEVER inserted into database
        iocs_col = get_collection("iocs")
        doc = await iocs_col.find_one({"value": invalid_val})
        assert doc is None

@pytest.mark.asyncio
async def test_api_bracketed_ipv6_url_enrichment(auth_headers):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.post(
            "/api/v1/iocs/enrich",
            json={"value": "http://[2001:db8::1]:8080/path", "ioc_type": "url"},
            headers=auth_headers
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["ioc_type"] == "url"
        assert data["value"] == "http://[2001:db8::1]:8080/path"

@pytest.mark.asyncio
async def test_api_enrich_valid_ipv6(auth_headers):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.post(
            "/api/v1/iocs/enrich",
            json={"value": "2001:0db8:85a3:0000:0000:8a2e:0370:7334", "source": "Analyst Manual Submission"},
            headers=auth_headers
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["ioc_type"] == "ip"
        assert data["value"] == "2001:0db8:85a3:0000:0000:8a2e:0370:7334"


@pytest.mark.asyncio
async def test_def01_prepare_mongo_insert_doc_and_telemetry_multi_insert(auth_headers, monkeypatch):
    from pymongo.errors import DuplicateKeyError
    from app.database import prepare_mongo_insert_doc

    d_none = prepare_mongo_insert_doc({"_id": None, "src_ip": "1.1.1.1"})
    d_blank = prepare_mongo_insert_doc({"_id": "   ", "src_ip": "2.2.2.2"})
    d_explicit = prepare_mongo_insert_doc({"_id": "custom-id-1", "src_ip": "3.3.3.3"})
    assert isinstance(d_none["_id"], str) and len(d_none["_id"]) > 0
    assert isinstance(d_blank["_id"], str) and len(d_blank["_id"]) > 0
    assert d_none["_id"] != d_blank["_id"]
    assert d_explicit["_id"] == "custom-id-1"

    # Simulate strict MongoDB collection rejecting duplicate _id=None across multiple inserts
    class StrictMongoCollection:
        def __init__(self):
            self.docs = []
        async def find_one(self, query):
            return None
        async def insert_one(self, doc):
            if any(d.get("_id") == doc.get("_id") for d in self.docs):
                raise DuplicateKeyError(f"E11000 duplicate _id: {doc.get('_id')}")
            self.docs.append(dict(doc))
            class Res:
                inserted_id = doc.get("_id")
            return Res()

    strict_col = StrictMongoCollection()
    import app.api.telemetry as tel_mod
    monkeypatch.setattr(tel_mod, "get_collection", lambda name: strict_col if name == "telemetry" else get_collection(name))

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        r1 = await client.post("/api/v1/telemetry/ingest", json={"src_ip": "10.1.1.1", "dst_ip": "8.8.8.8"}, headers=auth_headers)
        r2 = await client.post("/api/v1/telemetry/ingest", json={"src_ip": "10.1.1.2", "dst_ip": "8.8.4.4"}, headers=auth_headers)
        assert r1.status_code == 200
        assert r2.status_code == 200
        assert len(strict_col.docs) == 2
        assert strict_col.docs[0]["_id"] is not None
        assert strict_col.docs[1]["_id"] is not None
        assert strict_col.docs[0]["_id"] != strict_col.docs[1]["_id"]


@pytest.mark.asyncio
async def test_def02_ioc_search_substring_case_tags_and_special_chars(auth_headers, seed_sample_iocs):
    iocs_col = get_collection("iocs")
    await iocs_col.insert_one({
        "_id": "ioc-tag-test",
        "value": "dropper.payload.net",
        "ioc_type": "domain",
        "source": "AbuseIPDB",
        "confidence": 80.0,
        "severity": "HIGH",
        "tags": ["ransomware-c2", "cobalt+strike[v4]"],
        "data_origin": "curated_fallback",
        "is_simulated": False,
        "created_at": datetime.utcnow()
    })

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # Partial IP substring
        r_sub = await client.get("/api/v1/iocs?search=194.26", headers=auth_headers)
        assert r_sub.status_code == 200
        assert any("194.26.29.112" == item["value"] for item in r_sub.json())

        # Case-insensitive domain substring
        r_case = await client.get("/api/v1/iocs?search=EVIL-C2", headers=auth_headers)
        assert r_case.status_code == 200
        assert any("evil-c2.test.com" == item["value"] for item in r_case.json())

        # Tag substring match
        r_tag = await client.get("/api/v1/iocs?search=RANSOMWARE", headers=auth_headers)
        assert r_tag.status_code == 200
        assert any("dropper.payload.net" == item["value"] for item in r_tag.json())

        # Regex special characters safely escaped
        r_esc = await client.get("/api/v1/iocs?search=cobalt%2Bstrike%5Bv4%5D", headers=auth_headers)
        assert r_esc.status_code == 200
        assert any("dropper.payload.net" == item["value"] for item in r_esc.json())

        r_nomatch = await client.get("/api/v1/iocs?search=.*", headers=auth_headers)
        assert r_nomatch.status_code == 200
        assert r_nomatch.json() == []


@pytest.mark.asyncio
async def test_def05_schema_validation_and_risk_scorer_bounds(auth_headers):
    from app.services.normalization import normalize_raw_indicator
    from app.services.risk_scorer import calculate_risk_score

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        for bad_scoring in [
            {"value": "194.26.29.112", "confidence": "not-a-number"},
            {"value": "194.26.29.112", "confidence": 120.0},
            {"value": "194.26.29.112", "reputation_score": -10.0},
            {"value": "194.26.29.112", "correlation_strength": -5.0},
            {"value": "194.26.29.112", "ml_anomaly_score": 150.0},
            {"value": "194.26.29.112", "severity": "EXTREME"},
            {"value": "194.26.29.112", "weights": {"severity": -1, "confidence": 1, "reliability": 0, "recency": 0, "correlation": 0}},
            {"value": "194.26.29.112", "weights": {"severity": 0, "confidence": 0, "reliability": 0, "recency": 0, "correlation": 0}},
            {"value": "194.26.29.112", "weights": {"severity": 0.5}},
        ]:
            resp = await client.post("/api/v1/scoring/calculate", json=bad_scoring, headers=auth_headers)
            assert resp.status_code == 422, f"Expected 422 for {bad_scoring}, got {resp.status_code}"

        for bad_enrich in [
            {},
            {"value": ""},
            {"value": "194.26.29.112", "confidence": 101.0},
            {"value": "194.26.29.112", "correlation_strength": "bad"},
        ]:
            resp = await client.post("/api/v1/iocs/enrich", json=bad_enrich, headers=auth_headers)
            assert resp.status_code == 422, f"Expected 422 for {bad_enrich}, got {resp.status_code}"

    # Unit check: calculate_risk_score handles negative correlation/ml and None reputation_score safely
    ioc = normalize_raw_indicator({"value": "194.26.29.112", "source": "AbuseIPDB", "confidence": 80.0})
    ioc.enrichment.reputation_score = None
    breakdown = calculate_risk_score(ioc, correlation_strength=-50.0, ml_anomaly_score=-25.0)
    assert breakdown.correlation_factor == 0.0
    assert 0.0 <= breakdown.final_score <= 100.0


@pytest.mark.asyncio
async def test_def06_summary_and_mitre_not_truncated_beyond_500(auth_headers):
    iocs_col = get_collection("iocs")
    bulk_docs = [
        {
            "_id": f"bulk-ioc-{i}",
            "value": f"203.0.{i // 250}.{(i % 250) + 1}",
            "ioc_type": "ip",
            "source": "AbuseIPDB",
            "confidence": 80.0,
            "severity": "HIGH",
            "data_origin": "curated_fallback",
            "is_simulated": False,
            "mitre_mappings": [
                {
                    "tactic": "Command and Control",
                    "tactic_id": "TA0011",
                    "technique_id": "T1071",
                    "technique": "Application Layer Protocol",
                }
            ],
            "created_at": datetime.utcnow(),
        }
        for i in range(520)
    ]
    await iocs_col.insert_many(bulk_docs)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        r_sum = await client.get("/api/v1/iocs/summary", headers=auth_headers)
        assert r_sum.status_code == 200
        s_data = r_sum.json()
        assert s_data["total_iocs"] == 520
        assert s_data["by_severity"].get("HIGH") == 520
        assert sum(s_data["origin_breakdown"].values()) == 520

        r_mitre = await client.get("/api/v1/mitre/matrix", headers=auth_headers)
        assert r_mitre.status_code == 200
        techniques = r_mitre.json()["techniques"]
        t1071 = next(t for t in techniques if t["technique_id"] == "T1071")
        assert t1071["active_threat_count"] == 520


@pytest.mark.asyncio
async def test_def07_suricata_collector_blocks_outside_and_symlink_paths(monkeypatch):
    import os
    import app.api.telemetry as tel_mod

    users_col = get_collection("users")
    await users_col.update_one(
        {"username": "admin"},
        {"$set": {
            "username": "admin",
            "email": "admin@threatlens.soc",
            "role": "admin",
            "hashed_password": get_password_hash("AdminPass!123"),
            "is_active": True,
            "token_version": 1,
        }},
        upsert=True
    )
    admin_headers = {"Authorization": f"Bearer {create_access_token('admin', token_version=1)}"}

    # Pick an existing file outside allowed dirs (app/main.py)
    outside_existing = os.path.abspath(os.path.join(os.path.dirname(tel_mod.__file__), "..", "main.py"))
    assert os.path.exists(outside_existing)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        r_outside = await client.post(
            "/api/v1/telemetry/suricata-collector/start",
            json={"file_path": outside_existing},
            headers=admin_headers,
        )
        assert r_outside.status_code == 400

        r_trav = await client.post(
            "/api/v1/telemetry/suricata-collector/start",
            json={"file_path": "backend/data/../../app/main.py"},
            headers=admin_headers,
        )
        assert r_trav.status_code == 400

        # Simulate a symlink inside data/ that resolves outside allowed dirs
        real_realpath = os.path.realpath
        fake_symlink = os.path.join(os.path.dirname(tel_mod.__file__), "..", "..", "data", "escape.json")

        def fake_realpath(p):
            if os.path.abspath(p) == os.path.abspath(fake_symlink):
                return outside_existing
            return real_realpath(p)

        monkeypatch.setattr(tel_mod.os.path, "realpath", fake_realpath)
        r_sym = await client.post(
            "/api/v1/telemetry/suricata-collector/start",
            json={"file_path": fake_symlink},
            headers=admin_headers,
        )
        assert r_sym.status_code == 400


@pytest.mark.asyncio
async def test_def08_telemetry_simulate_count_bounds(auth_headers):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        for bad_count in [0, -10, 501, "lots"]:
            resp = await client.post("/api/v1/telemetry/simulate", json={"count": bad_count}, headers=auth_headers)
            assert resp.status_code == 422, f"Expected 422 for count={bad_count}, got {resp.status_code}"

        r_ok = await client.post("/api/v1/telemetry/simulate", json={"count": 3}, headers=auth_headers)
        assert r_ok.status_code == 200
        assert r_ok.json()["generated_count"] == 3


@pytest.mark.asyncio
async def test_objectid_and_string_id_model_compatibility(auth_headers):
    from bson import ObjectId
    from app.models.ioc import IOCItem
    from app.models.correlation import CorrelationResult
    from app.models.alert import TelemetryLog
    from app.models.user import UserInDB
    from app.database import expand_id_candidates, build_id_filter

    oid_ioc = ObjectId()
    oid_tel = ObjectId()
    oid_corr = ObjectId()
    oid_user = ObjectId()

    ioc_from_oid = IOCItem(_id=oid_ioc, ioc_type="ip", value="198.51.100.55", source="AbuseIPDB")
    ioc_from_str = IOCItem(_id="str-ioc-id", ioc_type="ip", value="198.51.100.56", source="AbuseIPDB")
    assert ioc_from_oid.id == str(oid_ioc)
    assert ioc_from_str.id == "str-ioc-id"

    tel_from_oid = TelemetryLog(_id=oid_tel, source_type="zeek_conn", src_ip="10.0.0.10", dst_ip="198.51.100.55")
    assert tel_from_oid.id == str(oid_tel)

    corr_from_oid = CorrelationResult(
        _id=oid_corr,
        incident_id="INC-OID-1",
        title="OID Match",
        ioc_id=str(oid_ioc),
        ioc_value="198.51.100.55",
        ioc_type="ip",
        observed_time_window_start=datetime.utcnow(),
        observed_time_window_end=datetime.utcnow(),
        matched_events_count=1,
        matched_telemetry_ids=[str(oid_tel)],
        affected_hosts=["host-10.0.0.10"],
        correlation_strength=45.0,
        explanation="oid test",
        risk_score=72.0,
    )
    assert corr_from_oid.id == str(oid_corr)

    user_from_oid = UserInDB(_id=oid_user, username="oid_u", hashed_password="h")
    assert user_from_oid.id == str(oid_user)

    expanded = expand_id_candidates([str(oid_tel), "custom-str-id"])
    assert str(oid_tel) in expanded and oid_tel in expanded and "custom-str-id" in expanded
    assert build_id_filter(str(oid_tel)) == {"$in": [str(oid_tel), oid_tel]}
    assert build_id_filter("custom-str-id") == "custom-str-id"

    # End-to-end API provenance lookup across ObjectId-seeded telemetry & correlation documents
    iocs_col = get_collection("iocs")
    tel_col = get_collection("telemetry")
    corr_col = get_collection("correlations")
    await iocs_col.insert_one(ioc_from_oid.model_dump(by_alias=True))
    await tel_col.insert_one({
        "_id": oid_tel,
        "source_type": "zeek_conn",
        "src_ip": "10.0.0.10",
        "dst_ip": "198.51.100.55",
        "data_origin": "live_capture",
        "is_simulated": False,
        "timestamp": datetime.utcnow(),
    })
    await corr_col.insert_one({
        "_id": oid_corr,
        "incident_id": "INC-OID-1",
        "title": "OID Match",
        "ioc_id": str(oid_ioc),
        "ioc_value": "198.51.100.55",
        "ioc_type": "ip",
        "observed_time_window_start": datetime.utcnow(),
        "observed_time_window_end": datetime.utcnow(),
        "matched_events_count": 1,
        "matched_telemetry_ids": [str(oid_tel)],
        "affected_hosts": ["host-10.0.0.10"],
        "correlation_strength": 45.0,
        "explanation": "oid test",
        "risk_score": 72.0,
    })

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        r_iocs = await client.get("/api/v1/iocs", headers=auth_headers)
        assert r_iocs.status_code == 200
        assert any(item["value"] == "198.51.100.55" for item in r_iocs.json())

        r_corr = await client.get("/api/v1/correlation/events", headers=auth_headers)
        assert r_corr.status_code == 200
        matched = next(c for c in r_corr.json() if c["incident_id"] == "INC-OID-1")
        assert matched["provenance"] == "LIVE EVIDENCE"


@pytest.mark.asyncio
async def test_large_ioc_summary_mitre_and_batched_global_correlation(auth_headers):
    iocs_col = get_collection("iocs")
    tel_col = get_collection("telemetry")

    # Seed 550 IOCs (>100 correlation cap, >200 MITRE cap, >500 summary cap)
    bulk_docs = [
        {
            "_id": f"scale-ioc-{i}",
            "value": f"198.18.{i // 250}.{(i % 250) + 1}",
            "ioc_type": "ip",
            "source": "AbuseIPDB",
            "confidence": 82.0,
            "severity": "HIGH",
            "data_origin": "curated_fallback",
            "is_simulated": False,
            "mitre_mappings": [
                {
                    "tactic": "Command and Control",
                    "tactic_id": "TA0011",
                    "technique_id": "T1071",
                    "technique": "Application Layer Protocol",
                }
            ],
            "created_at": datetime.utcnow(),
        }
        for i in range(550)
    ]
    await iocs_col.insert_many(bulk_docs)

    # Seed telemetry matching the 550th IOC (index 549, well past old 100-IOC cap)
    target_ioc_val = bulk_docs[-1]["value"]
    await tel_col.insert_one({
        "_id": "scale-tel-549",
        "timestamp": datetime.utcnow(),
        "source_type": "zeek_conn",
        "src_ip": "10.10.10.50",
        "dst_ip": target_ioc_val,
        "host_name": "workstation-scale-549",
        "data_origin": "live_capture",
        "is_simulated": False,
    })

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        r_sum = await client.get("/api/v1/iocs/summary", headers=auth_headers)
        assert r_sum.status_code == 200
        assert r_sum.json()["total_iocs"] == 550

        r_mitre = await client.get("/api/v1/mitre/matrix", headers=auth_headers)
        assert r_mitre.status_code == 200
        m_data = r_mitre.json()
        assert m_data["total_active_iocs_mapped"] == 550
        t1071 = next(t for t in m_data["techniques"] if t["technique_id"] == "T1071")
        assert t1071["active_threat_count"] == 550

        r_corr = await client.post("/api/v1/correlation/analyze", headers=auth_headers)
        assert r_corr.status_code == 200
        assert any(c["ioc_value"] == target_ioc_val for c in r_corr.json())


@pytest.mark.asyncio
async def test_suricata_collector_start_enforces_canonical_path_directly():
    from app.services.suricata_collector import ContinuousSuricataCollector

    collector = ContinuousSuricataCollector()
    with pytest.raises(ValueError, match="outside allowed"):
        await collector.start(file_path="../../app/main.py")


@pytest.mark.asyncio
async def test_p1_iocs_sorted_by_updated_at_descending_past_50(auth_headers):
    from datetime import timedelta
    from unittest.mock import AsyncMock, patch
    from app.database import db_manager

    iocs_col = get_collection("iocs")
    old_base = datetime(2026, 1, 1, 0, 0, 0)
    await iocs_col.insert_many([
        {
            "_id": f"old-ioc-{i}",
            "value": f"203.0.113.{i + 1}",
            "ioc_type": "ip",
            "source": "AbuseIPDB",
            "confidence": 70.0,
            "severity": "MEDIUM",
            "updated_at": old_base + timedelta(minutes=i),
            "created_at": old_base + timedelta(minutes=i),
        }
        for i in range(60)
    ])
    # Also seed one doc missing updated_at to verify None sorts after valid timestamps
    await iocs_col.insert_one({
        "_id": "old-missing-upd",
        "value": "203.0.113.200",
        "ioc_type": "ip",
        "source": "AbuseIPDB",
        "confidence": 60.0,
        "severity": "LOW",
        "updated_at": None,
    })

    with patch("app.services.enrichment.abuse_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.vt_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.otx_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.cti.registry.cti_registry.urlhaus.query_indicator", AsyncMock(return_value=None)):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            r_enrich = await client.post("/api/v1/iocs/enrich", json={"value": "198.51.100.77", "ioc_type": "ip"}, headers=auth_headers)
            assert r_enrich.status_code == 200

            # Simulate restart by clearing collection cache
            db_manager._collections.clear()

            r_list = await client.get("/api/v1/iocs?limit=6", headers=auth_headers)
            assert r_list.status_code == 200
            items = r_list.json()
            assert len(items) == 6
            assert items[0]["value"] == "198.51.100.77"
            assert all(item["value"] != "203.0.113.200" for item in items)


@pytest.mark.asyncio
async def test_p2_enrichment_cache_reuse_force_refresh_and_failure_preservation(auth_headers):
    from unittest.mock import AsyncMock, patch

    target_ip = "198.51.100.188"
    mock_abuse = AsyncMock(return_value={
        "value": target_ip,
        "reputation_score": 88.0,
        "tags": ["ssh-bruteforce"],
        "malware_families": ["Mirai"],
        "country": "DE",
        "data_origin": "live_api",
    })

    with patch("app.services.enrichment.abuse_collector.query_indicator", mock_abuse), \
         patch("app.services.enrichment.vt_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.otx_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.cti.registry.cti_registry.urlhaus.query_indicator", AsyncMock(return_value=None)):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            # 1. First lookup queries external provider once
            r1 = await client.post("/api/v1/iocs/enrich", json={"value": target_ip, "ioc_type": "ip"}, headers=auth_headers)
            assert r1.status_code == 200
            assert mock_abuse.call_count == 1
            first_id = r1.json()["_id"]

            # 2. Second lookup within 24h without force_refresh reuses cached enrichment (0 new CTI calls)
            r2 = await client.post("/api/v1/iocs/enrich", json={"value": target_ip, "ioc_type": "ip"}, headers=auth_headers)
            assert r2.status_code == 200
            assert mock_abuse.call_count == 1
            assert r2.json()["_id"] == first_id
            assert r2.json()["enrichment"]["malware_families"] == ["Mirai"]

            # 3. Explicit force_refresh=True queries provider again
            r3 = await client.post(
                "/api/v1/iocs/enrich",
                json={"value": target_ip, "ioc_type": "ip", "force_refresh": True},
                headers=auth_headers,
            )
            assert r3.status_code == 200
            assert mock_abuse.call_count == 2

    # 4. If all providers subsequently fail during force_refresh, prior enriched attributes remain intact
    with patch("app.services.enrichment.abuse_collector.query_indicator", AsyncMock(side_effect=RuntimeError("timeout"))), \
         patch("app.services.enrichment.vt_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.otx_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.cti.registry.cti_registry.urlhaus.query_indicator", AsyncMock(return_value=None)):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            r4 = await client.post(
                "/api/v1/iocs/enrich",
                json={"value": target_ip, "ioc_type": "ip", "force_refresh": True},
                headers=auth_headers,
            )
            assert r4.status_code == 200
            data4 = r4.json()
            assert data4["_id"] == first_id
            assert data4["data_origin"] == "live_api"
            assert data4["enrichment"]["reputation_score"] >= 88.0
            assert "Mirai" in data4["enrichment"]["malware_families"]
            assert "ssh-bruteforce" in data4["tags"]


@pytest.mark.asyncio
async def test_p3_duplicate_prevention_legacy_preservation_and_unique_index(auth_headers):
    import asyncio
    from unittest.mock import AsyncMock, patch
    from app.database import ensure_iocs_value_unique_index, ResilientCollection

    # 1. Clean collection gets unique index and serializes concurrent enrich calls cleanly
    iocs_col = get_collection("iocs")
    assert await ensure_iocs_value_unique_index(iocs_col) is True

    with patch("app.services.enrichment.abuse_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.vt_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.otx_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.cti.registry.cti_registry.urlhaus.query_indicator", AsyncMock(return_value=None)):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            responses = await asyncio.gather(*[
                client.post("/api/v1/iocs/enrich", json={"value": "198.51.100.199", "ioc_type": "ip"}, headers=auth_headers)
                for _ in range(4)
            ])
            assert all(r.status_code == 200 for r in responses)
            assert await iocs_col.count_documents({"value": "198.51.100.199"}) == 1

    # 2. Legacy duplicate records are NEVER auto-deleted or auto-merged when creating index
    legacy_col = ResilientCollection("legacy_dup_iocs")
    await legacy_col.insert_many([
        {"_id": "dup-1", "value": "192.0.2.50", "ioc_type": "ip", "source": "AbuseIPDB"},
        {"_id": "dup-2", "value": "192.0.2.50", "ioc_type": "ip", "source": "AlienVault OTX"},
    ])
    created = await ensure_iocs_value_unique_index(legacy_col)
    assert created is False
    assert await legacy_col.count_documents({"value": "192.0.2.50"}) == 2


@pytest.mark.asyncio
async def test_p4_iocs_lookup_reuses_stored_enrichment_without_fabrication(auth_headers):
    iocs_col = get_collection("iocs")
    corr_col = get_collection("correlations")
    await iocs_col.insert_one({
        "_id": "lookup-ioc-1",
        "value": "198.51.100.99",
        "ioc_type": "ip",
        "source": "Feodo Tracker (abuse.ch)",
        "confidence": 85.0,
        "severity": "MEDIUM",
        "enrichment": {"reputation_score": 0.0, "threat_category": "Botnet C2"},
        "risk": {
            "base_severity": 30.0,
            "confidence": 85.0,
            "source_reliability": 92.0,
            "recency_factor": 100.0,
            "correlation_factor": 51.0,
            "ml_anomaly_score": 30.0,
            "final_score": 61.05,
            "severity_label": "HIGH",
            "explanation": ["test"],
        },
        "data_origin": "curated_fallback",
        "is_simulated": False,
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow(),
    })
    await corr_col.insert_one({
        "_id": "lookup-corr-1",
        "incident_id": "INC-LOOKUP-1",
        "title": "Test Lookup",
        "ioc_id": "lookup-ioc-1",
        "ioc_value": "198.51.100.99",
        "ioc_type": "ip",
        "observed_time_window_start": datetime.utcnow(),
        "observed_time_window_end": datetime.utcnow(),
        "matched_events_count": 2,
        "affected_hosts": ["ws-1"],
        "correlation_strength": 64.0,
        "explanation": "matched",
        "risk_score": 61.05,
    })

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        r_ok = await client.get("/api/v1/iocs/lookup?value=198%5B.%5D51%5B.%5D100%5B.%5D99", headers=auth_headers)
        assert r_ok.status_code == 200
        body = r_ok.json()
        assert body["ioc"]["value"] == "198.51.100.99"
        assert body["ioc"]["enrichment"]["reputation_score"] == 0.0
        assert body["correlation_strength"] == 64.0
        assert body["ml_anomaly_score"] == 30.0

        r_missing = await client.get("/api/v1/iocs/lookup?value=198.51.100.250", headers=auth_headers)
        assert r_missing.status_code == 404


@pytest.mark.asyncio
async def test_p5_fast_matcher_invalidation_and_multi_batch_loading(auth_headers):
    from unittest.mock import AsyncMock, patch
    from app.services.correlation_engine import correlation_engine

    iocs_col = get_collection("iocs")
    await iocs_col.insert_many([
        {
            "_id": f"fm-ioc-{i}",
            "value": f"198.19.{i // 250}.{(i % 250) + 1}",
            "ioc_type": "ip",
            "source": "AbuseIPDB",
            "confidence": 75.0,
            "severity": "MEDIUM",
            "updated_at": datetime.utcnow(),
        }
        for i in range(600)
    ])

    correlation_engine.fast_matcher.invalidate()
    await correlation_engine.fast_matcher.refresh()
    assert len(correlation_engine.fast_matcher.ip_index) == 600

    target_ip = "198.19.0.1"
    with patch("app.services.enrichment.abuse_collector.query_indicator", AsyncMock(return_value={
        "value": target_ip, "reputation_score": 96.0, "malware_families": ["CobaltStrike"], "data_origin": "live_api"
    })), \
         patch("app.services.enrichment.vt_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.otx_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.cti.registry.cti_registry.urlhaus.query_indicator", AsyncMock(return_value=None)):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            r_up = await client.post(
                "/api/v1/iocs/enrich",
                json={"value": target_ip, "ioc_type": "ip", "force_refresh": True},
                headers=auth_headers,
            )
            assert r_up.status_code == 200

    # Because on_demand_enrich_ioc invalidated fast_matcher, refresh reloads immediately even though count is still 600
    assert correlation_engine.fast_matcher._last_refresh is None
    await correlation_engine.fast_matcher.refresh()
    assert "CobaltStrike" in correlation_engine.fast_matcher.ip_index[target_ip].enrichment.malware_families


@pytest.mark.asyncio
async def test_p3_canonical_uniqueness_preserves_legacy_values_and_url_case_sensitivity(auth_headers):
    from unittest.mock import AsyncMock, patch
    from app.database import ensure_iocs_value_unique_index, ResilientCollection
    from app.services.correlation_engine import IOCFastMatcher
    from app.models.alert import TelemetryLog, TelemetrySourceType

    iocs_col = get_collection("iocs")
    assert await ensure_iocs_value_unique_index(iocs_col) is True

    # 1. Legacy record with mixed-case domain (without canonical_value) keeps its original value and _id
    await iocs_col.insert_one({
        "_id": "legacy-mixed-domain-id",
        "value": "Legacy-Mixed.COM",
        "ioc_type": "domain",
        "source": "AlienVault OTX",
        "sources": ["AlienVault OTX"],
        "confidence": 82.0,
        "severity": "HIGH",
        "data_origin": "live_api",
        "is_simulated": False,
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow(),
    })

    with patch("app.services.enrichment.abuse_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.vt_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.otx_collector.query_indicator", AsyncMock(return_value={
             "value": "legacy-mixed.com", "tags": ["c2"], "data_origin": "live_api"
         })), \
         patch("app.services.cti.registry.cti_registry.urlhaus.query_indicator", AsyncMock(return_value=None)):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            r = await client.post(
                "/api/v1/iocs/enrich",
                json={"value": "legacy-mixed.com", "ioc_type": "domain", "force_refresh": True},
                headers=auth_headers,
            )
            assert r.status_code == 200
            body = r.json()
            assert body["_id"] == "legacy-mixed-domain-id"
            assert body["value"] == "Legacy-Mixed.COM"
            assert body["canonical_value"] == "legacy-mixed.com"
            assert await iocs_col.count_documents({"canonical_value": "legacy-mixed.com"}) == 1

    # 2. Case-sensitive URL paths do NOT falsely collide as duplicates
    with patch("app.services.enrichment.abuse_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.vt_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.otx_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.cti.registry.cti_registry.urlhaus.query_indicator", AsyncMock(return_value=None)):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            r_upper = await client.post(
                "/api/v1/iocs/enrich",
                json={"value": "http://example-path.org/Drop/PayloadA.bin", "ioc_type": "url"},
                headers=auth_headers,
            )
            r_lower = await client.post(
                "/api/v1/iocs/enrich",
                json={"value": "http://example-path.org/drop/payloada.bin", "ioc_type": "url"},
                headers=auth_headers,
            )
            r_host_case = await client.post(
                "/api/v1/iocs/enrich",
                json={"value": "HTTP://EXAMPLE-PATH.ORG/Drop/PayloadA.bin", "ioc_type": "url"},
                headers=auth_headers,
            )
            assert r_upper.status_code == 200
            assert r_lower.status_code == 200
            assert r_host_case.status_code == 200
            assert r_upper.json()["_id"] != r_lower.json()["_id"]
            assert r_host_case.json()["_id"] == r_upper.json()["_id"]

    # 3. IOCFastMatcher preserves case sensitivity in URL paths while normalizing scheme/host
    matcher = IOCFastMatcher()
    await matcher.refresh(force=True)
    log_upper = TelemetryLog(
        source_type=TelemetrySourceType.FIREWALL,
        src_ip="10.0.0.5",
        dst_ip="192.0.2.1",
        url="HTTP://EXAMPLE-PATH.ORG/Drop/PayloadA.bin",
    )
    matched = matcher.match_event(log_upper)
    assert len(matched) == 1
    assert matched[0].value == "http://example-path.org/Drop/PayloadA.bin"

    # 4. Canonical duplicates in a legacy collection abort index creation without mutating/deleting rows
    dirty_col = ResilientCollection("dirty_canonical_legacy")
    await dirty_col.insert_many([
        {"_id": "d-1", "value": "MixedCase.ORG", "ioc_type": "domain"},
        {"_id": "d-2", "value": "mixedcase.org", "ioc_type": "domain"},
    ])
    assert await ensure_iocs_value_unique_index(dirty_col) is False
    assert await dirty_col.count_documents({}) == 2


@pytest.mark.asyncio
async def test_p3_concurrent_manual_enrichment_and_scheduler_ingestion_plus_duplicate_key_recovery(auth_headers):
    import asyncio
    from unittest.mock import AsyncMock, patch
    from pymongo.errors import DuplicateKeyError
    from app.database import ensure_iocs_value_unique_index
    from app.services.cti.scheduler import process_and_merge_indicator

    iocs_col = get_collection("iocs")
    assert await ensure_iocs_value_unique_index(iocs_col) is True

    # 1. Simultaneous manual enrichment + background scheduler ingestion for canonical equivalents
    with patch("app.services.enrichment.abuse_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.vt_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.otx_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.cti.registry.cti_registry.urlhaus.query_indicator", AsyncMock(return_value=None)):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            manual_coro = client.post(
                "/api/v1/iocs/enrich",
                json={"value": "RACE-CONDITION.NET", "ioc_type": "domain", "source": "Analyst Manual Submission"},
                headers=auth_headers,
            )
            sched_coro = process_and_merge_indicator(
                {"value": "race-condition.net", "ioc_type": "domain", "source": "URLhaus (abuse.ch)", "data_origin": "live_api"},
                iocs_col=iocs_col,
            )
            r_manual, sched_res = await asyncio.gather(manual_coro, sched_coro)
            assert r_manual.status_code == 200
            assert sched_res is True
            docs = await iocs_col.find({"canonical_value": "race-condition.net"}).to_list(10)
            assert len(docs) == 1

    # 2. Simulate cross-worker DuplicateKeyError race in process_and_merge_indicator
    await iocs_col.insert_one({
        "_id": "pre-raced-id",
        "value": "raced-hash-target.org",
        "canonical_value": "raced-hash-target.org",
        "ioc_type": "domain",
        "source": "AbuseIPDB",
        "sources": ["AbuseIPDB"],
        "confidence": 65.0,
        "severity": "MEDIUM",
        "data_origin": "live_api",
        "is_simulated": False,
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow(),
    })

    orig_update_one = iocs_col.update_one
    race_triggered = {"done": False}

    async def scripted_raced_update(query, update, upsert=False):
        if upsert and query.get("canonical_value") == "raced-hash-target.org" and not race_triggered["done"]:
            race_triggered["done"] = True
            raise DuplicateKeyError("E11000 simulated cross-worker canonical_value race")
        return await orig_update_one(query, update, upsert=upsert)

    with patch("app.services.cti.scheduler.find_existing_ioc", AsyncMock(side_effect=[None, await iocs_col.find_one({"_id": "pre-raced-id"})])), \
         patch.object(iocs_col, "update_one", side_effect=scripted_raced_update), \
         patch("app.services.enrichment.abuse_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.vt_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.enrichment.otx_collector.query_indicator", AsyncMock(return_value=None)), \
         patch("app.services.cti.registry.cti_registry.urlhaus.query_indicator", AsyncMock(return_value=None)):
        merged = await process_and_merge_indicator(
            {"value": "RACED-HASH-TARGET.ORG", "ioc_type": "domain", "source": "AlienVault OTX", "data_origin": "live_api"},
            iocs_col=iocs_col,
        )
        assert merged is True
        assert race_triggered["done"] is True
        saved = await iocs_col.find_one({"_id": "pre-raced-id"})
        assert saved["value"] == "raced-hash-target.org"
        assert "AlienVault OTX" in saved["sources"]


@pytest.mark.asyncio
async def test_p4_lookup_distinguishes_missing_metrics_from_verified_zero_and_populated(auth_headers):
    iocs_col = get_collection("iocs")
    corr_col = get_collection("correlations")

    # 1. Missing correlation, missing risk/ML, and missing reputation_score -> null + available=False
    await iocs_col.insert_one({
        "_id": "p4-missing-metrics",
        "value": "missing-metrics.example.org",
        "canonical_value": "missing-metrics.example.org",
        "ioc_type": "domain",
        "source": "Analyst Manual Submission",
        "confidence": None,
        "severity": "MEDIUM",
        "enrichment": {"threat_category": "Unspecified Activity"},
        "risk": None,
        "data_origin": "curated_fallback",
        "is_simulated": False,
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow(),
    })

    # 2. Explicit verified zero metrics -> 0.0 + available=True
    await iocs_col.insert_one({
        "_id": "p4-verified-zero",
        "value": "verified-zero.example.org",
        "canonical_value": "verified-zero.example.org",
        "ioc_type": "domain",
        "source": "VirusTotal",
        "confidence": 0.0,
        "severity": "INFORMATIONAL",
        "enrichment": {"reputation_score": 0.0, "threat_category": "Benign Observed"},
        "risk": {
            "base_severity": 10.0,
            "confidence": 0.0,
            "source_reliability": 95.0,
            "recency_factor": 100.0,
            "correlation_factor": 0.0,
            "ml_anomaly_score": 0.0,
            "final_score": 31.75,
            "severity_label": "LOW",
            "explanation": ["verified zeros"],
        },
        "data_origin": "live_api",
        "is_simulated": False,
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow(),
    })
    await corr_col.insert_one({
        "_id": "corr-verified-zero",
        "incident_id": "INC-ZERO-1",
        "title": "Zero Correlation",
        "ioc_id": "p4-verified-zero",
        "ioc_value": "verified-zero.example.org",
        "ioc_type": "domain",
        "observed_time_window_start": datetime.utcnow(),
        "observed_time_window_end": datetime.utcnow(),
        "matched_events_count": 0,
        "affected_hosts": [],
        "correlation_strength": 0.0,
        "explanation": "verified 0%",
        "risk_score": 31.75,
    })

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        r_missing = await client.get("/api/v1/iocs/lookup?value=MISSING-METRICS.EXAMPLE.ORG", headers=auth_headers)
        assert r_missing.status_code == 200
        m = r_missing.json()
        assert m["confidence"] is None
        assert m["reputation_score"] is None
        assert m["correlation_strength"] is None
        assert m["ml_anomaly_score"] is None
        assert m["ioc"]["confidence"] is None
        assert m["ioc"]["enrichment"]["reputation_score"] is None
        assert m["metric_availability"] == {
            "confidence": False,
            "reputation": False,
            "correlation": False,
            "ml_anomaly": False,
        }

        r_zero = await client.get("/api/v1/iocs/lookup?value=verified-zero.example.org", headers=auth_headers)
        assert r_zero.status_code == 200
        z = r_zero.json()
        assert z["confidence"] == 0.0
        assert z["reputation_score"] == 0.0
        assert z["correlation_strength"] == 0.0
        assert z["ml_anomaly_score"] == 0.0
        assert z["metric_availability"] == {
            "confidence": True,
            "reputation": True,
            "correlation": True,
            "ml_anomaly": True,
        }
