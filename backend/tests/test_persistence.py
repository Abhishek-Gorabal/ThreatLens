import pytest
import os
import shutil
from pathlib import Path
from datetime import datetime
from app.database import ResilientCollection

@pytest.mark.asyncio
async def test_persistence_and_recovery_after_restart(tmp_path):
    test_col_name = "test_persistence_audit"

    # 1. Initialize first collection instance and insert test IOC records
    col_v1 = ResilientCollection(test_col_name)
    file_path = col_v1.file_path
    assert Path(file_path).resolve().relative_to(tmp_path)

    # Clean up prior test artifact if exists
    if os.path.exists(file_path):
        os.remove(file_path)
    now = datetime.utcnow()

    await col_v1.insert_one({
        "value": "194.26.29.112",
        "ioc_type": "ip",
        "source": "AbuseIPDB",
        "severity": "HIGH",
        "confidence": 95.0,
        "timestamp": now
    })

    await col_v1.insert_one({
        "value": "evil-c2-beacon.darknet-routing.com",
        "ioc_type": "domain",
        "source": "AlienVault OTX",
        "severity": "CRITICAL",
        "confidence": 98.0,
        "timestamp": now
    })

    count_before = await col_v1.count_documents()
    assert count_before == 2
    assert os.path.exists(file_path), "Data file should be written to disk immediately on insert"

    # 2. Simulate complete application/process restart by deleting in-memory instance and creating a new one
    del col_v1

    col_v2 = ResilientCollection(test_col_name)
    count_after = await col_v2.count_documents()
    assert count_after == 2, "Data must survive process restart through disk persistence"

    # Verify document fields and content
    doc1 = await col_v2.find_one({"value": "194.26.29.112"})
    assert doc1 is not None
    assert doc1["source"] == "AbuseIPDB"
    assert doc1["confidence"] == 95.0
    assert doc1["severity"] == "HIGH"

    doc2 = await col_v2.find_one({"value": "evil-c2-beacon.darknet-routing.com"})
    assert doc2 is not None
    assert doc2["severity"] == "CRITICAL"

    # 3. Test update and delete persistence
    await col_v2.update_one({"value": "194.26.29.112"}, {"$set": {"confidence": 99.0}})

    del col_v2
    col_v3 = ResilientCollection(test_col_name)
    updated_doc = await col_v3.find_one({"value": "194.26.29.112"})
    assert updated_doc["confidence"] == 99.0

    # Clean up test artifact
    await col_v3.delete_many({})
    assert await col_v3.count_documents() == 0
    if os.path.exists(file_path):
        os.remove(file_path)
