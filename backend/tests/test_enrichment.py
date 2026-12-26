import pytest
from app.services.normalization import normalize_raw_indicator
from app.services.enrichment import enrich_indicator

@pytest.mark.asyncio
async def test_enrich_indicator():
    raw = {
        "value": "194.26.29.112",
        "ioc_type": "ip",
        "source": "AbuseIPDB",
        "confidence": 95.0
    }
    item = normalize_raw_indicator(raw)
    enriched = await enrich_indicator(item)
    assert enriched.enrichment.reputation_score > 0
    assert len(enriched.tags) > 0
    assert enriched.enrichment.country is not None
