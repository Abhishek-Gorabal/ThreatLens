import pytest
from app.services.normalization import normalize_raw_indicator
from app.services.mitre_mapper import get_mitre_mapping_for_ioc, get_mitre_matrix_coverage

def test_mitre_mapping_phishing():
    ioc = normalize_raw_indicator({
        "value": "phish-bank.com",
        "ioc_type": "domain",
        "threat_category": "Phishing Credential Harvester",
        "tags": ["phishing", "spearphishing"]
    })
    mappings = get_mitre_mapping_for_ioc(ioc)
    assert len(mappings) > 0
    assert any(m.technique_id == "T1566" for m in mappings)
    assert any(m.tactic == "Initial Access" for m in mappings)

def test_mitre_matrix_coverage():
    ioc1 = normalize_raw_indicator({"value": "c2.net", "threat_category": "Command and Control"})
    ioc1.mitre_mappings = get_mitre_mapping_for_ioc(ioc1)

    ioc2 = normalize_raw_indicator({"value": "ransom.exe", "threat_category": "Ransomware Encryptor"})
    ioc2.mitre_mappings = get_mitre_mapping_for_ioc(ioc2)

    coverage = get_mitre_matrix_coverage([ioc1, ioc2])
    assert coverage["total_active_iocs_mapped"] == 2
    assert coverage["total_techniques_covered"] >= 1
    assert len(coverage["tactics"]) == 14

def test_unclassified_indicator_receives_no_default_mapping():
    # Indicators without explicit threat matches must NOT be forced into T1071 C2
    ioc = normalize_raw_indicator({
        "value": "192.168.1.50",
        "threat_category": "Internal Host Unclassified"
    })
    mappings = get_mitre_mapping_for_ioc(ioc)
    assert len(mappings) == 0
    assert not any(m.technique_id == "T1071" for m in mappings)

def test_mitre_technique_representation_across_tactics():
    from app.utils.mitre_data import MITRE_TACTICS, MITRE_TECHNIQUES
    tactic_ids_in_techniques = {t["tactic_id"] for t in MITRE_TECHNIQUES}
    all_tactic_ids = {tac["id"] for tac in MITRE_TACTICS}
    # Verify every one of the 14 tactics has at least one official technique
    for tid in all_tactic_ids:
        assert tid in tactic_ids_in_techniques, f"Missing technique for tactic {tid}"
