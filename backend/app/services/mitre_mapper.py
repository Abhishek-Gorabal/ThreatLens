from typing import List, Dict, Any
from app.models.ioc import IOCItem, MitreReference
from app.utils.mitre_data import MITRE_TACTICS, MITRE_TECHNIQUES, map_threat_to_mitre

def get_mitre_mapping_for_ioc(ioc: IOCItem) -> List[MitreReference]:
    """Generates structured MITRE ATT&CK references for an IOC item."""
    raw_maps = map_threat_to_mitre(
        threat_category=ioc.enrichment.threat_category,
        tags=ioc.tags + ioc.enrichment.malware_families
    )
    references: List[MitreReference] = []
    for m in raw_maps:
        references.append(MitreReference(
            tactic=m["tactic"],
            tactic_id=m["tactic_id"],
            technique=m["technique"],
            technique_id=m["technique_id"],
            description=m.get("description")
        ))
    return references

def create_mitre_coverage_accumulator() -> Dict[str, Any]:
    return {
        "tactic_counts": {t["name"]: 0 for t in MITRE_TACTICS},
        "technique_counts": {t["id"]: 0 for t in MITRE_TECHNIQUES},
        "mapped_iocs_by_technique": {t["id"]: [] for t in MITRE_TECHNIQUES},
        "total_active_iocs_mapped": 0,
    }


def accumulate_mitre_ioc_record(acc: Dict[str, Any], value: str, mappings: List[Any]) -> None:
    acc["total_active_iocs_mapped"] += 1
    tactic_counts = acc["tactic_counts"]
    technique_counts = acc["technique_counts"]
    mapped_iocs_by_technique = acc["mapped_iocs_by_technique"]
    for ref in mappings or []:
        tactic = ref.get("tactic") if isinstance(ref, dict) else getattr(ref, "tactic", None)
        tech_id = ref.get("technique_id") if isinstance(ref, dict) else getattr(ref, "technique_id", None)
        if tactic in tactic_counts:
            tactic_counts[tactic] += 1
        if tech_id in technique_counts:
            technique_counts[tech_id] += 1
            if value and value not in mapped_iocs_by_technique[tech_id]:
                mapped_iocs_by_technique[tech_id].append(value)


def finalize_mitre_matrix_coverage(acc: Dict[str, Any]) -> Dict[str, Any]:
    tactic_counts = acc["tactic_counts"]
    technique_counts = acc["technique_counts"]
    mapped_iocs_by_technique = acc["mapped_iocs_by_technique"]

    techniques_summary = []
    for tech in MITRE_TECHNIQUES:
        tid = tech["id"]
        techniques_summary.append({
            "technique_id": tid,
            "technique_name": tech["name"],
            "tactic": tech["tactic"],
            "tactic_id": tech["tactic_id"],
            "description": tech["description"],
            "active_threat_count": technique_counts.get(tid, 0),
            "associated_iocs": mapped_iocs_by_technique.get(tid, [])[:5]
        })

    tactics_summary = []
    for tac in MITRE_TACTICS:
        tname = tac["name"]
        tactics_summary.append({
            "tactic_id": tac["id"],
            "tactic_name": tname,
            "short_name": tac["short"],
            "count": tactic_counts.get(tname, 0)
        })

    return {
        "tactics": tactics_summary,
        "techniques": techniques_summary,
        "total_active_iocs_mapped": acc["total_active_iocs_mapped"],
        "total_techniques_covered": sum(1 for c in technique_counts.values() if c > 0)
    }


def get_mitre_matrix_coverage(active_iocs: List[IOCItem]) -> Dict[str, Any]:
    """Computes overall coverage matrix of MITRE ATT&CK tactics & techniques across active IOCs."""
    acc = create_mitre_coverage_accumulator()
    for ioc in active_iocs:
        accumulate_mitre_ioc_record(acc, ioc.value, ioc.mitre_mappings)
    return finalize_mitre_matrix_coverage(acc)
