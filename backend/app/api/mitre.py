from fastapi import APIRouter
from typing import Dict, Any, List
from app.database import get_collection
from app.services.mitre_mapper import (
    create_mitre_coverage_accumulator,
    accumulate_mitre_ioc_record,
    finalize_mitre_matrix_coverage,
)
from app.utils.mitre_data import MITRE_TACTICS, MITRE_TECHNIQUES

router = APIRouter(prefix="/mitre", tags=["MITRE ATT&CK"])

_MITRE_PROJECTION = {"_id": 0, "value": 1, "mitre_mappings": 1}


@router.get("/matrix")
async def get_mitre_matrix():
    iocs_col = get_collection("iocs")
    acc = create_mitre_coverage_accumulator()
    async for doc in iocs_col.find({}, _MITRE_PROJECTION):
        accumulate_mitre_ioc_record(acc, doc.get("value", ""), doc.get("mitre_mappings") or [])
    return finalize_mitre_matrix_coverage(acc)

@router.get("/tactics")
async def get_tactics():
    return MITRE_TACTICS

@router.get("/techniques")
async def get_techniques():
    return MITRE_TECHNIQUES
