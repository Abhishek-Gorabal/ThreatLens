from pydantic import BaseModel, Field, ConfigDict
from typing import Dict, Any, List, Optional
from datetime import datetime

class ConfusionMatrixMetrics(BaseModel):
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    accuracy: float
    precision: float
    recall: float
    f1_score: float

class EvaluationReport(BaseModel):
    id: Optional[str] = Field(None, alias="_id")
    dataset_name: str
    sample_size: int
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    raw_baseline_metrics: ConfusionMatrixMetrics
    threatlens_metrics: ConfusionMatrixMetrics
    improvement_precision_pct: float
    improvement_recall_pct: float
    improvement_f1_pct: float
    false_positive_reduction_pct: float
    methodology_summary: str
    detailed_benchmarks: List[Dict[str, Any]] = Field(default_factory=list)

    model_config = ConfigDict(populate_by_name=True)
