from fastapi import APIRouter
from app.models.evaluation import EvaluationReport
from app.services.evaluator import run_reproducible_evaluation, BENCHMARK_GROUND_TRUTH_DATASET

router = APIRouter(prefix="/evaluation", tags=["Academic Evaluation & Benchmarking"])

@router.get("/benchmark", response_model=EvaluationReport)
async def get_evaluation_benchmark():
    """Runs reproducible evaluation comparing raw feed detection vs ThreatLens correlation model."""
    report = run_reproducible_evaluation()
    return report

@router.get("/dataset")
async def get_benchmark_dataset():
    """Returns the ground truth benchmark dataset items used for academic validation."""
    return {
        "dataset_name": "ThreatLens Ground-Truth Validation Corpus",
        "sample_count": len(BENCHMARK_GROUND_TRUTH_DATASET),
        "items": BENCHMARK_GROUND_TRUTH_DATASET
    }
