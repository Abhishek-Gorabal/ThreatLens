import pytest
from app.services.evaluator import run_reproducible_evaluation, calculate_metrics_from_counts

def test_confusion_matrix_calculation():
    # Test perfect classifier
    metrics = calculate_metrics_from_counts(tp=10, fp=0, tn=10, fn=0)
    assert metrics.accuracy == 1.0
    assert metrics.precision == 1.0
    assert metrics.recall == 1.0
    assert metrics.f1_score == 1.0

def test_reproducible_evaluation_benchmark():
    report = run_reproducible_evaluation()
    assert report.sample_size == 20

    # Verify raw metrics vs threatlens metrics
    assert report.raw_baseline_metrics.precision > 0.0
    assert report.threatlens_metrics.precision >= report.raw_baseline_metrics.precision
    assert report.false_positive_reduction_pct >= 0.0
    assert len(report.detailed_benchmarks) == 20
    assert "VTU Benchmark" in report.dataset_name
