from app.validation import build_corpus, run_validation


def test_corpus_is_deterministic_and_has_unique_case_ids():
    first = build_corpus()
    second = build_corpus()
    assert first == second
    ids = [case["case_id"] for case in first]
    assert len(ids) == len(set(ids))


def test_validation_corpus_covers_all_rules_and_boundaries():
    report = run_validation()
    assert report["case_count"] == 10
    assert report["failed_cases"] == 0
    assert report["passed_cases"] == 10
    assert set(report["per_rule"]) == {"SUR-001", "NET-001", "NET-002", "DNS-001", "DNS-002"}
    assert all(metrics["tp"] == 1 for metrics in report["per_rule"].values())
    assert all(metrics["fp"] == 0 and metrics["fn"] == 0 for metrics in report["per_rule"].values())


def test_validation_metrics_are_not_claimed_as_production_performance():
    report = run_validation()
    assert report["evaluation_type"] == "synthetic_smoke_validation"
    assert any("not representative" in item for item in report["limitations"])
