from __future__ import annotations

import json
from collections import Counter
from typing import Any

from .detection import RULESET_VERSION, evaluate_events

CORPUS_VERSION = "1.0.0"
TIMESTAMP = "2026-11-28T10:00:00+00:00"


def _event(source: str, kind: str, fields: dict[str, Any]) -> dict[str, Any]:
    return {"schema_version": 1, "source": source, "event_type": kind, "timestamp": TIMESTAMP, "fields": fields}


def build_corpus() -> list[dict[str, Any]]:
    """Build a deterministic, synthetic smoke corpus with explicit scenario labels."""
    cases: list[dict[str, Any]] = []

    cases.append({"case_id": "SUR-001-positive", "expected_rules": ["SUR-001"], "events": [
        _event("suricata", "alert", {"src_ip": "10.0.0.10", "dest_ip": "10.0.0.20", "severity": 2, "signature": "Synthetic validation alert", "signature_id": 990001})
    ]})
    cases.append({"case_id": "NET-001-positive", "expected_rules": ["NET-001"], "events": [
        _event("zeek", "connection", {"src_ip": "10.0.0.11", "dest_ip": "10.0.0.21", "dest_port": port})
        for port in range(1000, 1020)
    ]})
    cases.append({"case_id": "NET-002-positive", "expected_rules": ["NET-002"], "events": [
        _event("pcap", "packet_metadata", {"src_ip": "10.0.0.12", "dest_ip": f"10.0.1.{index}", "dest_port": 443})
        for index in range(1, 31)
    ]})
    cases.append({"case_id": "DNS-001-positive", "expected_rules": ["DNS-001"], "events": [
        _event("zeek", "dns", {"src_ip": "10.0.0.13", "query": f"missing-{index}.example.test", "rcode_name": "NXDOMAIN"})
        for index in range(10)
    ]})
    cases.append({"case_id": "DNS-002-positive", "expected_rules": ["DNS-002"], "events": [
        _event("suricata", "dns", {"src_ip": "10.0.0.14", "rrname": f"host-{index}.example.test", "rcode": "NOERROR"})
        for index in range(50)
    ]})

    cases.append({"case_id": "SUR-001-benign-no-alert", "expected_rules": [], "events": [
        _event("suricata", "dns", {"src_ip": "10.0.0.30", "rrname": "ordinary.example.test", "rcode": "NOERROR"})
    ]})
    cases.append({"case_id": "NET-001-boundary-below", "expected_rules": [], "events": [
        _event("zeek", "connection", {"src_ip": "10.0.0.31", "dest_ip": "10.0.2.1", "dest_port": port})
        for port in range(2000, 2019)
    ]})
    cases.append({"case_id": "NET-002-boundary-below", "expected_rules": [], "events": [
        _event("pcap", "packet_metadata", {"src_ip": "10.0.0.32", "dest_ip": f"10.0.3.{index}", "dest_port": 443})
        for index in range(1, 30)
    ]})
    cases.append({"case_id": "DNS-001-boundary-below", "expected_rules": [], "events": [
        _event("zeek", "dns", {"src_ip": "10.0.0.33", "query": f"missing-{index}.example.test", "rcode": "NXDOMAIN"})
        for index in range(9)
    ]})
    cases.append({"case_id": "DNS-002-boundary-below", "expected_rules": [], "events": [
        _event("suricata", "dns", {"src_ip": "10.0.0.34", "rrname": f"host-{index}.example.test", "rcode": "NOERROR"})
        for index in range(49)
    ]})
    return cases


def run_validation() -> dict[str, Any]:
    """Evaluate synthetic labeled cases; metrics are smoke checks, not field performance."""
    cases = build_corpus()
    rule_ids = ("SUR-001", "NET-001", "NET-002", "DNS-001", "DNS-002")
    metrics = {rule: Counter(tp=0, fp=0, fn=0, tn=0) for rule in rule_ids}
    case_results = []

    for case in cases:
        expected = set(case["expected_rules"])
        actual = {finding["rule_id"] for finding in evaluate_events(case["events"])}
        case_results.append({
            "case_id": case["case_id"],
            "expected_rules": sorted(expected),
            "actual_rules": sorted(actual),
            "passed": expected == actual,
        })
        for rule in rule_ids:
            if rule in expected and rule in actual:
                metrics[rule]["tp"] += 1
            elif rule not in expected and rule in actual:
                metrics[rule]["fp"] += 1
            elif rule in expected and rule not in actual:
                metrics[rule]["fn"] += 1
            else:
                metrics[rule]["tn"] += 1

    per_rule = {}
    for rule, counts in metrics.items():
        tp, fp, fn, tn = (counts[key] for key in ("tp", "fp", "fn", "tn"))
        precision = tp / (tp + fp) if tp + fp else None
        recall = tp / (tp + fn) if tp + fn else None
        f1 = 2 * precision * recall / (precision + recall) if precision is not None and recall is not None and precision + recall else None
        per_rule[rule] = {
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": precision, "recall": recall, "f1": f1,
        }

    return {
        "corpus_version": CORPUS_VERSION,
        "ruleset_version": RULESET_VERSION,
        "evaluation_type": "synthetic_smoke_validation",
        "case_count": len(cases),
        "passed_cases": sum(result["passed"] for result in case_results),
        "failed_cases": sum(not result["passed"] for result in case_results),
        "per_rule": per_rule,
        "cases": case_results,
        "limitations": [
            "Synthetic deterministic cases only; not representative production telemetry.",
            "Metrics validate expected rule behavior on this corpus and must not be interpreted as real-world precision or recall.",
            "The corpus is small and does not model class prevalence, temporal drift, sensor diversity, or analyst adjudication.",
        ],
    }


if __name__ == "__main__":
    print(json.dumps(run_validation(), indent=2, sort_keys=True))
