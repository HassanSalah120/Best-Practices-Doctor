"""Phase 03 — labeled corpus runner.

Executes every case in fixtures/corpus/*.yaml: per-detector expectations
always; full-engine final-identity expectations where the case opts in.
"""

from __future__ import annotations

import pytest

from corpus_harness import (
    build_case,
    iter_corpus_files,
    load_cases,
    run_engine,
    run_rule,
    validate_case,
)


def _all_cases():
    out = []
    for path in iter_corpus_files():
        for case in load_cases(path):
            validate_case(path.name, case)
            out.append(pytest.param(case, id=f"{path.stem}/{case['case_id']}"))
    return out


ALL_CASES = _all_cases()
assert ALL_CASES, "corpus is empty"


@pytest.mark.parametrize("case", ALL_CASES)
def test_corpus_case_expectations(case, tmp_path):
    root = tmp_path / case["case_id"]
    root.mkdir()
    facts, metrics, project_type = build_case(root, case)
    files = case.get("files") or {}
    thresholds = case.get("thresholds") or {}
    for rule_id in case["rules"]:
        actual = run_rule(rule_id, facts, files, metrics, thresholds.get(rule_id))
        expected = int((case.get("expected") or {}).get(rule_id, 0))
        assert len(actual) == expected, (
            f"{case['case_id']}[{rule_id}]: expected {expected}, got {len(actual)} "
            f"({case.get('rationale', '')})"
        )
        bounds = (case.get("confidence") or {}).get(rule_id) or {}
        for finding in actual:
            conf = float(getattr(finding, "confidence", 1.0) or 0.0)
            if "min" in bounds:
                assert conf + 1e-9 >= float(bounds["min"]), (
                    f"{case['case_id']}[{rule_id}]: confidence {conf} below {bounds['min']}"
                )
            if "max" in bounds:
                assert conf <= float(bounds["max"]) + 1e-9, (
                    f"{case['case_id']}[{rule_id}]: confidence {conf} above {bounds['max']}"
                )
            expected_sev = (case.get("severity") or {}).get(rule_id)
            if expected_sev:
                actual_sev = str(getattr(finding.severity, "value", finding.severity))
                assert actual_sev == expected_sev, (
                    f"{case['case_id']}[{rule_id}]: severity {actual_sev} != {expected_sev}"
                )
            expected_cls = (case.get("classification") or {}).get(rule_id)
            if expected_cls:
                actual_cls = str(getattr(finding.classification, "value", finding.classification))
                assert actual_cls == expected_cls, (
                    f"{case['case_id']}[{rule_id}]: classification {actual_cls} != {expected_cls}"
                )
    if case.get("engine"):
        project_type = case.get("project_type") or project_type
        result = run_engine(case["rules"], facts, metrics, project_type)
        final_ids = sorted(f.rule_id for f in result.findings)
        assert final_ids == sorted(case.get("expected_public") or []), (
            f"{case['case_id']}: engine final {final_ids} != {case.get('expected_public')}"
        )
