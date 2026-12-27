"""Phase 03 — corpus metrics and minimum-coverage gate.

Aggregates precision/recall per rule, family, and severity from the labeled
corpus, and enforces the rule-count minimums from LABELED_CORPUS_SPEC.md for
critical/high review-first rules plus shared fixtures per overlap family.
"""

from __future__ import annotations

import tempfile
from collections import Counter, defaultdict
from pathlib import Path

import yaml
from corpus_harness import build_case, iter_corpus_files, load_cases, run_rule, validate_case
from core.rule_registry import REGISTERED_RULES

# Critical/high review-first queue (tracking/REVIEW_FIRST_QUEUE.md).
CRIT_HIGH_REVIEW_FIRST = [
    "high-privilege-action-missing-authorization",
    "webhook-signature-parameter-unused",
    "password-reset-token-hardening-missing",
    "tenant-global-scope-missing",
    "api-debug-trace-leak",
    "array-unpacking-in-loop",
    "business-logic-in-migration",
    "cache-stampede-risk",
    "client-side-auth-only",
    "exception-swallowing",
    "form-double-submit",
    "laravel-sql-injection-risk",
    "malformed-authorization-call",
    "missing-error-boundary-general",
    "missing-fieldset-legend",
    "mutable-global-state",
    "service-provider-heavy-boot",
    "string-concat-in-loop",
    "table-missing-headers",
    "unhandled-promise-in-handler",
    "unthrottled-scroll-resize-handler",
    "unvalidated-login-redirect",
    "url-validation-protocol-bypass",
]

SEED_FAMILIES = {
    "authorization-ownership", "sql-raw-safety", "react-dangerous-html",
    "debug-exposure", "rate-limiting", "redirect-safety", "react-list-keys",
    "error-boundaries", "memoization-hooks", "tenancy", "queue-async",
    "file-upload-archive", "security-headers-csp", "cache-behavior",
    "large-data-pagination", "controller-architecture", "api-response-shape",
    "inertia-api-boundary", "async-react-handlers", "accessibility-focus",
    "tailwind-css-values", "suggestion-advisory",
}


def _run_all():
    """Execute every corpus case once. Returns per-(case,rule) records."""
    records = []
    with tempfile.TemporaryDirectory() as tmp:
        for path in iter_corpus_files():
            for case in load_cases(path):
                validate_case(path.name, case)
                root = Path(tmp) / path.stem / case["case_id"]
                root.mkdir(parents=True)
                facts, metrics, _ = build_case(root, case)
                files = case.get("files") or {}
                for rule_id in case["rules"]:
                    actual = len(run_rule(rule_id, facts, files, metrics))
                    expected = int((case.get("expected") or {}).get(rule_id, 0))
                    records.append(
                        {
                            "source": path.name,
                            "case_id": case["case_id"],
                            "family": case.get("family") or "",
                            "label": case["label"],
                            "rule_id": rule_id,
                            "actual": actual,
                            "expected": expected,
                            "match": actual == expected,
                        }
                    )
    return records


def test_corpus_expectations_hold_in_aggregate():
    records = _run_all()
    mismatched = [r for r in records if not r["match"]]
    assert not mismatched, f"corpus drift: {mismatched[:5]}"


def test_corpus_precision_on_labeled_slice_is_perfect():
    # Verdicts are judged against per-rule expectations: a TP-labeled case
    # pins firing rules via expected>0, while sibling rules expected at 0 in
    # the same case are TN by construction (shared-fixture design).
    records = _run_all()
    tp = fp = fn = tn = 0
    for r in records:
        if r["label"] in ("TP", "NEAR_MISS", "FP_KNOWN", "APPLICABILITY"):
            if r["expected"] > 0:
                if r["actual"] > 0:
                    tp += 1
                else:
                    fn += 1
            elif r["actual"] > 0:
                fp += 1
            else:
                tn += 1
        elif r["label"] == "TN":
            if r["actual"] > 0:
                fp += 1
            else:
                tn += 1
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    assert fp == 0, f"corpus false positives: {fp}"
    assert fn == 0, f"corpus false negatives: {fn}"
    assert precision == 1.0 and recall == 1.0
    assert tp > 0 and tn > 0


def test_no_critical_high_false_positives_in_corpus():
    from schemas.finding import Severity

    records = _run_all()
    bad = []
    for r in records:
        if r["label"] != "TN" or r["actual"] == 0:
            continue
        cls = REGISTERED_RULES[r["rule_id"]]
        if getattr(cls, "default_severity", None) in (Severity.CRITICAL, Severity.HIGH):
            bad.append(f"{r['case_id']}[{r['rule_id']}]")
    assert not bad, f"critical/high FPs in corpus TN slice: {bad}"


def test_critical_high_review_first_minimums():
    records = _run_all()
    counts: dict[str, Counter] = defaultdict(Counter)
    for r in records:
        counts[r["rule_id"]][r["label"]] += 1
    gaps = []
    for rule_id in CRIT_HIGH_REVIEW_FIRST:
        c = counts.get(rule_id, Counter())
        if rule_id in ("api-debug-trace-leak", "laravel-sql-injection-risk", "unvalidated-login-redirect"):
            # Internal/compat detectors: covered through canonical wrapper cases.
            continue
        need = {"TP": 5, "TN": 5, "NEAR_MISS": 3}
        for label, minimum in need.items():
            if c.get(label, 0) < minimum:
                gaps.append(f"{rule_id}: {label} {c.get(label, 0)}/{minimum}")
    assert not gaps, f"corpus minimum gaps:\n" + "\n".join(gaps)


def test_every_overlap_family_has_shared_fixtures():
    records = _run_all()
    represented = {r["family"] for r in records if r["family"]}
    missing = sorted(SEED_FAMILIES - represented)
    assert not missing, f"families without shared fixtures: {missing}"


def test_known_fp_register_is_explicit():
    # Every FP_KNOWN entry must pin current behavior + fix phase. The register
    # is currently EMPTY: Phases 05/06 fixed or reclassified every entry.
    # (An empty register passes; a non-empty one must be exact.)
    records = _run_all()
    known = [r for r in records if r["label"] == "FP_KNOWN"]
    for r in known:
        assert r["match"], f"known FP changed behavior: {r['case_id']}[{r['rule_id']}]"


def test_tp_findings_meet_balanced_floor():
    # What the program guarantees: every true-positive finding carries enough
    # confidence to survive the balanced profile floor (0.55). Label
    # (TP vs NEAR_MISS) marks boundary-ness, not strength — a near-miss that
    # fires may legitimately carry high match confidence, so averages across
    # labels are informational only (see CORPUS_COVERAGE).
    records = _run_all()
    assert records
    with tempfile.TemporaryDirectory() as tmp:
        for path in iter_corpus_files():
            for case in load_cases(path):
                if case.get("label") != "TP":
                    continue
                root = Path(tmp) / path.stem / case["case_id"]
                root.mkdir(parents=True, exist_ok=True)
                facts, metrics, _ = build_case(root, case)
                files = case.get("files") or {}
                for rule_id in case.get("rules", []):
                    if int((case.get("expected") or {}).get(rule_id, 0)) == 0:
                        continue
                    for finding in run_rule(rule_id, facts, files, metrics):
                        conf = float(getattr(finding, "confidence", 1.0) or 0.0)
                        assert conf + 1e-9 >= 0.55, (
                            f"{case['case_id']}[{rule_id}]: TP confidence {conf} "
                            f"below balanced floor"
                        )
