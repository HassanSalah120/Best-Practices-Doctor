"""Phase 12 — permanent rule quality gates (CI contracts).

Fails when:
- a public rule lacks lifecycle/audit metadata (see lifecycle contract);
- a public rule has neither a test reference nor corpus presence;
- a related_rules edge is added/removed without updating the frozen set;
- a related_rules edge points at a nonexistent rule;
- a validated rule loses its corpus cases;
- a non-unreviewed status lacks its required record;
- a wrapper/internal rule appears as a public runtime rule (see lifecycle);
- a registry alias points at a missing canonical ID (see alias tests).
"""

from __future__ import annotations

import pathlib

import yaml
from core.rule_registry import (
    LEGACY_RULE_ALIASES,
    REGISTERED_RULES,
    RULE_ALIASES,
    RUNTIME_RULES,
    WRAPPED_INTERNAL_RULES,
)

MANIFEST_PATH = pathlib.Path(__file__).resolve().parents[2] / "rule_audit.yaml"
REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
REVIEW_FIRST_QUEUE = (
    REPO_ROOT / "bpd-rule-trust-hardening-plan" / "tracking" / "REVIEW_FIRST_QUEUE.md"
)
TESTS_ROOT = pathlib.Path(__file__).resolve().parents[1]
CORPUS_ROOT = pathlib.Path(__file__).resolve().parent / "fixtures" / "corpus"

# Frozen 2026-09-13: every related_rules edge in the registry. A future PR
# that adds an edge must classify it (same family, decision record, or
# explicit independence note) and update this set; removals need a note too.
KNOWN_RELATED_EDGES: set[tuple[str, str]] = {
    ('api-endpoint-missing-idempotency-key', 'job-missing-idempotency-guard'),
    ('api-endpoint-missing-idempotency-key', 'webhook-replay-protection-missing'),
    ('api-response-inconsistent-shape', 'api-resource-usage'),
    ('api-response-inconsistent-shape', 'missing-api-resource'),
    ('app-debug-not-false-in-production', 'debug-exposure-risk'),
    ('app-env-not-set-to-production', 'app-debug-not-false-in-production'),
    ('archive-upload-zip-slip-risk', 'unsafe-file-upload'),
    ('archive-upload-zip-slip-risk', 'upload-mime-extension-mismatch'),
    ('array-unpacking-in-loop', 'string-concat-in-loop'),
    ('blade-xss-risk', 'dangerous-html-sink-without-sanitizer'),
    ('blade-xss-risk', 'no-dangerously-set-inner-html'),
    ('cache-missing-fallback', 'cache-stampede-risk'),
    ('cache-missing-fallback', 'missing-cache-for-reference-data'),
    ('cache-stampede-risk', 'missing-cache-for-reference-data'),
    ('catch-too-broad', 'exception-swallowing'),
    ('chunk-missing-for-large-datasets', 'missing-pagination'),
    ('chunk-missing-for-large-datasets', 'no-pagination-on-relationship'),
    ('ci-cd-hardening-missing', 'tests-missing'),
    ('composite-index-on-tenant-models', 'missing-index-on-lookup-columns'),
    ('composite-index-on-tenant-models', 'tenant-scope-enforcement'),
    ('console-command-missing-tenant-scope', 'tenant-access-middleware-missing'),
    ('console-command-missing-tenant-scope', 'tenant-scope-enforcement'),
    ('console-log-in-production-code', 'sensitive-data-logging'),
    ('controller-business-logic', 'service-extraction'),
    ('controller-index-filter-duplication', 'controller-business-logic'),
    ('controller-index-filter-duplication', 'service-extraction'),
    ('controller-inheritance-inconsistency', 'controller-business-logic'),
    ('controller-inheritance-inconsistency', 'fat-controller'),
    ('controller-inline-validation', 'controller-business-logic'),
    ('controller-inline-validation', 'service-extraction'),
    ('controller-query-direct', 'controller-business-logic'),
    ('controller-query-direct', 'service-extraction'),
    ('controller-returning-view-in-api', 'controller-business-logic'),
    ('controller-returning-view-in-api', 'service-extraction'),
    ('dangerous-html-sink-without-sanitizer', 'no-dangerously-set-inner-html'),
    ('eloquent-raw-where-string', 'raw-sql'),
    ('eloquent-raw-where-string', 'sql-injection-risk'),
    ('env-committed-to-git', 'env-example-missing-or-out-of-sync'),
    ('env-committed-to-git', 'hardcoded-secrets'),
    ('env-example-missing-or-out-of-sync', 'env-committed-to-git'),
    ('env-example-missing-or-out-of-sync', 'plain-text-sensitive-config'),
    ('fat-controller', 'controller-business-logic'),
    ('fat-controller', 'service-extraction'),
    ('forced-login-without-authorization', 'authorization-bypass-risk'),
    ('forced-login-without-authorization', 'missing-auth-on-mutating-api-routes'),
    ('hardcoded-magic-strings', 'enum-suggestion'),
    ('hardcoded-secrets', 'plain-text-sensitive-config'),
    ('high-privilege-action-missing-authorization', 'authorization-bypass-risk'),
    ('high-privilege-action-missing-authorization', 'forced-login-without-authorization'),
    ('high-privilege-action-missing-authorization', 'policy-coverage-on-mutations'),
    ('http-call-missing-fallback', 'job-http-call-missing-timeout'),
    ('http-call-missing-fallback', 'missing-circuit-breaker'),
    ('inertia-api-route-returns-inertia', 'controller-returning-view-in-api'),
    ('inertia-api-route-returns-inertia', 'inertia-conditional-wants-json'),
    ('inertia-api-route-returns-inertia', 'inertia-route-returns-json-response'),
    ('inertia-conditional-wants-json', 'controller-returning-view-in-api'),
    ('inertia-conditional-wants-json', 'inertia-api-route-returns-inertia'),
    ('inertia-conditional-wants-json', 'inertia-route-returns-json-response'),
    ('inertia-get-with-side-effects', 'inertia-post-returns-render'),
    ('inertia-get-with-side-effects', 'inertia-route-returns-json-response'),
    ('inertia-hybrid-controller', 'controller-returning-view-in-api'),
    ('inertia-hybrid-controller', 'inertia-api-route-returns-inertia'),
    ('inertia-hybrid-controller', 'inertia-route-returns-json-response'),
    ('inertia-page-missing-error-boundary', 'missing-error-boundary-general'),
    ('inertia-page-missing-error-boundary', 'route-shell-missing-error-boundary'),
    ('inertia-post-returns-render', 'inertia-api-route-returns-inertia'),
    ('inertia-post-returns-render', 'inertia-conditional-wants-json'),
    ('inertia-post-returns-render', 'inertia-route-returns-json-response'),
    ('inertia-route-returns-json-response', 'controller-returning-view-in-api'),
    ('inertia-route-returns-json-response', 'inertia-api-route-returns-inertia'),
    ('inertia-route-returns-json-response', 'inertia-conditional-wants-json'),
    ('inertia-session-flash-on-api', 'inertia-api-route-returns-inertia'),
    ('inertia-session-flash-on-api', 'inertia-route-returns-json-response'),
    ('inline-prop-object-array', 'context-provider-inline-value'),
    ('inline-prop-object-array', 'missing-usememo-for-expensive-calc'),
    ('laravel-sql-injection-risk', 'raw-sql'),
    ('loose-default-object-prop', 'controlled-uncontrolled-input-mismatch'),
    ('loose-default-object-prop', 'missing-props-type'),
    ('malformed-authorization-call', 'authorization-bypass-risk'),
    ('malformed-authorization-call', 'policy-coverage-on-mutations'),
    ('missing-api-rate-limit-headers', 'missing-rate-limiting'),
    ('missing-api-rate-limit-headers', 'sensitive-route-rate-limit-missing'),
    ('missing-circuit-breaker', 'job-http-call-missing-timeout'),
    ('missing-csrf-token-verification', 'csrf-exception-wildcard-risk'),
    ('missing-error-boundary-general', 'route-shell-missing-error-boundary'),
    ('missing-https-enforcement', 'insecure-session-cookie-config'),
    ('missing-inventory-lock-on-decrement', 'negative-stock-not-guarded'),
    ('missing-inventory-lock-on-decrement', 'transaction-required-for-multi-write'),
    ('missing-list-virtualization', 'missing-pagination'),
    ('missing-model-factory', 'low-coverage-files'),
    ('missing-model-factory', 'tests-missing'),
    ('missing-model-observer-registration', 'observer-heavy-logic'),
    ('missing-null-guard-after-relation-load', 'transaction-required-for-multi-write'),
    ('missing-queue-worker-supervision', 'job-missing-retry-policy'),
    ('missing-queue-worker-supervision', 'queue-job-missing-failure-handling'),
    ('missing-return-type-nullable', 'missing-type-declarations'),
    ('missing-route-code-splitting', 'vite-chunk-config-missing'),
    ('missing-strict-types', 'missing-type-declarations'),
    ('missing-type-declarations', 'missing-strict-types'),
    ('mutable-global-state', 'static-helper-abuse'),
    ('negative-stock-not-guarded', 'missing-inventory-lock-on-decrement'),
    ('negative-stock-not-guarded', 'transaction-required-for-multi-write'),
    ('no-dangerously-set-inner-html', 'dangerous-html-sink-without-sanitizer'),
    ('no-direct-useeffect', 'exhaustive-deps-ast'),
    ('no-direct-useeffect', 'useeffect-cleanup-missing'),
    ('no-json-encode-in-controllers', 'controller-business-logic'),
    ('no-json-encode-in-controllers', 'service-extraction'),
    ('no-logging-strategy-configured', 'sensitive-data-logging'),
    ('no-pagination-on-relationship', 'missing-pagination'),
    ('no-pagination-on-relationship', 'n-plus-one-risk'),
    ('obsolete-x-xss-protection-header', 'missing-content-security-policy'),
    ('obsolete-x-xss-protection-header', 'security-headers-baseline-missing'),
    ('plain-text-sensitive-config', 'hardcoded-secrets'),
    ('public-anonymous-mutation-abuse-readiness', 'missing-csrf-token-verification'),
    ('public-anonymous-mutation-abuse-readiness', 'missing-rate-limiting'),
    ('queue-job-missing-failure-handling', 'job-http-call-missing-timeout'),
    ('queue-job-missing-failure-handling', 'job-missing-idempotency-guard'),
    ('raw-sql', 'sql-injection-risk'),
    ('react-useeffect-deps', 'exhaustive-deps-ast'),
    ('react-useeffect-deps', 'useeffect-cleanup-missing'),
    ('react-useeffect-fetch-without-abort', 'exhaustive-deps-ast'),
    ('react-useeffect-fetch-without-abort', 'useeffect-cleanup-missing'),
    ('realtime-config-outside-laravel-config', 'env-outside-config'),
    ('sql-injection-risk', 'raw-sql'),
    ('storage-paths-not-in-gitignore', 'env-committed-to-git'),
    ('string-concat-in-loop', 'array-unpacking-in-loop'),
    ('synchronous-mail-in-request', 'listener-shouldqueue-missing-for-io-bound-handler'),
    ('synchronous-mail-in-request', 'notification-shouldqueue-missing'),
    ('tenant-global-scope-missing', 'idor-risk-missing-ownership-check'),
    ('tenant-global-scope-missing', 'tenant-access-middleware-missing'),
    ('tenant-global-scope-missing', 'tenant-scope-enforcement'),
    ('test-coverage-ratio', 'tests-missing'),
    ('test-no-database-trait', 'missing-model-factory'),
    ('test-no-database-trait', 'tests-missing'),
    ('unsafe-file-upload', 'upload-mime-extension-mismatch'),
    ('unstable-react-key', 'duplicate-key-source'),
    ('unstable-react-key', 'missing-key-on-list-render'),
    ('unstable-react-key', 'react-no-random-key'),
    ('upload-mime-extension-mismatch', 'unsafe-file-upload'),
    ('upload-size-limit-missing', 'unsafe-file-upload'),
    ('upload-size-limit-missing', 'upload-mime-extension-mismatch'),
    ('url-validation-protocol-bypass', 'unsafe-external-redirect'),
    ('url-validation-protocol-bypass', 'unsafe-redirect'),
    ('useeffect-cleanup-missing', 'exhaustive-deps-ast'),
    ('useless-suspense-boundary', 'lazy-without-suspense'),
    ('useless-suspense-boundary', 'suspense-fallback-missing'),
    ('vite-chunk-config-missing', 'missing-route-code-splitting'),
    ('webhook-signature-parameter-unused', 'webhook-replay-protection-missing'),
    ('webhook-signature-parameter-unused', 'webhook-signature-missing'),
    ('websocket-handler-integration-tests-missing', 'tests-missing'),
    ('window-any-typing', 'missing-props-type'),
    ('window-any-typing', 'typescript-type-check'),
}


def _manifest() -> list[dict]:
    return yaml.safe_load(MANIFEST_PATH.read_text(encoding="utf-8"))


def _test_blob() -> str:
    return " ".join(
        p.read_text(encoding="utf-8", errors="ignore")
        for p in TESTS_ROOT.rglob("*.py")
    )


def _corpus_rules() -> set[str]:
    out: set[str] = set()
    for path in CORPUS_ROOT.glob("*.yaml"):
        for case in yaml.safe_load(path.read_text(encoding="utf-8")):
            out.update(case.get("rules", []))
    return out


def test_every_public_rule_has_tests_or_corpus():
    blob = _test_blob()
    corpus = _corpus_rules()
    missing = [
        rule_id
        for rule_id in RUNTIME_RULES
        if rule_id not in blob and rule_id not in corpus
    ]
    assert not missing, f"public rules without tests or corpus: {missing[:10]}"


def test_related_edges_have_no_dangling_targets():
    dangling = sorted(
        {rel for rid, cls in REGISTERED_RULES.items() for rel in (getattr(cls, "related_rules", None) or [])}
        - set(REGISTERED_RULES)
    )
    assert not dangling, f"related_rules point at nonexistent rules: {dangling}"


def test_related_edge_set_matches_frozen_governance_record():
    live = {
        (rule_id, rel)
        for rule_id, cls in REGISTERED_RULES.items()
        for rel in (getattr(cls, "related_rules", None) or [])
    }
    added = sorted(live - KNOWN_RELATED_EDGES)
    removed = sorted(KNOWN_RELATED_EDGES - live)
    assert not added, (
        f"new related_rules edges need an overlap decision/independence record: {added[:10]}"
    )
    assert not removed, f"removed related_rules edges need a governance note: {removed[:10]}"


def test_validated_rules_keep_corpus_cases():
    by_id = {r["rule_id"]: r for r in _manifest()}
    corpus = _corpus_rules()
    # Recompute per-rule TP/TN/NEAR presence from corpus files.
    presence: dict[str, set[str]] = {}
    for path in CORPUS_ROOT.glob("*.yaml"):
        for case in yaml.safe_load(path.read_text(encoding="utf-8")):
            for rule_id in case.get("rules", []):
                presence.setdefault(rule_id, set()).add(case.get("label", "?"))
    thin = [
        rule_id
        for rule_id, record in by_id.items()
        if record.get("status") == "validated"
        and not ({"TP", "TN", "NEAR_MISS"} <= presence.get(rule_id, set()))
    ]
    assert not thin, f"validated rules losing corpus coverage: {thin[:10]}"
    assert set(corpus) >= {r for r, rec in by_id.items() if rec.get("status") == "validated"}


def test_lifecycle_records_are_complete():
    by_id = {r["rule_id"]: r for r in _manifest()}
    for rule_id, record in by_id.items():
        status = record.get("status")
        if status in ("validated", "tune"):
            assert record.get("reviewed_cases"), f"{rule_id}: {status} without reviewed_cases"
        if status == "duplicate":
            canonical = str(record.get("canonical_rule_id") or "")
            assert canonical and canonical != rule_id, f"{rule_id}: duplicate without owner"
            assert canonical in RUNTIME_RULES, f"{rule_id}: canonical {canonical} not runtime"


def test_alias_targets_resolve_to_registered_rules():
    for alias, canonical in RULE_ALIASES.items():
        assert canonical in REGISTERED_RULES, f"alias {alias} -> missing {canonical}"
    for alias, canonical in {**WRAPPED_INTERNAL_RULES, **LEGACY_RULE_ALIASES}.items():
        assert canonical in RUNTIME_RULES, f"wrapper/legacy {alias} -> non-runtime {canonical}"


def test_no_critical_rule_is_unreviewed():
    from schemas.finding import Severity

    by_id = {r["rule_id"]: r for r in _manifest()}
    bad = [
        rule_id
        for rule_id, cls in REGISTERED_RULES.items()
        if getattr(cls, "default_severity", None) == Severity.CRITICAL
        and by_id.get(rule_id, {}).get("status", "unreviewed") == "unreviewed"
    ]
    assert not bad, f"critical rules without lifecycle status: {bad}"


def test_review_first_queue_has_lifecycle_status():
    from schemas.finding import Severity  # noqa: F401 (kept for symmetry)

    assert REVIEW_FIRST_QUEUE.exists(), "review-first queue missing from tracking"
    queued = [
        line.split("`")[1]
        for line in REVIEW_FIRST_QUEUE.read_text(encoding="utf-8").splitlines()
        if line.startswith("| `")
    ]
    assert len(queued) == 59, f"review-first queue changed size: {len(queued)}"
    by_id = {r["rule_id"]: r for r in _manifest()}
    bad = [
        rule_id
        for rule_id in queued
        if by_id.get(rule_id, {}).get("status", "unreviewed") == "unreviewed"
    ]
    assert not bad, f"review-first rules without lifecycle status: {bad}"
