# Overlap Family Decision

## Family

Name: redirect-safety

## Candidate rules

| Rule | Public/internal | Evidence | Scope |
|---|---|---|---|
| `unsafe-redirect` | public canonical | regex, HIGH, merges both detectors | tainted redirect targets |
| `unsafe-external-redirect` | internal | — | same |
| `unvalidated-login-redirect` | internal | — | same |
| `client-open-redirect-unvalidated-navigation` | public (React) | regex, HIGH | frontend navigation sink — different layer |

## Root concern

User-controlled redirect target enables open-redirect attacks.

## Fixture evidence

| Case | Canonical | Expected final |
|---|---|---|
| `redirect()->to($request->input('next'))` | 2 findings, both `rule_id=unsafe-redirect` (`source_rule_id` = external + login variants) | 1 (Phase 04: same-sink collapse) |
| `redirect()->route('home')` | 0 | 0 |

Observed defect: the wrapper normalizes the public ID but its fingerprint dedupe does not collapse the two internal sources for one sink — two same-ID findings for one root cause. Same user action/remediation, same scope: duplicate presentation inside the wrapper.

## Relationship

- Canonical vs internals: **wrapper/internal** pattern, but with a proven same-sink double-emit defect → treat as **duplicate** presentation until Phase 04 collapses it.
- `client-open-redirect-unvalidated-navigation`: **independent** (frontend navigation scope) unless one root flow genuinely triggers both; keep scopes distinct.

## Canonical ownership

Public owner: `unsafe-redirect`. Internal contributors: `unsafe-external-redirect`, `unvalidated-login-redirect`.

## Overlap identity

```text
overlap_group =
overlap_scope =
overlap_rank policy =
```

Phase 04 must give the two internal sources a shared sink identity (or sink-level fingerprint) so one tainted redirect emits one finding.

## Compatibility plan

Aliases resolve; no ID changes in Phase 02.

## Regression tests

- backend/tests/rule_hardening/test_overlap_wrapper_sql_families.py (redirect tests)

## Decision

Pattern verified with one proven defect: same-sink double emit under a single public ID. Fix in Phase 04 (wrapper sink-level collapse), not via global dedupe.

## Phase 04 outcome

Wrapper sink-collapse implemented in `UnsafeRedirectRule`: findings sharing
(file, line_start) merge into one public finding; `source_rule_ids` (sorted
list) preserves all internal provenance alongside the existing
`source_rule_id` primary. Confidence takes the max. Tainted-sink corpus case
updated 2→1. No alias/registry change.
