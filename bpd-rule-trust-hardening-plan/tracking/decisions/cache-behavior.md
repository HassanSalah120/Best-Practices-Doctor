# Overlap Family Decision

## Family

Name: cache-behavior

## Candidate rules

| Rule | Public/internal | Evidence | Scope |
|---|---|---|---|
| `cache-stampede-risk` | public, regex, HIGH | `Cache::remember` without lock | thundering-herd protection |
| `cache-missing-fallback` | public, ast, HIGH | `Cache::get` without default, dereferenced | null-safety |
| `missing-cache-for-reference-data` | public, ast, LOW | (no trigger in probe) | caching opportunity |
| `sensitive-response-cache-control-missing` | public, cross-file, LOW | (no trigger in probe; response caching scope) | security-sensitive caching |

## Root concern

Split: herd protection vs null-safety vs opportunity vs security-scoped caching.

## Fixture evidence

| Case | stampede | fallback | Expected final |
|---|---|---|---|
| `remember` without lock | 1 | 0 | 1 |
| `remember` with lock | 0 | 0 | 0 |
| `get` without default, dereferenced | 0 | 1 | 1 |
| `get` with default `[]` | 0 | 0 | 0 |

Proven disjoint triggers on overlapping `Cache::` shapes — complementary, no duplication. Security-sensitive response caching must never be answered with generic cache recommendations (record for Phase 05 applicability).

## Relationship

**complementary** (proven for the stampede/fallback pair; opportunity/security members pending Phase 03 corpus but layer-distinct by construction).

## Canonical ownership

None.

## Overlap identity

```text
overlap_group =
overlap_scope =
overlap_rank policy =
```

Intentionally unassigned.

## Compatibility plan

No ID changes in Phase 02.

## Regression tests

- backend/tests/rule_hardening/test_overlap_tenancy_queue_cache_pagination.py (cache tests)

## Decision

Complementary; no merges. Security-scope caution recorded for Phase 05.

## Phase 05 outcome

`cache-stampede-risk` now excludes test paths (shared `is_test_like_path`
helper) and non-request paths (`database/seeders/`, `database/factories/`).
Corpus FP cases flipped to TN. The helper is reused by form-double-submit
and scroll/resize rules (same commit) instead of duplicating path gates.

## Phase 08 outcome

Detection surface widened to equivalent primitives: `rememberForever` and
fluent `->remember(` (tagged cache) join `Cache::remember`. Corpus NEAR cases
flipped TP. Cost: one alternation added to a single compiled pattern, same
single pass — no measurable runtime delta (full-suite timing stable).
