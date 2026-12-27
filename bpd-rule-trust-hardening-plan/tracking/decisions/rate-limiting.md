# Overlap Family Decision

## Family

Name: rate-limiting

## Candidate rules

| Rule | Public/internal | Evidence | Scope |
|---|---|---|---|
| `missing-rate-limiting` | public canonical | cross-file route facts, HIGH (auth/password_reset) / MEDIUM, conf 0.78–0.86, `source_rule_id` + `endpoint_type` metadata | mutating sensitive endpoints without throttle middleware |
| `missing-throttle-on-auth-api-routes` | internal | — | same |
| `sensitive-route-rate-limit-missing` | internal | — | same |
| `missing-api-rate-limit-headers` | public, LOW | regex | response rate-limit headers (observability/contract) |

## Root concern

Brute-forceable sensitive endpoints lack request throttling.

## Fixture evidence

| Case | Canonical | Expected final |
|---|---|---|
| POST `api/login`, no throttle | 1 HIGH (`source_rule_id=missing-throttle-on-auth-api-routes`) | 1 |
| POST `api/login` + `throttle:6,1` | 0 | 0 |
| POST `api/password/reset`, no throttle | 1 HIGH | 1 |
| GET-only public form | 0 (non-mutating) | 0 |

## Relationship

- Canonical vs internals: **wrapper/internal** — verified working, one finding per endpoint.
- `missing-api-rate-limit-headers`: **complementary** — headers are observability/API-contract behavior with a different remediation, not protection. Must never dedupe against the canonical.

## Canonical ownership

Public owner: `missing-rate-limiting`. Internal contributors: `missing-throttle-on-auth-api-routes`, `sensitive-route-rate-limit-missing`.

## Overlap identity

```text
overlap_group =
overlap_scope =
overlap_rank policy =
```

Not needed for the wrapper pair. Headers rule must not share identity with the canonical.

## Compatibility plan

Aliases resolve; no changes in Phase 02.

## Regression tests

- backend/tests/rule_hardening/test_overlap_wrapper_sql_families.py (rate-limiting tests)

## Decision

Verified, no change. Headers rule stays separate by design; record this so Phase 07 never collapses them.
