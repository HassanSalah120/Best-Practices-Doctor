# Overlap Family Decision

## Family

Name: queue-async

## Candidate rules

| Rule | Public/internal | Evidence | Scope |
|---|---|---|---|
| `job-missing-retry-policy` | public, regex, MEDIUM | job without `$tries`/retry | job resilience |
| `queue-job-missing-failure-handling` | public, regex, MEDIUM | job without failure handling | job resilience |
| `job-missing-idempotency-guard` | public, regex, MEDIUM | job without idempotency guard | job semantics |
| `job-http-call-missing-timeout` | public, regex, MEDIUM | (no trigger in probe; needs HTTP-call job shape) | job HTTP |
| `listener-shouldqueue-missing-for-io-bound-handler` | public, ast, MEDIUM | (no trigger in probe; needs listener facts) | listener |
| `notification-shouldqueue-missing` | public, ast, MEDIUM | (no trigger in probe; needs notification shape) | notification |
| `missing-queue-worker-supervision` | public, cross-file, MEDIUM | (no trigger in probe; needs deploy config) | infrastructure |

## Root concern

Split by failure mode: resilience declaration, idempotency, timeouts, queue routing, supervision.

## Fixture evidence

| Case | retry | failure-handling | idempotency | Expected final |
|---|---|---|---|---|
| job without `$tries` | 1 MEDIUM | 1 MEDIUM | 1 MEDIUM | 1 resilience + 1 idempotency (Phase 04: collapse retry pair) |
| job with `$tries = 3` | 0 | 0 | 1 MEDIUM | 1 idempotency |

Proven duplication at detector level: the no-retry job yields retry-policy, failure-handling, AND idempotency findings (MEDIUM each). Phase 03 corpus correction (superseded in Phase 07): the single-job engine case collapsed only because context calibration disables retry/idempotency without queue-heavy capability — not via overlap. True behavior in queue-heavy projects is 3 raw findings.

## Phase 07 outcome

Pattern B for the resilience pair: shared `overlap_group=queue-job-resilience`,
scope `file:line:queue-job`; failure-handling rank 80 owns, retry rank 70.
`job-missing-idempotency-guard` intentionally carries NO group (different
remediation: idempotency keys vs resilience declaration) and survives
independently. Verified with a 3-job queue-heavy project: 3 raw → final 2
(`queue-job-missing-failure-handling` + `job-missing-idempotency-guard`).
Corpus `queue-no-retry` updated to this expectation.

## Relationship

- `job-missing-retry-policy` vs `queue-job-missing-failure-handling`: **duplicate at detector level, collapsed by engine overlap dedupe (Phase 07)** — shared `queue-job-resilience` identity; failure-handling owns.
- `job-missing-idempotency-guard`: **complementary and independent in final output** — no overlap group by design; survives alongside the resilience finding.
- HTTP-timeout / listener / notification / supervision: **unproven** — no independent trigger in probe; keep in family, Phase 03 corpus.

## Canonical ownership

Deferred to Phase 04: one resilience owner per job; idempotency stays separate.

## Overlap identity

```text
overlap_group = queue-job-resilience (retry + failure-handling only)
overlap_scope = file:line:queue-job
overlap_rank policy = failure-handling 80 > retry 70
```

Idempotency intentionally carries no group (independent final output).
Assigned in Phase 07 (the Phase 03 corpus case passed earlier only because
calibration disabled two rules without queue-heavy capability — corrected
with a 3-job fixture proving genuine 3→2 collapse).

## Compatibility plan

No ID changes in Phase 02.

## Regression tests

- backend/tests/rule_hardening/test_overlap_tenancy_queue_cache_pagination.py (queue tests)

## Decision

Retry pair duplicate proven; idempotency complementary; four members pending Phase 03 corpus.
