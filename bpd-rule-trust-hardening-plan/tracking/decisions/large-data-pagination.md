# Overlap Family Decision

## Family

Name: large-data-pagination

## Candidate rules

| Rule | Public/internal | Evidence | Scope |
|---|---|---|---|
| `chunk-missing-for-large-datasets` | public, regex, MEDIUM | `foreach (Model::all())` without chunk | iteration/streaming |
| `missing-pagination` | public, cross-file, MEDIUM | API route + non-paginated multi-record query | read pagination |
| `no-pagination-on-relationship` | public, ast, MEDIUM | (no trigger in probe) | relationship pagination |
| `bulk-insert-missing` | public, php regex, MEDIUM | (no trigger in probe) | bulk writes |

## Root concern

Split by operation: read pagination, relationship pagination, streaming/chunking, bulk writes.

## Fixture evidence

| Case | chunk-missing | Expected final |
|---|---|---|
| `foreach (User::all())` | 1 | 1 streaming finding |
| `User::chunk(500, ...)` | 0 | 0 |

Read pagination vs streaming are separate operations; one loop must not yield both a "paginate" and a "chunk" finding for the same remediation. Relationship/bulk members pending Phase 03 corpus.

## Relationship

**complementary** (proven chunk member disjoint from read-pagination by operation; relationship/bulk pending corpus but operationally distinct).

## Canonical ownership

None. Phase 04 must ensure shared dataset-size evidence without double-reporting one loop.

## Overlap identity

```text
overlap_group =
overlap_scope =
overlap_rank policy =
```

Unassigned in Phase 02.

## Compatibility plan

No ID changes in Phase 02.

## Regression tests

- backend/tests/rule_hardening/test_overlap_tenancy_queue_cache_pagination.py (pagination tests)

## Decision

Complementary by operation; no merges. Shared-evidence design deferred to Phase 04.
