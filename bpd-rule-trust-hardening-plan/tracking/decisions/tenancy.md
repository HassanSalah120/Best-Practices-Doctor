# Overlap Family Decision

## Family

Name: tenancy

## Candidate rules

| Rule | Public/internal | Evidence | Scope |
|---|---|---|---|
| `tenant-global-scope-missing` | public, cross-file, HIGH | tenant project + providers + ≥2 tenant models, no scope registration | model layer |
| `tenant-scope-enforcement` | public, cross-file, HIGH | query enforcement | query layer |
| `tenant-access-middleware-missing` | public, cross-file, HIGH | request middleware | request layer |
| `console-command-missing-tenant-scope` | public, regex, HIGH | console paths | console layer |
| `composite-index-on-tenant-models` | public, ast, LOW | tenant models | index advisory |

## Root concern

Split by enforcement layer: model/global scope, query scope, request middleware, console paths, index advisory.

## Fixture evidence

Behavioral triggering needs a full tenant project shape (tenant_mode + multi_tenant capability + provider files + tenant models); probes with partial shapes stayed silent for all five members. Structural evidence from source:

- Members gate on the shared tenancy capability (`multi_tenant` / `tenant_mode` in ≥3 members), not on each other.
- Severities separate advisory (index LOW) from enforcement (HIGH).
- Remediations are layer-distinct (register scope vs add middleware vs scope console command vs add index).

## Relationship

**complementary** — separate enforcement layers per the plan's prescription: use a shared tenancy capability gate, not blanket dedupe.

## Canonical ownership

None. No shared identity across layers.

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

- backend/tests/rule_hardening/test_overlap_tenancy_queue_cache_pagination.py (tenancy layer tests)
- Phase 03 must add full tenant-project corpus: multi-tenant app with provider/models/middleware/console to prove per-layer triggers and confirm no cross-layer duplication.

## Decision

Complementary by layer; behavioral corpus deferred to Phase 03 (explicit gap, not a verdict).
