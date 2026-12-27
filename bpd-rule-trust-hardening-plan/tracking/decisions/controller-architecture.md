# Overlap Family Decision

## Family

Name: controller-architecture

## Candidate rules

| Rule | Public/internal | Evidence | Scope |
|---|---|---|---|
| `controller-business-logic` | public, ast, HIGH | (needs class/method facts + metrics) | logic placement |
| `fat-controller` | public, ast, HIGH | (needs metrics: LOC/complexity) | size/complexity |
| `service-extraction` | public, ast, MEDIUM | (needs structural facts) | extraction advice |
| `controller-query-direct` | public, ast, HIGH | (needs method call facts) | direct querying |
| `controller-index-filter-duplication` | public, ast, MEDIUM | (needs index-method facts) | filter duplication |

## Root concern

God-controller decomposition — but each member is a distinct actionable concern (placement vs size vs extraction vs querying vs duplication).

## Fixture evidence

Behavioral triggers need class/method/metrics facts beyond the Phase 02 probe shapes (all silent on minimal facts). Structural evidence pinned: members carry ≥3 distinct concern tags with HIGH/MEDIUM severities — no blanket merge permitted.

## Relationship

**complementary** — preserve truly distinct actionable concerns; avoid N copies of "extract this controller logic" in Phase 04 via method-scoped identity, not via merging rules.

## Canonical ownership

None.

## Overlap identity

```text
overlap_group =
overlap_scope =
overlap_rank policy =
```

Unassigned in Phase 02. Phase 04: if one method triggers several members, collapse presentation per method scope while keeping distinct remediations visible.

## Compatibility plan

No ID changes in Phase 02.

## Regression tests

- backend/tests/rule_hardening/test_overlap_upload_headers_style_architecture.py (structural scope test)
- Phase 03 must add fat-controller corpus (large method + metrics) proving per-member triggers and quantifying same-method multiplicity.

## Decision

Complementary; no merges. Multiplicity measurement deferred to Phase 03 corpus.
