# Overlap Family Decision

## Family

Name: suggestion-advisory

## Candidate rules

| Rule | Public/internal | Evidence | Scope |
|---|---|---|---|
| `action-class-suggestion` | public, cross-file, LOW | (needs action/class facts) | action extraction |
| `contract-suggestion` | public, ast, LOW | (needs interface facts) | contract extraction |
| `custom-exception-suggestion` | public, ast, HIGH | (needs throw facts) | exception design |
| `dto-suggestion` | public, cross-file, LOW | (needs shape facts) | DTO extraction |
| `enum-suggestion` | public, ast, LOW | (needs constant facts) | enum extraction |
| `repository-suggestion` | public, ast, LOW | (needs query facts) | repository extraction |
| `null-filtering-suggestion` | public, regex, LOW | (needs collection facts) | null filtering |
| `column-selection-suggestion` | public, ast, LOW | (needs query facts) | column selection |

## Root concern

Advisory design suggestions — policy guidance, not defects.

## Fixture evidence

No independent trigger in controller-only probe shapes — members need domain-specific facts. Structural evidence pinned: 7/8 members default LOW (advisory-consistent); `custom-exception-suggestion` defaults HIGH — misclassified advisory, flagged for Phase 09 recalibration.

## Relationship

**complementary/advisory policy** — per plan, the key task here is classification/applicability/noise, not dedupe. Members advise on different design dimensions; merging would destroy the specific guidance.

## Canonical ownership

None.

## Overlap identity

```text
overlap_group =
overlap_scope =
overlap_rank policy =
```

Intentionally unassigned: advisories must stay distinct and low-noise.

## Compatibility plan

No ID changes in Phase 02.

## Regression tests

- backend/tests/rule_hardening/test_overlap_upload_headers_style_architecture.py (advisory classification test)

## Decision

No merges by design. Phase 05 (applicability/noise) + Phase 09 (`custom-exception-suggestion` severity) own the follow-ups.
