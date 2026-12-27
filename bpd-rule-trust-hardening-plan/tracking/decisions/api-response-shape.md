# Overlap Family Decision

## Family

Name: api-response-shape

## Candidate rules

| Rule | Public/internal | Evidence | Scope |
|---|---|---|---|
| `api-resource-usage` | public, regex, MEDIUM | (no trigger in probe) | resource usage guidance |
| `missing-api-resource` | public, regex, LOW | (no trigger in probe) | missing resource |
| `api-response-inconsistent-shape` | public, ast | (no trigger in probe) | shape consistency |
| `no-json-encode-in-controllers` | public, regex, MEDIUM | (no trigger in probe) | encoding practice |

## Root concern

API response consistency: resource adoption, shape uniformity, encoding practice.

## Fixture evidence

No independent trigger in probe shapes — members need controller/route/response facts. Structural evidence pinned: `api-resource-usage` (MEDIUM) vs `missing-api-resource` (LOW) are general/specific guidance variants; severity split recorded.

## Relationship

**unproven, likely subset** — `api-resource-usage` vs `missing-api-resource` read as legacy/general-specific variants, but merging on naming alone is forbidden. Keep both, Phase 03 must build the response-shape corpus.

## Canonical ownership

None. Deferred pending fixtures.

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

- backend/tests/rule_hardening/test_overlap_upload_headers_style_architecture.py (structural test)

## Decision

No merge without fixtures. Response-shape corpus is Phase 03 work.
