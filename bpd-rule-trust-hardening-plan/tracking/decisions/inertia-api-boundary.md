# Overlap Family Decision

## Family

Name: inertia-api-boundary

## Candidate rules

| Rule | Public/internal | Evidence | Scope |
|---|---|---|---|
| `controller-returning-view-in-api` | public, regex, MEDIUM | (needs route+controller facts) | view in API route |
| `inertia-api-route-returns-inertia` | public, cross-file, HIGH | (needs route facts) | Inertia on API route |
| `inertia-route-returns-json-response` | public, cross-file, MEDIUM | (needs route facts) | JSON on Inertia route |
| `inertia-hybrid-controller` | public, regex, MEDIUM | (needs controller facts) | mixed controller |
| `inertia-conditional-wants-json` | public, regex, HIGH | (needs controller facts) | conditional response |
| `inertia-post-returns-render` | public, cross-file, HIGH | (needs route facts) | POST-render |
| `inertia-session-flash-on-api` | public, cross-file, MEDIUM | (needs route facts) | flash on API |

## Root concern

Route-contract violations at the Inertia/API boundary — per-route, directional (which side of the boundary is violated).

## Fixture evidence

No independent trigger in route-only probe shapes — members need route+controller correlation facts. Structural evidence pinned: members span regex and cross-file hooks across both violation directions; collapsing across routes or directions would lose the violated-contract detail.

## Relationship

**complementary** (directional per-route violations). Model route contract first (Phase 03/04), then decide canonical per route — never family-global.

## Canonical ownership

None. Deferred pending route-contract fixtures.

## Overlap identity

```text
overlap_group =
overlap_scope =
overlap_rank policy =
```

Unassigned in Phase 02. Future identity must be route-scoped.

## Compatibility plan

No ID changes in Phase 02.

## Regression tests

- backend/tests/rule_hardening/test_overlap_upload_headers_style_architecture.py (structural hook-span test)

## Decision

Complementary by direction/route; no merges. Route-contract corpus is Phase 03 work.
