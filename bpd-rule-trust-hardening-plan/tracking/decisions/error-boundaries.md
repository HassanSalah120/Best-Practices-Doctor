# Overlap Family Decision

## Family

Name: error-boundaries

## Candidate rules

| Rule | Public/internal | Evidence | Scope |
|---|---|---|---|
| `missing-error-boundary-general` | public, regex, HIGH(conf 0.60) | ≥50-line data-heavy tree, no boundary | component tree |
| `route-shell-missing-error-boundary` | public, regex, LOW | data-fetching shell/page, no boundary | route shell |
| `inertia-page-missing-error-boundary` | public, regex, MEDIUM(conf 0.72) | Inertia page + data signal, no boundary | inertia page |

All three already emit `overlap_group: react-error-boundary` with `overlap_scope: file_path` (ranks: page 90, general 60; shell rank recorded in code).

## Root concern

An uncaught render crash blanks a whole page/shell without recovery UI.

## Fixture evidence

| Case | page | shell | general | Engine final |
|---|---|---|---|---|
| data-fetching shell/page, no boundary | — | 1 | 1 | 1 per file (raw 2+ → dedupe collapses) |
| Inertia page + `usePage`, no boundary | 1 (group=rank 90) | — | — | 1 |
| page with own `<ErrorBoundary>` | 0 | — | 0 | 0 |
| shell with `<ErrorBoundary>` | — | 0 | — | 0 |

Proven: the engine's existing overlap dedupe collapses same-file boundary findings via the shared group/scope — this family is the reference implementation for Phase 07.

## Relationship

**subset/hierarchy** — application shell → route shell → page. One satisfied level must suppress the lower levels for the same file scope. Mechanism already exists; verified working.

## Canonical ownership

No wrapper needed: deterministic precedence via `overlap_rank` (page 90 > general 60). Phase 07 must confirm rank ordering covers shell-vs-page file overlaps if they ever share scope.

## Overlap identity

```text
overlap_group = react-error-boundary
overlap_scope = file_path
overlap_rank policy = page 90 > general 60 (shell rank as coded)
```

Already assigned in detectors — the only seed family with complete overlap identity. Other families should follow this pattern in Phase 04/07.

## Compatibility plan

No ID changes in Phase 02.

## Regression tests

- backend/tests/rule_hardening/test_overlap_auth_keys_boundaries.py (boundary tests incl. engine collapse raw>=2 → 1 per file)

## Decision

Verified as the model family. No change; reference for overlap-identity design in Phase 04/07.
