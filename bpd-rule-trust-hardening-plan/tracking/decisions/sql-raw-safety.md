# Overlap Family Decision

## Family

Name: sql-raw-safety

## Candidate rules

| Rule | Public/internal | Evidence | Scope |
|---|---|---|---|
| `sql-injection-risk` | public canonical | method call-site facts, MEDIUM | dynamic SQL construction with concat/interpolation |
| `laravel-sql-injection-risk` | internal (alias → canonical) | — | same |
| `eloquent-raw-where-string` | public | tree-sitter regex hook, dynamic `where(DB::raw(...))` only | `where()` receiving explicit raw expressions |
| `raw-sql` | public, LOW advisory | `QueryUsage` facts (`is_raw`) | raw-SQL usage boundary (portability/review), explicitly not a vulnerability claim |

## Root concern

Untrusted data changes query semantics (injection); raw SQL also carries review/portability cost.

## Fixture evidence

| Case | sql-injection-risk | eloquent-raw-where | raw-sql advisory | Expected final |
|---|---|---|---|---|
| `DB::select("... $id")` interpolated | 1 MEDIUM | n/a | n/a | 1 risk |
| `DB::select('... ?', [$id])` parameterized | 0 | n/a | n/a | 0 |
| `whereRaw('id = ' . $id)` concat | 1 MEDIUM | n/a | n/a | 1 risk |
| `where(DB::raw($request->input(...)))` dynamic | — | 1 | n/a | 1 risk (Phase 04: single owner per sink) |
| `where(DB::raw('LOWER(email)'))` static | — | 0 | n/a | 0 |
| `is_raw` QueryUsage | n/a | n/a | 1 LOW advisory | advisory only |
| builder chain, not raw | n/a | n/a | 0 | 0 |

## Relationship

- Canonical vs `laravel-sql-injection-risk`: **wrapper/internal** (alias; verified resolvable, not runtime).
- `sql-injection-risk` vs `eloquent-raw-where-string`: **subset/overlap candidates** — both report proven-dynamic SQL; a dynamic `where(DB::raw(...))` sink can plausibly fire both. Phase 04 must establish one owner per sink; the generic advisory must never replace the specific risk finding.
- `raw-sql`: **complementary** — explicit advisory policy ("parameterized raw SQL is not a vulnerability"); keep separate by design.

## Canonical ownership

Public owner for injection risk: `sql-injection-risk`. Deferred to Phase 04 whether `eloquent-raw-where-string` becomes a scoped contributor or keeps a distinct sub-scope with shared overlap identity.

## Overlap identity

```text
overlap_group =
overlap_scope =
overlap_rank policy =
```

Unassigned in Phase 02. Phase 04: shared sink identity for dynamic-SQL detectors; advisory stays outside it.

## Compatibility plan

Alias resolves; no ID changes in Phase 02.

## Regression tests

- backend/tests/rule_hardening/test_overlap_wrapper_sql_families.py (sql tests)

## Decision

Proven: parameterized/static negatives hold; dynamic shapes fire the specific detectors. No merge in Phase 02 — ownership decision needs the Phase 04 sink-identity mechanism.
