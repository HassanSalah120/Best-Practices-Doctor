# Overlap Family Decision

## Family

Name: react-list-keys

## Candidate rules

| Rule | Public/internal | Evidence | Scope |
|---|---|---|---|
| `missing-key-on-list-render` | public, regex, HIGH | `.map` render without any `key` | list render |
| `react-no-array-index-key` | public, regex, MEDIUM | `key={idx}` | index-key usage |
| `react-no-random-key` | public, regex, MEDIUM | `key={Math.random()}`-shaped | random-key usage |
| `unstable-react-key` | public, regex, HIGH | index OR random key | unstable-key usage |
| `duplicate-key-source` | public, cross-file, MEDIUM | same key source across files (needs multi-file facts) | key source |

## Root concern

List items need stable identity for correct reconciliation; missing and unstable keys are different defects.

## Fixture evidence

| Case | missing-key | array-index | random-key | unstable | Expected final |
|---|---|---|---|---|---|
| no `key` | 1 HIGH | 0 | 0 | 0 | 1 (missing) |
| `key={idx}` | 0 | 1 MEDIUM | 0 | 1 HIGH | 1 (Phase 04: specific owns) |
| `key={Math.random()}` | 0 | 0 | 1 MEDIUM | 1 HIGH | 1 (Phase 04: specific owns) |
| `key={i.id}` | 0 | 0 | 0 | 0 | 0 |

Proven duplication: index-key and random-key usages each produce TWO findings (specific MEDIUM + generic `unstable-react-key` HIGH). `duplicate-key-source` needs cross-file facts and stayed silent on single-file fixtures — complementary by construction.

## Relationship

- `unstable-react-key` vs `react-no-array-index-key` / `react-no-random-key`: **subset** (specific forms of unstable keys). Specific detector should own the output; generic becomes fallback/internal per the decision tree.
- `missing-key-on-list-render`: **complementary** (absent key ≠ unstable key; disjoint triggers proven).
- `duplicate-key-source`: **complementary** (cross-file source identity, different scope).

## Canonical ownership

Deferred to Phase 04. Direction: one finding per key usage — specific rule owns its shape; `unstable-react-key` keeps only shapes no specific rule covers (if any).

## Overlap identity

```text
overlap_group =
overlap_scope =
overlap_rank policy =
```

Unassigned in Phase 02. Phase 04: shared key-usage identity (file + line/element scope) with specific-beats-generic rank.

## Compatibility plan

No ID changes in Phase 02.

## Regression tests

- backend/tests/rule_hardening/test_overlap_auth_keys_boundaries.py (key tests)

## Decision

Proven double-emit for index and random keys. Missing-key stays separate. Ownership fix in Phase 04.

## Phase 04 outcome

Pattern B implemented: `overlap_group=react-list-keys`,
`overlap_scope=file:line:react-key`; specifics (array-index, random) rank 80,
missing-key rank 75, generic unstable rank 70. One key usage
now yields one finding owned by the specific rule. `duplicate-key-source` keeps
its cross-file scope (no shared line scope; unaffected).
