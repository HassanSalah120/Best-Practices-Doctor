# Overlap Family Decision

## Family

Name: memoization-hooks (split into subfamilies below)

## Candidate rules

| Rule | Public/internal | Evidence | Scope |
|---|---|---|---|
| `missing-usecallback-for-event-handlers` | public, regex, MEDIUM | inline handler passed to `memo()` child in a list | handler prop |
| `usecallback-ast` | public, ast, MEDIUM | (no independent trigger found in probe) | — |
| `usecallback-overuse` | public, ast, LOW | trivial `useCallback` wrapping | hook call |
| `missing-usememo-for-expensive-calc` | public, regex, MEDIUM | expensive calc without `useMemo` | derived value |
| `usememo-ast` | public, ast, MEDIUM | (no independent trigger found in probe) | — |
| `usememo-overuse` | public, ast, LOW | trivial `useMemo` (e.g. `items.length`) | hook call |
| `react-useeffect-deps` | public, regex, MEDIUM | `useEffect` without dep array | effect |
| `exhaustive-deps-ast` | public, ast, HIGH | (no independent trigger found in probe) | — |

## Root concern

Split: memo-presence advice (add) vs memo-overuse advice (remove) vs effect-deps correctness.

## Fixture evidence

| Case | missing | overuse | Expected final |
|---|---|---|---|
| inline handler in `memo()` list | 1 MEDIUM | 0 | 1 (add memoization) |
| trivial `useCallback` | — | 1 LOW | 1 (remove) |
| recommended fix applied (hook + remaining inline arrow) | 1 (still) | 1 (on the new hook) | 1 coherent verdict (Phase 04/06 reconciliation) |
| expensive calc, no memo | 1 MEDIUM | 0 | 1 |
| trivial `useMemo(items.length)` | — | 1 LOW | 1 |
| `useEffect` without deps | `react-useeffect-deps` 1 | — | 1 |

Proven contradiction: the missing-rule's recommended fix makes overuse fire on the new hook while missing still fires on the remaining inline arrow — same scope, conflicting add/remove advice.

## Relationship

- missing-* vs *-overuse: **complementary with conflicting advice** — valid opposite concerns, but the fix for one triggers the other. Must be reconciled (fix-aware exemptions), never both reported for one scope.
- `react-useeffect-deps` vs `exhaustive-deps-ast`: **unproven** — no independent trigger for the AST variant in probe; relation cannot be decided from names.
- `usecallback-ast` / `usememo-ast`: **unproven** — same; keep in family, Phase 03 must build triggering corpus or mark `tune`/`blocked`.

## Canonical ownership

Deferred to Phase 04/06. Direction: missing and overuse must share scope identity so one scope yields at most one memo verdict; effect-deps ownership needs the AST-variant evidence first.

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

- backend/tests/rule_hardening/test_overlap_memo_async_focus.py (memo tests)

## Decision

Proven add/remove contradiction recorded as must-fix in Phase 04/06. AST variants stay `unreviewed` with explicit evidence gap.

## Phase 04 outcome

Pattern C (keep independent): the contradiction spans different scopes/lines
and opposite remediations, so overlap collapse cannot reconcile it — that
would hide one side of valid advice. No metadata added. Reconciliation
(fix-aware exemptions) is Phase 06 evidence work; corpus pair
`memo-fix-triggers-overuse` pins the conflict.

## Phase 06 outcome

Fix-aware exemption in `usecallback-overuse`: parameterized forwarders
(`(id) => onSelect(id)`) are exactly what the missing rule recommends, so
they no longer count as overuse. Parameterless trivial closures still fire.
`usememo-overuse` needed no change (expensive bodies already exempt). Corpus
pair renamed `memo-fix-reconciled` (missing 1, overuse 0).
