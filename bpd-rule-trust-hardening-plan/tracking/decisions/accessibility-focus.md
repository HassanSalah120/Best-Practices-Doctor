# Overlap Family Decision

## Family

Name: accessibility-focus (subfamilies by WCAG behavior)

## Candidate rules

| Rule | Public/internal | Evidence | Scope |
|---|---|---|---|
| `focus-indicator-missing` | public, regex, HIGH | Tailwind `focus:outline-none` without visible replacement | class attribute |
| `css-focus-outline-without-replacement` | public, regex, HIGH | CSS `:focus { outline: none }` without replacement | stylesheet rule |
| `modal-trap-focus` | public, regex, HIGH | `role=dialog` without trap | dialog |
| `dialog-focus-restore-missing` | public, ast, HIGH | `DialogContent` without `onCloseAutoFocus`/restore | dialog |
| `focus-lost-on-route-change` | public, regex, MEDIUM | (no independent trigger in probe) | route change |
| `focus-not-obscured` | public, regex, MEDIUM | (no independent trigger in probe) | obscured focus |

## Root concern

Split by WCAG behavior: visible focus indicator, focus containment, focus restoration, focus persistence across navigation, unobscured focus. Distinct behaviors — do not collapse.

## Fixture evidence

| Case | focus-indicator | css-outline | modal-trap | dialog-restore | Expected final |
|---|---|---|---|---|---|
| CSS `outline: none`, no replacement | — | 1 HIGH | — | — | 1 (stylesheet scope) |
| CSS `outline: none` + `box-shadow` replacement | — | 0 | — | — | 0 |
| Tailwind `focus:outline-none` | 1 HIGH | — | — | — | 1 (class scope) |
| Tailwind + `focus-visible:ring` | 0 | — | — | — | 0 |
| bare `role=dialog` | — | — | 1 HIGH | — | 1 (containment) |
| `DialogContent` without restore | — | — | — | 1 | 1 (restoration) |
| `DialogContent` with `onCloseAutoFocus` | — | — | — | 0 | 0 |

Containment (trap) vs restoration (restore) are different defects on the same dialog — both may legitimately fire together; that is complementary, not duplicate. Indicator rules are layer-separated (stylesheet vs class attribute).

## Relationship

**complementary** across the board (distinct WCAG behaviors, distinct remediations). `focus-lost-on-route-change` / `focus-not-obscured`: **unproven** — no independent trigger in probe; keep in family, Phase 03 must build corpus.

## Canonical ownership

None. No shared identity — a dialog missing both trap and restore correctly yields two findings with different remediations.

## Overlap identity

```text
overlap_group =
overlap_scope =
overlap_rank policy =
```

Intentionally unassigned: collapsing distinct WCAG behaviors would lose actionable evidence (non-negotiable #4).

## Compatibility plan

No ID changes in Phase 02.

## Regression tests

- backend/tests/rule_hardening/test_overlap_memo_async_focus.py (focus tests)

## Decision

Complementary by design; no merges. Two rules stay `unreviewed` with explicit evidence gap.
