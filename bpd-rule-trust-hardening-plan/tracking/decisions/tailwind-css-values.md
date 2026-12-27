# Overlap Family Decision

## Family

Name: tailwind-css-values

## Candidate rules

| Rule | Public/internal | Evidence | Scope |
|---|---|---|---|
| `css-fixed-layout-px` | public, regex, LOW (gated by `review_fixed_pixel_layouts`) | `width: 420px` in CSS | layout property |
| `css-font-size-px` | public, regex, MEDIUM (gated by `enforce_relative_typography_units`) | `font-size: 15px` in CSS | typography property |
| `css-spacing-px` | public, regex, MEDIUM (gated by `enforce_spacing_scale`) | `padding: 16px` in CSS | spacing property |
| `tailwind-arbitrary-value-overuse` | public, regex, MEDIUM | dense arbitrary classes in TSX | whole class attribute |
| `tailwind-arbitrary-text-size` | public, regex, MEDIUM | `text-[12px]` | text token |
| `tailwind-arbitrary-spacing` | public, regex, MEDIUM | `p-[16px]` | spacing token |
| `tailwind-arbitrary-layout-size` | public, regex, LOW | `w-[384px]` | layout token |
| `tailwind-arbitrary-radius-shadow` | public, regex, LOW | `rounded-[12px]`/`shadow-[...]` | surface token |

## Root concern

Pixel/arbitrary-value style policy — per-token (specific) vs per-attribute (overuse) granularity.

## Fixture evidence

| Case | overuse | text | spacing | layout | surface | Expected final |
|---|---|---|---|---|---|---|
| dense `text-[12px] p-[16px] w-[384px] rounded-[12px] shadow-[...]` | 1 | 1 | 1 | 1 | 1 | 1 per token + at most 1 overuse (Phase 04: specific suppresses generic per token) |
| clean scale classes | 0 | 0 | 0 | 0 | 0 | 0 |
| CSS `font-size: 15px` (policy on) | — | — | — | — | — | 1 typography |
| CSS `font-size: 1rem` | 0 | — | — | — | — | 0 |

Proven multiplicity at detector level: one class attribute yields FIVE findings (overuse + 4 specifics). Phase 03 corpus correction: the full engine collapses all five via shared `tailwind-arbitrary-value` identity to a single final finding (`tailwind-arbitrary-spacing`) — verified in `upload_headers_style.yaml/tw-dense-arbitrary` (pre-dedupe 5 → final 1). Second model family after error-boundaries. Remaining Phase 04/07 question is per-token winner selection (specific-suppresses-generic per token), not whether to collapse.

## Relationship

- Tailwind overuse vs specifics: **subset** — specific token rules should suppress the generic overuse finding at the same class token/scope.
- CSS px rules vs Tailwind rules: **complementary** (different layers/scopes).

## Canonical ownership

Deferred to Phase 04. Direction: per-token specific findings + one overuse finding only for tokens no specific rule covers.

## Overlap identity

```text
overlap_group =
overlap_scope =
overlap_rank policy =
```

Unassigned in Phase 02. Phase 04: token-scoped identity (file + class token) with specific-beats-overuse rank.

## Compatibility plan

No ID changes in Phase 02.

## Regression tests

- backend/tests/rule_hardening/test_overlap_upload_headers_style_architecture.py (tailwind tests)

## Decision

Subset relation proven for Tailwind overuse; CSS rules complementary. Phase 04
deferred ownership to the existing `tailwind-arbitrary-value` group (shared
file:line identity, spacing-95 winner verified in corpus).

## Phase 07 rank review

Existing ranks: spacing 95 > text 90 > layout 85 > surface 80 > overuse 50.
The ordering is deliberate (most common token class wins ties) and, more
importantly, overuse (50) can never shadow a specific token finding. Kept as
designed; per-token scope refinement (one finding per token kind) is deferred
as presentation work, not a correctness defect — the gate (zero duplicate
final findings) holds.
