# Overlap Family Decision

## Family

Name: react-dangerous-html

## Candidate rules

| Rule | Public/internal | Evidence | Scope |
|---|---|---|---|
| `dangerous-html-sink-without-sanitizer` | public | ast hook (regex-in-`analyze_ast`), HIGH, conf 0.9, first-sink-per-file | React `dangerouslySetInnerHTML` sink ±280-char sanitizer window |
| `no-dangerously-set-inner-html` | public | regex hook, CRITICAL, conf 0.9, per-line | React `dangerouslySetInnerHTML` prop ±4-line DOMPurify/sanitize window |

Both list each other in `related_rules`. Neither emits `overlap_group`/`overlap_scope`.

## Root concern

One unsanitized React HTML sink renders untrusted HTML and enables DOM XSS.

## Fixture evidence

Probed 2026-09-13 (backend/tests/rule_hardening/test_overlap_react_dangerous_html.py); per-detector runs plus full engine (`selected_rules`, empty `Ruleset`, react fixture project).

| Case | Rule A | Rule B | Full engine | Expected final |
|---|---|---|---|---|
| unsanitized sink | 1 (HIGH L3) | 1 (CRITICAL L3) | 2 findings, overlap dedupe 0 | 1 (Phase 04 ownership) |
| DOMPurify-sanitized | 0 | 0 | — | 0 |
| generic `sanitize(...)` | 0 | 0 | — | 0 |
| comment-only text | 0 | 0 | — | 0 |
| two sinks, one component | 1 (first only) | 2 (L4, L5) | — | 1–2 scoped findings (Phase 04) |
| `<style>` sink | 1 (conf 0.9, not 0.94) | 1 | — | 1 (Phase 04) |
| one safe + one unsafe sink | 0 (window bleed) | 0 (window bleed) | — | >= 1 (known FN, Phase 06/08) |

Observed defects (recorded, not fixed in Phase 02):
- `is_style_sink` in rule A compares the sink-match offset against style-match offsets, which never coincide, so confidence is always 0.9 and the 0.94 branch is dead.
- Mixed safe/unsafe file: the safe sink's sanitizer signal suppresses the genuinely unsafe sink in both detectors (window bleed) — false negative.
- Severity inversion in practice: generic rule B (CRITICAL) outranks specific rule A (HIGH) with no precedence policy (non-negotiable #14).

## Relationship

**subset** (B is the broader per-occurrence detector; A is the narrower first-sink detector with a wider sanitizer window), with **duplicate** final output for the common single-sink case.

## Canonical ownership

Deferred to Phase 04. Direction indicated by evidence: one public owner per root sink/scope; the per-line vs first-only granularity difference must be preserved as scoped evidence, not multiplied findings. Generic CRITICAL must not outrank the specific detector by severity alone.

## Overlap identity

```text
overlap_group =
overlap_scope =
overlap_rank policy =
```

Unassigned in Phase 02 (no detector changes). Phase 04 must introduce shared identity or wrapper ownership so the single-sink case emits one finding.

## Compatibility plan

No ID changes in Phase 02. Both IDs stay public and resolvable; suppressions/baselines unchanged.

## Regression tests

- backend/tests/rule_hardening/test_overlap_react_dangerous_html.py (9 tests: 7 fixture cases + engine duplication + no-overlap-identity)

## Decision

Proven: same sink produces two final findings today (HIGH + CRITICAL) with no dedupe. Safe/sanitized/comment negatives hold. Multi-sink granularity differs (1 vs 2). Mixed-file window bleed is a recorded false negative. Ownership/dedupe fix belongs to Phase 04; confidence/evidence hardening to Phase 06.

## Phase 04 outcome

Pattern B implemented: both detectors emit `overlap_group=react-dangerous-html`,
`overlap_scope=file:line:dangerouslySetInnerHTML`; specific rule rank 80,
generic rank 70. One sink now yields one finding owned by
`dangerous-html-sink-without-sanitizer` with `suppressed_overlap_rules`
provenance. Per-line scopes preserve multi-sink granularity (A@line4 +
B@line5). Suppressions stay rule-specific (baseline-identical). Suppression of
the winner leaves the loser visible; full silence needs both IDs. Winner
fingerprint is stable across the change.

## Phase 06 outcome

Per-sink value-expression evidence replaces the ±280 window: a sink is safe
only when its own `__html` value wraps a sanitizer call or its bare
identifier was assigned sanitized output nearby. The mixed safe/unsafe file
now reports the unsafe sink (false negative closed). Dead `is_style_sink`
comparison fixed (span overlap instead of offset equality); 0.94 reachable.
