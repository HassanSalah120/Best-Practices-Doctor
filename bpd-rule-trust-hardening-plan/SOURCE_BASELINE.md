# Current Source Baseline

This document records the architecture assumptions that the plan is designed around. Re-check them against the current branch before implementation because main can move.

## Existing rule engine behavior

Primary file: `backend/core/rule_engine.py`.

The engine already has these post-processing stages in this order:

```text
raw rule findings
→ confidence filter
→ inline suppression filter
→ exact dedupe
→ overlap dedupe
→ optional differential filter
```

Important existing functions:

- `RuleEngine._apply_confidence_filter`
- `RuleEngine._apply_suppressions`
- `RuleEngine._apply_exact_dedupe`
- `RuleEngine._apply_overlap_dedupe`
- `RuleEngine._merge_overlap_metadata`
- `RuleEngine._apply_differential_filter`

Do not create a second competing post-processing pipeline.

## Existing exact dedupe behavior

`_apply_exact_dedupe` includes `rule_id`, normalized file, line range, context, and title in its key. That is appropriate for duplicate emissions from the *same* rule/pass. It is not intended to solve cross-rule semantic overlap.

**Plan consequence:** preserve exact dedupe. Cross-rule ownership must use canonical wrappers or explicit overlap-family identity.

## Existing overlap behavior

`_apply_overlap_dedupe` only groups findings when metadata includes:

```text
overlap_group
overlap_scope
```

It chooses a primary finding with `_overlap_sort_key` using:

1. `overlap_rank`
2. classification
3. severity
4. confidence
5. score impact

It preserves suppressed rule IDs in `suppressed_overlap_rules`.

**Current weakness:** related detectors do not consistently emit overlap metadata, so the mechanism is present but incompletely adopted.

## Existing Finding model

Primary file: `backend/schemas/finding.py`.

Useful fields already exist:

- `rule_id`
- stable `fingerprint`
- `context`
- `category`
- `severity`
- `classification` (`defect`, `risk`, `advisory`)
- `confidence`
- `evidence_signals`
- `metadata`
- `related_files`
- `related_methods`
- `why_flagged`
- `why_not_ignored`

`Finding.compute_fingerprint()` includes `rule_id`. Do not remove that as a cross-rule dedupe shortcut.

## Existing rule base

Primary file: `backend/rules/base.py`.

Rules already declare metadata including:

- `related_rules`
- `false_positive_notes`
- `detection_type`
- `analysis_cost`
- `context_policy`
- `applicable_project_types`
- tags / category / severity / classification

`Rule.is_applicable()` already performs framework/project-type gating.

`Rule.create_finding()` already enriches findings with runtime context evidence and decision-profile metadata.

The plan extends the quality contract around these capabilities rather than replacing them.

## Existing wrapper / alias architecture

Primary file: `backend/core/rule_registry.py`.

Known wrapped internal rules currently include:

```text
missing-throttle-on-auth-api-routes → missing-rate-limiting
sensitive-route-rate-limit-missing → missing-rate-limiting
debug-mode-exposure → debug-exposure-risk
api-debug-trace-leak → debug-exposure-risk
unsafe-external-redirect → unsafe-redirect
unvalidated-login-redirect → unsafe-redirect
laravel-sql-injection-risk → sql-injection-risk
```

Legacy aliases also exist.

This is a strong pattern for detectors that should contribute to one canonical public concern.

## Existing canonical-wrapper example

`backend/rules/laravel/missing_rate_limiting.py` is an example of a presentation-level rule that invokes multiple internal detectors, normalizes findings to a single public rule ID, and keeps origin evidence in metadata.

Do not assume every overlap family should become a wrapper. Use the decision tree in `rules/OVERLAP_FAMILIES.md`.

## Concrete known overlap candidate

React currently contains both:

- `dangerous-html-sink-without-sanitizer`
- `no-dangerously-set-inner-html`

The implementations both inspect `dangerouslySetInnerHTML`, both skip obvious sanitizer signals, and each lists the other in `related_rules`. Their current findings do not establish a shared overlap group/scope.

This is the first recommended overlap-family fixture because it is easy to reproduce and exercises cross-rule dedupe behavior.

## Registry/inventory baseline

The supplied catalog snapshot reports:

- 339 runtime rules
- 190 regex evidence hooks
- 109 facts hooks
- 37 AST hooks
- 3 AST+regex hooks
- 59 `review-first`
- 52 without test reference

Treat these as baseline audit counts only. Phase 00 must regenerate and verify them against the checked-out commit.
