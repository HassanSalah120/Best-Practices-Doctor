# Phase 02 — Overlap Discovery and Family Proof


**Global constraints:** `NON_NEGOTIABLE_RULES.md` applies in full.

**Required tracking:** update the applicable Markdown files under `tracking/` before declaring this phase complete.


## Goal

Turn suspected overlap into evidence-backed family decisions.

## Starting input

Use `rules/OVERLAP_FAMILIES.md` as the seed list.

## Create/modify

- audit manifest from Phase 01;
- `backend/tests/rule_hardening/fixtures/...`;
- `backend/tests/rule_hardening/test_overlap_pipeline.py`;
- completed records based on `tracking/OVERLAP_DECISION_TEMPLATE.md`.

## Required first family

Start with:

```text
dangerous-html-sink-without-sanitizer
no-dangerously-set-inner-html
```

Create fixtures:

1. unsanitized sink;
2. DOMPurify-sanitized sink;
3. generic `sanitize(...)` safe signal currently accepted by both detectors;
4. comment-only text;
5. multiple sinks in one component;
6. sink in a style tag if supported;
7. same file with one safe sink and one unsafe sink.

## Assertions

For each fixture, run:

- each detector independently;
- full engine post-processing.

Record whether both fire and whether final output duplicates the root sink.

## Repeat

Process every seeded family. For large families, split into subfamilies rather than forcing one group.

## Output classification

Every candidate relation becomes:

```text
duplicate
subset
complementary
independent
wrapper/internal
```

## Exit gate

- every seed family has an initial evidence-backed decision;
- no rule is merged/deprecated only from static naming;
- cross-rule duplicate examples are reproducible tests.

## Commit pattern

```text
test(overlap): classify <family-name> detector relationships
```
