# Phase 09 — Severity and Classification Calibration

**Global constraints:** `NON_NEGOTIABLE_RULES.md` applies in full.

## Goal

Make UI priority reflect impact and finding intent after detector precision is fixed.

## Order matters

Do this after false-positive/applicability/evidence work. Severity changes are not a substitute for detector repair.

## Classification guidance

### Defect
The local code/facts establish incorrect or unsafe behavior strongly enough that remediation is directly actionable.

### Risk
Evidence supports a meaningful risk but important runtime/external context remains unknown.

### Advisory
Opinionated architecture/style/maintainability guidance where multiple valid designs exist.

## Review groups

Pay special attention to:

- `*-suggestion`;
- consistency/naming rules;
- missing architecture patterns;
- performance heuristics;
- default critical rules driven by a dangerous API name without dataflow proof.

## Severity rule

Severity represents consequence **if true**, not confidence.

## Required test cycle

For every changed classification/severity:

- add/update expectation in corpus metadata;
- verify profile filtering behavior;
- verify scoring/report sorting if affected;
- verify no duplicate family primary changes accidentally because of severity ordering.

## Exit gate

- suggestion rules are not mislabeled as defects;
- critical/high classifications have explicit rationale;
- no severity was lowered solely to satisfy precision targets.

## Commit pattern

```text
refactor(scoring): calibrate <family> classification and severity
```
