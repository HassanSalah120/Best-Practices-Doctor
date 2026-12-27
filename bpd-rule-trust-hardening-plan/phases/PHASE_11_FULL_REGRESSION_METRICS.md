# Phase 11 — Full Regression and Metrics

**Global constraints:** `NON_NEGOTIABLE_RULES.md` applies in full.

## Goal

Prove that cleanup improved precision without silently destroying useful detection.

## Run

- full labeled corpus;
- full backend suite;
- existing rule-specific tests;
- representative real-project scans used at baseline;
- frontend tests if report behavior changed.

## Produce

`tracking/FINAL_METRICS.md` comparing baseline vs current:

```text
runtime public rule count
internal detector count
validated/tune/duplicate/deprecate/blocked counts
raw findings
final findings
exact dedupe
overlap dedupe
confidence filtered
critical/high findings
precision by severity
recall by severity
duplicate final findings per root scope
execution time
```

## Investigate every large drop

A reduction in findings is not automatically success. For any material detection drop, sample removed findings and classify them as:

- true duplicate;
- false positive;
- confidence-filtered weak evidence;
- lost true positive/regression.

## Exit gate

Meet `DEFINITION_OF_DONE.md` precision/duplicate gates or leave failing rules in `tune`/`blocked` rather than declaring completion.

## Commit

```text
test(rule-hardening): record full regression and precision metrics
```
