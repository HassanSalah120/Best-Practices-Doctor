# Phase 06 — Confidence and Evidence Normalization

**Global constraints:** `NON_NEGOTIABLE_RULES.md` applies in full.

## Goal

Make confidence values mean the same thing across rules and make findings explain why they exist.

## Primary files

- `backend/rules/base.py`
- targeted rule modules
- ruleset/profile confidence thresholds
- `backend/tests/rule_hardening/test_confidence_contract.py`

## Tasks

- [ ] Audit hard-coded `confidence=` values for critical/high rules.
- [ ] Tie confidence to evidence strength, not category/severity.
- [ ] Ensure evidence signals are concrete observations.
- [ ] Add boundary tests around startup/balanced/strict floors.
- [ ] Verify classification adjustments do not accidentally hide confirmed defects.
- [ ] Add metrics comparing confidence distributions for TP and FP corpus labels.

## Required test example

Create paired fixtures where a detector sees:

```text
strong structured evidence
weak lexical evidence only
safe/negative evidence
```

Assert that the first survives balanced, the second is either lower-confidence or absent according to the rule contract, and the safe case does not report.

## Important

The engine already has profile floors and classification adjustments. Do not globally raise floors to make reports quieter.

A security rule may still be critical impact with medium confidence. If evidence is too weak for default output, fix evidence/applicability or let the confidence filter handle it honestly.

## Exit gate

- reviewed rules use documented confidence bands;
- no known critical/high FP survives because of an arbitrary high confidence constant;
- evidence signals support the confidence decision.

## Commit pattern

```text
fix(confidence): calibrate <rule-or-family> evidence strength
```
