# Phase 12 — Release Gate and Permanent Governance

**Global constraints:** `NON_NEGOTIABLE_RULES.md` applies in full.

## Goal

Turn the cleanup into a permanent quality system so rule noise does not grow back.

## Required CI/contract guards

Add/enable guards that fail when:

- a new public rule lacks lifecycle/audit metadata;
- a new rule has no tests;
- a new `related_rules` relation is introduced without an overlap-family decision or explicit independence record;
- a validated rule loses its corpus cases;
- a wrapper/internal rule appears as a public runtime rule unexpectedly;
- rule registry aliases point to missing canonical IDs.

## Rule-addition gate after freeze is lifted

Every future new rule PR must include:

1. concern definition;
2. applicability;
3. positive fixture;
4. negative fixture;
5. near-miss fixture;
6. confidence rationale;
7. overlap search result;
8. classification/severity rationale;
9. expected runtime cost.

## Catalog regeneration

After registry changes, regenerate the catalog. Do not hand-edit inventory rows.

## Release checklist

- [ ] `DEFINITION_OF_DONE.md` fully satisfied.
- [ ] `tracking/FINAL_METRICS.md` complete.
- [ ] all lifecycle states recorded.
- [ ] no unreviewed critical rule.
- [ ] aliases/suppressions/baselines verified.
- [ ] `npm test` passes.
- [ ] lint/build checks pass for changed surfaces.
- [ ] release notes explain canonicalized/deprecated public IDs.

## Commit

```text
chore(rule-hardening): enforce permanent rule quality gates
```
