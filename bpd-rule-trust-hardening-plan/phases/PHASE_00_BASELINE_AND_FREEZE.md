# Phase 00 — Baseline and Rule Freeze


**Global constraints:** `NON_NEGOTIABLE_RULES.md` applies in full.

**Required tracking:** update the applicable Markdown files under `tracking/` before declaring this phase complete.


## Goal

Capture a reproducible before-state and prevent moving-target rule growth.

## Files to inspect

- `backend/core/rule_registry.py`
- `backend/core/rule_engine.py`
- `backend/rules/base.py`
- `backend/schemas/finding.py`
- default ruleset/profile configuration
- rule catalog generation script, if present
- `RULES.md`
- relevant docs under `docs/`

## Tasks

- [ ] Record current git commit SHA and branch in `tracking/BASELINE_METRICS.md`.
- [ ] Run full backend tests and record count/result.
- [ ] Run frontend tests and record result.
- [ ] Regenerate runtime rule inventory from `REGISTERED_RULES` / `RUNTIME_RULES`.
- [ ] Compare regenerated counts with `rules/RULE_CATALOG_SNAPSHOT.md`.
- [ ] Record current counts by category, severity, evidence hook, test reference, review tier.
- [ ] Capture a representative scan corpus/output before changes.
- [ ] Record current counts for confidence-filtered, exact-deduped, overlap-deduped, and suppressed findings.
- [ ] Establish a temporary project rule: no new analyzer rule IDs until Phase 12.
- [ ] Commit baseline records only; do not alter detection behavior.

## Required baseline record

`tracking/BASELINE_METRICS.md` must include:

```text
commit
runtime rule count
manual registry count
discovered count
wrapper count
alias count
tests result
sample projects/corpus
raw findings
final findings
confidence filtered
exact deduped
overlap deduped
suppressed
critical/high counts
```

## Exit gate

- baseline is reproducible;
- inventory differences are explained;
- tests are green or pre-existing failures are recorded before any rule edits;
- no detector behavior changed.

## Commit

```text
chore(rule-hardening): capture baseline and freeze rule growth
```
