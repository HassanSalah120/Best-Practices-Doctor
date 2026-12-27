# Phase 04 — Canonical Ownership, Wrappers, and Aliases

**Global constraints:** `NON_NEGOTIABLE_RULES.md` applies in full.

## Goal

Ensure one public concern has one public owner while preserving useful internal detectors.

## Primary files

- `backend/core/rule_registry.py`
- family wrapper modules under `backend/rules/**`
- `backend/core/rule_engine.py` only when generic support is required
- Phase 01 audit manifest
- compatibility tests

## Use three patterns

### Pattern A — Canonical wrapper

Use when multiple detectors are alternate evidence paths for one concern.

Existing model: `missing-rate-limiting`.

Requirements:

- one public ID;
- internal detector provenance retained;
- internal IDs resolve as aliases/wrappers where compatibility requires;
- internal detector does not run as a second public runtime rule.

### Pattern B — Specific suppresses generic by overlap metadata

Use when both rules remain valid concerns but the specific finding is better for the same root scope.

Emit metadata equivalent to:

```python
metadata = {
    "overlap_group": "stable-family-name",
    "overlap_scope": stable_root_scope,
    "overlap_rank": explicit_rank,
}
```

Use a stable semantic scope, not a full human description.

### Pattern C — Keep independent

Use when remediation or root scope differs. Add tests proving both findings are intentional.

## Priority

Implement already-proven families from Phase 02 before touching unproven candidates.

## Compatibility

Follow `rules/SUPPRESSION_ALIAS_COMPATIBILITY.md`.

## Required test cycle

- [ ] Write a failing full-engine test that shows duplicate public output.
- [ ] Run it and confirm both findings currently survive.
- [ ] Implement the smallest wrapper/metadata/alias change.
- [ ] Re-run the narrow test and confirm one final public finding.
- [ ] Run alias/suppression compatibility tests.
- [ ] Run the full backend suite.
- [ ] Record the family decision.

## Exit gate

- no validated duplicate family exposes two public owners;
- wrapper/internal rules are not independently presented;
- aliases and selected-rule behavior pass tests.

## Commit pattern

```text
refactor(rules): canonicalize <family-name> findings
```
