# Phase 10 — Reporting and Explainability

**Global constraints:** `NON_NEGOTIABLE_RULES.md` applies in full.

## Goal

Make the final single finding more useful than the duplicate findings it replaces.

## Backend finding output

For canonical overlap findings, expose enough metadata for UI/report consumers to explain:

- what was detected;
- why it was not ignored;
- confidence;
- concrete evidence;
- canonical rule ID;
- contributing/suppressed detectors where useful.

Use existing fields before inventing new schema fields:

- `why_flagged`
- `why_not_ignored`
- `evidence_signals`
- `metadata`

## UI principle

Do not show five internal detector names as five issues. If provenance is useful, show it as expandable evidence on one finding.

## Copy standard

Prefer qualified language for `risk`/unknown findings:

```text
Authorization could not be established from indexed route, policy, and ownership evidence.
```

Reserve definitive language for locally proven defects.

## Required tests

- backend serialization tests;
- report snapshot/component tests if frontend behavior changes;
- one canonical-overlap finding with contributing detectors;
- one independent same-family finding that remains separate.

## Exit gate

A developer can answer from one finding:

```text
What code triggered this?
What evidence did BPD see?
What did it look for?
Why is it relevant here?
How confident is it?
What should I change?
Did other detectors contribute?
```

## Commit pattern

```text
feat(report): explain canonical rule evidence
```
