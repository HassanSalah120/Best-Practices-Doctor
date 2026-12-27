# Phase 07 — Dedupe and Suppression Hardening

**Global constraints:** `NON_NEGOTIABLE_RULES.md` applies in full.

## Goal

Make post-processing deterministic, compatible, and observable.

## Primary file

`backend/core/rule_engine.py`

## Preserve

`_apply_exact_dedupe` remains rule-ID-sensitive.

## Harden

`_apply_overlap_dedupe` tests must cover:

- same family + same scope → collapse;
- same family + different scope → keep both;
- different family + same scope → keep both;
- deterministic primary selection;
- `overlap_rank` beats generic severity when deliberately set;
- suppressed rule IDs preserved;
- useful secondary evidence preserved without duplicated prose.

## Suppression compatibility

Test canonical/wrapped IDs according to `rules/SUPPRESSION_ALIAS_COMPATIBILITY.md`.

## Metrics

Expose/report separately:

```text
deduped_exact_findings
deduped_overlap_findings
```

If the current aggregate count is retained for product compatibility, add precise sub-metrics rather than silently changing its meaning.

## Do not

Do not implement fuzzy text-similarity dedupe as the primary solution. Finding descriptions are presentation text, not stable semantic identity.

## Exit gate

The overlap corpus has zero duplicate final findings for validated families without collapsing independent scopes.

## Commit

```text
fix(engine): harden semantic overlap deduplication
```
