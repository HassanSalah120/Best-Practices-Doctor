# Overlap Family Decision

## Family

Name: debug-exposure

## Candidate rules

| Rule | Public/internal | Evidence | Scope |
|---|---|---|---|
| `debug-exposure-risk` | public canonical | regex, HIGH, merges both detectors, `source_rule_id` provenance, fingerprint dedupe | `.php`/`.env` debug config + trace-leak patterns |
| `debug-mode-exposure` | internal | — (not in `RUNTIME_RULES`, resolves via alias) | same |
| `api-debug-trace-leak` | internal | — (not in `RUNTIME_RULES`, resolves via alias) | same |

## Root concern

Production-facing debug configuration or trace output exposes internals/secrets.

## Fixture evidence

| Case | Canonical | Engine | Expected final |
|---|---|---|---|
| `APP_DEBUG=true` in `.env` | 1 HIGH (`source_rule_id=api-debug-trace-leak`) | — | 1 |
| `APP_DEBUG=false` | 0 | — | 0 |

Observed: `APP_DEBUG=true` was attributed to the trace-leak detector rather than the debug-mode detector; provenance is preserved either way, but Phase 04/06 should confirm the attribution matches the actual signal (env flag vs trace pattern).

## Relationship

**wrapper/internal** — already canonicalized; verified working.

## Canonical ownership

Public owner: `debug-exposure-risk`. Internal contributors: `debug-mode-exposure`, `api-debug-trace-leak`.

## Overlap identity

```text
overlap_group =
overlap_scope =
overlap_rank policy =
```

Not needed: single public ID via wrapper normalization.

## Compatibility plan

Aliases resolve (`resolve_rule_alias` proven in tests); both internal IDs stay resolvable. No changes in Phase 02.

## Regression tests

- backend/tests/rule_hardening/test_overlap_wrapper_sql_families.py (debug-exposure tests)
- backend/tests/test_rule_aliases.py (pre-existing alias coverage)

## Decision

Verified, no change. Follow-up for Phase 04/06: confirm env-flag vs trace-pattern attribution lands on the right `source_rule_id`.
