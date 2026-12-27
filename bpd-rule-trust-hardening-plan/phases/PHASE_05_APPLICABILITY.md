# Phase 05 — Applicability and Project Context

**Global constraints:** `NON_NEGOTIABLE_RULES.md` applies in full.

## Goal

Stop rules from judging projects/scopes where their premise is not established.

## Primary files

- `backend/rules/base.py`
- `backend/core/context_profiles.py`
- project-context/fact extraction modules
- targeted `backend/rules/**`
- `backend/tests/rule_hardening/test_applicability_contract.py`

## Work order

1. critical/high absence rules;
2. tenancy;
3. PHI/health-specific rules;
4. inventory/domain-specific rules;
5. production/operations rules;
6. architecture/style recommendations.

## Required approach

Prefer adding a reusable capability/context fact over duplicating regex gates across many rules.

Examples of reusable capabilities:

```text
multi_tenant
handles_phi
inventory_domain
public_api
public_facing_ui
queue_workers_expected
inertia_spa
typescript_strict
```

Use existing context/profile structures when a capability already exists.

## Test matrix per capability

```text
capability clearly present → rule may run
capability clearly absent  → no finding
capability unknown         → strong semantic absence finding must not be emitted
```

## Test-first cycle

- [ ] Add one failing "not applicable" fixture.
- [ ] Add one positive applicable fixture.
- [ ] Run both before implementation.
- [ ] Add/reuse the smallest capability fact.
- [ ] Gate the detector.
- [ ] Re-run narrow tests.
- [ ] Run full family tests.

## Do not

Do not infer business domain from one class/file name if project-wide facts can provide a stronger signal.

## Exit gate

All reviewed critical/high absence rules have explicit applicability behavior and regression fixtures.

## Commit pattern

```text
fix(applicability): gate <family> on proven project context
```
