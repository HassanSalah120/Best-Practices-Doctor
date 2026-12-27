# Phase 08 — Upgrade High-Risk Regex Semantic Claims

**Global constraints:** `NON_NEGOTIABLE_RULES.md` applies in full.

## Goal

Replace or constrain regex detectors that make project-semantic conclusions beyond their evidence.

## Priority queue

Start with critical/high regex rules from `tracking/REVIEW_FIRST_QUEUE.md`, especially absence/authorization/security rules.

## Decision options per rule

1. **Keep regex** — safe when the condition is local and lexical.
2. **Regex + structured corroboration** — use regex as candidate discovery, then verify with facts/context.
3. **AST** — when syntax structure is required.
4. **Facts/cross-file** — when project relationships matter.
5. **Block/deprecate** — when required evidence is not available.

## Good regex use

- obvious forbidden literal/API token;
- local syntactic marker where comments/strings are handled safely.

## Bad regex-only semantic use

- proving authorization is missing project-wide;
- proving ownership is absent;
- proving a service/policy/domain event does not exist;
- proving production infrastructure lacks a capability.

## Required test cycle

- [ ] Old true positive remains detected.
- [ ] Known false positive disappears.
- [ ] Near-miss stays conservative.
- [ ] Safe idiom stays safe.
- [ ] Runtime cost is measured before/after.

## Exit gate

No reviewed critical rule relies on broad regex alone for a cross-file semantic conclusion without explicit justification and regression evidence.

## Commit pattern

```text
refactor(detector): strengthen <rule-id> semantic evidence
```
