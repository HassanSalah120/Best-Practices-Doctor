# Applicability Standard

Applicability answers: **Should this rule be allowed to judge this project/scope at all?**

## Required ordering

A context-sensitive detector must reason in this order:

```text
framework present?
→ capability/domain present?
→ target surface present?
→ rule-specific preconditions present?
→ detection
```

Do not detect first and then lower confidence because the project might not use the concept.

## Required states

Applicability should conceptually support:

- applicable
- not applicable
- unknown

Current `is_applicable()` is boolean. The implementation may keep the public boolean API, but tests and metadata must distinguish "unknown evidence" from "known not applicable" when that distinction affects reporting.

## Examples

### Tenancy

Do not run tenancy absence rules merely because a model has `tenant_id`-like strings. Establish a multi-tenant capability/context with evidence.

### PHI

Do not claim `phi-encryption-missing` unless the project context supports a healthcare/PHI capability with adequate confidence or the data model provides direct evidence.

### Inventory

Do not report inventory locking rules in applications without stock/decrement semantics.

### Error boundary

Do not demand an Inertia page boundary in a standalone React project that uses a valid app/route-level boundary pattern.

### Queue supervision

Do not treat local-development queue configuration as a production defect without deployment/production context.

## Phase gate

Every critical/high `missing-*` or `*-without-*` rule must have at least one fixture showing a project where the feature is not applicable and therefore emits nothing.
