# Phase 01 — Audit Infrastructure


**Global constraints:** `NON_NEGOTIABLE_RULES.md` applies in full.

**Required tracking:** update the applicable Markdown files under `tracking/` before declaring this phase complete.


## Goal

Make rule quality and overlap measurable in code rather than maintained only in prose.

## Create

- `backend/tests/rule_hardening/test_rule_lifecycle_contract.py`
- `backend/tests/rule_hardening/test_overlap_pipeline.py`
- `backend/tests/rule_hardening/test_confidence_contract.py`
- `backend/tests/rule_hardening/test_applicability_contract.py`
- a machine-readable rule-audit manifest in the repository's preferred config/data location, for example `backend/config/rule_audit.yaml` if no equivalent already exists.

Do not add a second manifest if the repository already has a canonical rule metadata store; extend it instead.

## Manifest fields

Each runtime public rule needs:

```yaml
rule_id: example
status: unreviewed
family: example-family
public: true
canonical_rule_id: example
evidence_level: regex|ast|facts|cross-file|process|mixed
reviewed_cases: []
notes: ""
```

Internal wrappers need `public: false` and `canonical_rule_id`.

## Contract tests

Write tests that fail when:

- a runtime public rule has no audit record;
- an audit record references a nonexistent rule;
- a `duplicate` rule has no canonical owner;
- an internal/wrapped rule is exposed as a separate public runtime rule;
- a `validated` rule has zero recorded corpus cases;
- an overlap family name is malformed/empty where required.

## Do not

Do not change detector behavior in this phase.

## Exit gate

The hardening test suite can answer:

```text
Which rules are unreviewed?
Which are internal?
Which family owns each overlap candidate?
Which rules claim validation without evidence?
```

## Commit

```text
test(rule-hardening): add lifecycle and overlap audit contracts
```
