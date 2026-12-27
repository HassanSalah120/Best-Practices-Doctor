# Rule Quality Standard

A rule is not considered production-trustworthy because it exists in the registry. It must satisfy a behavioral contract.

## Required properties

A validated rule must define or demonstrate:

1. **Concern** — the exact defect/risk/advisory being detected.
2. **Applicability** — which projects/files/symbols can meaningfully contain that concern.
3. **Positive evidence** — what concrete local observation supports the finding.
4. **Negative evidence** — what observation proves the code is safe enough not to report.
5. **Unknown state** — cases where the scanner cannot determine safety.
6. **Confidence policy** — how evidence strength maps to numeric confidence.
7. **Classification** — defect, risk, or advisory.
8. **Severity** — impact if the concern is truly present.
9. **Scope identity** — the root entity/location used for overlap decisions.
10. **Overlap ownership** — whether another rule owns a broader/narrower version.
11. **Regression corpus** — positive, near-miss, and negative cases.
12. **Remediation** — specific guidance that follows from the evidence.

## Evidence hierarchy

Prefer, in order:

```text
proven structured fact / dataflow
> AST + symbol/project facts
> multiple corroborating facts
> tightly scoped AST pattern
> tightly scoped regex with context
> broad regex / naming heuristic
> absence inferred from not seeing text
```

A weaker mechanism is not automatically wrong. The problem is using weak evidence to make a stronger claim than it supports.

## Semantic claim rule

The stronger the statement, the stronger the evidence required.

Bad:

```text
"Authorization is missing"
```

when the scanner only failed to see a local `$this->authorize(...)`.

Better:

```text
"Authorization could not be established for this mutation from the route,
controller, policy, and ownership evidence currently indexed."
```

Then either keep it as risk/advisory or gather stronger facts before escalating.

## Absence-rule rule

For every `missing-*`, `no-*`, `*-without-*`, or similar absence rule, distinguish:

- **not applicable**
- **applicable and proven present**
- **applicable and proven absent**
- **applicable but unknown**

Only "proven absent" should support strong defect language.

## Lifecycle states

Every rule receives one:

- `unreviewed`
- `validated`
- `tune`
- `duplicate`
- `deprecate`
- `blocked`

Definitions are in `RULE_LIFECYCLE.md`.
