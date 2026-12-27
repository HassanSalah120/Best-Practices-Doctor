# Confidence Standard

Severity answers **impact if true**. Confidence answers **how strongly the current evidence supports the claim**. Never use one as a substitute for the other.

## Numeric bands

Use these semantic bands consistently:

| Confidence | Meaning |
|---:|---|
| 0.95-1.00 | locally proven / deterministic evidence |
| 0.85-0.94 | strong structured evidence with limited uncertainty |
| 0.70-0.84 | probable, corroborated heuristic |
| 0.55-0.69 | weak heuristic / incomplete visibility |
| <0.55 | do not show in balanced profile unless an explicit profile/rule policy says otherwise |

Existing profile floors remain authoritative unless Phase 06 deliberately changes them with tests.

## Rules

1. Do not assign 0.9 just because a regex matched a dangerous API name.
2. Safe-case recognition increases precision; it does not automatically make the remaining finding "proven."
3. Absence from one file is weak evidence for a project-wide absence claim.
4. Cross-file facts can increase confidence when they cover the required enforcement locations.
5. If infrastructure outside the repo may satisfy the requirement, reflect that uncertainty unless the project configuration proves otherwise.

## Confidence must be testable

Each tuned rule gets fixtures at decision boundaries where practical:

```text
strong evidence → survives balanced
weak evidence → filtered in balanced
weak evidence → may appear in strict only when intended
safe evidence → no finding
```

## Do not globally raise profile floors to hide noisy rules

Fix noisy detectors and applicability first. Profile floors are product behavior, not a cleanup broom.
