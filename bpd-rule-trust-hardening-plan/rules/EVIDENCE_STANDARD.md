# Evidence Standard

`Finding.evidence_signals` should explain the observations that caused a finding, not restate the rule name.

## Good evidence signals

```text
route_method=POST
route_uri=/users/{user}
auth_middleware=true
policy_call_found=false
ownership_constraint_found=false
dangerous_html_sink=true
sanitizer_missing=true
sql_interpolation=true
bindings_present=false
```

## Weak signals to avoid

```text
security_issue=true
best_practice_missing=true
rule_matched=true
```

## Evidence contract for semantic/absence rules

A strong negative/absence claim should name:

1. what locations were searched;
2. what enforcement signals were accepted;
3. which signals were absent;
4. what project capability made that absence relevant.

## Evidence preservation during overlap collapse

When multiple detectors are collapsed, the primary finding should keep:

- primary detector evidence;
- `suppressed_overlap_rules`;
- concise provenance from useful secondary detector signals.

Do not concatenate full duplicate descriptions/remediations.
