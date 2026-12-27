# Rule Addition Gate (effective after the Phase 00–12 freeze is lifted)

No new analyzer rule IDs until Phase 12 passes. Afterwards, every new-rule PR
must include all nine items; the governance suite (`test_rule_governance.py`)
enforces the machine-checkable subset in CI.

1. **Concern definition** — one sentence: this rule reports when
   <observable condition> establishes <specific concern> for <scope>,
   except when <safe/unknown conditions>.
2. **Applicability** — framework/project-type gating, capability requirements,
   and a not-applicable fixture proving silence (`APPLICABILITY` corpus case).
3. **Positive fixture** — labeled `TP` corpus case(s) with expected counts.
4. **Negative fixture** — labeled `TN` safe-lookalike case(s).
5. **Near-miss fixture** — labeled `NEAR_MISS` boundary case(s).
6. **Confidence rationale** — numeric band per `rules/CONFIDENCE_STANDARD.md`
   with `min`/`max` assertions in corpus metadata where relevant.
7. **Overlap search result** — `related_rules` audit: every edge either joins
   an existing manifest family, lands in a decision record under
   `tracking/decisions/`, or updates the frozen edge set in
   `test_rule_governance.py` with an independence note. Dangling targets fail.
8. **Classification/severity rationale** — defect/risk/advisory per the
   Phase 09 guidance; severity = consequence if true.
9. **Expected runtime cost** — hook type (`regex`/`ast`/`cross-file`/`process`),
   file extensions scanned, and any threshold defaults.

Also required: manifest entry (`backend/rule_audit.yaml`, status
`unreviewed` minimum with family assignment), no duplicate `rule_id`, alias
check when migrating an existing ID, and the full backend suite green.
