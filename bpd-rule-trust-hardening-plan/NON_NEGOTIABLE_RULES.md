# Non-Negotiable Rules for the Hardening Work

## Product behavior

1. No new analyzer rules until Phase 12 passes.
2. Precision is the priority. Rule count is not a success metric.
3. A false positive is fixed at the detector/applicability/evidence layer, not hidden by a severity downgrade.
4. A duplicate is fixed by ownership/canonicalization/overlap semantics, not by deleting useful evidence.
5. A rule may be deprecated when the validated corpus proves it adds no unique value.
6. A public ID should remain resolvable through alias/wrapper behavior when practical.

## Engineering

7. Existing exact fingerprints remain rule-specific.
8. Cross-rule identity must be explicit and separately modeled.
9. Every changed detector gets a failing regression fixture first.
10. Every rule-family decision is recorded in `tracking/OVERLAP_DECISION_TEMPLATE.md` format.
11. Every deprecation is recorded in `tracking/DEPRECATION_REGISTER.md`.
12. Framework/project applicability must be established before an absence rule can report.
13. Critical/high semantic claims cannot rely on weak evidence without additional corroboration.
14. A generic detector does not outrank a more specific detector merely because its configured severity is higher.
15. Suppression compatibility is tested whenever a public rule ID is canonicalized.
16. Baseline compatibility is tested whenever finding identity behavior changes.
17. Differential-scan behavior is tested whenever related-file or family identity changes.

## Review discipline

18. Similar names are a candidate signal, never duplicate proof.
19. `related_rules` is a discovery hint, not a suppression contract.
20. A rule being referenced by a test file is not behavioral coverage.
21. Existing user suppressions must never be silently redirected to a semantically different concern.
22. Every suppression or alias migration must be explicit and testable.
23. Do not mass-edit hundreds of rule files before the family contract and tests exist.
24. Work family-by-family after the infrastructure phases.
