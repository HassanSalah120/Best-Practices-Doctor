# Definition of Done

The hardening program is complete only when every item below is satisfied.

## Inventory

- [ ] Runtime registry and catalog counts are regenerated from the implementation.
- [ ] All 59 original `review-first` rules have an evidence-backed lifecycle status.
- [ ] All rules with no behavioral coverage have either gained coverage or are explicitly blocked/deprecated with rationale.
- [ ] No critical rule remains `unreviewed`.

## Overlap

- [ ] Every seeded overlap family in `rules/OVERLAP_FAMILIES.md` has been adjudicated.
- [ ] Every pair/group is classified as one of: `duplicate`, `subset`, `complementary`, `independent`, `wrapper/internal`.
- [ ] Validated overlap families emit at most one user-facing finding per root cause/scope.
- [ ] Suppressed detector provenance remains visible in metadata/evidence where useful.
- [ ] Generic detectors cannot replace a stronger specific detector solely because of severity.

## False positives

- [ ] Every fixed false positive has a regression fixture.
- [ ] Critical/security rules have positive, near-miss, and negative fixtures.
- [ ] Absence rules have "feature not applicable" fixtures.
- [ ] Context-sensitive rules have fixtures for both applicable and non-applicable project shapes.

## Precision targets on the labeled corpus

These are release targets for the curated corpus, not claims about all real-world code:

- [ ] Critical findings: precision >= 98%.
- [ ] High findings: precision >= 95%.
- [ ] Medium findings: precision >= 90%.
- [ ] Validated canonical overlap families: duplicate final-finding rate = 0%.
- [ ] No known false-positive regression marked fixed is reproduced by the full corpus scan.

If a target is not met, the relevant rules remain `tune` or `blocked`; do not game the metric by relabeling samples.

## Confidence/evidence

- [ ] Every finding has a numeric confidence consistent with its evidence strength.
- [ ] Critical/high findings cannot be emitted above the active profile threshold solely from broad naming/absence regex unless explicitly justified and tested.
- [ ] `evidence_signals` identify the concrete observations used for the decision.
- [ ] "Evidence not visible" is treated differently from "evidence proves missing."

## Compatibility

- [ ] Existing aliases resolve.
- [ ] Existing wrapper IDs resolve.
- [ ] Inline `@bpd-ignore` behavior works for canonical and migrated IDs according to the compatibility policy.
- [ ] Baseline comparison remains stable for unaffected rules.
- [ ] API/report/frontend consumers do not break when overlap metadata is added.

## Verification

- [ ] Narrow phase tests pass.
- [ ] `npm run test:backend` passes.
- [ ] `npm run test:frontend` passes if user-facing report behavior changed.
- [ ] `npm run lint` passes if frontend code changed.
- [ ] `npm run build:frontend` passes if frontend code changed.
- [ ] Final metrics report is committed.
- [ ] Rule catalog is regenerated after registry changes.
