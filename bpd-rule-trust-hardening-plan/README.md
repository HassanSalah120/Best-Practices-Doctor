# Best Practices Doctor — Rule Trust Hardening Program

**Repository:** `HassanSalah120/Best-Practices-Doctor`  
**Plan baseline:** main branch reviewed 2026-09-13  
**Primary objective:** reduce false positives and overlapping findings before adding more rules.

This package is the execution contract for hardening the existing Best Practices Doctor rule engine. It is deliberately not a "rewrite the scanner" plan. The repository already has useful mechanisms for confidence filtering, project-context calibration, inline suppressions, exact deduplication, overlap deduplication, aliases, internal wrappers, baselines, and differential scanning. The work is to make those mechanisms consistent, measurable, and enforced across the rule inventory.

## Success definition

The product should move from:

> many detectors can independently emit plausible warnings

to:

> one root problem produces one clear final finding, and high-severity findings are trusted because they are evidence-backed.

The program prioritizes:

1. false-positive reduction;
2. overlap and duplicate elimination;
3. applicability correctness;
4. confidence and evidence correctness;
5. severity/classification correctness;
6. report explainability;
7. performance;
8. new rules only after the release gate.

## Read order for an implementation agent

1. `AGENT_MASTER_PROMPT.md`
2. `SOURCE_BASELINE.md`
3. `NON_NEGOTIABLE_RULES.md`
4. `DEFINITION_OF_DONE.md`
5. `rules/RULE_QUALITY_STANDARD.md`
6. `rules/RULE_REVIEW_PROTOCOL.md`
7. `rules/OVERLAP_FAMILIES.md`
8. `testing/LABELED_CORPUS_SPEC.md`
9. Execute `phases/PHASE_00_...` through `PHASE_12_...` in numeric order.
10. Use files under `tracking/` as durable audit records.

## Phase map

| Phase | Outcome |
|---|---|
| 00 | Freeze rule growth and capture a reproducible baseline |
| 01 | Build machine-readable rule/audit metrics and inventory checks |
| 02 | Prove overlap families instead of guessing by rule names |
| 03 | Build the labeled positive / near-miss / negative corpus |
| 04 | Establish canonical public ownership, wrappers, aliases, and compatibility |
| 05 | Harden applicability and project-context gates |
| 06 | Normalize confidence and evidence contracts |
| 07 | Harden exact/cross-rule dedupe and suppression compatibility |
| 08 | Upgrade high-risk regex semantic claims |
| 09 | Recalibrate severity and classification from evidence |
| 10 | Improve finding explanations without adding noise |
| 11 | Run whole-inventory regression and quality metrics |
| 12 | Release gate and permanent anti-regression governance |

## Included source material

`rules/RULE_CATALOG_SNAPSHOT.md` is the full user-provided 339-rule audit snapshot. It remains the starting inventory, not a verdict on any rule.

`tracking/REVIEW_FIRST_QUEUE.md` and `tracking/NO_TEST_REFERENCE_QUEUE.md` are generated directly from that snapshot.

## Important implementation stance

Do not protect the number 339. A detector may be merged, wrapped, deprecated, or removed when evidence proves that is the correct result. Public compatibility must be preserved where practical through aliases/migration behavior rather than by keeping bad runtime behavior alive.
