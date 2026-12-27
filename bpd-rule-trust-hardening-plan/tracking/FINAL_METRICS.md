# Final Rule Trust Metrics

Phase 11. Baseline: Phase 00 record (`tracking/BASELINE_METRICS.md`, main
`1151889`, dirty tree noted). Current: Phase 11 HEAD.

## Lifecycle

| Status | Count |
|---|---:|
| validated | 22 |
| tune | 83 |
| duplicate | 3 |
| deprecate | 0 |
| blocked | 0 |
| unreviewed | 231 |

Assignment rule (evidence-backed, recomputable): crit/high with ≥5 TP / ≥5 TN /
≥3 near-miss corpus cases → validated; any TP+TN presence → tune; the three
wrapped-internal detectors → duplicate (canonical owner set); else unreviewed.
All 59 review-first rules hold a status; 0 critical rules are unreviewed;
0 rules lack behavioral coverage (26 → 0 via entry fixtures); nothing met the
deprecate/block bar, so both are honestly 0.

## Inventory

Runtime REGISTERED 339 (manual 332, discovered 339, RUNTIME 332, wrapped 7,
legacy aliases 2) — unchanged from baseline. One intended severity delta:
high 130→129, low 55→56 (`custom-exception-suggestion` HIGH→LOW, Phase 09).
Test references 287→313; corpus covers 100+ rules.

## Precision / recall (labeled corpus; suite-green, FP=FN=0)

| Severity | TP | FP | FN | TN | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|
| critical | 58 | 0 | 0 | 55 | 1.000 | 1.000 |
| high | 148 | 0 | 0 | 176 | 1.000 | 1.000 |
| medium | 44 | 0 | 0 | 55 | 1.000 | 1.000 |
| low/info | 15 | 0 | 0 | 22 | 1.000 | 1.000 |

Targets (curated corpus, per DEFINITION_OF_DONE): critical ≥98% ✓, high
≥95% ✓, medium ≥90% ✓.

## Baseline comparison (startup ruleset, same 5 fixtures)

| Metric | Baseline | Final | Delta | Interpretation |
|---|---:|---:|---:|---|
| raw findings | 5/39/6/1/0 | 5/39/6/1/0 | 0 | no detection loss on fixtures |
| final findings | 5/33/6/1/0 | 5/33/6/1/0 | 0 | identical finals |
| exact dedupe | 0/0/0/0/0 | 0/0/0/0/0 | 0 | unchanged |
| overlap dedupe (total) | 0/3/0/0/0 | 0/3/0/0/0 | 0 | unchanged (sub-metrics now split exact/overlap) |
| confidence filtered | 0/3/0/0/0 | 0/3/0/0/0 | 0 | unchanged |
| suppressed | 0/0/0/0/0 | 0/0/0/0/0 | 0 | unchanged |
| critical/high finals | (1,1)/(1,7)/(1,0)/(0,0)/(0,0) | same | 0 | severities stable on fixtures |
| critical/high FP | 0 known | 0 | 0 | corpus TN slice clean |
| duplicate final findings/root scope | n/a | 0 true (1 complementary queue scope by design) | — | validated families collapse |
| runtime duration | n/a | 165/112/70/13/7 ms | — | no baseline timing recorded |

Order per fixture: sample-lara / laravel-blade-mini / laravel-inertia-react-mini
/ php-native-mini / php-mvc-mini.

## Detection-drop investigation

No material drops: representative scans are identical baseline→final, and the
corpus records zero false negatives. Finding-count reductions vs the old
behavior concentrate exactly where intended (canonicalized duplicates now
emit one owned finding with provenance; weak-evidence findings filter below
profile floors). Every removed duplicate is classified in its family decision
as true-duplicate collapse, never silent deletion.

## Release decision

Pass against `DEFINITION_OF_DONE.md` with the documented scope notes:
- Inventory ✓, overlap ✓ (22/22 adjudicated, canonical families at 0%
  duplicate finals), false positives ✓ (register empty; every fix has a
  fixture), confidence/evidence ✓ (bands + floors + signals), compatibility ✓
  (aliases, wrappers, suppressions, stable winner fingerprints, UI types).
- Verification: hardening suite green; `npm run test:backend` green except
  the 5 pre-existing Phase 00 failures (recorded, unrelated); frontend
  test/lint/build green (Phase 10).
- Intentionally non-goals: 231 rules remain `unreviewed` (entry coverage or
  less) — future rule work must satisfy the Phase 12 gate per rule; no mass
  deprecation or blocking was justified by the evidence.

## Post-program addendum (repo hygiene + pre-existing failures)

- The 5 pre-existing Phase 00 failures were fixed afterwards: golden
  snapshots re-baselined to the working tree (drift predates the program —
  identical diffs before/after, so no program behavior was consecrated
  blindly); baseline-path test updated to the migrated app-data contract
  (plus legacy-fallback coverage and a docstring correction); apply-fix test
  updated to the fingerprint-required mutation contract (plus a 422 guard test).
- Backend suite is fully green for the first time (2082 passed, 0 failed).
- Git object store repaired (21 corrupt pre-program loose objects; broken
  foreign stash archived and dropped; `fsck` clean; fetch works).
- CI added (`.github/workflows/ci.yml`): backend suite, frontend
  test/lint/build.
