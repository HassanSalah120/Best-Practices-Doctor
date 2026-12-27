# Baseline Metrics

Complete in Phase 00 before detector behavior changes.

## Source

| Field | Value |
|---|---|
| Commit SHA | `115188933523eed84d0e93f8ed80dcf8574ea918` |
| Branch | `main` (tracking `origin/main`; working tree DIRTY at capture — see Notes) |
| Date | 2026-09-13 UTC |
| Runtime public rules | 339 REGISTERED (`REGISTERED_RULES`); 332 `RUNTIME_RULES` (= `ALL_RULES`) |
| Discovered rules | 339 (`DISCOVERED_RULES`) |
| Manual registry entries | 332 (`ALL_RULES`) |
| Internal wrappers | 7 (`WRAPPED_INTERNAL_RULES`) |
| Aliases | 9 total (`RULE_ALIASES` = 7 wrapped + 2 `LEGACY_RULE_ALIASES`); unaccounted discovered = 0 |

Inventory breakdown (regenerated 2026-09-13 from `REGISTERED_RULES`):
- Category: accessibility 41; architecture 35; compatibility 4; complexity 2; data_integrity 17; dry 2; laravel_best_practice 6; maintainability 20; observability 8; operations 8; performance 25; react_best_practice 70; reliability 14; security 78; seo 7; validation 2 — matches snapshot.
- Default severity: critical 9; high 130; low 55; medium 145 — matches snapshot.
- `detection_type`: regex 192; ast 98; cross-file 45; process 4.
- `type`: regex 186; ast 152; process 1.
- Snapshot "Evidence hook" (AST 37 / AST+regex 3 / facts 109 / regex 190) uses an older taxonomy; current code exposes `detection_type`/`type` above. Difference recorded, not a rule change.
- Test reference (rule ID string appears under `backend/tests/`, 158 files): yes 287; no 52 — matches snapshot (no-ref list re-verified; first entries include `animation-no-pause-control`, `api-debug-trace-leak`, `array-unpacking-in-loop`, …).
- Review tier from snapshot (heuristic, re-audit in Phase 01): baseline 168; review 112; review-first 59.

## Tests

| Command | Result | Counts |
|---|---|---|
| `python -m pytest backend/tests -q -p no:cacheprovider` | FAIL (pre-existing, see Notes) | 1407 passed, 5 failed, 1 skipped in ~401.91s |
| `npm --prefix frontend run test` (`vitest run`) | PASS | 11 test files passed, 25 tests passed in ~16.84s |

Backend failures at baseline (no detector fix applied in Phase 00):
1. `regression/test_snapshots.py::test_golden_snapshots[sample-lara-...]` — score/files_scanned drift (got files_scanned 3 vs snapshot 7; overall 88 vs 97).
2. `test_golden_snapshots[laravel-blade-mini-...]` — overall 74 vs 87.
3. `test_golden_snapshots[laravel-inertia-react-mini-...]` — overall 90 vs 98.
4. `test_phase3_baseline_workflow.py::test_phase3_baseline_snapshot_saved_under_project_folder` — expects `.bpdoctor/baselines/`, got `tests/data/baselines/...`.
5. `test_product_wiring.py::test_apply_fix_route_records_history_and_undo_redo_api` — POST apply returns 422, expected 200.

## Representative scans

Ruleset: `backend/rulesets/startup.yaml`. Engine: `create_engine`. Counts are `EngineResult` fields; `raw` = sum of `rule_results` findings before pipeline filters; `exact` = `analysis_stats["deduped_exact_findings"]`; `overlap_total` = `deduped_overlap_count` (includes exact per `rule_engine.py:754`).

| Corpus/project | LOC/files | Raw findings | Final findings | Critical | High | Exact dedupe | Overlap dedupe | Confidence filtered | Suppressed |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `backend/tests/fixtures/sample-lara` (laravel_blade, 53 run / 64 skipped) | 118 / 8 on disk (3 analyzed) | 5 | 5 | 1 | 1 | 0 | 0 | 0 | 0 |
| `backend/tests/fixtures/laravel-blade-mini` (laravel_blade, 53 run / 64 skipped) | 597 / 31 | 39 | 33 | 1 | 7 | 0 | 3 | 3 | 0 |
| `backend/tests/fixtures/laravel-inertia-react-mini` (laravel_inertia_react, 111 run / 6 skipped) | 323 / 4 | 6 | 6 | 1 | 0 | 0 | 0 | 0 | 0 |
| `backend/tests/fixtures/php-native-mini` (native_php, 16 run / 101 skipped) | 245 / 2 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| `backend/tests/fixtures/php-mvc-mini` (php_mvc, 16 run / 101 skipped) | 25 / 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

Severity detail for record: sample-lara {low 1, high 1, medium 2, critical 1}; blade-mini {medium 8, low 17, high 7, critical 1}; inertia-mini {medium 3, low 2, critical 1}; php-native {low 1}; php-mvc {}.
Differential filter = 0 in all five (mode off, no changed-files set).

## Freeze

Temporary project rule effective 2026-09-13 until Phase 12 passes: **no new analyzer rule IDs**. Allowed: baseline/audit/test/fixture/tracking changes and precision fixes to existing detectors through the phase workflow. This file is the freeze record; no detector behavior was altered in Phase 00.

## Notes

- Working tree was dirty at capture (`git status` showed modified README, backend core/api/frontend files, deleted ps1 scripts, untracked `bpd-rule-trust-hardening-plan/`, `bpd.ps1`, new backend tests, docs). Baseline above describes code as-run on this dirty tree at the recorded SHA, not a clean `HEAD`. Re-run Phase 00 inventory after the tree is clean if a pristine reference is required.
- `RUNTIME_RULES (332)` vs `REGISTERED_RULES (339)`: plan/snapshot "339 runtime rules" means registered/discovered; `RUNTIME_RULES = dict(ALL_RULES)` excludes the 7 wrapped-internal extras only insofar as discovery adds them. `UNACCOUNTED_DISCOVERED_RULE_IDS = []`.
- Golden-snapshot failures are consistent with uncommitted scoring/file-discovery drift, not with a Phase 00 edit (no detection code was touched).
- Record pre-existing failures or inventory mismatches here before cleanup changes.
