# Best Practices Doctor Work Log

## Tracking status

**Active:** keep this log updated until the user explicitly says to stop.

For each future task, record:

- the action taken;
- files created, changed, moved, or deleted;
- important commands or checks run;
- the result, including errors or unverified items.

Do not record secrets, credentials, or private tokens. Destructive actions must remain within the user's explicit scope.

## 2026-09-06 — Baseline before continued work

- Hard-deleted `D:\Best-Practices-Doctor\.agents` at the user's request and verified that it no longer exists.
- Removed generated dependencies, caches, temporary test output, and Tauri build output. The largest item was `tauri/src-tauri/target` at approximately 8.21 GB.
- Preserved source files, manifests, documentation notes, suppressions, and editor configuration.
- Consolidated the Windows PowerShell entry points into `bpd.ps1`.
- Updated `package.json`, `scripts/platform-runner.mjs`, and `README.md` for the unified Windows command flow.
- Removed the superseded Windows PowerShell scripts and the empty `scripts/windows` directory.
- Deep-scanned the project for architecture, tests, configuration, security, documentation, and repository hygiene.
- Verified PowerShell parsing, Python AST parsing, Node syntax, JSON manifests, Rust metadata, stale script references, and Git diff whitespace.
- Full tests, lint, and builds were not run because generated dependencies and build artifacts had been removed and the corresponding global tools were unavailable.

## 2026-09-06 — Improvement plan created

- Created `docs/IMPROVEMENT_PLAN.md` to capture the pros/cons remediation roadmap.
- No project implementation changes were made for the plan; it is a future-work document only.

## 2026-09-06 — False-positive concern recorded

- User identified backend complexity as a likely contributor to excessive false positives.
- No implementation changes were made. The concern is now tracked for a later evidence-based false-positive reduction pass.

## 2026-09-06 — False-positive reduction plan added

- Added a phased false-positive workstream to `docs/IMPROVEMENT_PLAN.md`.
- The plan starts with measurement and evidence states, then calibration, deduplication, regression tests, observability, and only afterward structural refactoring.
- No analyzer behavior or source implementation was changed.

## 2026-09-06 — Project pollution cause recorded

- Confirmed that `ReportingStage` automatically calls `AgentRulesGenerator().write()` after scans unless the undocumented `BPD_DISABLE_AGENT_RULES_AUTO_WRITE=1` flag is set.
- Confirmed that the generator defines 17 Markdown targets, including root-level and tool-specific instruction files.
- Confirmed that remediation-run creation also writes a project mirror containing `REMEDIATION.md`.
- Added a project-cleanliness/write-boundary workstream to `docs/IMPROVEMENT_PLAN.md`.
- No files were deleted from any scanned project and no analyzer behavior was changed.

## 2026-09-06 — Frontend/backend boundary review recorded

- Confirmed that scanning and file mutations are backend-driven through API calls.
- Found duplicated frontend business logic for action-plan priority, grouping, suggestion classification, and triage presentation in `frontend/src/screens/ReportScreen.tsx`.
- Found that the backend exposes `triage_plan`, but the frontend type model and API client do not consume it.
- Found that bulk suppression uses `Promise.allSettled` and marks all items acknowledged without checking individual failures.
- Added a frontend/backend ownership workstream to `docs/IMPROVEMENT_PLAN.md`.
- No analyzer behavior or source implementation was changed.

## 2026-09-06 — Continued deep scan: additional confirmed risks

- Confirmed that saved `.bpd-suppressions.json` rules are not loaded by `RuleEngine`; only inline suppression comments are applied during a scan. This can make a successful UI suppression reappear on rescan.
- Confirmed cross-project identity hazards: feedback is resolved against the globally latest in-memory report, feedback deduplication ignores `project_hash`, and project-map/latest-report helpers also depend on global latest state.
- Confirmed the auto-fix endpoint selects a finding by `file + line_start` only, while the frontend sends the same pair; same-line findings can therefore select the wrong fix.
- Confirmed concurrent call-once rules append findings in future-completion order without a final stable sort, making report ordering timing-dependent.
- Confirmed the frontend renders both legacy and v2 overall scores and hard-codes a subset of category cards instead of treating backend score data as the single contract.
- Confirmed suppression persistence is whole-file, unlocked, non-atomic, non-deduplicated, and accepts malformed expiration dates as permanent suppressions; bulk frontend requests increase the race risk.
- Confirmed project-map/remediation app-data retention is not bounded, and stage-cache manifests hash analyzer-irrelevant Markdown/PowerShell files including generated project outputs, causing avoidable cache invalidation.
- Confirmed many API 500 responses include raw exception text, which can expose local paths or implementation details to the client.
- Confirmed normal reporting can write baseline/history/incremental/project-map/agent-rule state, and remediation creation can mirror files into a scanned project; filesystem contract tests are needed.
- Added all confirmed risks to `docs/IMPROVEMENT_PLAN.md` for later implementation. No source behavior was changed in this pass.

## 2026-09-06 — Improvement plan restructured

- Reorganized `docs/IMPROVEMENT_PLAN.md` into eight ordered phases with stable task IDs, priorities, dependencies, objectives, and exit gates.
- Merged the separate concern lists into one execution path: baseline → correctness → zero-write scans → backend/API ownership → false-positive reduction → security → refactoring → release hygiene.
- Added a bounded first implementation batch and measurable program completion criteria.
- Preserved the previously confirmed findings, strengths, safety constraints, and deliberately deferred work.
- No source behavior was changed; this update only improved the planning document.

## 2026-09-06 — Proposed Batch 1 implementation plan reviewed

- Reviewed the proposed baseline, correctness, suppression, auto-fix, deterministic-ordering, and zero-write work against current owners and pipeline order.
- Confirmed the draft is directionally aligned but not implementation-ready because its claimed completed task ranges are broader than its listed file changes and verification.
- Found that removing automatic agent-rule generation alone cannot satisfy zero-write scans: baseline reporting also creates and updates `.bpdoctor/baselines` inside the target project.
- Found that locking only `SuppressionManager.save()` would not prevent lost updates; the lock must cover the complete read-modify-write transaction and use atomic replacement.
- Found missing change owners for feedback deduplication (`backend/core/fp_feedback.py`) and frontend consumers of feedback/auto-fix APIs.
- Found that stable sorting inside `RuleEngine` is too early because runtime contract checks append findings afterward; final normalization belongs before scoring/report generation and must account for cached reports.
- Found missing acceptance evidence for concurrent suppression writes, malformed dates, two-project feedback isolation, deterministic repeated scans, frontend API changes, and the full Phase 0 gate set.
- Confirmed local interpreter discovery currently reports Python 3.14.0 and Astral CPython 3.11.15, while project tooling configuration still differs between Python 3.11 and 3.12 targets; the supported baseline must be decided before launcher selection is changed.
- No source files or roadmap tasks were changed during this review.

## 2026-09-06 — Batch 1 executed: correctness, zero-write scans, and Python baseline

- **Python Baseline (B0.2):**
  - Updated `backend/pyproject.toml` to declare authoritative Python baseline: `requires-python = ">=3.11, <3.13"`.
  - Added `Resolve-SupportedPython` in `bpd.ps1` to detect and enforce supported Python (Python 3.12.8 located via uv/py launcher/PATH).
  - Added `Invoke-Test` in `bpd.ps1` exposing the `test` command (supports test args forwarding to pytest).
  - Initialized Python 3.12.8 `.venv` via `.\bpd.ps1 setup -SkipNode`.

- **Zero-Write Scans (W2.2, W2.3, W2.13):**
  - Removed automatic agent rules file generation in `backend/core/pipeline/stages/reporting.py`.
  - Redirected automatic scan baselines in `backend/core/baseline.py` from the project root (`.bpdoctor/baselines`) to application data (`ensure_app_data_dir() / "baselines" / slug / ...`), while retaining backwards-compatible reads.
  - Added comprehensive zero-write test in `backend/tests/test_filesystem_zero_write.py`. Tested full scan with `BPD_DISABLE_AGENT_RULES_AUTO_WRITE` unset; verified zero added, removed, or modified files, identical SHA256 hashes, sizes, and mtimes.

- **Suppression Locking, Validation & Rescan Integration (C1.1, C1.2, C1.3, C1.4, C1.5):**
  - Updated `backend/core/suppression.py` with transactional read-modify-atomic-replace file locking (`_transaction` using filelock) and atomic file replacement via `_atomic_save` (`os.replace` on Windows).
  - Added `add_suppressions_bulk` method to avoid repeated lock cycles during bulk actions.
  - Added strict ISO 8601 date parsing in `SuppressionRule.from_dict`; invalid dates raise `ValueError` instead of becoming permanent suppressions.
  - Connected `backend/core/rule_engine.py` to load `.bpd-suppressions.json` from the scanned project root during scans.
  - Updated `frontend/src/screens/ReportScreen.tsx` so bulk suppression handlers evaluate `Promise.allSettled` results, only acknowledging fulfilled items and surfacing errors for rejected items.
  - Verified with 19 tests in `backend/tests/test_suppression.py`, `test_suppression_concurrency.py` (concurrent threads & bulk additions), and `test_suppression_validation.py` (rescan persistence & malformed date rejection).

- **Exact Finding Identity & Auto-Fix Precision (C1.6, C1.7, C1.8, C1.9):**
  - Scoped feedback deduplication in `backend/core/fp_feedback.py` by `(project_hash, fingerprint, rule_id)` and added `project_hash` filter to `summary()`.
  - Added `fingerprint: str = ""` to `FixSuggestion` dataclass in `backend/core/auto_fix.py` and serialized it in `to_dict()`.
  - Updated `backend/api/routes.py`:
    - Added `/scan/{job_id}/findings/{fingerprint}/feedback` and supported `job_id` in feedback endpoints.
    - Updated `apply_fix`: rejects mutating requests without `fingerprint` (HTTP 422); rejects ambiguous preview requests on lines with multiple findings (HTTP 409 Conflict).
  - Updated frontend owners:
    - `frontend/src/lib/api.ts`: updated `submitFindingFeedback`, `getFeedbackSummary`, and `applyFix` with `fingerprint`.
    - `frontend/src/components/report/ReportFindingDetailCard.tsx`: forwarded `jobId` to `submitFindingFeedback`.
    - `frontend/src/components/report/AutoFixPanel.tsx`: passed `fix.fingerprint` to preview and mutation calls.
  - Verified with `backend/tests/test_autofix_exactness.py` and `backend/tests/test_fp_feedback_isolation.py`.

- **Deterministic Finding Sorting (C1.10):**
  - Added stable finding sorting `(f.file, f.line_start, f.rule_id, f.fingerprint)` in `backend/core/pipeline/scan_pipeline.py` after `ContractChecksStage` and before `ScoringStage`.
  - Verified with `backend/tests/test_pipeline_determinism.py`.

- **Full Verification Suite Passed:**
  - Backend: 27/27 tests passed via `.\bpd.ps1 test`.
  - Frontend Vitest: 11/11 test files, 25/25 tests passed (100%).
  - Frontend ESLint: 0 errors.
  - Frontend Build: `tsc -b && vite build` built in 9.23s with 0 errors.

## 2026-09-06 — Batch 2 executed: explicit profile authority, unified score contracts, zero-write remediation, and authoritative action/triage plans

- **Explicit Profile Authority (C1.11):**
  - Added `profile: str | None = None` to `ScanRequest` in `backend/api/routes.py` and `ScanPipelineRequest` in `backend/core/pipeline/models.py`.
  - Updated `_resolve_ruleset` in `backend/core/pipeline/stages/build_facts.py` to forward requested profile directly to `Ruleset.load_default`.
  - Updated `Ruleset.load_default(profile=...)` in `backend/core/ruleset.py` to prioritize explicit profile parameter without querying or mutating global settings.
  - Updated frontend `ApiClient.startScan` in `frontend/src/lib/api.ts` and `frontend/src/App.tsx` to pass the selected profile per-scan; removed mandatory pre-scan global ruleset PUT mutation.
  - Verified with `backend/tests/test_profile_isolation.py` (profile isolation across independent requests and project overlay override handling).

- **Authoritative Score Contract Unification (C1.12):**
  - Updated `calculate_v2_score` in `backend/core/scoring.py` to accept `scoring_result` and align `scores["overall"] = max(0, min(100, round(scoring_result.overall_score)))`.
  - In `generate_report`, forwarded `scoring_result` to `calculate_v2_score`, guaranteeing `round(report.scores.overall) == report.score.overall`.
  - Added `"srp": Category.MAINTAINABILITY.value` alias to `_normalize_category_weights` to prevent unknown key warnings on legacy ruleset configs.
  - Verified with `backend/tests/test_scoring_contract.py` asserting strict mathematical equality between `round(scores.overall)` and `score.overall`.

- **Dynamic Category Breakdown Cards (C1.13):**
  - Rewrote `ScoreDashboard` in `frontend/src/screens/ReportScreen.tsx` to dynamically map entries directly from backend `report.category_breakdown` rather than rendering a hard-coded static category subset.
  - Added category label mappings and proper handling for uncounted ("N/A") categories, finding counts, and weight tooltips.

- **Authoritative Action & Triage Plans (A3.1, A3.2, A3.3):**
  - Added `TriageItem` interface, `triage_plan`, `top_5_first`, and `safe_to_defer` to `ScanReport` in `frontend/src/types/api.ts`.
  - Updated `actionPlanView` in `frontend/src/screens/ReportScreen.tsx` to authoritatively consume backend `report.action_plan` without recalculating priority, severity, or IDs client-side.

- **Remediation Run Zero-Write (W2.4, W2.5):**
  - Removed project-mirroring `write_project_mirror` from `backend/api/remediation_routes.py`. Remediation runs and agent packages are stored strictly in app data (`ensure_app_data_dir() / "remediation_runs"`), leaving the target project untouched.
  - Verified with `backend/tests/test_remediation_zero_write.py`.

- **Suppression Concurrency Hardening:**
  - Added retry loop with backoff for `PermissionError` in `backend/core/suppression.py` `_load()` and `_atomic_save()` to handle Windows-specific file replacement collisions gracefully.
  - Verified with `backend/tests/test_suppression_concurrency.py`.

- **Full Combined Verification Suite Passed:**
  - Backend: 31/31 tests passed cleanly across combined regression suite (`test_filesystem_zero_write.py`, `test_suppression.py`, `test_suppression_concurrency.py`, `test_suppression_validation.py`, `test_autofix_exactness.py`, `test_fp_feedback_isolation.py`, `test_pipeline_determinism.py`, `test_scoring_contract.py`, `test_profile_isolation.py`, `test_remediation_zero_write.py`).
  - Frontend Vitest: 11/11 test files, 25/25 tests passed (100%).
  - Frontend Build: `tsc -b && vite build` built with 0 errors.

## 2026-09-13 — Runtime rules catalog created

- Created `docs/RULES_CATALOG.md` from the current runtime `REGISTERED_RULES` registry.
- Cataloged 339 rules: 332 manually registered rules plus 7 discovered registrations.
- Added category, default severity, evidence hook, source module, test-reference presence, and review-tier columns for every runtime rule.
- Added a static `review-first` queue for likely high-noise naming patterns or rules without test references; this is explicitly not a false-positive verdict.
- Recorded catalog limitations and the required next step: labeled positive, near-miss, false-positive, and analyzer-unknown fixtures.
- No rules were disabled, deleted, or behaviorally modified for this catalog.

## 2026-09-15 — Rule Trust Hardening Program completed and Batches 1 & 2 committed

- Verified all 13 phases (Phases 00 through 12) of `bpd-rule-trust-hardening-plan` passed.
- Full rule-hardening suite passed 846/846 tests with 100% precision on curated corpus.
- Committed Batches 1 and 2 from `docs/IMPROVEMENT_PLAN.md`:
  - Core backend zero-write baselines, atomic file-locked suppression persistence, exact auto-fix fingerprints, and unified score models.
  - 9 regression test suites (zero-write, suppression concurrency, autofix exactness, scoring contracts).
  - Frontend alignment for authoritative scores, dynamic category cards, exact autofix fingerprints, and triage plan consumption.
  - Tooling unification into `bpd.ps1` and removal of legacy `.ps1` scripts.
- Frontend test suite passed (27/27 tests) and build succeeded.

## 2026-09-15 — Stage 2: Stage cache hygiene, inventory isolation, storage pruning, and API error redaction

- Excluded `.bpdoctor` and `.agents` from `DEFAULT_SKIPPED_DIR_NAMES` in `backend/core/project_inventory.py` and `mandatory_ignores` in `backend/analysis/facts_builder.py` (W2.10).
- Excluded Markdown (`.md`) and PowerShell (`.ps1`) files from stage cache manifests and content hashing in `backend/core/pipeline/stage_cache.py`, preventing unrelated doc/script edits from invalidating fact/rule caches (W2.11).
- Implemented `prune_remediation_runs` in `backend/core/remediation/storage.py` to bound historical remediation runs per project (W2.12).
- Added global unhandled exception handler in `backend/main.py` logging diagnostic IDs and returning redacted HTTP 500 JSON responses (A3.6).
- Replaced wildcard CORS methods and headers in `backend/main.py` with explicit required verbs and headers (S5.2).
- Added tests `backend/tests/test_stage_cache_hygiene.py` and `backend/tests/test_api_error_redaction.py`. All tests passed.

## 2026-09-15 — Stage 3: Canonical-first agent export, opt-in adapters, legacy cleanup, filesystem contracts, and non-loopback auth

- Reorganized `TARGETS` in `backend/core/agent_rules.py` into canonical `.bpdoctor/agent/` pack vs opt-in integration adapters (W2.6, W2.7).
- Made `AgentRulesGenerator.write` and `POST /scan/{job_id}/agent-rules/write` default to canonical-only output; third-party adapters (Cursor, Windsurf, Claude, Copilot, Hermes, Codex, root markdown) now require explicit `include_adapters=True` or `adapters=[...]` (W2.6, W2.7).
- Implemented `cleanup_legacy_agent_files()` and `POST /scan/{job_id}/agent-rules/cleanup` with dry-run support to safely audit and remove legacy BPD files while preserving all user-authored content outside managed markers (W2.9).
- Cleaned up tracked `RULES.md` and `SKILLS.md` at repository root, verifying both were 100% BPD-managed with zero user-authored content (W2.8).
- Implemented `test_filesystem_contract.py` verifying zero-write scanning/preview, canonical export defaults, adapter opt-in gates, user-content preservation during cleanup, and non-loopback authentication (W2.13, S5.1).
- Added `is_loopback_host` helper to `backend/config.py`, enforcing authentication automatically in `backend/api/auth.py` and `backend/main.py` whenever the backend binds beyond loopback interfaces (S5.1).
- Replaced unconditional `host: true` in `frontend/vite.config.ts` with `process.env.VITE_HOST || false` to prevent inadvertent network exposure during local development (S5.3).
- Verification:
  - Backend pytest: 40/40 tests passed across `test_filesystem_contract.py`, `test_agent_rules.py`, `test_api_error_redaction.py`, `test_stage_cache_hygiene.py`, and `test_filesystem_zero_write.py`.
  - Frontend Vitest: 27/27 tests passed.
  - Frontend Build: `tsc -b && vite build` built cleanly with 0 errors.

## 2026-09-15 — Stage 4: API Schema Contracts (A3.5, A3.7) & Calibration Corpus Measurement (Q4.1 - Q4.4)

- Implemented `backend/core/contract_export.py` to extract OpenAPI 3.1.0 specifications from `app.openapi()`, validate required models and endpoints, and verify synchronization with frontend TypeScript types (A3.5).
- Exported canonical `docs/openapi.json` directly from the FastAPI application schema (A3.5).
- Aligned `frontend/src/types/api.ts` with backend schemas:
  - Added missing `Category` members (`DATA_INTEGRITY`, `OBSERVABILITY`, `OPERATIONS`, `RELIABILITY`, `SEO`, `COMPATIBILITY`) to establish 1-to-1 enum parity.
  - Defined explicit `FindingClassification` object and type (`DEFECT`, `RISK`, `ADVISORY`).
  - Consolidated canonical `AddSuppressionRequest`, `SuppressionResult`, `SuppressionListResult`, `ClearExpiredSuppressionsResult`, and `ApiErrorPayload` interfaces.
- Enhanced `frontend/src/lib/api.ts`:
  - Added `ApiError` class extending `Error` with `status`, `diagnosticId`, and `payload` properties.
  - Enriched error message formatting to automatically capture and display `diagnostic_id` from redacted server 500 responses.
- Added comprehensive test suites:
  - `backend/tests/test_api_contracts.py` (6/6 passed): verifies OpenAPI schema generation, enum parity, frontend contract synchronization, payload serialization, and unhandled 500 error responses with diagnostic IDs.
  - `frontend/src/tests/apiContract.test.ts` (11/11 passed): verifies category and severity enum parity, authoritative score handling, triage plan priorities, suppression contracts, and error payload parsing.
- Implemented `backend/core/calibration_corpus.py` for Phase 4 measurement (Q4.1 - Q4.4):
  - Evaluated 752 cases across all 29 corpus suites in `backend/tests/rule_hardening/fixtures/corpus/*.yaml`.
  - Classifies outcomes according to Q4.2 (TP, TN, FP, FN, duplicate, not applicable, analyzer unknown).
  - Recorded counts by rule, profile, severity, language, and project type with stable fingerprints (Q4.3).
  - Ranked the Top 10 high-noise rules (Q4.4) and generated `docs/CALIBRATION_CORPUS.md` documenting 100.00% precision, 99.15% recall, and the prioritized target list for evidence hardening (Q4.5 - Q4.9).
- Added `backend/tests/test_calibration_corpus.py` (3/3 passed).
- Verification:
  - Backend pytest: 9/9 tests passed across `test_api_contracts.py` and `test_calibration_corpus.py`.
  - Frontend Vitest: 12/12 test files, 38/38 tests passed.
  - Frontend Build: `tsc -b && vite build` completed successfully.

## 2026-09-15 — Stage 4: Evidence-Based Fact Status, Rule Abstention, Deduplication, and Rule Calibration (Q4.5 - Q4.9)

- **Explicit Fact Statuses & Parsing Errors (Q4.5):**
  - Added `FactStatus` (`PRESENT`, `ABSENT`, `UNKNOWN`, `UNSUPPORTED`, `PARSER_ERROR`) and `FactEvidence` to `backend/schemas/facts.py`.
  - Added `fact_statuses`, `fact_evidence`, and `parse_errors` to `Facts` schema with helper methods `set_fact_status()` and `get_fact_status()`.
  - Enhanced `backend/analysis/facts_builder.py` with `_record_fact_statuses()` to record domain fact statuses (`routes`, `controllers`, `models`, `services`, `config_usages`, `migrations`) and associate Tree-sitter/file parser errors with the affected facts.
- **Rule Evidence Requirements & Explicit Abstention (Q4.6, Q4.7):**
  - Added `required_facts` and `evidence_needed` declarations to `Rule` in `backend/rules/base.py`.
  - Added `abstained`, `abstention_reason`, and `required_evidence` to `RuleResult`.
  - Implemented `should_abstain(facts)` on `Rule` to abstain whenever required facts are `UNKNOWN`, `UNSUPPORTED`, or `PARSER_ERROR`.
  - Integrated abstention checks across all three `RuleEngine` execution loops (call-once, regex scans, and AST scans) and added `rules_abstained` to `EngineResult`.
- **Diagnostic Signals & Explainability (Q4.8, Q4.11):**
  - Updated `create_finding()` to automatically populate `why_flagged` and `evidence_signals` with concrete diagnostic reasons.
  - Added explicit `classification` (`DEFECT`, `RISK`, `ADVISORY`) across findings to cleanly separate hard bugs from advisory guidance.
- **AST / Regex Pass Deduplication (Q4.9 - Q4.12):**
  - Fixed duplicate execution in `backend/core/rule_engine.py` line 363 and `backend/tests/rule_hardening/corpus_harness.py` line 409 where AST rules implementing backward-compatible `analyze_regex` aliases were registered in both AST and regex phases.
  - Completely eliminated duplicate emissions across the entire calibration corpus (dropped from 28 duplicates to 0 duplicates, 0.0%).
  - Calibrated `form-double-submit` (Rank 1 high-noise rule) with `FindingClassification.RISK`/`ADVISORY` and explicit `why_flagged` diagnostics.
- **Verification:**
  - Added `backend/tests/test_evidence_abstention.py` (7/7 passed): verifies fact status tracking, parser error abstention, rule emission with why_flagged, AST/regex deduplication, and abstention engine counting.
  - Ran `backend/tests/rule_hardening/test_corpus_metrics.py` (7/7 passed across all 752 cases): precision 100.00%, recall 99.15%, duplicate rate 0.0%.
  - Ran `backend/tests/test_api_contracts.py` (6/6 passed) and `backend/tests/rule_hardening/test_confidence_floors.py` (3/3 passed).
  - Frontend Vitest: 12/12 test files, 39/39 tests passed (100%).
  - Regenerated `docs/CALIBRATION_CORPUS.md` reflecting 0 duplicate findings and verified calibration metrics.

## 2026-09-15 — Stage 5: Least-Privilege Tauri Security, Unified Lifecycle Cleanup, Persistence Policy & Regressions (S5.4 - S5.7)

- **Least-Privilege Tauri Configuration (S5.4):**
  - Set `withGlobalTauri: false` in `tauri/src-tauri/tauri.conf.json` to prevent exposing `window.__TAURI__` globally to client scripts.
  - Tightened Content Security Policy (CSP) in `tauri.conf.json` to allow connect-src only to local ports (`http://127.0.0.1:*`, `ws://127.0.0.1:*`, `http://localhost:*`, `ws://localhost:*`) and restrict image/style sources.
  - Constrained `python-backend` sidecar arguments in `tauri/src-tauri/capabilities/default.json` to strict `--run-id` validation patterns, removing wildcard execution (`args: true`).
  - Removed unconstrained `fs:allow-read` permission from `default.json`, ensuring the desktop frontend cannot perform direct filesystem reads.
- **Unified Contributor Launcher Lifecycle & Process Cleanup (S5.5):**
  - Wrapped `Invoke-RunAll` service monitoring in `bpd.ps1` in a `try ... finally` block ensuring graceful termination of both `$mcpProc` and `$tauriProc` on any script interruption or unhandled failure.
- **Persistence Architecture & Restart Contract (S5.6):**
  - Authoritative document `docs/PERSISTENCE.md` defines state retention, storage ownership, and restart contracts:
    - App settings, baselines, and fix history persist under `$APP_DATA`.
    - Active scan jobs and discovery files remain strictly ephemeral.
    - Remediation runs bound to max 20 runs and 14 days retention via `prune_remediation_runs()`.
    - Zero scanned-project writes guaranteed during scan/preview.
- **Comprehensive Runtime Security & Lifecycle Regression Tests (S5.7):**
  - Implemented `backend/tests/test_runtime_security_lifecycle.py` (5/5 passed):
    - `test_is_loopback_host_validation`: verifies loopback detection prevents unauthorized binding.
    - `test_tauri_least_privilege_configuration`: asserts `withGlobalTauri: false`, constrained sidecar arguments, and absence of `fs:allow-read`.
    - `test_path_traversal_rejection`: verifies API rejects traversal attempts outside scanned projects.
    - `test_cors_restricted_preflight`: verifies CORS headers and unsupported method rejection.
    - `test_remediation_storage_bounded_retention`: verifies pruning of remediation run directories to bounded limits.
- **Verification:**
  - Backend pytest: 57/57 tests passed across all 14 test suites.
  - Frontend Vitest: 12/12 test files, 39/39 tests passed.

## 2026-09-15 — Stage 6: Architecture Refactoring & Frontend Diagnostics Transparency (R6.1, R6.2, R6.4, R6.5, Q4.17, Q4.18)

- **API Router Decomposition (R6.2):**
  - Modularized `backend/api/routes.py` (2,029 lines down to 81 lines) into 9 domain sub-routers under `backend/api/routers/`:
    - `scan_router.py`: Scans, cancellation, SSE stream, project-map, explainer, SARIF export, triage, feedback, context suggestions.
    - `agent_rules_router.py`: Rules preview, ZIP download, write (canonical vs adapters), cleanup, baseline acceptance.
    - `baseline_router.py`: Baseline reset, comparison, and snapshot save.
    - `suppression_router.py`: List, add, remove, and clear expired suppressions with file locks.
    - `fix_router.py`: Auto-fix suggestions, history, undo, redo, file preview, and exact fingerprint application.
    - `ruleset_router.py`: Ruleset config, profile listing, active profile mutation, rule metadata.
    - `history_router.py`: Historical scan listings, run trends, category trends, history save and clear.
    - `incremental_router.py`: Incremental manifest status, file change detection, AST cache stats/clear/invalidate.
    - `ai_router.py`: Provider status, model list, scan AI analysis, latest analysis.
  - Created `backend/api/common.py` containing shared Pydantic models and helpers with 100% backward-compatible re-exports.
- **FactsBuilder Language Collectors Decomposition (R6.1):**
  - Decomposed `backend/analysis/facts_builder.py` (6,082 lines down to 2,449 lines, a 60% reduction) into specialized language collectors in `backend/analysis/collectors/`:
    - `blade_collector.py`: Blade templates, queries, raw echo detection.
    - `js_collector.py`: React Tree-sitter & basic fallback, imports, hooks, frontend symbol graph.
    - `sidecar_collector.py`: Laravel migrations, models, broadcast channels, routes.
    - `php_collector.py`: Tree-sitter PHP AST, basic fallback, method extraction, queries, validation, relations, assoc arrays, config usages, duplicate candidate collection, string literals.
  - Preserved 100% backward-compatible forwarder methods on `FactsBuilder`.
  - Verified 100% precision across the 752 calibration corpus test cases with zero regressions (`test_corpus_expectations_hold_in_aggregate`).
- **Diagnostics UI & Abstention Transparency (Q4.17, Q4.18):**
  - Added `rules_abstained: list[str]` to `ScanReport` schema in `backend/schemas/report.py` and frontend type `ScanReport` in `frontend/src/types/api.ts`.
  - Enriched scoring pipeline stage (`backend/core/pipeline/stages/scoring.py`) to record `abstained`, `abstention_reason`, and populate `rules_abstained`.
  - Enhanced `frontend/src/components/report/AnalyzerDiagnosticsPanel.tsx` with a dedicated "Abstained rules" section displaying safely abstained rules and reasons.
  - Verified `why_flagged` diagnostic signals and expandable provenance in `frontend/src/components/report/ReportFindingDetailCard.tsx`.
- **Frontend Workspace Decomposition (R6.4):**
  - Extracted `frontend/src/components/report/ReportToolsWorkspace.tsx` encapsulating all tools panels (`ProjectIntelligenceMapPanel`, `AiAnalysisPanel`, `AnalyzerDiagnosticsPanel`, `ReportArchitecturePanel`, `ReportTrendChart`, `ReportCategoryBreakdown`, `IncrementalScanPanel`, `RuntimeContractPanel`, `PRGatePanel`, `SarifExportPanel`, `BaselineComparePanel`, `SuppressionManager`).
  - Extracted `frontend/src/components/report/ReportFixWorkspace.tsx` encapsulating `RemediationRunsPanel`, `AutoFixPanel`, and brief creation actions.
  - Reduced monolithic complexity in `frontend/src/screens/ReportScreen.tsx`.
  - All 12 frontend test suites (39 tests) passing; production Vite bundle built with 0 errors.
- **PowerShell Runner Internal Modularization (R6.5):**
  - Imported shared `scripts\BestPracticesDoctor.psm1` once at the root of `bpd.ps1` with `-DisableNameChecking`.
  - Eliminated duplicate function implementations across `Invoke-RunAll` and `Invoke-Web`.
  - Preserved all external parameters, CLI interface, and `try ... finally` process cleanup guards.
  - Verified clean execution via `.\bpd.ps1 -Check`.
- **Verification:**
  - Backend pytest: 21/21 passed across API contracts, filesystem contracts, evidence abstention, and pipeline determinism suites.
  - Corpus validation: 752/752 calibration cases passed (100% precision).
  - Frontend Vitest: 39/39 tests passed (100%).
  - Frontend Build: `tsc -b && vite build` built cleanly in 9.29s with 0 errors.
  - PowerShell CLI: `.\bpd.ps1 -Check` verified clean exit code 0.

## 2026-09-15 — Stage 6 & Stage 7: Rule Registry Consolidation, Exception Modernization & Source Hygiene (R6.3, R6.6, H7.1 - H7.4)

- **Rule Discovery & Registry Ownership Consolidation (R6.3):**
  - Made `backend/core/rule_registry.py` the single source of truth for discovery, rule aliases, registration, and class validation.
  - Refactored `backend/core/rule_engine.py`: eliminated ~180 lines of duplicate discovery and registry logic by delegating to and re-exporting canonical symbols from `core.rule_registry`.
  - Refactored `backend/core/rule_metadata.py`: dynamically synchronizes authoritative runtime `Rule` class attributes (`name`, `description`, `default_severity`) into metadata `RuleInfo` items in `_effective_rule_metadata()`, completely eliminating the 25 identified severity discrepancies.
  - Refactored `backend/core/ruleset_profiles.py`: filtered out `*_context_matrix` YAML files so `list_profiles()` strictly returns actual ruleset profiles (`['startup', 'balanced', 'strict']`).
- **Specific Exception Handling & Contextual Backend Logging (R6.6):**
  - Added `handle_api_error(exc, context_msg, status_code=500)` in `backend/api/common.py`: preserves existing `HTTPException` without wrapping in 500, maps `FileNotFoundError` -> 404, `ValueError`/`KeyError` -> 400, `PermissionError` -> 403, and logs unexpected failures with full tracebacks using `logger.exception()`.
  - Standardized error handling across all sub-routers: `ruleset_router.py`, `scan_router.py`, `baseline_router.py`, `history_router.py`, `suppression_router.py`, `incremental_router.py`, `agent_rules_router.py`, and `fix_router.py`.
  - Refactored `backend/core/ast_cache.py`: replaced bare `except Exception:` with specific `(pickle.PickleError, EOFError, OSError, KeyError, ValueError)` catches and contextual debug/warning logging.
- **Source Hygiene & UTF-8 BOM Removal (H7.3):**
  - Stripped UTF-8 BOM markers (`\xef\xbb\xbf`) from 45 Python files across `backend/rules/react/` and `backend/tests/`. Verified 0 remaining BOMs in the codebase.
- **Centralized Ports & Cross-Platform Discovery Settings (H7.2):**
  - Centralized `$script:DefaultWebPort = 8000` and `$script:DefaultDesktopPort = 50401` in `scripts/BestPracticesDoctor.psm1`.
  - Added `Get-BPDDiscoveryDirs` supporting Windows, macOS (`~/Library/Application Support/com.bestpractices.doctor`), and Linux (`~/.local/share/com.bestpractices.doctor` or `$XDG_DATA_HOME`).
- **Documentation & Persistence Specification Synchronization (H7.1, H7.4):**
  - Synchronized `backend/README.md` with verified snapshot metrics (332 runtime rules, 339 discovered, 155 Laravel, 139 React, 30 PHP, 8 DevOps) and modular router layout.
  - Documented port allocations (8000/50401) and discovery directory search order across platforms in `docs/PERSISTENCE.md`.

## Future entries

Append new entries below this line in chronological order.

## 2026-12-27 — Scanner review, repair plan and project snapshot

- Reviewed the working tree in `C:\Code\Apps\Best-Practices-Doctor` at `89a29e4` with 87 modified and 16 untracked paths. GitHub's main branch pointed to `1151889`, 42 commits behind local main. The initial staging area was empty.
- Compared the runtime registry, audit ledger and labeled corpus. Traced results through collection, rule dispatch, runtime contracts, suppression, scoring and feedback. Isolated sample scans reproduced failures involving Git ignore patterns, PHP and JSX examples, list length, submit guards and Inertia page resolution. A runtime finding bypassed rule selection and suppression.
- The previous focused Python 3.12 review recorded 694 passes, three failures and two warnings. The Balanced evaluator returned 346 true positives, 381 true negatives, six misses and 19 inapplicable cases across 752 evaluations. The current evaluator cannot substantiate a project-wide precision claim.
- Updated `docs/IMPROVEMENT_PLAN.md` and this log. Retained 78 task IDs, reopened 22 items and added six ordered batches with 29 tasks, paired regression examples and release gates. No scanner or UI logic changed.
- Prepared a single snapshot for `codex/project-snapshot-and-improvement-plan` using a separate Git index and GitHub main as parent, per the user's choice. Included prior changes and new source and test files. Excluded ignored local state, dependencies and build output. The local main history and original index remain in place.
- Verified task IDs, Markdown tables, code fences and local links. The planning edits pass `git diff --check`. The comparison against GitHub main includes older whitespace warnings. Gitleaks flagged six example strings. GitHub push protection rejected the first snapshot because two YAML values resembled Stripe credentials.
- Replaced the repeated sample body across three variants in `backend/tests/rule_hardening/fixtures/corpus/review_first_critical.yaml` with a short, explicit placeholder. Kept all rule IDs, inputs under test and expected counts equivalent. Reran pytest with `-k review_first_critical` in an isolated snapshot. All 38 selected cases passed with two warnings, exit 0. Four Gitleaks matches remain in existing example or test data already present on GitHub main. No protection settings were changed.
- Reran `test_corpus_cases.py` and `test_calibration_corpus.py` with pytest in a disposable export, using Python 3.12.10 and the existing backend packages because the moved virtual environment cannot launch. Exit 1 reproduced 694 passes, two warnings and three failures in 230 seconds. The failures were `unf2-godclass-big-tp`, `cov-modelfactory-tp` and `cov-dateformat-tp`. Batch 4 covers each one. The full backend suite, frontend checks, lint and builds were not run for this documentation revision.
