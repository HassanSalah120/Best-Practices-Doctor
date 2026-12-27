# Best Practices Doctor Improvement Plan

**Planning checkpoint · 2026-12-27**
Start with **Batch 1 in section 3** when implementation begins. This revision records the review and proposed repairs. No scanner changes are part of the planning work.

## 1. Target outcome

Make Best Practices Doctor a trustworthy, reproducible, local-first analyzer with:

- evidence-backed findings and measurable false-positive rates;
- zero scanned-project writes during normal scans and previews;
- one backend-owned source of truth for findings, scores, triage, and mutations;
- deterministic reports and project-scoped state;
- secure local runtime defaults;
- maintainable capability boundaries;
- one obvious Windows entry point: `bpd.ps1`.

## 2. Non-negotiable constraints

- Preserve local-first privacy and opt-in AI analysis.
- Preserve AST/tree-sitter evidence, stable fingerprints, staged scanning, caching, cancellation, and SSE progress.
- Preserve Laravel, React, PHP, accessibility, security, performance, and DevOps coverage while precision is improved.
- Keep path containment, bounded reads, subprocess timeouts, and per-run Tauri authentication.
- Never remove user-authored project files during generated-file cleanup.
- Do not rewrite the backend before current behavior is measured and protected by tests.
- Do not add new rule families until existing precision and duplicate-rate gates pass.

## 3. Repair sequence

Use these batches as the execution order. Sections 4–11 retain the original task IDs and longer-term requirements. A checked item records earlier work. Reopened items need fresh evidence before closure. Use the existing [work log](WORK_LOG.md) for commands, results and decisions. The [rule hardening notes](../bpd-rule-trust-hardening-plan/IMPLEMENTATION_PLAN.md) provide background for individual families.

### What the review established

The baseline was local commit `89a29e4` plus 87 modified and 16 untracked files. Capture the exact tree before comparing results. The observations below belong to that working tree and may differ from a clean checkout of the commit.

| Evidence | Observation | Consequence |
|---|---|---|
| Focused pytest run on Python 3.12 | 694 passed, 3 failed, 2 warnings, exit 1. The moved virtual environment could not launch. The review reused its packages with the system interpreter in an isolated directory. | Rebuild before accepting a baseline. The full suite remains unverified. |
| Balanced calibration replay | 752 evaluations across 694 fixtures. 349 emitted findings, 346 true positives, 381 true negatives, 0 recorded false positives, 6 misses and 19 inapplicable evaluations. | The [saved report](CALIBRATION_CORPUS.md) records 352 emitted, 349 true positives and 3 misses. Its precision cannot establish accuracy on user projects. |
| Coverage | 209 distinct IDs referenced, 203 of 333 runtime rules covered directly. Only 10 cases exercise the selected engine and 22 specify thresholds. | 130 runtime rules lack direct corpus coverage. Engine checks stop before runtime contracts and scoring. |
| Inventory | 340 registered IDs, 333 in the runtime map and 7 additional registrations. The [catalog](RULES_CATALOG.md) lists 339 and 332. The audit ledger has 229 unreviewed, 83 tune, 5 duplicate and 22 validated rows. | Reconcile by ID. Count dynamically emitted `runtime-*` checks separately. An ID mentioned in a test proves little about behavior. |
| Isolated scans | Real scans raised high-confidence alarms on ignored files, examples and guarded code. A suppressed runtime finding still affected the score. | Turn each observation into a regression test that reaches the final report. Frequency in real projects is unknown. |

### Batch 1 · P0 · Reproduce failures safely

**Depends on** the snapshot only. Covers B0.1–B0.6 and W2.1. Freeze detector tuning until the baseline can distinguish measurement errors from scanner errors.

- [ ] **T01** Recreate the backend environment with CI's Python 3.12 within the declared range. Compare the root lockfile and CI requirements, record resolved versions and select one repeatable install path. Use Node 22 and the checked-in npm lockfile for frontend checks. Record interpreter paths, versions, revision, working changes and exit codes.
- [ ] **T02** Isolate test data before running pytest in a developer checkout. `backend/tests/conftest.py` recursively deletes the relative `./tests/data` at setup and teardown. Give each session its own temporary application directory, restore environment overrides and verify an unrelated sentinel survives success, failure and parallel runs. Until then run in a disposable copy.
- [ ] **T03** Run the focused checks in section 12, then the full baseline. Store sanitized comparisons outside the scanned tree. Record profile, selected rules, parser availability, cache hits, elapsed time, fingerprints, source spans, classifications, scores, warnings and file hashes. Compare cold and warm runs on Laravel, React, mixed Inertia and plain PHP fixtures.
- [ ] **T04** Reproduce each Batch 3–5 example before changing behavior. Save a minimal failing input and a matching control. Label the expected detector result, profile decision and final report separately. Keep independent projects for the final evaluation and use only approved, sanitized examples.

**Exit when** a second clean run reproduces the failure list or explains each discrepancy. Baseline failures stay visible and assigned even if unrelated checks pass.

### Batch 2 · P0 · Make accuracy measurements trustworthy

**Depends on** Batch 1. Covers Q4.1–Q4.4 and Q4.13–Q4.16. Work in `backend/core/calibration_corpus.py`, `backend/tests/rule_hardening/corpus_harness.py` and their tests.

- [ ] **T05** Honor `corpus_dir` and per-case thresholds. Verify a custom directory excludes default fixtures and that two threshold values produce the expected boundary change. Share case loading, rule dispatch and expected data between pytest and the report.
- [ ] **T06** Record three layers for each applicable case. Run the detector directly for raw evidence, the production engine for eligibility and profile policy, and the complete scan for the user-visible result. Reuse the engine's effective confidence logic, including per-rule overrides and classification. Remove the evaluator's independent startup/balanced/strict floors of 0.70/0.55/0.30. The reviewed engine starts at 0.65/0.55/0.45. Test below, at and above each effective boundary.
- [ ] **T07** Match expected and actual findings one-to-one by canonical rule, normalized file and expected span or stable subject. Capture raw duplicates before merging. One expected and two distinct actual findings yield one match and one extra. A wrong file yields one miss and one extra. An exact repeat increments the duplicate counter. Migrate count-only cases explicitly and report their limited coverage.
- [ ] **T08** Stop converting hook exceptions into empty results. Track build failures, parser errors, deliberate abstentions, inapplicable rules, profile exclusions and suppressions separately. Count every attempted case, including build errors. Inject a throwing rule into a negative fixture and prove the run fails visibly. A parse failure cannot earn a true negative.
- [ ] **T09** Reconcile the three additional calibration misses, `formdouble-sync-near`, `formdouble-no-onsubmit-near` and `formdouble-prevent-only-near`. Assert the expected 0.50 raw advisory independently from its exclusion under Balanced. Review the three pytest failures in Batch 4. Keep the original examples when correcting a label and record the evidence behind the decision.
- [ ] **T10** Produce separate ranked lists for false alarms, misses, duplicates and analyzer errors. Exclude zero-count rows. Include sample sizes, representative case IDs, severity, language, project type and profile. Compare the same fixture set before and after each change. Regenerate the saved calibration report only after totals reconcile.

**Exit when** the evaluator passes the synthetic mismatch, exception, duplicate, threshold and directory tests. Freeze a new baseline and the T29 acceptance budgets before detector changes. Every difference across the three layers must have a reason. The old and new metrics need a documented reconciliation before either is used to rank rules.

### Batch 3 · P0 · Apply one policy to the entire report

**Depends on** the Batch 2 comparison tests. Covers C1.1–C1.14, W2.1–W2.13 and A3.1–A3.7.

- [ ] **T11** Move the shared final decisions into one backend path under `backend/core/` across `rule_engine.py`, `pipeline/stages/contract_checks.py` and `pipeline/scan_pipeline.py`. Contract findings currently arrive after engine filtering. Collect candidates with provenance, resolve canonical identities, enforce selected rules, applicability, changed-file scope and profile policy, apply suppressions and baseline policy, merge overlaps, then stable-sort once before scoring. Preserve per-source diagnostics and avoid applying confidence adjustments twice.
- [ ] **T12** Scan a fixture with both `exception-swallowing` and `runtime-inertia-page`. Selecting the PHP rule alone must return only that rule. Enable both, suppress each separately and together, then expire one suppression. Check inline and saved rules where supported, legacy aliases, cold and warm scans, score, triage, exports and the PR gate. Verify two independent defects on one line survive and only the requested fingerprint can be fixed.
- [ ] **T13** In `backend/core/pipeline/stages/scoring.py`, replace the first-2,000-fingerprint cache key with a deterministic signature of all report-relevant inputs. Include effective ruleset and score-impacting fields. Invalidate old entries and bind returned reports to the current job. Change only finding 2,001, then change severity while retaining identity. Warm output must equal fresh output after each change.
- [ ] **T14** In `backend/api/routers/scan_router.py` and `backend/core/agent_rules.py`, bind feedback and summaries to the requested job and canonical project. Reject a stale job or mismatched project before writing. Remove the global latest-report fallback from job-scoped actions. Test simultaneous projects with the same fingerprint, reversed completion order, missing jobs and separate summaries. The UI must show the error and retain unsaved feedback. Feedback alone must never suppress a finding.
- [ ] **T15** Confirm API, UI, SARIF, agent previews and remediation use the finalized findings. Define which risks and advisories affect scores and show the reason for each deduction. Exclude unknowns, suppressed findings and duplicate penalties. Verify filters change only the display. Compare trees, content hashes and write events across normal scans, cancellation, preview, ZIP and explicit export. Preserve user-authored instructions and test default behavior with the legacy opt-out unset.

**Exit when** selection, suppression, scores and project identity agree across the final report and its consumers. No scan or preview may create, modify or remove a target file, even transiently.

### Batch 4 · P0 · Restore missing facts and resolve failing fixtures

**Depends on** T05–T09. Covers Q4.5–Q4.8. Make fact extraction and detector behavior independently testable.

| Task and owner | Repair | Required regression checks |
|---|---|---|
| T16 · `backend/analysis/collectors/php_collector.py` and the corpus overlay | A real Eloquent `Invoice` using `HasFactory` produced empty traits. Restoring the trait in memory restored the finding. Populate and preserve `ClassInfo.traits` through parsing, overlays and cache reloads. Resolve aliases and fully qualified names. | `cov-modelfactory-tp` and an actual model without a factory each emit once. An import alone, no factory intent, an existing factory, a custom mapping and an abstract or pivot model stay quiet. |
| T17 · `backend/rules/php/god_class.py` | Compare `unf2-godclass-big-tp` with `test_god_class_multi_signal.py`. Decide the minimum independent signals needed to support the claim. | Retain the class with 21 empty methods as a boundary example. Add a genuinely complex multi-responsibility class. If the existing contract is correct, correct the label with a written rationale. |
| T18 · `backend/rules/laravel/date_format_missing_cast.py` | Compare `cov-dateformat-tp` with `test_date_format_missing_cast_accuracy.py`. The fixture formats a value outside a model while the detector looks for an uncast attribute parsed inside a model. | Preserve the formatting fragment as a control. Pair a real model with manual parsing and no cast against a cast attribute, unrelated variable and incomplete model. |

**Exit when** all three original pytest failures have a documented cause and passing regression tests, with both real source and overlay paths checked. Avoid weakening a detector to satisfy an outdated label.

### Batch 5 · P1 · Repair reproduced false alarms and missed defects

**Depends on** Batches 3 and 4. Handle each row independently, starting with the highest-impact findings. Paths below are relative to `backend/`. Confidence values describe the reviewed runs.

| Task and observed behavior | Required change | Paired acceptance cases |
|---|---|---|
| T19 · `rules/devops/env_committed_to_git.py` · Balanced Critical 0.97 on an ignored file | Separate tracked-file evidence from ignore policy. Evaluate ordered Git patterns, wildcards, anchored paths, nested rules and negation. Use Git as the fixture oracle. Inspect metadata only. Treat unavailable Git state as unknown. | `.env*` followed by `!.env.example` ignores `.env`. A later `!.env` reverses an earlier exclusion. Test missing policy, `/.env`, already tracked files and non-repositories. Never claim a commit from an ignore pattern alone. |
| T20 · `rules/php/exception_swallowing.py` · Balanced High 0.94 on a commented example | Match a real catch node or validated executable tokens. Distinguish text describing a catch from comments inside a live empty handler. | Ignore examples in comments and strings. Keep empty and comment-only live catches. Verify rethrow and supported handling paths stay quiet. |
| T21 · `rules/react/img_alt_missing.py` · Strict High 0.90 on text | Inspect rendered JSX elements and their attributes. Preserve source spans. Mark unresolved props or invalid syntax as uncertain. | Ignore JSX comments and a string displayed inside `<pre>`. Detect a rendered `<img>` without alt. Cover valid text, intentional decorative empty alt and prop spreads. |
| T22 · `rules/react/form_double_submit.py` · Balanced High 0.85 despite a guard | Follow the specific form and submit handler, including an alias of `e.nativeEvent.submitter`. Establish whether a guard blocks re-entry before the first asynchronous operation. | An early disabled check, disable before await and reset in finally protect the form. Flag the unguarded sibling and a guard applied too late. Include the three advisory cases from T09. |
| T23 · `rules/react/missing_list_virtualization.py` · Balanced Medium 0.82 on two items | Treat `.slice(0, 200)` as an upper bound. Derive cardinality from the source and transformations, then check rendering and scrolling context. | Two literals sliced to 200 stay quiet. Preserve an applicable 200-item `Array.from` case. Check below, at and above threshold, unknown length, pagination and existing virtualization. |
| T24 · `core/runtime_contracts.py` · High 0.90 on a valid Inertia page and silence on a missing one | Resolve the complete page name against configured roots and extensions. Distinguish unique, missing, ambiguous and unknown. Emit a missing-page defect only when the resolver scope is known and exhausted. | For `Team/Index`, an unrelated package copy must not invalidate `resources/js/Pages/Team/Index.tsx`. Removing it while retaining only `Other/Index.tsx` must flag the missing page. Cover multiple valid roots, dynamic resolvers and case differences. |

**Exit when** each reviewed false alarm disappears, each supported positive still emits exactly once at the correct location, and unresolved evidence yields a diagnostic. Run the related family and full pipeline tests before moving to the next family.

### Batch 6 · P1 · Audit the entire catalog and enforce release gates

**Depends on** trusted measurements and final-report behavior. Covers Q4.9–Q4.18, R6.3 and H7.1.

- [ ] **T25** Join `REGISTERED_RULES` and `RUNTIME_RULES` from `backend/core/rule_registry.py` to `backend/rule_audit.yaml`, aliases, profile configuration, corpus cases and contract producers. Explain each of the seven additional registrations. Generate the existing catalog from these inputs. Fail verification on unaccounted IDs, stale rows, broken aliases or divergent counts.
- [ ] **T26** For each runtime and contract rule, record owner, source, family, scope, proof required, evidence source, unknown behavior, confidence, classification, severity rationale, active profiles, overlap owner and linked cases. Distinguish reference-only tests, detector coverage, engine coverage and full-report coverage. Recheck previously validated rows against the corrected evaluator.
- [ ] **T27** Review confirmed failures first, then high-impact rules without direct coverage, overlap families and the remaining inventory. Assign each a decision to keep, tune, rewrite, merge, make advisory or retire. Map decisions to existing ledger statuses and record rationale. For merges preserve old suppression and baseline identities, retain distinct evidence and verify one score deduction per cause.
- [ ] **T28** Require positive, near-miss, negative and unavailable-evidence cases for every reviewed rule. Add multi-file cases for cross-file claims and a full scan for each family. Track the 130 uncovered runtime IDs individually until each has a direct test or a documented replacement. Convert approved local feedback into minimized fixtures only with consent.
- [ ] **T29** Apply the gates in section 12. Refresh the catalog, calibration report and affected public counts from the same revision. Align the older false-positive instructions with zero-write scans. Keep review notes inside this repository and avoid creating additional Markdown in scanned projects.

**Exit when** every active ID has an evidence-backed decision and coverage record, and the independent evaluation passes for each supported profile. Then complete outstanding runtime, structural and release checks in sections 9–11. Keep behavior changes separate from module moves.

## 4. Phase 0 — Reproducible baseline

**Objective:** establish what currently works, fails, changes, and produces noise.

- [ ] **B0.1** Restore dependencies without committing generated dependency or build directories.
- [x] **B0.2** Select one supported Python version and one authoritative Ruff, mypy, and pytest configuration.
- [ ] **B0.3** Reconcile the existing Python lockfile with CI installation and use `npm ci` consistently on supported platforms.
- [ ] **B0.4** Run and record backend tests, frontend tests, lint, type-check, frontend/MCP builds, startup smoke, packaged-sidecar smoke, and Rust/Tauri checks.
- [ ] **B0.5** Capture representative scan outputs, timings, cache statistics, finding fingerprints, parser failures, and filesystem before/after snapshots.
- [ ] **B0.6** Compare the existing CI workflow with the local and release gates, then add missing checks and document any platform-specific steps.

**Exit gate:** a clean checkout installs deterministically, the status of every required gate is recorded, and current scan behavior can be compared with future changes.

## 5. Phase 1 — Correctness and user trust

**Objective:** fix operations that currently report success while producing wrong, ambiguous, or cross-project results.

### Suppression contract

- [x] **C1.1** Load `.bpd-suppressions.json` in the scan path in addition to supported inline comments.
- [x] **C1.2** Make suppression persistence atomic, locked, deduplicated, and safe under concurrent bulk requests.
- [x] **C1.3** Reject malformed expiration dates instead of silently creating permanent suppressions.
- [x] **C1.4** Make bulk UI actions report partial failures and refresh authoritative backend state.
- [ ] **C1.5** Reopened · Add an end-to-end test for suppression and rescan across both engine and runtime findings.

### Exact identity and deterministic results

- [ ] **C1.6** Reopened · Require `job_id` and project identity for feedback and other operations on a particular report.
- [ ] **C1.7** Reopened · Include `project_hash` in feedback deduplication and project-scope feedback summaries.
- [x] **C1.8** Apply and preview fixes by exact finding fingerprint and rule ID, not only `file + line_start`.
- [x] **C1.9** Add a same-file, same-line multi-finding auto-fix regression test.
- [x] **C1.10** Stable-sort final findings after concurrent rule execution and add a repeated-scan determinism test.
- [x] **C1.11** Make active ruleset profile explicit per scan/project instead of one mutable global setting.

### Score contract

- [x] **C1.12** Choose one authoritative overall score contract, or explicitly name and explain both score models.
- [x] **C1.13** Render category cards from backend data so every emitted category appears without frontend hard-coding.
- [ ] **C1.14** Reopened · Add contract tests for score, grade, category breakdown, finding identity, and suppression state.

**Exit gate:** two concurrent projects cannot contaminate one another; saved suppressions survive rescans; same-line fixes target the intended finding; repeated scans produce stable ordering; users see one unambiguous score model.

## 6. Phase 2 — Project cleanliness and write boundaries

**Objective:** make scanning observational. Generated instructions and remediation artifacts are explicit exports, not scan side effects.

### Write policy

- [ ] **W2.1** Inventory every write made by reporting, baseline, history, incremental state, project-map, agent-rule, suppression, fix-history, and remediation code.
- [x] **W2.2** Move automatic runtime state outside the scanned project into bounded application data keyed by canonical project identity.
- [x] **W2.3** Remove automatic agent-pack writes from normal reporting. Replace the undocumented opt-out with a zero-write default.
- [x] **W2.4** Stop remediation-run creation from automatically mirroring `REMEDIATION.md` into the target project.
- [x] **W2.5** Keep preview and ZIP generation in memory or application data.

### Explicit outputs

- [x] **W2.6** Offer one canonical `.bpdoctor/agent/` pack only after an explicit **Write** action.
- [x] **W2.7** Make each integration adapter opt-in. Never create root `AGENTS.md`, `RULES.md`, `SKILLS.md`, `CLAUDE.md`, `.hermes.md`, `.windsurfrules`, `.agents/`, `.cursor/`, `.windsurf/`, or `.github/copilot-instructions.md` during a normal scan.
- [x] **W2.8** Audit tracked `RULES.md` and `SKILLS.md` content; remove only verified BPD-generated sections and preserve user-authored text.
- [x] **W2.9** Provide a dry-run cleanup report for legacy BPD-owned files using managed markers and exact paths.

### Input and storage hygiene

- [x] **W2.10** Exclude all BPD-generated paths from project inventory, project maps, analyzer inputs, and cache manifests.
- [x] **W2.11** Hash only analyzer-relevant inputs; unrelated Markdown, PowerShell, tests, and generated documents must not invalidate fact/rule caches.
- [x] **W2.12** Define retention and pruning for project-map artifacts, remediation runs, history, and caches.
- [x] **W2.13** Add filesystem-contract tests for normal scan, preview, explicit export, and explicit project write.

**Exit gate:** normal scan and preview produce zero target-project changes. Explicit export writes only the selected BPD-owned target and never overwrites unmarked user content.

## 7. Phase 3 — Backend authority and API contracts

**Objective:** give each business decision one owner and keep frontend logic presentational.

| Backend owns | Frontend owns |
|---|---|
| Scan execution and rule decisions | Rendering and navigation |
| Finding evidence, classification, confidence, and severity | Filters, sorting, grouping, and charts |
| Scores, action plan, and triage plan | Selection and local display preferences |
| Suppression, baseline, fixes, and history mutations | Loading, confirmation, and error presentation |

- [x] **A3.1** Make backend report fields authoritative for classification, severity, score, action priority, and triage.
- [x] **A3.2** Remove frontend action-plan and priority recomputation; filtering must not change business priority.
- [x] **A3.3** Add missing `triage_plan` frontend types and consume the existing triage API/report data.
- [x] **A3.4** Replace hard-coded suggestion rule IDs with backend classification, tags, or metadata.
- [x] **A3.5** Generate TypeScript contracts from OpenAPI or enforce equivalent schema contract tests.
- [x] **A3.6** Return stable, redacted API error responses with diagnostic IDs; log raw exceptions only on the backend.
- [x] **A3.7** Add API-to-UI contract tests covering scores, plans, classifications, suppression, and error payloads.

**Exit gate:** the UI can render a complete report using public backend contracts and does not reproduce scanner business rules.

## 8. Phase 4 — Evidence-based false-positive reduction

**Objective:** reduce noise by improving evidence and rule semantics, with measurable results.

### Measure

- [ ] **Q4.1** Reopened · Build a labeled corpus from positive, near-miss, false-positive, parser-failure, and representative user-approved projects.
- [ ] **Q4.2** Reopened · Classify results as true positive, false positive, duplicate, not applicable, or analyzer-unknown.
- [ ] **Q4.3** Reopened · Record counts by rule, profile, severity, language, and project type while preserving fingerprints.
- [ ] **Q4.4** Reopened · Rank the ten rules producing the most false positives and duplicate findings.

### Make evidence explicit

- [ ] **Q4.5** Reopened · Represent important facts as present, absent, unknown, unsupported, or parser-error.
- [ ] **Q4.6** Reopened · Require each rule to declare the evidence needed to emit a finding.
- [ ] **Q4.7** Reopened · Make rules abstain when required evidence is unknown or parsing failed.
- [ ] **Q4.8** Reopened · Attach evidence locations plus emission or abstention reasons for diagnosis.

### Calibrate and deduplicate

- [ ] **Q4.9** Reopened · Fix the highest-noise rules one at a time against the corpus.
- [ ] **Q4.10** Reopened · Tune Laravel/React context matrices and thresholds against real conventions.
- [x] **Q4.11** Separate definite defects, risks, and advisory suggestions.
- [ ] **Q4.12** Reopened · Define canonical rule IDs and aliases, then merge findings with the same causal problem while retaining evidence.

### Lock quality

- [ ] **Q4.13** Reopened · Require positive, near-miss, and negative fixtures for each changed rule.
- [ ] **Q4.14** Reopened · Cover incomplete parses, unsupported syntax, missing optional files, and unfamiliar layouts.
- [ ] **Q4.15** Reopened · Add deterministic golden reports and a duplicate-finding report.
- [ ] **Q4.16** Reopened · Define per-profile false-positive and duplicate-rate budgets and enforce them before adding rule coverage.
- [ ] **Q4.17** Reopened · Show parser failures, skipped rules, unknown facts, suppressions, and duplicate merges in local diagnostics.
- [x] **Q4.18** Add a per-finding “why this was emitted” view without adding telemetry.

**Exit gate:** representative corpus meets agreed precision and duplicate budgets; important findings explain their evidence; analyzer failures produce unknown/abstain rather than false proof.

### Forbidden shortcuts

- Disabling broad rule groups globally.
- Adding blanket suppressions to hide noise.
- Lowering every finding’s severity.
- Rewriting the analyzer before measuring which rules are wrong.

## 9. Phase 5 — Security and runtime reliability

**Objective:** make exposure and lifecycle behavior safe by default.

- [x] **S5.1** Require authentication automatically whenever the backend binds beyond loopback.
- [x] **S5.2** Replace wildcard CORS methods and headers with the minimum required set.
- [x] **S5.3** Make browser-server exposure explicit instead of relying on development defaults such as `host: true`.
- [x] **S5.4** Constrain Tauri sidecar arguments, reduce global API exposure, and minimize filesystem permissions.
- [x] **S5.5** Put the entire contributor launcher lifecycle under one cleanup path so interruption cannot leave child processes running.
- [x] **S5.6** Decide and document which jobs, reports, history, and artifacts survive backend restarts; persist only durable facts and bounded recovery state.
- [x] **S5.7** Add regression tests for path traversal, auth-mode changes, CORS, process cleanup, discovery-file selection, and packaged startup.

**Exit gate:** non-loopback startup cannot run unauthenticated, Tauri permissions are least-privilege, interrupted launchers clean up, and persistence behavior is explicit and bounded.

## 10. Phase 6 — Structural refactoring

**Objective:** reduce complexity only after behavior and contracts are protected.

- [x] **R6.1** Split `backend/analysis/facts_builder.py` into cohesive language/fact collectors behind its existing output contract.
- [x] **R6.2** Split `backend/api/routes.py` into bounded routers and capability services; keep orchestration thin.
- [ ] **R6.3** Reopened · Consolidate rule discovery/registry ownership so runtime and metadata cannot drift.
- [x] **R6.4** Decompose `frontend/src/screens/ReportScreen.tsx` into feature components and hooks after Phase 3 contracts stabilize.
- [x] **R6.5** Keep `bpd.ps1` as the public command while moving launcher internals into focused PowerShell modules/functions.
- [x] **R6.6** Replace broad exception handling with specific expected failures and contextual backend logging.
- [x] **R6.7** Use characterization and contract tests to prove refactors do not alter accepted findings, scores, writes, or API behavior.

**Exit gate:** each major capability has one clear owner and contract, coordinators remain easy to follow, and representative behavior matches the pre-refactor baseline.

## 11. Phase 7 — Release, documentation, and source hygiene

**Objective:** make the verified behavior easy to install, operate, and maintain.

- [ ] **H7.1** Reopened · Remove stale metrics and reconcile MCP and startup instructions across `README.md`, `backend/README.md`, `docs/windows.md` and `docs/macos.md`.
- [x] **H7.2** Centralize backend ports and discovery settings across PowerShell, frontend, Tauri, and MCP.
- [x] **H7.3** Remove UTF-8 BOM markers from affected Python files.
- [x] **H7.4** Document generated paths, write policy, retention, security defaults, supported versions, and recovery behavior.
- [ ] **H7.5** Define a coverage target and publish test/build results with releases.
- [ ] **H7.6** Verify a clean Windows and macOS checkout using only documented commands.

**Exit gate:** documentation matches tested behavior, supported clean checkouts pass the same gates as CI, and release evidence is published.

## 12. Verification and release decisions

### Commands for implementation

Use a disposable checkout until T02 passes. From its root, use the activated Python 3.12 environment with CI dependencies installed. Run the narrowest applicable checks first. Record every exit code and failure before running the wider gate.

```powershell
python -m pytest backend/tests/rule_hardening/test_corpus_cases.py backend/tests/test_calibration_corpus.py -q -p no:cacheprovider
python -m pytest backend/tests/rule_hardening/test_overlap_pipeline.py backend/tests/rule_hardening/test_alias_suppression_compatibility.py backend/tests/test_scan_pipeline.py backend/tests/test_runtime_contracts.py -q -p no:cacheprovider
python -m pytest backend/tests -q -p no:cacheprovider
```

Run the frontend steps from `frontend/` using Node 22, matching [CI](../.github/workflows/ci.yml).

```powershell
npm ci
npm run test
npm run lint
npm run build
```

Add the new regression modules to the relevant focused runs as they land. Keep B0.4's packaging, type checks and platform smoke tests visible separately. A green backend suite alone cannot close those items.

### Proposed acceptance gates

| Gate | Pass condition |
|---|---|
| Confirmed cases | Zero false alarms on the documented controls, zero missed supported positives, zero unexpected duplicates and no hidden analyzer exceptions. Every changed expectation has a reviewed reason. |
| Evaluation integrity | Reconcile case totals separately from finding totals. Report precision as TP / (TP + FP), recall as TP / (TP + FN), and duplicate rate as excess duplicate emissions / raw emissions. Mark a zero denominator as unavailable. Report abstentions, failures, exclusions and eligible sample sizes alongside the rates. |
| Independent evaluation | Keep projects separate across tuning and holdout sets. Freeze the cases and record minimum sample sizes and numeric budgets by profile and family after T10, before tuning. For startup, balanced and strict require no regression in precision or recall and no higher duplicate, error or unexplained abstention rate on the same inputs. Show raw counts and investigate every new High or Critical miss or false alarm. Insufficient samples leave the gate open. |
| Coverage and drift | Every active ID maps to an owner, tests and a disposition. Regenerated counts match the reviewed tree. A rule or alias change without evidence fails the check. |
| Report integrity | Cold, warm, repeated and concurrent scans agree on identities, ordering, scope and score after normalizing volatile metadata. No cross-project reads or writes, no out-of-scope findings and no target changes during scans or previews. |
| Release | Focused and full suites pass. Record build and smoke evidence per supported platform plus scan duration and memory against the baseline. Block release on any unresolved gate. |

For each batch, record the revision, environment, fixtures, expected and actual behavior, before/after counts, commands, exit codes and remaining risks in [WORK_LOG.md](WORK_LOG.md). If a regression appears, isolate the responsible change and retain its failing test. Do not mask the failure by relaxing the budget, dropping cases or disabling a rule family.

## 13. Program completion criteria

The improvement program is complete when:

1. Clean Windows and macOS checkouts install identical dependency versions and pass documented gates.
2. Repeated scans of unchanged input produce stable findings, ordering, scores, and fingerprints.
3. Saved suppression, feedback, and auto-fix operations remain exact and isolated across concurrent projects.
4. Normal scan and preview produce zero target-project writes.
5. Explicit exports write only selected BPD-owned paths and preserve user content.
6. Frontend report decisions match authoritative backend contracts.
7. Representative projects meet agreed false-positive and duplicate-rate budgets.
8. Analyzer unknowns and parser failures never become evidence that code is missing.
9. Non-loopback deployments require authentication and runtime permissions are least-privilege.
10. Persistent state has documented ownership, retention, restart, and cleanup behavior.
11. CI, release evidence, and documentation describe the behavior users actually receive.

## 14. Deliberately deferred

- New analyzer rule families.
- UI redesigns unrelated to trust, contracts, or maintainability.
- Cloud services, telemetry, or hosted scan infrastructure.
- New entry-point variants beyond the unified Windows command.
- Reintroducing generated dependencies or build artifacts into version control.
