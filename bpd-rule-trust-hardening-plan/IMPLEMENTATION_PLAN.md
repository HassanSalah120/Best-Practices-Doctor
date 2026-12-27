# Rule Trust Hardening Implementation Plan

> **For agentic workers:** implement task-by-task with test-first changes and review checkpoints. Read `README.md`, `AGENT_MASTER_PROMPT.md`, and `NON_NEGOTIABLE_RULES.md` first.

**Goal:** make Best Practices Doctor's current rule set substantially more precise by eliminating proven cross-rule overlap, reproducing and fixing false positives, enforcing applicability/evidence standards, and preserving compatibility.

**Architecture:** keep the existing rule engine and its post-processing pipeline. Add a durable lifecycle/family audit layer, a labeled corpus, stronger applicability/evidence contracts, and consistent use of canonical wrappers or `overlap_group`/`overlap_scope` metadata. Preserve rule-specific fingerprints for exact identity.

**Tech Stack:** Python 3.11+, FastAPI/Pydantic backend, pytest, existing AST/facts pipeline, React/Vite frontend where report UX changes are required.

**Spec:** this ZIP; phase documents under `phases/`.

## Task sequence

### Task 1: Capture baseline
**Files:** tracking records only.  
**Test:** full existing test suite.  
**Produces:** reproducible baseline and frozen inventory.  
Execute `phases/PHASE_00_BASELINE_AND_FREEZE.md`.

### Task 2: Add audit contracts
**Files:** new `backend/tests/rule_hardening/*` plus the repository's chosen audit metadata file.  
**Produces:** machine-checkable lifecycle/family state.  
Execute `phases/PHASE_01_AUDIT_INFRASTRUCTURE.md`.

### Task 3: Prove overlap families
**Files:** fixtures/tests/tracking records.  
**Produces:** evidence-backed duplicate/subset/complementary decisions.  
Execute `phases/PHASE_02_OVERLAP_DISCOVERY.md`.

### Task 4: Build false-positive corpus
**Files:** `backend/tests/rule_hardening/fixtures/**`.  
**Produces:** positive/negative/near-miss/FP regression cases.  
Execute `phases/PHASE_03_LABELED_CORPUS.md`.

### Task 5: Canonicalize proven overlap
**Files:** registry, wrappers, individual rule metadata, compatibility tests.  
**Produces:** one public concern per root cause while retaining useful detector provenance.  
Execute `phases/PHASE_04_CANONICAL_OWNERSHIP.md`.

### Task 6: Fix applicability
**Files:** context/fact extraction, base applicability, targeted rules.  
**Produces:** no strong findings in irrelevant projects/scopes.  
Execute `phases/PHASE_05_APPLICABILITY.md`.

### Task 7: Normalize confidence/evidence
**Files:** targeted rules and confidence tests.  
**Produces:** confidence values that reflect evidence strength.  
Execute `phases/PHASE_06_CONFIDENCE_EVIDENCE.md`.

### Task 8: Harden dedupe/suppressions
**Files:** engine + compatibility tests.  
**Produces:** deterministic cross-rule collapse and stable user suppression intent.  
Execute `phases/PHASE_07_DEDUPE_SUPPRESSION.md`.

### Task 9: Upgrade weak semantic detectors
**Files:** critical/high regex rules and fact/AST helpers where needed.  
**Produces:** stronger evidence or blocked/deprecated unreliable claims.  
Execute `phases/PHASE_08_REGEX_SEMANTIC_UPGRADES.md`.

### Task 10: Recalibrate scoring
**Files:** rule metadata/config/tests.  
**Produces:** consistent severity/classification after precision is fixed.  
Execute `phases/PHASE_09_SEVERITY_CLASSIFICATION.md`.

### Task 11: Improve explanations
**Files:** finding enrichment/report UI only as needed.  
**Produces:** one clear finding with provenance/evidence.  
Execute `phases/PHASE_10_REPORTING_EXPLAINABILITY.md`.

### Task 12: Full regression
**Files:** metrics records and final regression fixes.  
**Produces:** measured baseline-to-final result.  
Execute `phases/PHASE_11_FULL_REGRESSION_METRICS.md`.

### Task 13: Permanent gate
**Files:** CI/contracts/catalog docs.  
**Produces:** rule quality cannot silently regress.  
Execute `phases/PHASE_12_RELEASE_GATE.md`.

## Final constraint

Do not restart rule expansion immediately after this plan. Only lift the freeze after Phase 12, and require future rules to satisfy the new corpus/overlap/evidence contract from their first commit.
