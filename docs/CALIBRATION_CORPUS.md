# Calibration Corpus Evaluation & Noise Reduction Report

**Phase 4 Measurement (Q4.1 - Q4.4)**

## 1. Corpus Summary Metrics (Q4.1 - Q4.2)

- **Total Case Evaluations:** 752
- **Total Findings Emitted:** 352
- **Corpus Precision:** 100.00%
- **Corpus Recall:** 99.15%

| Classification (Q4.2) | Count | Percentage |
|---|---|---|
| True Positive (TP) | 349 | 46.4% |
| True Negative (TN) | 381 | 50.7% |
| False Positive (FP) | 0 | 0.0% |
| False Negative (FN) | 3 | 0.4% |
| Duplicate Findings | 0 | 0.0% |
| Not Applicable (NA) | 19 | 2.5% |
| Analyzer Unknown | 0 | 0.0% |

## 2. Counts by Severity (Q4.3)

| Severity | TP | TN | FP | FN | Duplicates |
|---|---|---|---|---|---|
| `critical` | 58 | 55 | 0 | 0 | 0 |
| `high` | 230 | 260 | 0 | 3 | 0 |
| `medium` | 46 | 50 | 0 | 0 | 0 |
| `low` | 15 | 16 | 0 | 0 | 0 |
| `info` | 0 | 0 | 0 | 0 | 0 |

## 3. Counts by Language & Project Type (Q4.3)

### Language Breakdown

| Language | TP | TN | FP | FN |
|---|---|---|---|---|
| `other` | 15 | 14 | 0 | 0 |
| `php` | 209 | 230 | 0 | 0 |
| `react` | 115 | 127 | 0 | 3 |
| `typescript` | 10 | 10 | 0 | 0 |

### Project Type Breakdown

| Project Type | Evaluations | TP | TN |
|---|---|---|---|
| `laravel_blade` | 15 | 11 | 4 |
| `react` | 269 | 126 | 140 |
| `unknown` | 468 | 212 | 237 |

## 4. Top 10 High-Noise Rules (Q4.4)

Prioritized ranking for evidence hardening (Q4.5 - Q4.9):

| Rank | Rule ID | Category | Severity | Noise Score | FP | Duplicates | TP |
|---|---|---|---|---|---|---|---|
| 1 | `form-double-submit` | `react_best_practice` | `high` | 6.0 | 0 | 0 | 7 |
| 2 | `authorization-bypass-risk` | `security` | `high` | 0.0 | 0 | 0 | 1 |
| 3 | `idor-risk-missing-ownership-check` | `security` | `high` | 0.0 | 0 | 0 | 1 |
| 4 | `upload-mime-extension-mismatch` | `security` | `high` | 0.0 | 0 | 0 | 1 |
| 5 | `path-traversal-file-access` | `security` | `high` | 0.0 | 0 | 0 | 1 |
| 6 | `insecure-file-download-response` | `security` | `high` | 0.0 | 0 | 0 | 1 |
| 7 | `missing-content-security-policy` | `security` | `high` | 0.0 | 0 | 0 | 1 |
| 8 | `missing-hsts-header` | `security` | `high` | 0.0 | 0 | 0 | 1 |
| 9 | `missing-https-enforcement` | `security` | `high` | 0.0 | 0 | 0 | 1 |
| 10 | `console-command-missing-tenant-scope` | `operations` | `high` | 0.0 | 0 | 0 | 1 |

## 5. Phase 4 Target Evidence Requirements (Q4.5 - Q4.9)

1. **Explicit Abstention:** Rules must abstain when facts are absent or parser returns errors.
2. **Evidence Signals:** Findings must populate `evidence_signals` and `why_flagged` with precise AST/regex nodes.
3. **Noise Suppression:** Calibrate confidence thresholds so near-miss and intentional patterns remain silent under `balanced`.
