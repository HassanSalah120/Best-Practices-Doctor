"""
Calibration Corpus Evaluation & Noise Reduction Engine (Q4.1 - Q4.4)

Evaluates labeled test corpus cases, classifies results (true positive,
false positive, duplicate, not applicable, analyzer unknown), records metrics
by rule, profile, severity, language, and project type, and ranks the top noisy rules.
"""
from __future__ import annotations

import tempfile
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from core.rule_registry import REGISTERED_RULES
from schemas.finding import Category, FindingClassification, Severity


@dataclass
class CorpusFindingRecord:
    rule_id: str
    fingerprint: str
    file: str
    line: int
    severity: str
    classification: str
    confidence: float


@dataclass
class CaseEvaluationRecord:
    case_id: str
    source_file: str
    rule_id: str
    label: str  # TP, TN, NEAR_MISS, FP_KNOWN, APPLICABILITY
    expected: int
    actual: int
    classification: str  # true_positive, false_positive, true_negative, false_negative, duplicate, not_applicable, analyzer_unknown
    findings: list[CorpusFindingRecord] = field(default_factory=list)
    severity: str = "medium"
    language: str = "php"
    project_type: str = "laravel"
    profile: str = "balanced"


@dataclass
class CalibrationSummary:
    total_evaluations: int = 0
    total_findings_emitted: int = 0
    counts_by_classification: dict[str, int] = field(default_factory=dict)
    counts_by_rule: dict[str, dict[str, int]] = field(default_factory=dict)
    counts_by_profile: dict[str, dict[str, int]] = field(default_factory=dict)
    counts_by_severity: dict[str, dict[str, int]] = field(default_factory=dict)
    counts_by_language: dict[str, dict[str, int]] = field(default_factory=dict)
    counts_by_project_type: dict[str, dict[str, int]] = field(default_factory=dict)
    top_noisy_rules: list[dict[str, Any]] = field(default_factory=list)
    records: list[CaseEvaluationRecord] = field(default_factory=list)


def _detect_language(files: dict[str, str]) -> str:
    """Infer primary language from files in case."""
    ext_counts: Counter[str] = Counter()
    for rel in files.keys():
        suffix = Path(rel).suffix.lower()
        if suffix in (".php", ".phtml"):
            ext_counts["php"] += 1
        elif suffix in (".tsx", ".jsx"):
            ext_counts["react"] += 1
        elif suffix in (".ts", ".js"):
            ext_counts["typescript"] += 1
        elif ".blade." in rel.lower():
            ext_counts["blade"] += 1
        elif suffix in (".vue",):
            ext_counts["vue"] += 1
        else:
            ext_counts["other"] += 1
    return ext_counts.most_common(1)[0][0] if ext_counts else "php"


def evaluate_calibration_corpus(
    corpus_dir: Path | str | None = None,
    profile: str = "balanced",
    max_cases: int | None = None,
) -> CalibrationSummary:
    """
    Run and evaluate the labeled corpus against specified profile.
    Classifies all outcomes according to Q4.2 and computes Q4.3/Q4.4 metrics.
    """
    import sys

    # Ensure tests/rule_hardening is importable
    harness_dir = Path(__file__).resolve().parent.parent / "tests" / "rule_hardening"
    if str(harness_dir) not in sys.path:
        sys.path.insert(0, str(harness_dir))

    from corpus_harness import (  # type: ignore
        build_case,
        iter_corpus_files,
        load_cases,
        run_rule,
        validate_case,
    )

    summary = CalibrationSummary()
    summary.counts_by_classification = {
        "true_positive": 0,
        "true_negative": 0,
        "false_positive": 0,
        "false_negative": 0,
        "duplicate": 0,
        "not_applicable": 0,
        "analyzer_unknown": 0,
    }

    # Profile-specific confidence threshold floors
    confidence_floors = {
        "startup": 0.70,
        "balanced": 0.55,
        "strict": 0.30,
    }
    min_confidence = confidence_floors.get(profile, 0.55)

    files_list = iter_corpus_files()
    eval_count = 0

    with tempfile.TemporaryDirectory() as tmp:
        for path in files_list:
            cases = load_cases(path)
            for case in cases:
                if max_cases and eval_count >= max_cases:
                    break
                validate_case(path.name, case)
                root = Path(tmp) / path.stem / case["case_id"]
                root.mkdir(parents=True, exist_ok=True)

                try:
                    facts, metrics, project_type = build_case(root, case)
                except Exception:
                    # Parser failure or facts builder error
                    for rule_id in case.get("rules", []):
                        rec = CaseEvaluationRecord(
                            case_id=case["case_id"],
                            source_file=path.name,
                            rule_id=rule_id,
                            label=case["label"],
                            expected=int((case.get("expected") or {}).get(rule_id, 0)),
                            actual=0,
                            classification="analyzer_unknown",
                            severity="medium",
                            language="unknown",
                            project_type="unknown",
                            profile=profile,
                        )
                        summary.records.append(rec)
                        summary.counts_by_classification["analyzer_unknown"] += 1
                    continue

                files = case.get("files") or {}
                lang = _detect_language(files)

                for rule_id in case.get("rules", []):
                    eval_count += 1
                    expected = int((case.get("expected") or {}).get(rule_id, 0))
                    raw_findings = run_rule(rule_id, facts, files, metrics)

                    # Filter by profile confidence floor
                    filtered_findings = [
                        f for f in raw_findings
                        if float(getattr(f, "confidence", 1.0) or 0.0) >= min_confidence
                    ]

                    # Deduplicate findings by fingerprint
                    unique_findings: list[Any] = []
                    duplicate_count = 0
                    seen_fps: set[str] = set()

                    for f in filtered_findings:
                        fp = getattr(f, "fingerprint", "") or getattr(f, "id", "")
                        if fp in seen_fps:
                            duplicate_count += 1
                        else:
                            seen_fps.add(fp)
                            unique_findings.append(f)

                    actual = len(unique_findings)

                    # Rule severity
                    rule_cls = REGISTERED_RULES.get(rule_id)
                    severity_val = (
                        getattr(rule_cls, "default_severity", Severity.MEDIUM).value
                        if rule_cls
                        else "medium"
                    )

                    # Determine outcome classification (Q4.2)
                    if case["label"] == "APPLICABILITY":
                        classification = "not_applicable"
                    elif duplicate_count > 0 and actual == expected:
                        classification = "duplicate"
                    elif expected > 0 and actual > 0:
                        classification = "true_positive"
                    elif expected == 0 and actual == 0:
                        classification = "true_negative"
                    elif expected == 0 and actual > 0:
                        classification = "false_positive"
                    elif expected > 0 and actual == 0:
                        classification = "false_negative"
                    else:
                        classification = "analyzer_unknown"

                    finding_records = [
                        CorpusFindingRecord(
                            rule_id=rule_id,
                            fingerprint=getattr(f, "fingerprint", ""),
                            file=getattr(f, "file", ""),
                            line=getattr(f, "line_start", 1),
                            severity=getattr(getattr(f, "severity", None), "value", severity_val),
                            classification=getattr(getattr(f, "classification", None), "value", "risk"),
                            confidence=float(getattr(f, "confidence", 1.0) or 0.0),
                        )
                        for f in unique_findings
                    ]

                    rec = CaseEvaluationRecord(
                        case_id=case["case_id"],
                        source_file=path.name,
                        rule_id=rule_id,
                        label=case["label"],
                        expected=expected,
                        actual=actual,
                        classification=classification,
                        findings=finding_records,
                        severity=severity_val,
                        language=lang,
                        project_type=project_type,
                        profile=profile,
                    )
                    summary.records.append(rec)
                    summary.total_evaluations += 1
                    summary.total_findings_emitted += actual
                    summary.counts_by_classification[classification] += 1

                    # Record counts by rule (Q4.3)
                    if rule_id not in summary.counts_by_rule:
                        summary.counts_by_rule[rule_id] = defaultdict(int)
                    summary.counts_by_rule[rule_id][classification] += 1
                    summary.counts_by_rule[rule_id]["duplicates"] += duplicate_count

                    # Record counts by profile
                    if profile not in summary.counts_by_profile:
                        summary.counts_by_profile[profile] = defaultdict(int)
                    summary.counts_by_profile[profile][classification] += 1

                    # Record counts by severity
                    if severity_val not in summary.counts_by_severity:
                        summary.counts_by_severity[severity_val] = defaultdict(int)
                    summary.counts_by_severity[severity_val][classification] += 1

                    # Record counts by language
                    if lang not in summary.counts_by_language:
                        summary.counts_by_language[lang] = defaultdict(int)
                    summary.counts_by_language[lang][classification] += 1

                    # Record counts by project type
                    if project_type not in summary.counts_by_project_type:
                        summary.counts_by_project_type[project_type] = defaultdict(int)
                    summary.counts_by_project_type[project_type][classification] += 1

    # Rank the top noisy rules (Q4.4)
    # Score = FP * 3 + Duplicates * 2 + (FN * 1.5) + Total findings emitted
    rule_scores: list[dict[str, Any]] = []
    for r_id, counts in summary.counts_by_rule.items():
        fps = counts.get("false_positive", 0)
        dups = counts.get("duplicates", 0)
        fns = counts.get("false_negative", 0)
        tps = counts.get("true_positive", 0)
        total_evals = sum(counts.values())

        # Noise penalty prioritizes false positives and duplicate emissions
        noise_score = (fps * 10.0) + (dups * 5.0) + (fns * 2.0)
        rule_cls = REGISTERED_RULES.get(r_id)
        severity = getattr(rule_cls, "default_severity", Severity.MEDIUM).value if rule_cls else "medium"
        category = getattr(rule_cls, "category", Category.ARCHITECTURE).value if rule_cls else "architecture"

        rule_scores.append({
            "rule_id": r_id,
            "noise_score": noise_score,
            "false_positives": fps,
            "duplicates": dups,
            "false_negatives": fns,
            "true_positives": tps,
            "total_evaluations": total_evals,
            "severity": severity,
            "category": category,
        })

    # Sort descending by noise score, then by false positives, then by rule_id
    rule_scores.sort(key=lambda x: (x["noise_score"], x["false_positives"], x["duplicates"]), reverse=True)
    summary.top_noisy_rules = rule_scores[:10]

    return summary


def generate_calibration_report(
    summary: CalibrationSummary,
    output_path: Path | str | None = None,
) -> Path:
    """Generate Markdown calibration report (docs/CALIBRATION_CORPUS.md)."""
    if output_path is None:
        output_path = Path(__file__).resolve().parent.parent.parent / "docs" / "CALIBRATION_CORPUS.md"
    else:
        output_path = Path(output_path)

    output_path.parent.mkdir(parents=True, exist_ok=True)

    c = summary.counts_by_classification
    tp = c.get("true_positive", 0)
    tn = c.get("true_negative", 0)
    fp = c.get("false_positive", 0)
    fn = c.get("false_negative", 0)
    dup = c.get("duplicate", 0)
    na = c.get("not_applicable", 0)
    unk = c.get("analyzer_unknown", 0)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0

    lines: list[str] = [
        "# Calibration Corpus Evaluation & Noise Reduction Report",
        "",
        "**Phase 4 Measurement (Q4.1 - Q4.4)**",
        "",
        "## 1. Corpus Summary Metrics (Q4.1 - Q4.2)",
        "",
        f"- **Total Case Evaluations:** {summary.total_evaluations}",
        f"- **Total Findings Emitted:** {summary.total_findings_emitted}",
        f"- **Corpus Precision:** {precision:.2%}",
        f"- **Corpus Recall:** {recall:.2%}",
        "",
        "| Classification (Q4.2) | Count | Percentage |",
        "|---|---|---|",
        f"| True Positive (TP) | {tp} | {tp / max(summary.total_evaluations, 1):.1%} |",
        f"| True Negative (TN) | {tn} | {tn / max(summary.total_evaluations, 1):.1%} |",
        f"| False Positive (FP) | {fp} | {fp / max(summary.total_evaluations, 1):.1%} |",
        f"| False Negative (FN) | {fn} | {fn / max(summary.total_evaluations, 1):.1%} |",
        f"| Duplicate Findings | {dup} | {dup / max(summary.total_evaluations, 1):.1%} |",
        f"| Not Applicable (NA) | {na} | {na / max(summary.total_evaluations, 1):.1%} |",
        f"| Analyzer Unknown | {unk} | {unk / max(summary.total_evaluations, 1):.1%} |",
        "",
        "## 2. Counts by Severity (Q4.3)",
        "",
        "| Severity | TP | TN | FP | FN | Duplicates |",
        "|---|---|---|---|---|---|",
    ]

    for sev in ("critical", "high", "medium", "low", "info"):
        sc = summary.counts_by_severity.get(sev, {})
        lines.append(
            f"| `{sev}` | {sc.get('true_positive', 0)} | {sc.get('true_negative', 0)} | "
            f"{sc.get('false_positive', 0)} | {sc.get('false_negative', 0)} | {sc.get('duplicate', 0)} |"
        )

    lines.extend([
        "",
        "## 3. Counts by Language & Project Type (Q4.3)",
        "",
        "### Language Breakdown",
        "",
        "| Language | TP | TN | FP | FN |",
        "|---|---|---|---|---|",
    ])

    for lang, lc in sorted(summary.counts_by_language.items()):
        lines.append(
            f"| `{lang}` | {lc.get('true_positive', 0)} | {lc.get('true_negative', 0)} | "
            f"{lc.get('false_positive', 0)} | {lc.get('false_negative', 0)} |"
        )

    lines.extend([
        "",
        "### Project Type Breakdown",
        "",
        "| Project Type | Evaluations | TP | TN |",
        "|---|---|---|---|",
    ])

    for ptype, ptc in sorted(summary.counts_by_project_type.items()):
        total_p = sum(ptc.values())
        lines.append(f"| `{ptype}` | {total_p} | {ptc.get('true_positive', 0)} | {ptc.get('true_negative', 0)} |")

    lines.extend([
        "",
        "## 4. Top 10 High-Noise Rules (Q4.4)",
        "",
        "Prioritized ranking for evidence hardening (Q4.5 - Q4.9):",
        "",
        "| Rank | Rule ID | Category | Severity | Noise Score | FP | Duplicates | TP |",
        "|---|---|---|---|---|---|---|---|",
    ])

    for idx, r in enumerate(summary.top_noisy_rules, start=1):
        lines.append(
            f"| {idx} | `{r['rule_id']}` | `{r['category']}` | `{r['severity']}` | "
            f"{r['noise_score']:.1f} | {r['false_positives']} | {r['duplicates']} | {r['true_positives']} |"
        )

    lines.extend([
        "",
        "## 5. Phase 4 Target Evidence Requirements (Q4.5 - Q4.9)",
        "",
        "1. **Explicit Abstention:** Rules must abstain when facts are absent or parser returns errors.",
        "2. **Evidence Signals:** Findings must populate `evidence_signals` and `why_flagged` with precise AST/regex nodes.",
        "3. **Noise Suppression:** Calibrate confidence thresholds so near-miss and intentional patterns remain silent under `balanced`.",
        "",
    ])

    content = "\n".join(lines)
    output_path.write_text(content, encoding="utf-8")
    return output_path


if __name__ == "__main__":
    import sys

    backend_dir = Path(__file__).resolve().parent.parent
    if str(backend_dir) not in sys.path:
        sys.path.insert(0, str(backend_dir))

    print("Evaluating calibration corpus...")
    res = evaluate_calibration_corpus()
    rep_path = generate_calibration_report(res)
    print(f"Calibration report written to: {rep_path}")
    print(f"Total evaluations: {res.total_evaluations}, Precision: {res.counts_by_classification.get('true_positive', 0)} / {res.total_evaluations}")
