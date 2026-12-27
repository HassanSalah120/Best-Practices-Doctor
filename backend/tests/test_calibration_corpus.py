"""
Tests for Calibration Corpus Engine & Noise Measurement (Q4.1 - Q4.4)
"""
from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from core.calibration_corpus import (
    CalibrationSummary,
    evaluate_calibration_corpus,
    generate_calibration_report,
)


def test_calibration_corpus_evaluation_slice():
    """Verify calibration engine runs cases, records counts, and preserves fingerprints."""
    summary = evaluate_calibration_corpus(max_cases=15)
    assert summary.total_evaluations > 0
    assert summary.total_findings_emitted >= 0

    c = summary.counts_by_classification
    assert "true_positive" in c
    assert "true_negative" in c
    assert "false_positive" in c
    assert "false_negative" in c
    assert "duplicate" in c

    # Verify breakdown by severity and language
    assert summary.counts_by_severity
    assert summary.counts_by_language
    assert summary.counts_by_project_type

    # Verify fingerprints preserved on findings
    for rec in summary.records:
        if rec.findings:
            for f in rec.findings:
                assert f.fingerprint != ""
                assert f.rule_id != ""


def test_top_noisy_rules_ranking():
    """Verify top noisy rules are ranked properly (Q4.4)."""
    summary = evaluate_calibration_corpus(max_cases=20)
    assert len(summary.top_noisy_rules) <= 10

    # Ensure ranked in non-increasing order of noise score
    scores = [r["noise_score"] for r in summary.top_noisy_rules]
    assert scores == sorted(scores, reverse=True)


def test_generate_calibration_report_markdown():
    """Verify calibration report writes proper markdown with Q4.1 - Q4.4 sections."""
    summary = evaluate_calibration_corpus(max_cases=10)
    with tempfile.TemporaryDirectory() as tmp:
        out_path = Path(tmp) / "CALIBRATION_TEST.md"
        generated = generate_calibration_report(summary, output_path=out_path)
        assert generated.exists()

        content = generated.read_text(encoding="utf-8")
        assert "# Calibration Corpus Evaluation & Noise Reduction Report" in content
        assert "## 1. Corpus Summary Metrics" in content
        assert "## 2. Counts by Severity" in content
        assert "## 3. Counts by Language & Project Type" in content
        assert "## 4. Top 10 High-Noise Rules" in content
        assert "## 5. Phase 4 Target Evidence Requirements" in content
