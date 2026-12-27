"""
API Schema & Contract Validation Tests (A3.5, A3.7)

Verifies OpenAPI schema extraction, endpoint availability, enum parity,
ScanReport/QualityScores/Triage/Suppression payload serialization, and
unhandled 500 error response structure.
"""
from __future__ import annotations

import datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.contract_export import (
    REQUIRED_ENDPOINTS,
    REQUIRED_SCHEMAS,
    get_openapi_schema,
    validate_frontend_contract_alignment,
    validate_openapi_schema,
)
from main import app
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.report import (
    ActionItem,
    CategoryScore,
    FileSummary,
    QualityScores,
    ScanReport,
    ScanScore,
    TriageItem,
)
from api.routes import SuppressionRequest, SuppressionResponse


@pytest.fixture
def client():
    return TestClient(app, raise_server_exceptions=False)


def test_openapi_schema_generation_and_components():
    """Verify OpenAPI 3.1.0 schema is generated and contains all required models and endpoints."""
    spec = get_openapi_schema()
    validation = validate_openapi_schema(spec)
    assert validation["status"] == "valid"
    assert validation["schemas_count"] >= len(REQUIRED_SCHEMAS)
    assert validation["paths_count"] >= len(REQUIRED_ENDPOINTS)


def test_enum_parity():
    """Verify enum members in schemas match expected values exactly."""
    spec = get_openapi_schema()
    schemas = spec["components"]["schemas"]

    assert set(schemas["Severity"]["enum"]) == {s.value for s in Severity}
    assert set(schemas["Category"]["enum"]) == {c.value for c in Category}
    assert set(schemas["FindingClassification"]["enum"]) == {fc.value for fc in FindingClassification}


def test_frontend_contract_alignment():
    """Verify frontend/src/types/api.ts contains matching enums and core interface contracts."""
    alignment = validate_frontend_contract_alignment()
    assert alignment["status"] == "synchronized"
    assert alignment["severities_checked"] == len(Severity)
    assert alignment["categories_checked"] == len(Category)
    assert alignment["classifications_checked"] == len(FindingClassification)


def test_scan_report_contract_payload_serialization():
    """Verify that ScanReport payload serializes with authoritative scores and plans."""
    finding = Finding(
        rule_id="test_rule",
        file="app/Models/User.php",
        line_start=10,
        title="Test Issue",
        category=Category.ARCHITECTURE,
        severity=Severity.HIGH,
        classification=FindingClassification.DEFECT,
        description="A defect in model",
        why_it_matters="Data integrity risk",
        suggested_fix="Refactor model",
    )

    triage_item = TriageItem(
        id="triage_1",
        rule_id="test_rule",
        category="architecture",
        title="Test Issue",
        strategy="safe",
        recommendation="fix_now",
        impact=8.0,
        risk=7.0,
        effort=2.0,
        context_multiplier=1.0,
        triage_score=28.0,
        rationale="High impact defect with low effort",
        max_severity=Severity.HIGH,
        classification=FindingClassification.DEFECT,
        finding_fingerprints=[finding.fingerprint],
        files=["app/Models/User.php"],
    )

    action_item = ActionItem(
        id="action_1",
        rule_id="test_rule",
        category="architecture",
        title="Test Issue",
        priority=8.5,
        max_severity=Severity.HIGH,
        classification=FindingClassification.DEFECT,
        finding_fingerprints=[finding.fingerprint],
        files=["app/Models/User.php"],
    )

    report = ScanReport(
        id="scan_test_123",
        project_path="/tmp/project",
        duration_ms=150,
        files_scanned=10,
        findings=[finding],
        scores=QualityScores(
            overall=88.5,
            grade="B+",
            architecture=80.0,
            dry=90.0,
            laravel=85.0,
            react=100.0,
            complexity=90.0,
            security=95.0,
            maintainability=85.0,
            validation=90.0,
            performance=90.0,
        ),
        score=ScanScore(overall=89, security=95, performance=90, architecture=80, quality=88, accessibility=100),
        action_plan=[action_item],
        triage_plan=[triage_item],
        category_breakdown={
            "architecture": CategoryScore(category="architecture", score=80.0, raw_score=80.0, weight=15.0, finding_count=1)
        },
        file_summaries=[
            FileSummary(path="app/Models/User.php", finding_count=1, issue_count=1, critical_count=0, high_count=1, medium_count=0, low_count=0)
        ],
    )
    report.compute_groups()

    data = report.model_dump(mode="json")
    # Verify core contract keys
    assert data["id"] == "scan_test_123"
    assert "scores" in data
    assert data["scores"]["overall"] == 88.5
    assert data["scores"]["grade"] == "B+"
    assert "triage_plan" in data
    assert len(data["triage_plan"]) == 1
    assert data["triage_plan"][0]["recommendation"] == "fix_now"
    assert data["triage_plan"][0]["classification"] == "defect"
    assert "action_plan" in data
    assert data["action_plan"][0]["priority"] == 8.5
    assert "findings" in data
    assert data["findings"][0]["fingerprint"] == finding.fingerprint
    assert data["findings"][0]["classification"] == "defect"
    assert "findings_by_classification" in data
    assert data["findings_by_classification"]["defect"] == 1


def test_suppression_contract_serialization():
    """Verify SuppressionRequest and SuppressionResponse schemas serialize properly."""
    req = SuppressionRequest(
        fingerprint="abc12345",
        rule_id="laravel_env_outside_config",
        file_pattern="tests/*",
        reason="Test files are exempt from config caching requirement",
        until="2026-12-31T23:59:59Z",
        created_by="auditor",
    )
    req_dump = req.model_dump()
    assert req_dump["fingerprint"] == "abc12345"
    assert req_dump["rule_id"] == "laravel_env_outside_config"

    resp = SuppressionResponse(
        id="suppr_1",
        rule_id="laravel_env_outside_config",
        file_pattern="tests/*",
        line_start=None,
        line_end=None,
        reason="Test files are exempt",
        until="2026-12-31T23:59:59Z",
        created_at="2026-09-15T00:00:00Z",
        created_by="auditor",
    )
    resp_dump = resp.model_dump()
    assert resp_dump["id"] == "suppr_1"
    assert resp_dump["until"] == "2026-12-31T23:59:59Z"


def test_error_response_contract_unhandled_500(client):
    """Verify that unhandled 500 exceptions return standard redacted JSON with diagnostic_id."""
    # Temporarily register a test route that raises an unhandled exception
    @app.get("/api/test-contract-error")
    def trigger_contract_error():
        raise RuntimeError("Confidential database connection string leak attempt")

    try:
        response = client.get("/api/test-contract-error")
        assert response.status_code == 500
        data = response.json()
        assert data["detail"] == "An unexpected server error occurred."
        assert "diagnostic_id" in data
        assert len(data["diagnostic_id"]) > 0
        # Ensure raw exception text is redacted from response
        assert "Confidential" not in response.text
        assert "RuntimeError" not in response.text
    finally:
        # Clean up route
        app.routes[:] = [r for r in app.routes if getattr(r, "path", None) != "/api/test-contract-error"]
