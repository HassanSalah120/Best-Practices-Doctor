"""
OpenAPI Schema Export and Contract Synchronization Utility.

Validates that the backend FastAPI OpenAPI specification matches core schemas,
endpoints, and enum definitions, and ensures synchronization with frontend TypeScript contracts.
"""
from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from schemas.finding import Category, FindingClassification, Severity

logger = logging.getLogger(__name__)

# Required core models in components.schemas
REQUIRED_SCHEMAS: tuple[str, ...] = (
    "Finding",
    "ScanReport",
    "QualityScores",
    "ScanScore",
    "ActionItem",
    "TriageItem",
    "FileSummary",
    "SuppressionRequest",
    "SuppressionResponse",
    "ComplexityHotspot",
    "DuplicationHotspot",
    "Severity",
    "Category",
    "FindingClassification",
)

# Core endpoints that must exist in API paths
REQUIRED_ENDPOINTS: tuple[tuple[str, str], ...] = (
    ("/api/scan", "post"),
    ("/api/scan/{job_id}", "get"),
    ("/api/scan/{job_id}/events", "get"),
    ("/api/scan/{job_id}/triage", "get"),
    ("/api/scan/{job_id}/suppressions", "get"),
    ("/api/scan/{job_id}/suppressions", "post"),
    ("/api/scan/{job_id}/suppressions/{suppression_id}", "delete"),
    ("/api/scan/{job_id}/agent-rules", "get"),
    ("/api/scan/{job_id}/agent-rules/write", "post"),
    ("/api/scan/{job_id}/agent-rules/cleanup", "post"),
)


def get_openapi_schema() -> dict[str, Any]:
    """Retrieve OpenAPI specification dictionary from the FastAPI application."""
    from main import app

    return app.openapi()


def validate_openapi_schema(spec: dict[str, Any] | None = None) -> dict[str, Any]:
    """
    Validate that the OpenAPI schema contains all expected schemas, endpoints, and enums.
    Returns summary validation dictionary.
    """
    if spec is None:
        spec = get_openapi_schema()

    paths = spec.get("paths", {})
    schemas = spec.get("components", {}).get("schemas", {})

    missing_schemas = [s for s in REQUIRED_SCHEMAS if s not in schemas]
    if missing_schemas:
        raise ValueError(f"OpenAPI schema missing required component schemas: {missing_schemas}")

    missing_endpoints: list[str] = []
    for endpoint, method in REQUIRED_ENDPOINTS:
        path_item = paths.get(endpoint)
        if not path_item or method not in path_item:
            missing_endpoints.append(f"{method.upper()} {endpoint}")

    if missing_endpoints:
        raise ValueError(f"OpenAPI schema missing required endpoints: {missing_endpoints}")

    # Validate Severity enum
    severity_schema = schemas["Severity"]
    schema_severities = set(severity_schema.get("enum", []))
    python_severities = {s.value for s in Severity}
    if schema_severities != python_severities:
        raise ValueError(
            f"Severity enum mismatch: OpenAPI={schema_severities} vs Python={python_severities}"
        )

    # Validate Category enum
    category_schema = schemas["Category"]
    schema_categories = set(category_schema.get("enum", []))
    python_categories = {c.value for c in Category}
    if schema_categories != python_categories:
        raise ValueError(
            f"Category enum mismatch: OpenAPI={schema_categories} vs Python={python_categories}"
        )

    # Validate FindingClassification enum
    class_schema = schemas["FindingClassification"]
    schema_classes = set(class_schema.get("enum", []))
    python_classes = {fc.value for fc in FindingClassification}
    if schema_classes != python_classes:
        raise ValueError(
            f"FindingClassification enum mismatch: OpenAPI={schema_classes} vs Python={python_classes}"
        )

    return {
        "status": "valid",
        "title": spec.get("info", {}).get("title"),
        "version": spec.get("info", {}).get("version"),
        "schemas_count": len(schemas),
        "paths_count": len(paths),
    }


def validate_frontend_contract_alignment(frontend_types_path: Path | str | None = None) -> dict[str, Any]:
    """
    Validate that frontend/src/types/api.ts contains definitions matching backend enums and models.
    """
    if frontend_types_path is None:
        frontend_types_path = Path(__file__).resolve().parent.parent.parent / "frontend" / "src" / "types" / "api.ts"
    else:
        frontend_types_path = Path(frontend_types_path)

    if not frontend_types_path.exists():
        raise FileNotFoundError(f"Frontend types file not found: {frontend_types_path}")

    content = frontend_types_path.read_text(encoding="utf-8")

    # Check for all Severity values
    missing_severities = [s.value for s in Severity if f'"{s.value}"' not in content]
    if missing_severities:
        raise ValueError(f"Frontend api.ts missing Severity values: {missing_severities}")

    # Check for all Category values
    missing_categories = [c.value for c in Category if f'"{c.value}"' not in content]
    if missing_categories:
        raise ValueError(f"Frontend api.ts missing Category values: {missing_categories}")

    # Check for all FindingClassification values
    missing_classes = [fc.value for fc in FindingClassification if f'"{fc.value}"' not in content]
    if missing_classes:
        raise ValueError(f"Frontend api.ts missing FindingClassification values: {missing_classes}")

    # Check for core interfaces
    core_interfaces = (
        "interface Finding",
        "interface ScanReport",
        "interface QualityScores",
        "interface ScanScore",
        "interface ActionItem",
        "interface TriageItem",
        "interface SuppressionResult",
        "interface AddSuppressionRequest",
        "interface SuppressionListResult",
        "interface ApiErrorPayload",
    )
    missing_interfaces = [iface for iface in core_interfaces if iface not in content]
    if missing_interfaces:
        raise ValueError(f"Frontend api.ts missing core interfaces: {missing_interfaces}")

    return {
        "status": "synchronized",
        "frontend_file": str(frontend_types_path),
        "severities_checked": len(Severity),
        "categories_checked": len(Category),
        "classifications_checked": len(FindingClassification),
    }


def export_openapi_json(output_path: Path | str | None = None) -> Path:
    """Export the OpenAPI JSON specification to the given file path."""
    spec = get_openapi_schema()
    validate_openapi_schema(spec)

    if output_path is None:
        output_path = Path(__file__).resolve().parent.parent.parent / "docs" / "openapi.json"
    else:
        output_path = Path(output_path)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(spec, indent=2), encoding="utf-8")
    return output_path


if __name__ == "__main__":
    import sys

    # Add backend directory to sys.path if invoked directly
    backend_dir = Path(__file__).resolve().parent.parent
    if str(backend_dir) not in sys.path:
        sys.path.insert(0, str(backend_dir))

    target = export_openapi_json()
    print(f"Exported valid OpenAPI specification to {target}")
    val = validate_frontend_contract_alignment()
    print(f"Frontend alignment verified: {val}")
