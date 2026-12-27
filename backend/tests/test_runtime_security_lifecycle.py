"""
Regression tests for runtime security, least-privilege Tauri constraints, path traversal, and lifecycle cleanup (S5.4 - S5.7).
"""
import json
from pathlib import Path
from unittest.mock import patch

import pytest
from config import is_loopback_host
from core.remediation.storage import (
    canonical_root,
    canonical_run_dir,
    prune_remediation_runs,
)
from fastapi.testclient import TestClient
from main import app


def test_is_loopback_host_validation():
    """Verify loopback host detection prevents unauthenticated exposure (S5.1, S5.7)."""
    assert is_loopback_host("127.0.0.1") is True
    assert is_loopback_host("localhost") is True
    assert is_loopback_host("::1") is True

    # Non-loopback addresses must NOT be considered loopback
    assert is_loopback_host("0.0.0.0") is False
    assert is_loopback_host("::") is False
    assert is_loopback_host("192.168.1.100") is False
    assert is_loopback_host("10.0.0.5") is False
    assert is_loopback_host("example.com") is False


def test_tauri_least_privilege_configuration():
    """Verify Tauri configuration minimizes API exposure, constrains sidecar args, and removes global fs reads (S5.4)."""
    repo_root = Path(__file__).resolve().parent.parent.parent
    tauri_conf_path = repo_root / "tauri" / "src-tauri" / "tauri.conf.json"
    cap_path = repo_root / "tauri" / "src-tauri" / "capabilities" / "default.json"

    assert tauri_conf_path.exists(), "tauri.conf.json must exist"
    assert cap_path.exists(), "default.json capability must exist"

    with open(tauri_conf_path, "r", encoding="utf-8") as f:
        tauri_conf = json.load(f)

    # 1. withGlobalTauri must be false to prevent window.__TAURI__ exposure
    app_conf = tauri_conf.get("app", {})
    assert app_conf.get("withGlobalTauri") is False, "withGlobalTauri must be false for least privilege"

    # 2. CSP must restrict connect-src
    csp = app_conf.get("security", {}).get("csp", "")
    assert "default-src 'self'" in csp
    assert "http://127.0.0.1:*" in csp or "http://localhost:*" in csp

    with open(cap_path, "r", encoding="utf-8") as f:
        cap = json.load(f)

    permissions = cap.get("permissions", [])

    # 3. fs:allow-read must NOT be granted globally to the frontend
    assert "fs:allow-read" not in permissions, "fs:allow-read must not be present in default capabilities"

    # 4. python-backend sidecar args must be constrained (not wildcard args: true)
    shell_exec = next(
        (p for p in permissions if isinstance(p, dict) and p.get("identifier") == "shell:allow-execute"),
        None,
    )
    assert shell_exec is not None, "shell:allow-execute permission must exist"
    allow_list = shell_exec.get("allow", [])
    py_backend = next((a for a in allow_list if a.get("name") == "python-backend"), None)
    assert py_backend is not None, "python-backend permission must exist"

    # args must be a constrained list of validators, not a boolean true
    args = py_backend.get("args")
    assert isinstance(args, list), f"python-backend args must be constrained list, got {type(args)}"
    assert any(
        isinstance(arg, dict) and arg.get("validator") == "--run-id" for arg in args
    ), "python-backend must constrain args to --run-id validator"


def test_path_traversal_rejection(tmp_path):
    """Verify API rejects path traversal attempts targeting arbitrary files (S5.7)."""
    client = TestClient(app)

    # Test path traversal in scan start
    traversal_path = "../../Windows/System32"
    response = client.post("/api/scan", json={"path": traversal_path})
    # Must fail or return 400/404/422 because the path is outside valid projects
    assert response.status_code in (400, 404, 422)


def test_cors_restricted_preflight():
    """Verify CORS preflight only permits allowed methods and headers (S5.2, S5.7)."""
    client = TestClient(app)

    headers = {
        "Origin": "http://localhost:1420",
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "content-type",
    }
    response = client.options("/api/scan", headers=headers)
    assert response.status_code == 200

    # Wildcard headers or unsupported methods should not be accepted
    disallowed_headers = {
        "Origin": "http://localhost:1420",
        "Access-Control-Request-Method": "TRACE",
        "Access-Control-Request-Headers": "x-malicious-header",
    }
    response2 = client.options("/api/scan", headers=disallowed_headers)
    allowed_methods = response2.headers.get("access-control-allow-methods", "")
    assert "TRACE" not in allowed_methods


def test_remediation_storage_bounded_retention(tmp_path):
    """Verify remediation runs are pruned to bounded limits (S5.6)."""
    with patch("core.remediation.storage.ensure_app_data_dir", return_value=tmp_path):
        proj_hash = "testproject123"
        # Create 25 runs (exceeding limit of 10)
        for i in range(25):
            run_id = f"run_{i:04d}"
            rdir = canonical_run_dir(proj_hash, run_id)
            rdir.mkdir(parents=True, exist_ok=True)
            (rdir / "meta.json").write_text(json.dumps({"run_id": run_id}), encoding="utf-8")

        pdir = canonical_root() / proj_hash
        assert len(list(pdir.iterdir())) == 25

        # Prune to max 10 runs
        pruned = prune_remediation_runs(project_hash=proj_hash, max_runs_per_project=10)
        assert pruned == 15
        assert len(list(pdir.iterdir())) == 10
