"""Tests for API error redaction and diagnostic ID tracking."""

from __future__ import annotations

from fastapi.testclient import TestClient

from main import app


def test_unhandled_exception_returns_redacted_500_with_diagnostic_id():
    """Verify unhandled exceptions return a redacted response with a diagnostic ID."""
    test_route_path = "/api/test-internal-error-route"

    @app.get(test_route_path)
    async def _failing_route():
        raise RuntimeError("SecretDatabasePassword123 at /var/secrets/keys.txt")

    client = TestClient(app, raise_server_exceptions=False)
    response = client.get(test_route_path)

    assert response.status_code == 500
    data = response.json()
    assert data.get("detail") == "An unexpected server error occurred."
    assert "diagnostic_id" in data
    assert len(data["diagnostic_id"]) == 12
    # Ensure sensitive exception details / paths are not leaked in the client response
    assert "SecretDatabasePassword123" not in response.text
    assert "/var/secrets" not in response.text
