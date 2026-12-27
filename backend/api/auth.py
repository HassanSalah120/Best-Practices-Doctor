import os
import secrets

from fastapi import HTTPException, Request

from config import settings


def is_auth_required() -> bool:
    """Return True if auth is explicitly enabled or if host binds beyond loopback (S5.1)."""
    return bool(settings.require_auth or not settings.is_loopback)


async def verify_token(request: Request):
    """
    Middleware to verify the security token.
    Allows health checks and requires a bearer header for protected requests.
    """
    # Skip for public endpoints
    if request.url.path in ["/api/health", "/api/version"]:
        return

    # Skip for OPTIONS (preflight)
    if request.method == "OPTIONS":
        return

    # Auth is required if explicitly enabled or if host binds beyond loopback (S5.1).
    if not is_auth_required():
        return

    # Get token from environment (set by main.py)
    expected_token = os.environ.get("APP_AUTH_TOKEN", "").strip()
    if not expected_token:
        # Auth was explicitly enabled, so missing server state must fail closed.
        raise HTTPException(
            status_code=503,
            detail="API authentication is enabled but the server token is unavailable",
        )

    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.lower().startswith("bearer "):
        raise HTTPException(
            status_code=401,
            detail="Unauthorized: Missing or invalid security token",
        )

    scheme, _, token = auth_header.partition(" ")
    if scheme.lower() != "bearer" or not token or not secrets.compare_digest(token.strip(), expected_token):
        raise HTTPException(
            status_code=401,
            detail="Unauthorized: Invalid security token",
        )
