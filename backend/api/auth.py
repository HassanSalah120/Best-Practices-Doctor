import os
import secrets

from fastapi import HTTPException, Request

from config import settings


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

    # Local/dev mode: auth can be disabled explicitly.
    if not settings.require_auth:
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
