"""
Best Practices Doctor - FastAPI Application
Main entry point with ephemeral port and lifecycle management.
"""
import argparse
import asyncio
import logging
import os
import secrets
import socket
import sys
import time
import uuid
from contextlib import asynccontextmanager

import uvicorn
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, ORJSONResponse

from api.routes import router
from config import cleanup_port_file, settings, write_discovery_file
from core.logging_setup import configure_logging

configure_logging()
logger = logging.getLogger(__name__)

try:
    import orjson as _orjson  # type: ignore

    DEFAULT_RESPONSE_CLASS = ORJSONResponse
except Exception:
    _orjson = None
    DEFAULT_RESPONSE_CLASS = JSONResponse


def get_ephemeral_port() -> int:
    """Get an available ephemeral port."""
    if settings.port != 0:
        return settings.port

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((settings.host, 0))
        s.listen(1)
        return s.getsockname()[1]


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manage application lifecycle."""
    # Startup
    # When launched via `python main.py`, main() sets these values so Tauri can
    # discover the backend. When launched via `uvicorn main:app`, they will be
    # missing; run in "dev/standalone" mode without discovery file.
    port = getattr(app.state, "port", None)
    token = getattr(app.state, "token", None)
    run_id = getattr(app.state, "run_id", None)

    discovery_path = None
    if port is not None and token and run_id:
        discovery_path = write_discovery_file(run_id, int(port), str(token))
        app.state.discovery_path = discovery_path
        logger.info("Backend started", extra={"host": settings.host, "port": port, "discovery": str(discovery_path)})
    else:
        logger.info("Backend started (standalone mode)")

    yield

    # Shutdown
    if discovery_path is not None and discovery_path.exists():
        # Windows can temporarily lock files (e.g., AV/indexer). Be resilient.
        try:
            discovery_path.unlink()
        except PermissionError:
            for _ in range(10):
                try:
                    await asyncio.sleep(0.05)
                    if discovery_path.exists():
                        discovery_path.unlink()
                    break
                except FileNotFoundError:
                    break
                except PermissionError:
                    continue
    logger.info("Backend shutdown complete")


app = FastAPI(
    title="Best Practices Doctor",
    description="Local Laravel/PHP code quality auditor",
    version="1.0.0",
    lifespan=lifespan,
    default_response_class=DEFAULT_RESPONSE_CLASS,
)

# CORS - strict for Tauri and local dev (localhost only)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:1420",
        "http://127.0.0.1:1420",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "tauri://localhost",
        "https://tauri.localhost",
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS", "HEAD"],
    allow_headers=["Content-Type", "Authorization", "Accept", "Origin", "X-Requested-With"],
)


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    diagnostic_id = uuid.uuid4().hex[:12]
    logger.error(
        "Unhandled error [%s] on %s %s: %s",
        diagnostic_id,
        request.method,
        request.url.path,
        exc,
        exc_info=True,
    )
    return JSONResponse(
        status_code=500,
        content={
            "detail": "An unexpected server error occurred.",
            "diagnostic_id": diagnostic_id,
        },
    )


# Mount API routes
app.include_router(router)


@app.get("/")
async def root():
    """Human-friendly landing endpoint (helps when opening the backend URL in a browser)."""
    return {
        "name": "Best Practices Doctor Backend",
        "api_base": "/api",
        "health": "/api/health",
        "docs": "/docs",
    }


@app.get("/health")
async def health_check():
    """Health check endpoint for Tauri."""
    return {"status": "healthy", "version": "1.0.0"}


def handle_signal(signum, frame):
    """Handle shutdown signals gracefully."""
    # Note: Modern FastAPI/Uvicorn often handles this, but we keep it for robustness
    cleanup_port_file()
    sys.exit(0)

def main() -> None:
    """Run the backend with an ephemeral port and discovery file."""
    if len(sys.argv) > 1 and sys.argv[1].lower() == "guard":
        from core.guard import main as guard_main

        raise SystemExit(guard_main(sys.argv[2:]))

    # Parse CLI arguments
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-id", type=str, help="Unique run ID from Tauri")
    args = parser.parse_args()

    # Generate unique run ID and token
    # Use provided run_id (from Tauri) or fallback to random (dev mode)
    run_id = args.run_id if args.run_id else secrets.token_hex(8)
    token = secrets.token_urlsafe(32)

    app.state.run_id = run_id
    app.state.token = token
    os.environ["APP_AUTH_TOKEN"] = token
    # Tauri supplies a run id and can return the matching per-run token to the
    # WebView. Standalone browser mode has no secure token handoff and keeps its
    # explicit BPD_REQUIRE_AUTH setting (normally false on loopback).
    if args.run_id:
        settings.require_auth = True
    elif not settings.is_loopback:
        settings.require_auth = True
        logger.warning(
            "Backend is binding beyond loopback (%s); requiring authentication automatically (S5.1)",
            settings.host,
        )
    os.environ["BPD_STARTED_AT"] = str(int(time.time()))

    # Get ephemeral port
    port = get_ephemeral_port()
    app.state.port = port

    # Run server
    uvicorn.run(
        app,
        host=settings.host,
        port=port,
        log_level="info",
    )


if __name__ == "__main__":
    main()
