from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from api.auth import verify_token
from config import settings


def _request(path: str = "/api/scan", *, authorization: str | None = None, token: str | None = None):
    headers = {"Authorization": authorization} if authorization else {}
    return SimpleNamespace(
        url=SimpleNamespace(path=path),
        method="GET",
        headers=headers,
        query_params={"token": token} if token else {},
    )


@pytest.mark.asyncio
async def test_enabled_auth_fails_closed_without_server_token(monkeypatch) -> None:
    monkeypatch.setattr(settings, "require_auth", True)
    monkeypatch.delenv("APP_AUTH_TOKEN", raising=False)

    with pytest.raises(HTTPException) as error:
        await verify_token(_request())

    assert error.value.status_code == 503


@pytest.mark.asyncio
async def test_enabled_auth_accepts_exact_bearer_and_rejects_query_tokens(monkeypatch) -> None:
    monkeypatch.setattr(settings, "require_auth", True)
    monkeypatch.setenv("APP_AUTH_TOKEN", "expected-secret")

    await verify_token(_request(authorization="Bearer expected-secret"))
    with pytest.raises(HTTPException) as error:
        await verify_token(_request(authorization="Bearer wrong-secret"))

    assert error.value.status_code == 401

    with pytest.raises(HTTPException) as query_error:
        await verify_token(_request("/api/scan/job-1/events", token="expected-secret"))

    assert query_error.value.status_code == 401
