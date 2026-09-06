"""Asynchronous OpenCode Zen client with bounded retries and sanitized errors."""

from __future__ import annotations

import asyncio
import json
import os
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import httpx

from .models import AiModelBatchResponse, AiProviderStatus


BIG_PICKLE_PRIVACY_NOTICE = (
    "Big Pickle is a free, limited-period OpenCode model. OpenCode states that data collected during "
    "the free period may be used to improve the model. Do not send confidential source code without approval."
)


class OpenCodeConfigurationError(RuntimeError):
    pass


class OpenCodeRequestError(RuntimeError):
    pass


@dataclass(frozen=True)
class OpenCodeConfig:
    api_key: str
    base_url: str
    model: str
    allowed_models: tuple[str, ...]
    allow_custom_host: bool = False

    @classmethod
    def from_environment(cls) -> "OpenCodeConfig":
        api_key = os.environ.get("BPD_OPENCODE_API_KEY", "").strip()
        base_url = os.environ.get("BPD_OPENCODE_URL", "https://opencode.ai/zen/v1").strip().rstrip("/")
        model = os.environ.get("BPD_OPENCODE_MODEL", "big-pickle").strip() or "big-pickle"
        configured_models = [
            item.strip()
            for item in os.environ.get("BPD_OPENCODE_ALLOWED_MODELS", model).split(",")
            if item.strip()
        ]
        if model not in configured_models:
            configured_models.insert(0, model)
        allow_custom_host = os.environ.get("BPD_OPENCODE_ALLOW_CUSTOM_HOST", "").strip().lower() in {"1", "true", "yes"}
        return cls(
            api_key=api_key,
            base_url=base_url,
            model=model,
            allowed_models=tuple(dict.fromkeys(configured_models)),
            allow_custom_host=allow_custom_host,
        )

    @property
    def chat_endpoint(self) -> str:
        if self.base_url.endswith("/chat/completions"):
            return self.base_url
        return f"{self.base_url}/chat/completions"

    @property
    def models_endpoint(self) -> str:
        base = self.base_url.removesuffix("/chat/completions")
        return f"{base}/models"

    def validate(self) -> None:
        if not self.api_key:
            raise OpenCodeConfigurationError("BPD_OPENCODE_API_KEY is not configured.")
        parsed = urlparse(self.chat_endpoint)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise OpenCodeConfigurationError("BPD_OPENCODE_URL must be a valid HTTP(S) URL.")
        if parsed.scheme != "https" and parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
            raise OpenCodeConfigurationError("Remote OpenCode endpoints must use HTTPS.")
        if (
            parsed.hostname not in {"opencode.ai", "127.0.0.1", "localhost", "::1"}
            and not self.allow_custom_host
        ):
            raise OpenCodeConfigurationError(
                "Custom provider hosts are disabled. Set BPD_OPENCODE_ALLOW_CUSTOM_HOST=true only for a trusted host."
            )


class OpenCodeClient:
    def __init__(self, config: OpenCodeConfig | None = None) -> None:
        self.config = config or OpenCodeConfig.from_environment()

    def status(self) -> AiProviderStatus:
        error: str | None = None
        try:
            self.config.validate()
        except OpenCodeConfigurationError as exc:
            error = str(exc)
        return AiProviderStatus(
            configured=error is None,
            model=self.config.model,
            endpoint=self.config.chat_endpoint,
            models_endpoint=self.config.models_endpoint,
            allowed_models=list(self.config.allowed_models),
            privacy_notice=BIG_PICKLE_PRIVACY_NOTICE,
            configuration_error=error,
        )

    def resolve_model(self, requested_model: str | None) -> str:
        model = (requested_model or self.config.model).strip()
        if model not in self.config.allowed_models:
            raise OpenCodeConfigurationError(
                f"Model '{model}' is not enabled. Allowed models: {', '.join(self.config.allowed_models)}."
            )
        return model

    async def list_models(self) -> list[dict[str, Any]]:
        self.config.validate()
        payload = await self._request_json("GET", self.config.models_endpoint)
        raw_models = payload.get("data", payload.get("models", [])) if isinstance(payload, dict) else []
        models: list[dict[str, Any]] = []
        for raw in raw_models if isinstance(raw_models, list) else []:
            if not isinstance(raw, dict):
                continue
            model_id = str(raw.get("id") or raw.get("model") or "").strip()
            if model_id and model_id in self.config.allowed_models:
                models.append({"id": model_id, "name": str(raw.get("name") or model_id)})
        return models

    async def analyze(self, *, model: str, system_prompt: str, user_prompt: str) -> tuple[AiModelBatchResponse, dict[str, int]]:
        self.config.validate()
        resolved_model = self.resolve_model(model)
        payload: dict[str, Any] = {
            "model": resolved_model,
            "temperature": 0.1,
            "max_tokens": 8_192,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        aggregate_usage: dict[str, int] = {}
        last_error: OpenCodeRequestError | None = None
        for completion_attempt in range(2):
            try:
                response = await self._chat_completion(payload)
                self._accumulate_usage(aggregate_usage, response)
                result = self._decode_batch_response(response)
                return result, aggregate_usage
            except OpenCodeRequestError as exc:
                last_error = exc
                if completion_attempt == 1 or not self._retryable_completion_error(exc):
                    break
                payload = {
                    **payload,
                    "temperature": 0,
                    "messages": [
                        *list(payload["messages"]),
                        {
                            "role": "user",
                            "content": (
                                "The previous completion was empty or invalid. Return the required JSON object now, "
                                "with exactly one decision for every supplied fingerprint and no hidden reasoning."
                            ),
                        },
                    ],
                }
        raise last_error or OpenCodeRequestError("OpenCode did not return a valid completion.")

    async def _chat_completion(self, payload: dict[str, Any]) -> dict[str, Any]:
        try:
            return await self._request_json("POST", self.config.chat_endpoint, payload)
        except OpenCodeRequestError as exc:
            if "HTTP 400" not in str(exc) and "HTTP 422" not in str(exc):
                raise
            fallback_payload = dict(payload)
            fallback_payload.pop("response_format", None)
            return await self._request_json("POST", self.config.chat_endpoint, fallback_payload)

    def _decode_batch_response(self, response: dict[str, Any]) -> AiModelBatchResponse:
        content = self._extract_content(response)
        if content.startswith("```json\n") and content.endswith("```"):
            content = content[len("```json\n") : -3].strip()
        elif content.startswith("```\n") and content.endswith("```"):
            content = content[len("```\n") : -3].strip()
        try:
            decoded = json.loads(content)
        except json.JSONDecodeError as exc:
            raise OpenCodeRequestError("OpenCode returned invalid JSON; no heuristic repair was attempted.") from exc
        try:
            return AiModelBatchResponse.model_validate(decoded)
        except Exception as exc:
            raise OpenCodeRequestError("OpenCode response did not satisfy the required finding-decision schema.") from exc

    @staticmethod
    def _retryable_completion_error(error: OpenCodeRequestError) -> bool:
        detail = str(error).lower()
        return any(
            signal in detail
            for signal in (
                "empty completion",
                "invalid json",
                "finding-decision schema",
                "chat completion choice",
                "completion message",
            )
        )

    @staticmethod
    def _accumulate_usage(aggregate: dict[str, int], response: dict[str, Any]) -> None:
        usage_payload = response.get("usage", {}) if isinstance(response, dict) else {}
        if not isinstance(usage_payload, dict):
            return
        for key, value in usage_payload.items():
            if isinstance(key, str) and isinstance(value, (int, float)):
                aggregate[key] = aggregate.get(key, 0) + int(value)

    async def _request_json(self, method: str, url: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.config.api_key}",
            "User-Agent": "BestPracticesDoctor/1.0",
        }
        timeout = httpx.Timeout(connect=10.0, read=90.0, write=30.0, pool=10.0)
        last_error: Exception | None = None
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
            for attempt in range(3):
                try:
                    response = await client.request(method, url, headers=headers, json=payload)
                    if response.status_code in {429, 500, 502, 503, 504} and attempt < 2:
                        await asyncio.sleep(0.5 * (2**attempt))
                        continue
                    if response.is_error:
                        detail = self._safe_error_detail(response)
                        raise OpenCodeRequestError(f"OpenCode HTTP {response.status_code}: {detail}")
                    decoded = response.json()
                    if not isinstance(decoded, dict):
                        raise OpenCodeRequestError("OpenCode returned a non-object JSON response.")
                    return decoded
                except (httpx.TimeoutException, httpx.NetworkError) as exc:
                    last_error = exc
                    if attempt < 2:
                        await asyncio.sleep(0.5 * (2**attempt))
                        continue
                    break
        raise OpenCodeRequestError(f"OpenCode request failed after retries: {type(last_error).__name__}.")

    @staticmethod
    def _safe_error_detail(response: httpx.Response) -> str:
        try:
            payload = response.json()
            if isinstance(payload, dict):
                error = payload.get("error")
                if isinstance(error, dict):
                    return str(error.get("message") or error.get("type") or "provider error")[:300]
                if isinstance(error, str):
                    return error[:300]
                if isinstance(payload.get("message"), str):
                    return str(payload["message"])[:300]
        except Exception:
            pass
        return "provider rejected the request"

    @staticmethod
    def _extract_content(response: dict[str, Any]) -> str:
        choices = response.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            raise OpenCodeRequestError("OpenCode response did not contain a chat completion choice.")
        message = choices[0].get("message")
        if not isinstance(message, dict):
            raise OpenCodeRequestError("OpenCode response did not contain a completion message.")
        content = message.get("content")
        if isinstance(content, list):
            content = "".join(
                str(part.get("text") or "") for part in content if isinstance(part, dict)
            )
        if not isinstance(content, str) or not content.strip():
            raise OpenCodeRequestError("OpenCode returned an empty completion.")
        return content.strip()
