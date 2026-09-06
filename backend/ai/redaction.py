"""Conservative source redaction before code is sent to an external model."""

import re
from dataclasses import dataclass
from typing import Any


_PEM_BLOCK = re.compile(
    r"-----BEGIN [^-\r\n]+-----.*?-----END [^-\r\n]+-----",
    re.DOTALL,
)
_BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}")
_BASIC_AUTH = re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/=]{12,}")
_CREDENTIAL_URL = re.compile(r"(?i)\b(https?://)[^\s/@:]+:[^\s/@]+@")
_SENSITIVE_QUOTED_ASSIGNMENT = re.compile(
    r"(?im)(\b['\"]?(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|"
    r"password|passwd|private[_-]?key|secret)['\"]?\s*(?::|=>|=)\s*)"
    r"(?P<quote>['\"])(?P<value>[^\r\n]*?)(?P=quote)",
)
_LONG_TOKEN = re.compile(
    r"(?<![A-Za-z0-9])(?:sk|pk|ghp|github_pat|glpat|npm|pypi|xox[baprs])[-_][A-Za-z0-9_-]{16,}(?![A-Za-z0-9])",
    re.IGNORECASE,
)
_AWS_ACCESS_KEY = re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])")
_JWT = re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])")


@dataclass(frozen=True)
class RedactionResult:
    text: str
    replacements: int


def redact_source(text: str) -> RedactionResult:
    """Redact common credentials without attempting to reinterpret source code."""

    replacements = 0

    def replace(pattern: re.Pattern[str], value: str, replacement: str) -> str:
        nonlocal replacements
        value, count = pattern.subn(replacement, value)
        replacements += count
        return value

    redacted = replace(_PEM_BLOCK, text, "[REDACTED PRIVATE KEY]")
    redacted = replace(_BEARER, redacted, "Bearer [REDACTED]")
    redacted = replace(_BASIC_AUTH, redacted, "Basic [REDACTED]")
    redacted = replace(_CREDENTIAL_URL, redacted, r"\1[REDACTED]@")
    redacted = replace(_LONG_TOKEN, redacted, "[REDACTED TOKEN]")
    redacted = replace(_AWS_ACCESS_KEY, redacted, "[REDACTED AWS KEY]")
    redacted = replace(_JWT, redacted, "[REDACTED JWT]")

    def assignment_replacement(match: re.Match[str]) -> str:
        nonlocal replacements
        replacements += 1
        quote = match.group("quote")
        return f"{match.group(1)}{quote}[REDACTED]{quote}"

    redacted = _SENSITIVE_QUOTED_ASSIGNMENT.sub(assignment_replacement, redacted)
    return RedactionResult(text=redacted, replacements=replacements)


def redact_payload(value: Any) -> tuple[Any, int]:
    """Recursively redact strings in JSON-compatible evidence payloads."""

    if isinstance(value, str):
        result = redact_source(value)
        return result.text, result.replacements
    if isinstance(value, dict):
        redacted: dict[Any, Any] = {}
        replacements = 0
        for key, item in value.items():
            redacted_item, count = redact_payload(item)
            redacted[key] = redacted_item
            replacements += count
        return redacted, replacements
    if isinstance(value, (list, tuple)):
        redacted_items: list[Any] = []
        replacements = 0
        for item in value:
            redacted_item, count = redact_payload(item)
            redacted_items.append(redacted_item)
            replacements += count
        return redacted_items, replacements
    return value, 0


def source_file_is_sensitive(relative_path: str) -> bool:
    """Block files whose primary purpose is commonly secret storage."""

    normalized = relative_path.replace("\\", "/").lower()
    name = normalized.rsplit("/", 1)[-1]
    if name == ".env" or name.startswith(".env."):
        return True
    if name in {
        ".npmrc",
        ".pypirc",
        "auth.json",
        "id_rsa",
        "id_ed25519",
        "credentials",
        "credentials.json",
        "secrets.json",
        "secrets.yaml",
        "secrets.yml",
    }:
        return True
    return name.endswith((".pem", ".p12", ".pfx", ".key", ".keystore"))
