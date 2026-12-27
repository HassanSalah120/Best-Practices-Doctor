"""Shared, path-independent evidence helpers for browser security-header rules."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Iterator

from core.source_store import read_text_cached
from schemas.facts import Facts


SECURITY_HEADERS = (
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
)

_HEADER_WRITE = re.compile(
    r"(?:"
    r"headers?\s*->\s*(?:set|add|replace)\s*\("
    r"|->\s*(?:header|withheaders)\s*\("
    r"|\bheader\s*\("
    r"|\badd_header\b"
    r"|\bheader\s+(?:always\s+)?set\b"
    r")",
    re.IGNORECASE,
)
_CSP_PACKAGE = re.compile(
    r"(?:spatie\\csp|addcspheaders|contentsecuritypolicy(?:middleware|header|serviceprovider)?)",
    re.IGNORECASE,
)
_TEXT_SUFFIXES = {
    ".php",
    ".conf",
    ".config",
    ".htaccess",
    ".json",
    ".toml",
    ".yaml",
    ".yml",
}


def normalize_path(path: str) -> str:
    return str(path or "").replace("\\", "/").lower()


def strip_comments(text: str) -> str:
    """Remove PHP/JS-style comments while preserving strings and line positions."""
    source = text or ""
    out = list(source)
    state = "code"
    quote = ""
    index = 0
    while index < len(source):
        char = source[index]
        nxt = source[index + 1] if index + 1 < len(source) else ""

        if state == "string":
            if char == "\\":
                index += 2
                continue
            if char == quote:
                state = "code"
            index += 1
            continue

        if state == "line_comment":
            if char in "\r\n":
                state = "code"
            else:
                out[index] = " "
            index += 1
            continue

        if state == "block_comment":
            if char == "*" and nxt == "/":
                out[index] = out[index + 1] = " "
                state = "code"
                index += 2
                continue
            if char not in "\r\n":
                out[index] = " "
            index += 1
            continue

        if char in {"'", '"'}:
            state = "string"
            quote = char
            index += 1
            continue
        if char == "/" and nxt == "/":
            out[index] = out[index + 1] = " "
            state = "line_comment"
            index += 2
            continue
        if char == "#":
            out[index] = " "
            state = "line_comment"
            index += 1
            continue
        if char == "/" and nxt == "*":
            out[index] = out[index + 1] = " "
            state = "block_comment"
            index += 2
            continue
        index += 1
    return "".join(out)


def written_security_headers(text: str) -> set[str]:
    """Return security-header names backed by a visible header-writing operation."""
    if not text:
        return set()
    lowered_raw = text.lower()
    if not any(header in lowered_raw for header in SECURITY_HEADERS):
        return set()
    if not _HEADER_WRITE.search(text):
        return set()
    source = strip_comments(text)
    lowered = source.lower()
    if not _HEADER_WRITE.search(source):
        return set()
    return {header for header in SECURITY_HEADERS if header in lowered}


def has_enforcing_csp(text: str) -> bool:
    if not text:
        return False
    lowered_raw = text.lower()
    if "csp" not in lowered_raw and "content-security-policy" not in lowered_raw:
        return False
    source = strip_comments(text)
    lowered = source.lower()
    if _CSP_PACKAGE.search(source):
        return True
    if "content-security-policy" not in lowered or not _HEADER_WRITE.search(source):
        return False
    without_report_only = re.sub(
        r"content-security-policy-report-only",
        "",
        lowered,
        flags=re.IGNORECASE,
    )
    return "content-security-policy" in without_report_only


def get_cached_project_texts(facts: Facts) -> list[tuple[str, str]]:
    cached = getattr(facts, "_cached_security_header_project_texts", None)
    if cached is not None:
        return cached
    root = Path(str(getattr(facts, "project_path", "") or "."))
    res: list[tuple[str, str]] = []
    seen: set[str] = set()
    for raw_path in getattr(facts, "files", []) or []:
        relative = str(raw_path or "").replace("\\", "/")
        normalized = normalize_path(relative)
        if not normalized or normalized in seen:
            continue
        suffix = Path(normalized).suffix.lower()
        if suffix not in _TEXT_SUFFIXES and not normalized.endswith(".htaccess"):
            continue
        seen.add(normalized)
        candidate = root / relative
        text = read_text_cached(candidate, max_size_bytes=2_000_000)
        if text:
            res.append((normalized, text))
    try:
        object.__setattr__(facts, "_cached_security_header_project_texts", res)
    except Exception:
        try:
            facts._cached_security_header_project_texts = res
        except Exception:
            pass
    return res


def iter_project_texts(
    facts: Facts,
    *,
    current_path: str,
    current_content: str,
) -> Iterator[tuple[str, str]]:
    """Yield relevant project text without assuming Laravel's default directory layout."""
    current_norm = normalize_path(current_path)
    yielded = {current_norm}
    yield current_norm, current_content or ""

    for normalized, text in get_cached_project_texts(facts):
        if normalized not in yielded:
            yielded.add(normalized)
            yield normalized, text
