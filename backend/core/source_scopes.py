"""Lightweight lexical scope helpers for regex-backed data-flow rules.

These helpers do not replace the language parsers. They prevent the common and
dangerous fallback mistake of connecting equal variable names across unrelated
functions while preserving nested closure flows inside the same outer method.
"""

from __future__ import annotations

from dataclasses import dataclass
import re

from core.source_masking import mask_comments_and_strings


@dataclass(frozen=True)
class FunctionScope:
    name: str
    start: int
    body_start: int
    end: int

    def contains(self, offset: int) -> bool:
        return self.start <= int(offset) <= self.end


_PHP_FUNCTION = re.compile(
    r"\bfunction\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)[^{;]*\{",
    re.IGNORECASE | re.DOTALL,
)
_JS_FUNCTIONS = (
    re.compile(
        r"\bfunction\s+(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*\([^)]*\)\s*\{",
        re.DOTALL,
    ),
    re.compile(
        r"\b(?:const|let|var)\s+(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>\s*\{",
        re.DOTALL,
    ),
    re.compile(
        r"\b(?:const|let|var)\s+(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?[A-Za-z_$][A-Za-z0-9_$]*\s*=>\s*\{",
        re.DOTALL,
    ),
    re.compile(
        r"^[ \t]*(?:(?:public|private|protected|static|async|get|set)\s+)*(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*\([^)]*\)\s*\{",
        re.MULTILINE | re.DOTALL,
    ),
)

_JS_CONTROL_KEYWORDS = {"if", "for", "while", "switch", "catch", "with"}


def iter_function_scopes(source: str, *, language: str = "php") -> list[FunctionScope]:
    text = source or ""
    masked = mask_comments_and_strings(text, hash_comments=language.lower() == "php")
    patterns = (_PHP_FUNCTION,) if language.lower() == "php" else _JS_FUNCTIONS
    scopes: list[FunctionScope] = []
    seen: set[tuple[int, int]] = set()
    for pattern in patterns:
        for match in pattern.finditer(masked):
            name = str(match.groupdict().get("name") or "<function>")
            if language.lower() != "php" and name.lower() in _JS_CONTROL_KEYWORDS:
                continue
            opening = masked.find("{", match.start(), match.end())
            closing = _matching_brace(masked, opening)
            key = (opening, closing)
            if opening < 0 or closing < 0 or key in seen:
                continue
            seen.add(key)
            scopes.append(
                FunctionScope(
                    name=name,
                    start=match.start(),
                    body_start=opening + 1,
                    end=closing,
                ),
            )
    return sorted(scopes, key=lambda scope: (scope.start, -scope.end))


def enclosing_function_scopes(
    source: str,
    offset: int,
    *,
    language: str = "php",
) -> list[FunctionScope]:
    return [scope for scope in iter_function_scopes(source, language=language) if scope.contains(offset)]


def shares_function_scope(
    source: str,
    first_offset: int,
    second_offset: int,
    *,
    language: str = "php",
) -> bool:
    """Return true for the same function, including an outer function/closure flow.

    Two top-level offsets also share the implicit file scope. Offsets in two
    unrelated named functions do not.
    """

    first = enclosing_function_scopes(source, first_offset, language=language)
    second = enclosing_function_scopes(source, second_offset, language=language)
    if not first and not second:
        return True
    first_ranges = {(scope.start, scope.end) for scope in first}
    return any((scope.start, scope.end) in first_ranges for scope in second)


def function_body_scopes(source: str, *, language: str = "php") -> list[tuple[int, str]]:
    scopes = iter_function_scopes(source, language=language)
    if not scopes:
        return [(0, source or "")]
    # Named PHP methods do not nest; for JS, keep outer functions so closures
    # can still consume values declared by their component/function.
    outer = [
        scope
        for scope in scopes
        if not any(other.start < scope.start and scope.end < other.end for other in scopes)
    ]
    return [(scope.body_start, (source or "")[scope.body_start:scope.end]) for scope in outer]


def _matching_brace(masked: str, opening: int) -> int:
    if opening < 0 or opening >= len(masked) or masked[opening] != "{":
        return -1
    depth = 1
    for index in range(opening + 1, len(masked)):
        if masked[index] == "{":
            depth += 1
        elif masked[index] == "}":
            depth -= 1
            if depth == 0:
                return index
    return -1
