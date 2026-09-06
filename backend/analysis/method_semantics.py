"""Shared, conservative semantic evidence for maintainability rules.

The helpers here deliberately describe code shape rather than class/file names.
They let metric rules distinguish executable decisions from formatting-heavy
DTO/query construction while keeping the raw Facts model as the source of truth.
"""

from __future__ import annotations

import re
from pathlib import Path

from core.source_store import read_text_cached
from schemas.facts import Facts, MethodInfo
from schemas.metrics import MethodMetrics


def read_method_source(facts: Facts, method: MethodInfo) -> str:
    relative = str(method.file_path or "").replace("\\", "/").strip("/")
    if not relative:
        return ""
    root = Path(str(getattr(facts, "project_path", "") or ".")).resolve()
    path = (root / relative).resolve()
    try:
        path.relative_to(root)
    except ValueError:
        return ""
    text = read_text_cached(path)
    if not text:
        return ""
    lines = text.splitlines()
    start = max(0, int(method.line_start or 1) - 1)
    end = int(method.line_end or 0)
    return "\n".join(lines[start : end or len(lines)])


def semantic_line_count(source: str) -> int:
    """Count non-comment, non-structural lines in a method body."""
    text = re.sub(r"/\*[\s\S]*?\*/", "", source or "")
    count = 0
    for raw_line in text.splitlines():
        line = re.sub(r"//.*$", "", raw_line).strip()
        if not line or line in {"{", "}", "});", ");", "]", "];"}:
            continue
        count += 1
    return count


def executable_control_count(source: str) -> int:
    """Count real control constructs, excluding null guards and DTO ternaries."""
    masked = re.sub(r"(['\"])(?:\\.|(?!\1).)*\1", "''", source or "")
    keywords = len(
        re.findall(
            r"\b(?:if|elseif|foreach|for|while|do|switch|match|catch)\b",
            masked,
            re.IGNORECASE,
        )
    )
    boolean_branches = len(re.findall(r"&&|\|\|", masked))
    return keywords + boolean_branches


def is_declarative_data_assembly(source: str, metrics: MethodMetrics | None = None) -> bool:
    """Recognize linear DTO/projection construction with little control flow."""
    text = source or ""
    if not text:
        return False
    constructor_returns = len(re.findall(r"\breturn\s+new\s+[A-Za-z_\\][A-Za-z0-9_\\]*\s*\(", text))
    if constructor_returns == 0:
        return False
    if re.search(r"\b(?:foreach|for|while|do|switch|match|catch)\b", text, re.IGNORECASE):
        return False
    if executable_control_count(text) > 2:
        return False
    if metrics is not None and int(getattr(metrics, "loop_count", 0) or 0) > 0:
        return False
    # Named arguments/array fields dominate genuine projection builders. This
    # prevents a random `return new` in a branch-heavy workflow from qualifying.
    named_fields = len(re.findall(r"^\s*[A-Za-z_]\w*\s*:", text, re.MULTILINE))
    return named_fields >= 5 or constructor_returns >= 2
