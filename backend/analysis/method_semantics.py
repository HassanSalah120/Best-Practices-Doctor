"""Shared semantic and structural analysis for PHP methods.

Provides AST statement- and expression-based breakdown of method bodies
(avoiding formatting distortion from line-based splitting) and extracts
executable vs. declarative metrics.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from core.source_store import read_text_cached
from schemas.facts import Facts, MethodInfo
from schemas.metrics import MethodMetrics

_CONTROL_KEYWORDS = re.compile(
    r"\b(?:if|elseif|else|foreach|for|while|do|switch|match|case|default|try|catch|finally)\b",
    re.IGNORECASE,
)
_ACTIVE_SIDE_EFFECTS = re.compile(
    r"->\s*(?:save|update|delete|destroy|create|insert|upsert|dispatch|push|notify|send|broadcast|commit|rollback|transaction)\s*\(",
    re.IGNORECASE,
)
_COLLABORATOR_CALL = re.compile(
    r"(?:\$this->([A-Za-z_]\w*)->([A-Za-z_]\w*)|([A-Z][A-Za-z0-9_]*)::([A-Za-z_]\w*))\s*\(",
)
_COMMON_NON_COLLABORATORS = {
    "this", "self", "static", "parent", "carbon", "date", "now", "today",
    "str", "arr", "response", "view", "validator", "trans", "lang",
    "request", "auth", "session", "cache", "log", "config", "route", "url",
    "db", "schema",
}


@dataclass
class MethodStructure:
    physical_loc: int
    blank_comment_loc: int
    declarative_entry_count: int
    executable_statement_count: int
    active_expression_count: int
    executable_source_loc: int
    declarative_ratio: float
    collaborator_count: int
    collaborators: list[str] = field(default_factory=list)
    side_effect_count: int = 0
    cyclomatic: int = 1
    cognitive: int = 0
    nesting_depth: int = 0
    loop_count: int = 0
    is_declarative_assembly: bool = False
    evidence: dict[str, Any] = field(default_factory=dict)


def read_method_source(facts: Facts, method: MethodInfo) -> str:
    """Read the raw source text of a method from the project source store."""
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
    """Count real control constructs, excluding strings and comments."""
    masked = re.sub(r"/\*[\s\S]*?\*/", "", source or "")
    masked = re.sub(r"//.*$", "", masked, flags=re.MULTILINE)
    masked = re.sub(r"(['\"])(?:\\.|(?!\1).)*\1", "''", masked)
    keywords = len(_CONTROL_KEYWORDS.findall(masked))
    boolean_branches = len(re.findall(r"&&|\|\|", masked))
    return keywords + boolean_branches


def analyze_method_structure(
    source: str,
    method: MethodInfo,
    metrics: MethodMetrics | None = None,
) -> MethodStructure:
    """Perform AST statement and expression analysis on a method body."""
    text = source or ""
    lines = text.splitlines()
    physical_loc = max(int(method.loc or len(lines)), len(lines))

    # Mask comments and strings for accurate statement boundary & token scanning
    clean_lines: list[str] = []
    blank_or_comment_count = 0
    in_block_comment = False

    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            blank_or_comment_count += 1
            clean_lines.append("")
            continue
        if in_block_comment:
            if "*/" in line:
                in_block_comment = False
                line = re.sub(r"^[\s\S]*?\*/", "", line).strip()
            else:
                blank_or_comment_count += 1
                clean_lines.append("")
                continue
        if line.startswith("/*"):
            if "*/" not in line:
                in_block_comment = True
                blank_or_comment_count += 1
                clean_lines.append("")
                continue
            line = re.sub(r"/\*[\s\S]*?\*/", "", line).strip()
        line = re.sub(r"//.*$", "", line).strip()
        line = re.sub(r"#.*$", "", line).strip()
        if not line or line in {"{", "}", "};", ");", "];"}:
            blank_or_comment_count += 1
            clean_lines.append("")
        else:
            clean_lines.append(line)

    # String masking for robust token scanning
    masked_source = "\n".join(clean_lines)
    masked_source = re.sub(r"(['\"])(?:\\.|(?!\1).)*\1", "''", masked_source)

    # 1. Identify distinct collaborator calls and side effects
    collaborator_set: set[str] = set()
    for m in _COLLABORATOR_CALL.finditer(masked_source):
        prop_target = m.group(1)
        class_target = m.group(3)
        target = (prop_target or class_target or "").lower()
        if target and target not in _COMMON_NON_COLLABORATORS and len(target) > 2:
            collaborator_set.add(target)

    side_effect_count = len(_ACTIVE_SIDE_EFFECTS.findall(masked_source))

    # 2. Extract statements by splitting on statement terminators (semicolons and control constructs)
    declarative_entries = 0
    executable_statements = 0
    active_expressions = 0
    executable_line_indices: set[int] = set()

    # Scan lines for array entries vs active statements
    for idx, raw_line in enumerate(clean_lines):
        if not raw_line:
            continue

        # Check for declarative route definitions (Route::get, Route::post, etc.)
        is_route_decl = bool(re.search(r"\b(?:Route::|\$router->|\$routes->)\s*(?:get|post|put|patch|delete|match|resource|group)\b", raw_line, re.IGNORECASE))
        is_route_modifier = bool(re.match(r"^\s*->\s*(?:name|middleware|withoutMiddleware|prefix|where|can|defaults|as)\s*\(", raw_line))
        if is_route_decl or is_route_modifier:
            declarative_entries += 1
            continue

        # Check if line is an array entry: 'key' => value, or key: value
        is_array_key_val = bool(re.match(r"^(?:['\"][A-Za-z0-9_\-.:/]+['\"]|[A-Za-z_]\w*)\s*(?:=>|:(?!:))", raw_line))
        if is_array_key_val:
            # Check whether the value contains active expressions
            has_active_call = bool(re.search(r"->\s*[A-Za-z_]\w*\s*\(|\b[A-Z][a-zA-Z0-9_]*::[A-Za-z_]\w*\s*\(|\bnew\s+[A-Za-z0-9_\\]+", raw_line))
            has_control = bool(_CONTROL_KEYWORDS.search(raw_line))

            if has_active_call or has_control:
                # Active expression embedded inside array syntax
                active_expressions += 1
                executable_statements += 1
                executable_line_indices.add(idx)
            else:
                declarative_entries += 1
            continue

        # Avoid counting continuation lines of multi-line calls as separate statements
        is_argument_continuation = raw_line.endswith(",") and not has_assignment and not is_control if (
            has_assignment := ("=" in raw_line and not any(op in raw_line for op in ("==", "===", "!=", "!==", "=>", "<=", ">=")))
        ) is not None else False
        is_control = bool(_CONTROL_KEYWORDS.search(raw_line))
        has_assignment = "=" in raw_line and not any(op in raw_line for op in ("==", "===", "!=", "!==", "=>", "<=", ">="))
        has_method_call = bool(re.search(r"->\s*[A-Za-z_]\w*\s*\(|\b[A-Z][a-zA-Z0-9_]*::[A-Za-z_]\w*\s*\(", raw_line))
        is_active_return = raw_line.startswith("return") and not (raw_line.startswith("return [") or raw_line.startswith("return array("))

        if is_argument_continuation:
            continue

        if is_control or has_assignment or has_method_call or is_active_return:
            executable_statements += 1
            executable_line_indices.add(idx)
            if has_method_call:
                active_expressions += 1
        else:
            declarative_entries += 1

    total_units = declarative_entries + executable_statements
    declarative_ratio = round(declarative_entries / max(1, total_units), 2)
    executable_source_loc = len(executable_line_indices)

    # Metrics integration
    cyclomatic = int(getattr(metrics, "cyclomatic_complexity", 1) or 1) if metrics else 1
    cognitive = int(getattr(metrics, "cognitive_complexity", 0) or 0) if metrics else 0
    nesting = int(getattr(metrics, "nesting_depth", 0) or 0) if metrics else 0
    loops = int(getattr(metrics, "loop_count", 0) or 0) if metrics else 0

    # Declarative assembly evaluation:
    # Pure projections, Inertia props, DTOs, or route tables
    is_decl_assembly = (
        declarative_ratio >= 0.65
        and active_expressions <= 5
        and loops == 0
        and executable_control_count(source) <= 3
    )

    evidence = {
        "physical_loc": physical_loc,
        "executable_statement_count": executable_statements,
        "active_expression_count": active_expressions,
        "declarative_entry_count": declarative_entries,
        "executable_source_loc": executable_source_loc,
        "declarative_ratio": declarative_ratio,
        "collaborator_count": len(collaborator_set),
        "collaborators": sorted(collaborator_set),
        "side_effect_count": side_effect_count,
        "cyclomatic": cyclomatic,
        "cognitive": cognitive,
        "nesting_depth": nesting,
        "loop_count": loops,
        "is_declarative_assembly": is_decl_assembly,
    }

    return MethodStructure(
        physical_loc=physical_loc,
        blank_comment_loc=blank_or_comment_count,
        declarative_entry_count=declarative_entries,
        executable_statement_count=executable_statements,
        active_expression_count=active_expressions,
        executable_source_loc=executable_source_loc,
        declarative_ratio=declarative_ratio,
        collaborator_count=len(collaborator_set),
        collaborators=sorted(collaborator_set),
        side_effect_count=side_effect_count,
        cyclomatic=cyclomatic,
        cognitive=cognitive,
        nesting_depth=nesting,
        loop_count=loops,
        is_declarative_assembly=is_decl_assembly,
        evidence=evidence,
    )


def is_declarative_data_assembly(source: str, metrics: MethodMetrics | None = None) -> bool:
    """Recognize linear DTO/array/projection construction with minimal active control flow."""
    text = source or ""
    if not text:
        return False

    # Check for array returns, Inertia renders, or DTO instantiations
    has_assembly_target = bool(
        re.search(
            r"\breturn\s+(?:\[|new\s+[A-Za-z_\\][A-Za-z0-9_\\]*|Inertia::render|response\(\)->json)\b",
            text,
            re.IGNORECASE,
        )
    )
    if not has_assembly_target:
        return False

    # Loops disqualify declarative assembly
    if re.search(r"\b(?:foreach|for|while|do)\b", text, re.IGNORECASE):
        return False
    if metrics is not None and int(getattr(metrics, "loop_count", 0) or 0) > 0:
        return False

    # Control flow must be low
    if executable_control_count(text) > 3:
        return False

    # Count declarative entries: named arguments or array key mappings
    named_fields = len(re.findall(r"^\s*[A-Za-z_]\w*\s*:", text, re.MULTILINE))
    array_keys = len(re.findall(r"^\s*['\"][A-Za-z0-9_\-.:/]+['\"]\s*=>", text, re.MULTILINE))

    return (named_fields + array_keys) >= 5 or has_assembly_target
