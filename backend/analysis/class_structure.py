"""Shared class structural analysis for maintainability and cohesion rules.

Extracts multi-signal evidence describing a class's internal sprawl, dependencies,
mutable state, and declarative density without relying on naive LOC or class name regexes.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from core.source_store import read_text_cached
from schemas.facts import ClassInfo, Facts, MethodInfo
from schemas.metrics import MethodMetrics

_SCALAR_TYPES = {"string", "int", "float", "bool", "array", "iterable", "callable", "object", "mixed", "null"}


@dataclass
class ClassStructure:
    name: str
    fqcn: str
    file_path: str
    loc: int
    total_methods: int
    public_methods: int
    dependencies: int
    mutable_state_properties: int
    complex_methods: int
    declarative_ratio: float
    responsibility_signals: dict[str, bool] = field(default_factory=dict)
    triggered_signals_count: int = 0
    dampener_qualifies: bool = False
    evidence: dict[str, Any] = field(default_factory=dict)


def get_class_methods(cls: ClassInfo, facts: Facts) -> list[MethodInfo]:
    """Resolve methods for a class using an indexed lookup cached on facts."""
    indexes = getattr(facts, "_methods_by_class_index", None)
    if indexes is None:
        by_fqcn: dict[str, list[MethodInfo]] = {}
        by_file_and_name: dict[tuple[str, str], list[MethodInfo]] = {}
        for m in (getattr(facts, "methods", []) or []):
            if m.class_fqcn:
                by_fqcn.setdefault(m.class_fqcn, []).append(m)
            if m.file_path and m.class_name:
                by_file_and_name.setdefault((m.file_path, m.class_name), []).append(m)
        indexes = (by_fqcn, by_file_and_name)
        try:
            object.__setattr__(facts, "_methods_by_class_index", indexes)
        except Exception:
            try:
                facts._methods_by_class_index = indexes
            except Exception:
                pass
    by_fqcn, by_file_and_name = indexes
    if cls.fqcn and cls.fqcn in by_fqcn:
        return by_fqcn[cls.fqcn]
    return by_file_and_name.get((cls.file_path, cls.name), [])


def analyze_class_structure(
    cls: ClassInfo,
    facts: Facts,
    metrics: dict[str, MethodMetrics] | None = None,
) -> ClassStructure:
    """Extract multi-signal structural evidence for a class."""
    loc = 0
    if cls.line_end and cls.line_start and cls.line_end >= cls.line_start:
        loc = cls.line_end - cls.line_start + 1

    # Resolve all methods belonging to this class via O(1) indexed lookup
    all_class_methods = get_class_methods(cls, facts)

    public_methods = [
        m for m in all_class_methods
        if (m.visibility or "public") == "public" and not m.name.startswith("__")
    ]

    # Resolve dependencies & promoted properties from constructor
    constructor = next((m for m in all_class_methods if m.name == "__construct"), None)
    injected_deps = 0
    promoted_param_names: set[str] = set()

    if constructor and constructor.parameters:
        for raw_param in constructor.parameters:
            param_str = str(raw_param or "").strip()
            # Check for promoted property visibility: public/protected/private/readonly
            is_promoted = bool(re.search(r"\b(public|protected|private|readonly)\b", param_str))
            
            # Extract param variable name
            var_match = re.search(r"\$([A-Za-z_]\w*)", param_str)
            if var_match:
                p_name = var_match.group(1).lower()
                if is_promoted:
                    promoted_param_names.add(p_name)

            # Check if parameter has a class/interface type hint (dependency)
            # Remove visibility keywords & default values to inspect type
            clean = re.sub(r"\b(public|protected|private|readonly)\b", "", param_str)
            clean = re.sub(r"=.*$", "", clean).strip()
            type_match = re.match(r"^(?:\?[A-Za-z0-9_\\]+|[A-Za-z0-9_\\]+(?:\|[A-Za-z0-9_\\]+)*)\s+\$", clean)
            if type_match:
                # Extract first type token
                raw_type = clean.split("$")[0].strip().lstrip("?")
                first_type = raw_type.split("|")[0].split("&")[0].strip().split("\\")[-1].lower()
                if first_type and first_type not in _SCALAR_TYPES:
                    injected_deps += 1

    # Calculate mutable state properties without double-counting promoted dependencies
    raw_properties = getattr(cls, "properties", []) or []
    mutable_props = 0
    for prop in raw_properties:
        prop_str = str(prop or "").strip()
        prop_name_match = re.search(r"\$([A-Za-z_]\w*)", prop_str)
        prop_name = prop_name_match.group(1).lower() if prop_name_match else prop_str.lower()
        if prop_name in promoted_param_names:
            continue
        mutable_props += 1

    # Count complex methods using derived metrics
    complex_method_count = 0
    metrics_map = metrics or {}
    for m in all_class_methods:
        mm = metrics_map.get(m.method_fqn)
        if mm:
            cc = int(getattr(mm, "cyclomatic_complexity", 1) or 1)
            cog = int(getattr(mm, "cognitive_complexity", 0) or 0)
            if cc >= 8 or cog >= 8:
                complex_method_count += 1

    # Calculate declarative ratio
    declarative_ratio = _calculate_declarative_ratio(cls, facts)

    # Evaluate 5 independent responsibility sprawl signals
    s1_total_methods = len(all_class_methods) >= 16
    s2_public_methods = len(public_methods) >= 10
    s3_dependencies = injected_deps >= 8
    s4_mutable_state = mutable_props >= 8
    s5_complex_methods = complex_method_count >= 3

    responsibility_signals = {
        "total_methods": s1_total_methods,
        "public_methods": s2_public_methods,
        "dependencies": s3_dependencies,
        "mutable_state_properties": s4_mutable_state,
        "complex_methods": s5_complex_methods,
    }
    triggered_count = sum(1 for v in responsibility_signals.values() if v)

    # Non-absolute declarative dampener:
    # High declarative ratio suppresses ONLY IF the class does not have heavy active sprawl
    dampener_qualifies = (
        declarative_ratio >= 0.70
        and injected_deps < 8
        and complex_method_count < 3
        and len(all_class_methods) < 25
    )

    evidence = {
        "loc": loc,
        "total_methods": len(all_class_methods),
        "public_methods": len(public_methods),
        "dependencies": injected_deps,
        "mutable_state_properties": mutable_props,
        "complex_methods": complex_method_count,
        "declarative_ratio": round(declarative_ratio, 2),
        "responsibility_signals": [k for k, v in responsibility_signals.items() if v],
        "dampener_qualifies": dampener_qualifies,
    }

    return ClassStructure(
        name=cls.name,
        fqcn=cls.fqcn,
        file_path=cls.file_path,
        loc=loc,
        total_methods=len(all_class_methods),
        public_methods=len(public_methods),
        dependencies=injected_deps,
        mutable_state_properties=mutable_props,
        complex_methods=complex_method_count,
        declarative_ratio=declarative_ratio,
        responsibility_signals=responsibility_signals,
        triggered_signals_count=triggered_count,
        dampener_qualifies=dampener_qualifies,
        evidence=evidence,
    )


def _calculate_declarative_ratio(cls: ClassInfo, facts: Facts) -> float:
    """Calculate the ratio of declarative lines (data dictionaries, route definitions, maps)."""
    relative = str(cls.file_path or "").replace("\\", "/").strip("/")
    if not relative:
        return 0.0
    root = Path(str(getattr(facts, "project_path", "") or "."))
    if relative.startswith("../") or "/../" in relative:
        return 0.0
    text = read_text_cached(root / relative)
    if not text:
        return 0.0

    lines = text.splitlines()
    start = max(0, int(cls.line_start or 1) - 1)
    end = int(cls.line_end or len(lines))
    class_lines = lines[start:end]

    total_code_lines = 0
    declarative_lines = 0

    in_multi_comment = False
    for raw_line in class_lines:
        line = raw_line.strip()
        if not line:
            continue
        if in_multi_comment:
            if "*/" in line:
                in_multi_comment = False
            continue
        if line.startswith("/*"):
            if "*/" not in line:
                in_multi_comment = True
            continue
        if line.startswith("//") or line.startswith("#") or line.startswith("*"):
            continue
        if line in {"{", "}", "};", ");", "];"}:
            continue

        total_code_lines += 1

        # Declarative signals:
        # 1. Array key-value mapping ('key' => value or "key" => value)
        # 2. Route declarations (Route::get, Route::post, $router->...)
        # 3. Static property definitions / DTO parameter listings
        # 4. Simple return [ ... ]
        is_array_entry = bool(re.match(r"^['\"][A-Za-z0-9_\-.:/]+['\"]\s*=>", line))
        is_route_decl = bool(re.search(r"\b(?:Route::|\$router->|\$routes->)\s*(?:get|post|put|patch|delete|match|resource|group)\b", line, re.IGNORECASE))
        is_return_array = line.startswith("return [") or line.startswith("return array(")
        is_use_import = line.startswith("use ")
        is_property_decl = bool(re.match(r"^(?:public|protected|private)\s+(?:readonly\s+)?(?:\?[A-Za-z0-9_\\]+\s+)?\$[A-Za-z_]\w*\s*(?:=.*)?;$", line))

        if is_array_entry or is_route_decl or is_return_array or is_use_import or is_property_decl:
            declarative_lines += 1

    if total_code_lines == 0:
        return 0.0
    return round(declarative_lines / total_code_lines, 2)
