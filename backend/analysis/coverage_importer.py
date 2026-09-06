"""
Coverage Importer

Phase 10: Parse existing coverage artifacts (if present) to enable quality gates.

We do NOT run tests; we only import already-generated reports:
- PHPUnit Clover XML (common paths like clover.xml / build/logs/clover.xml)
- Jest coverage-summary.json (coverage/coverage-summary.json)

The output is a simple mapping of normalized relative file path -> line coverage percent (0-100).
"""

from __future__ import annotations

import json
import os
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

from core.path_utils import normalize_rel_path


@dataclass(frozen=True)
class CoverageFile:
    """Coverage info for a single file."""

    pct: float
    total: int | None = None
    covered: int | None = None
    source: str = ""


def _resolve_to_project(project_root: Path, p: str) -> tuple[str | None, Path | None]:
    """Resolve a coverage-reported file path to a normalized project-relative path."""
    if not p:
        return (None, None)

    try:
        raw = Path(p)
        abs_path = raw if raw.is_absolute() else (project_root / raw)
        abs_path = abs_path.resolve()
        rel = abs_path.relative_to(project_root)
    except Exception:
        return (None, None)

    rel_str = normalize_rel_path(str(rel))
    if not rel_str or rel_str.startswith(".."):
        return (None, None)

    return (rel_str, abs_path)


def _parse_phpunit_clover_xml(project_root: Path, xml_path: Path) -> dict[str, CoverageFile]:
    """Parse PHPUnit Clover XML and return rel_path -> CoverageFile."""
    out: dict[str, CoverageFile] = {}

    try:
        if xml_path.stat().st_size > 25 * 1024 * 1024:
            return out
        tree = ET.parse(xml_path)
        root = tree.getroot()
    except Exception:
        return out

    for file_el in root.findall(".//file"):
        name = file_el.get("name") or ""
        rel_str, _abs = _resolve_to_project(project_root, name)
        if not rel_str:
            continue

        total = 0
        covered = 0

        # Clover uses <line type="stmt" count="..."> for line coverage.
        for line_el in file_el.findall("line"):
            ltype = (line_el.get("type") or "").strip().lower()
            if ltype not in {"stmt"}:
                continue
            total += 1
            try:
                cnt = int(line_el.get("count") or "0")
            except Exception:
                cnt = 0
            if cnt > 0:
                covered += 1

        if total <= 0:
            continue

        pct = (covered / total) * 100.0
        out[rel_str] = CoverageFile(pct=float(pct), total=total, covered=covered, source="phpunit")

    return out


def _parse_jest_coverage_summary(project_root: Path, json_path: Path) -> dict[str, CoverageFile]:
    """Parse Jest coverage-summary.json and return rel_path -> CoverageFile."""
    out: dict[str, CoverageFile] = {}

    try:
        if json_path.stat().st_size > 25 * 1024 * 1024:
            return out
        data = json.loads(json_path.read_text(encoding="utf-8"))
    except Exception:
        return out

    if not isinstance(data, dict):
        return out

    for key, entry in data.items():
        if key == "total":
            continue
        if not isinstance(entry, dict):
            continue

        rel_str, _abs = _resolve_to_project(project_root, str(key))
        if not rel_str:
            continue

        lines = entry.get("lines") if isinstance(entry.get("lines"), dict) else {}
        pct = lines.get("pct")
        total = lines.get("total")
        covered = lines.get("covered")

        try:
            pct_f = float(pct)
        except Exception:
            continue

        try:
            total_i = int(total) if total is not None else None
        except Exception:
            total_i = None

        try:
            covered_i = int(covered) if covered is not None else None
        except Exception:
            covered_i = None

        out[rel_str] = CoverageFile(pct=pct_f, total=total_i, covered=covered_i, source="jest")

    return out


def _first_existing(project_root: Path, candidates: list[str]) -> Path | None:
    for rel in candidates:
        p = (project_root / rel).resolve()
        if p.exists() and p.is_file():
            return p
    return None


def _discover_coverage_artifacts(project_root: Path, max_files: int = 50_000) -> tuple[list[Path], list[Path]]:
    """Find coverage reports in custom and workspace layouts with bounded traversal."""
    xml_names = {"clover.xml", "coverage.xml"}
    json_names = {"coverage-summary.json"}
    skipped_dirs = {".git", "node_modules", "vendor", ".venv", "venv", "storage"}
    xml_paths: list[Path] = []
    json_paths: list[Path] = []
    visited = 0
    for current_root, dirs, files in os.walk(str(project_root), topdown=True, followlinks=False):
        dirs[:] = sorted((name for name in dirs if name.lower() not in skipped_dirs), key=str.lower)
        for filename in sorted(files, key=str.lower):
            visited += 1
            if visited > max_files:
                return (xml_paths, json_paths)
            low = filename.lower()
            candidate = Path(current_root) / filename
            if low in xml_names:
                xml_paths.append(candidate)
            elif low in json_names:
                json_paths.append(candidate)
    return (xml_paths, json_paths)


def load_coverage(project_root: str | Path) -> dict[str, CoverageFile]:
    """Load coverage from known locations, returning rel_path -> CoverageFile."""
    root = Path(project_root).resolve()
    if not root.exists():
        return {}

    out: dict[str, CoverageFile] = {}

    # PHPUnit Clover XML candidates.
    php_candidates = [
        "clover.xml",
        "coverage.xml",
        "build/logs/clover.xml",
        "build/logs/coverage.xml",
        "coverage/clover.xml",
        "coverage/coverage.xml",
    ]
    discovered_xml, discovered_json = _discover_coverage_artifacts(root)
    clover_paths = [
        path
        for candidate in php_candidates
        if (path := _first_existing(root, [candidate])) is not None
    ]
    for clover_path in dict.fromkeys([*clover_paths, *discovered_xml]):
        out.update(_parse_phpunit_clover_xml(root, clover_path))

    # Jest coverage summary candidates.
    jest_candidates = [
        "coverage/coverage-summary.json",
    ]
    jest_paths = [
        path
        for candidate in jest_candidates
        if (path := _first_existing(root, [candidate])) is not None
    ]
    for jest_path in dict.fromkeys([*jest_paths, *discovered_json]):
        # Prefer Jest for JS/TS; for collisions, keep the higher pct as a safe default.
        jest_map = _parse_jest_coverage_summary(root, jest_path)
        for k, v in jest_map.items():
            if k not in out:
                out[k] = v
            else:
                try:
                    if v.pct > out[k].pct:
                        out[k] = v
                except Exception:
                    pass

    return out
