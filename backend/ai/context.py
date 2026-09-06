"""Build bounded, traceable evidence batches from a completed scan report."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .redaction import redact_payload, redact_source, source_file_is_sensitive


_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_CLASSIFICATION_RANK = {"vulnerability": 0, "defect": 0, "security": 0, "risk": 1, "advisory": 2}


def enum_text(value: object, default: str = "") -> str:
    return str(getattr(value, "value", value) or default).strip()


def finding_sort_key(finding: object) -> tuple[int, int, float, str, int]:
    severity = enum_text(getattr(finding, "severity", ""), "low").lower()
    classification = enum_text(getattr(finding, "classification", ""), "risk").lower()
    confidence = float(getattr(finding, "confidence", 0.0) or 0.0)
    return (
        _SEVERITY_RANK.get(severity, 5),
        _CLASSIFICATION_RANK.get(classification, 3),
        -confidence,
        str(getattr(finding, "file", "") or ""),
        int(getattr(finding, "line_start", 0) or 0),
    )


def finding_record(finding: object) -> dict[str, Any]:
    metadata = getattr(finding, "metadata", {})
    metadata = metadata if isinstance(metadata, dict) else {}
    metadata_context: dict[str, Any] = {}
    for key in (
        "page",
        "page_file",
        "route",
        "route_method",
        "route_uri",
        "render_props",
        "required_props",
        "missing_props",
        "related_files",
    ):
        if key not in metadata:
            continue
        value = metadata[key]
        serialized = json.dumps(value, ensure_ascii=False, default=str)
        metadata_context[key] = value if len(serialized) <= 2_000 else serialized[:2_000] + "...[truncated]"

    related_files: list[str] = []
    related_candidates: list[object] = [metadata.get("page_file")]
    raw_related = metadata.get("related_files")
    related_candidates.extend(raw_related if isinstance(raw_related, list) else [raw_related])
    primary_file = str(getattr(finding, "file", "") or "").replace("\\", "/")
    for candidate in related_candidates:
        normalized = str(candidate or "").strip().replace("\\", "/")
        if normalized and normalized != primary_file and normalized not in related_files:
            related_files.append(normalized)
    return {
        "fingerprint": str(getattr(finding, "fingerprint", "") or ""),
        "rule_id": str(getattr(finding, "rule_id", "") or ""),
        "file": str(getattr(finding, "file", "") or ""),
        "line": int(getattr(finding, "line_start", 0) or 0) or None,
        "line_end": int(getattr(finding, "line_end", 0) or 0) or None,
        "severity": enum_text(getattr(finding, "severity", ""), "unknown").lower(),
        "classification": enum_text(getattr(finding, "classification", ""), "risk").lower(),
        "category": enum_text(getattr(finding, "category", ""), "unknown").lower(),
        "confidence": round(float(getattr(finding, "confidence", 0.0) or 0.0), 3),
        "title": str(getattr(finding, "title", "") or "")[:300],
        "description": str(getattr(finding, "description", "") or "")[:1_000],
        "why_flagged": str(getattr(finding, "why_flagged", "") or "")[:1_000],
        "why_not_ignored": str(getattr(finding, "why_not_ignored", "") or "")[:1_000],
        "why_it_matters": str(getattr(finding, "why_it_matters", "") or "")[:1_000],
        "suggested_fix": str(getattr(finding, "suggested_fix", "") or "")[:1_000],
        "evidence_signals": [str(item)[:300] for item in list(getattr(finding, "evidence_signals", []) or [])[:10]],
        "rule_decision": str(metadata.get("rule_decision") or metadata.get("analysis_contract") or "")[:600],
        "metadata_context": metadata_context,
        "related_files": related_files,
    }


def sanitized_finding_record(finding: object) -> tuple[dict[str, Any], int]:
    record = finding_record(finding)
    replacements = 0
    for key in (
        "title",
        "description",
        "why_flagged",
        "why_not_ignored",
        "why_it_matters",
        "suggested_fix",
        "evidence_signals",
        "rule_decision",
        "metadata_context",
    ):
        record[key], count = redact_payload(record.get(key))
        replacements += count
    return record, replacements


@dataclass
class EvidenceBatch:
    findings: list[object]
    finding_records: list[dict[str, Any]]
    source_snippets: list[dict[str, Any]] = field(default_factory=list)
    semantic_contexts: dict[str, str] = field(default_factory=dict)
    source_files: set[str] = field(default_factory=set)
    source_snippets_omitted: int = 0
    redactions: int = 0


@dataclass
class EvidencePlan:
    batches: list[EvidenceBatch]
    selected_findings: list[object]
    omitted_findings: int
    source_files: set[str]
    source_snippets: int
    source_snippets_omitted: int
    redactions: int
    warnings: list[str]


def _safe_source_path(project_root: Path, relative_path: str) -> Path | None:
    try:
        candidate = (project_root / relative_path).resolve()
        candidate.relative_to(project_root)
        return candidate
    except (OSError, ValueError):
        return None


def _source_snippet(
    project_root: Path,
    record: dict[str, Any],
    *,
    radius: int = 24,
) -> tuple[dict[str, Any] | None, int, str | None]:
    relative_path = str(record.get("file") or "").replace("\\", "/")
    if not relative_path:
        return None, 0, "A finding had no source file location."
    if source_file_is_sensitive(relative_path):
        return None, 0, f"Sensitive source file was not uploaded: {relative_path}"
    source_path = _safe_source_path(project_root, relative_path)
    if source_path is None or not source_path.is_file():
        return None, 0, f"Source file could not be resolved: {relative_path}"
    try:
        lines = source_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None, 0, f"Source file could not be read: {relative_path}"

    finding_line = int(record.get("line") or 1)
    start = max(1, finding_line - radius)
    end = min(len(lines), finding_line + radius)
    numbered = "\n".join(f"{line_no:>5} | {lines[line_no - 1]}" for line_no in range(start, end + 1))
    redacted = redact_source(numbered)
    return (
        {
            "file": relative_path,
            "finding_fingerprints": [str(record.get("fingerprint") or "")],
            "start_line": start,
            "end_line": end,
            "content": redacted.text,
        },
        redacted.replacements,
        None,
    )


def _related_source_snippet(
    project_root: Path,
    relative_path: str,
    fingerprint: str,
) -> tuple[dict[str, Any] | None, int, str | None]:
    source_path = _safe_source_path(project_root, relative_path)
    if source_path is None or not source_path.is_file():
        return None, 0, f"Related source file could not be resolved: {relative_path}"
    if source_file_is_sensitive(relative_path):
        return None, 0, f"Sensitive related source file was not uploaded: {relative_path}"
    try:
        lines = source_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None, 0, f"Related source file could not be read: {relative_path}"
    export_line = next(
        (line_no for line_no, line in enumerate(lines, start=1) if "export default" in line),
        1,
    )
    return _source_snippet(
        project_root,
        {"file": relative_path, "line": export_line, "fingerprint": fingerprint},
        radius=48,
    )


def build_evidence_plan(
    report: object,
    *,
    include_source: bool,
    max_findings: int,
    batch_size: int = 8,
    max_source_chars_per_batch: int = 48_000,
) -> EvidencePlan:
    """Select findings deterministically and build a source-aware batch for each group."""

    all_findings = sorted(list(getattr(report, "findings", []) or []), key=finding_sort_key)
    selected = all_findings[:max_findings]
    project_root = Path(str(getattr(report, "project_path", "") or ".")).resolve()
    warnings: list[str] = []
    batches: list[EvidenceBatch] = []
    all_source_files: set[str] = set()
    total_snippets = 0
    total_omitted = 0
    total_redactions = 0

    for start in range(0, len(selected), max(1, batch_size)):
        group = selected[start : start + max(1, batch_size)]
        records: list[dict[str, Any]] = []
        record_redactions = 0
        for finding in group:
            record, redactions = sanitized_finding_record(finding)
            records.append(record)
            record_redactions += redactions
        batch = EvidenceBatch(findings=group, finding_records=records)
        batch.redactions += record_redactions
        source_chars = 0
        if include_source:
            debug = getattr(report, "analysis_debug", {})
            semantic_contexts = debug.get("analysis_contexts_by_file", {}) if isinstance(debug, dict) else {}
            for record in records:
                semantic_context = semantic_contexts.get(str(record.get("file") or "")) if isinstance(semantic_contexts, dict) else None
                semantic_file = str(record.get("file") or "").replace("\\", "/")
                if semantic_context and semantic_file not in batch.semantic_contexts:
                    serialized = json.dumps(semantic_context, ensure_ascii=False, default=str)[:2_500]
                    redacted_context = redact_source(serialized)
                    batch.semantic_contexts[semantic_file] = redacted_context.text
                    batch.redactions += redacted_context.replacements
                finding_file = str(record.get("file") or "").replace("\\", "/")
                finding_line = int(record.get("line") or 1)
                covering_snippet = next(
                    (
                        item
                        for item in batch.source_snippets
                        if item.get("file") == finding_file
                        and int(item.get("start_line") or 0) <= finding_line <= int(item.get("end_line") or 0)
                    ),
                    None,
                )
                fingerprint = str(record.get("fingerprint") or "")
                if covering_snippet is not None:
                    fingerprints = covering_snippet.setdefault("finding_fingerprints", [])
                    if isinstance(fingerprints, list):
                        fingerprints.append(fingerprint)
                else:
                    snippet, redactions, warning = _source_snippet(project_root, record)
                    if warning:
                        warnings.append(warning)
                    if snippet is None:
                        batch.source_snippets_omitted += 1
                    else:
                        snippet_chars = len(str(snippet.get("content") or ""))
                        if source_chars + snippet_chars > max_source_chars_per_batch:
                            batch.source_snippets_omitted += 1
                        else:
                            source_chars += snippet_chars
                            batch.source_snippets.append(snippet)
                            batch.source_files.add(str(snippet["file"]))
                            batch.redactions += redactions

                for related_file in list(record.get("related_files") or []):
                    existing_related = next(
                        (item for item in batch.source_snippets if item.get("file") == related_file),
                        None,
                    )
                    if existing_related is not None:
                        fingerprints = existing_related.setdefault("finding_fingerprints", [])
                        if isinstance(fingerprints, list) and fingerprint not in fingerprints:
                            fingerprints.append(fingerprint)
                        continue
                    related_snippet, related_redactions, related_warning = _related_source_snippet(
                        project_root,
                        str(related_file),
                        fingerprint,
                    )
                    if related_warning:
                        warnings.append(related_warning)
                    if related_snippet is None:
                        batch.source_snippets_omitted += 1
                        continue
                    related_chars = len(str(related_snippet.get("content") or ""))
                    if source_chars + related_chars > max_source_chars_per_batch:
                        batch.source_snippets_omitted += 1
                        continue
                    source_chars += related_chars
                    batch.source_snippets.append(related_snippet)
                    batch.source_files.add(str(related_snippet["file"]))
                    batch.redactions += related_redactions

        batches.append(batch)
        all_source_files.update(batch.source_files)
        total_snippets += len(batch.source_snippets)
        total_omitted += batch.source_snippets_omitted
        total_redactions += batch.redactions

    if len(all_findings) > len(selected):
        warnings.append(
            f"{len(all_findings) - len(selected)} finding(s) were outside the configured AI analysis limit."
        )
    if include_source and total_omitted:
        warnings.append(f"{total_omitted} source snippet(s) were unavailable, sensitive, or over the batch budget.")
    if total_redactions:
        warnings.append(f"Applied {total_redactions} credential or secret redaction(s) before upload.")

    return EvidencePlan(
        batches=batches,
        selected_findings=selected,
        omitted_findings=max(0, len(all_findings) - len(selected)),
        source_files=all_source_files,
        source_snippets=total_snippets,
        source_snippets_omitted=total_omitted,
        redactions=total_redactions,
        warnings=list(dict.fromkeys(warnings)),
    )
