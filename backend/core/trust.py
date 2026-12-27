"""
Finding trust/explainability enrichment.

Adds human-facing trust messages:
- why_flagged
- why_not_ignored

This layer runs centrally after rule execution.
"""

from __future__ import annotations

from collections.abc import Callable

from schemas.finding import Finding, FindingClassification

_GUARDRAIL_RULES = {
    "god-class",
    "sensitive-response-cache-control-missing",
    "weak-password-policy-validation",
    "registration-missing-registered-event",
}


def _contributing_detectors(finding: Finding) -> list[str]:
    """Detector IDs folded into this finding (overlap losers + wrapper sources).

    Sorted, deduplicated, and excluding the finding's own rule ID so the UI
    can render them as expandable provenance on one finding.
    """
    metadata = getattr(finding, "metadata", {}) or {}
    contributors: list[str] = []
    if isinstance(metadata, dict):
        suppressed = metadata.get("suppressed_overlap_rules") or []
        if isinstance(suppressed, str):
            suppressed = [suppressed]
        contributors.extend(str(item) for item in suppressed)
        source = metadata.get("source_rule_id")
        if source:
            contributors.append(str(source))
        for extra in metadata.get("source_rule_ids") or []:
            contributors.append(str(extra))
    own = str(getattr(finding, "rule_id", "") or "")
    return sorted({item.strip() for item in contributors if item and item.strip() and item.strip() != own})


def enrich_findings_with_trust(
    findings: list[Finding],
    *,
    confidence_floor_resolver: Callable[..., float] | None = None,
    profile_name: str = "startup",
    suppressed_count: int = 0,
    deduped_overlap_count: int = 0,
    filtered_by_confidence: int = 0,
) -> list[Finding]:
    """
    Mutates findings in-place with additive trust fields.
    Returns the same list for convenience.
    """
    resolver = confidence_floor_resolver or (lambda _: 0.0)

    for finding in findings:
        metadata = dict(getattr(finding, "metadata", {}) or {})
        decision_profile = metadata.get("decision_profile")
        if not isinstance(decision_profile, dict):
            decision_profile = {}

        signals = [str(s).strip() for s in (finding.evidence_signals or []) if str(s).strip()]
        top_signals = signals[:3]
        trigger_summary = str(
            decision_profile.get("decision_summary")
            or decision_profile.get("decision")
            or finding.description
            or "",
        ).strip()
        if len(trigger_summary) > 220:
            trigger_summary = trigger_summary[:217].rstrip() + "..."

        why_flagged = (
            f"Rule `{finding.rule_id}` matched at {finding.file}:{finding.line_start}. "
            f"Trigger: {trigger_summary or 'pattern and context match'}."
        )
        if top_signals:
            why_flagged += f" Signals: {', '.join(top_signals)}."

        contributors = _contributing_detectors(finding)
        if contributors:
            why_flagged += (
                f" Contributing detectors folded into this finding: "
                f"{', '.join(contributors)}."
            )

        classification = getattr(finding, "classification", FindingClassification.ADVISORY)
        try:
            # New resolvers return the exact floor used by RuleEngine,
            # including profile/classification handling where applicable.
            base_floor = float(resolver(finding.rule_id, classification) or 0.0)
        except TypeError:
            # Backwards-compatible custom resolvers are treated as already
            # effective. Re-applying a generic adjustment here previously made
            # the UX claim impossible comparisons such as 0.72 >= 0.73.
            base_floor = float(resolver(finding.rule_id) or 0.0)
        floor = max(0.0, min(1.0, base_floor))
        conf = float(getattr(finding, "confidence", 0.0) or 0.0)

        not_ignored_parts = [
            f"confidence check passed ({conf:.2f} >= {floor:.2f})",
            f"context/profile gate passed ({profile_name})",
            "suppression filter check passed (no matching suppression rule)",
            "overlap dedupe ranking retained this finding",
        ]
        if finding.rule_id in _GUARDRAIL_RULES:
            not_ignored_parts.append("rule has false-positive guardrail tests")
        if filtered_by_confidence > 0:
            not_ignored_parts.append(f"{filtered_by_confidence} low-confidence findings were filtered this run")
        if suppressed_count > 0:
            not_ignored_parts.append(f"{suppressed_count} findings were suppressed this run")
        if deduped_overlap_count > 0:
            not_ignored_parts.append(f"{deduped_overlap_count} overlapping findings were deduplicated")
        if contributors:
            not_ignored_parts.append(
                f"overlap collapse folded {len(contributors)} detector(s) into this finding"
            )

        why_not_ignored = "Not ignored because " + "; ".join(not_ignored_parts) + "."

        if not finding.why_flagged:
            finding.why_flagged = why_flagged
        if not finding.why_not_ignored:
            finding.why_not_ignored = why_not_ignored

        trust_payload = {
            "why_flagged": finding.why_flagged,
            "why_not_ignored": finding.why_not_ignored,
            "confidence": round(conf, 4),
            "confidence_floor": round(floor, 4),
            "top_evidence_signals": top_signals,
            "trigger_summary": trigger_summary,
            "profile": profile_name,
            "guardrail_rule": finding.rule_id in _GUARDRAIL_RULES,
            "contributing_detectors": contributors,
            "suppressed_count_in_run": int(suppressed_count),
            "deduped_overlap_count_in_run": int(deduped_overlap_count),
            "filtered_by_confidence_in_run": int(filtered_by_confidence),
        }
        metadata["trust"] = trust_payload
        finding.metadata = metadata

    return findings
