"""Review unusually high Vite chunk warning thresholds.

This rule deliberately does not require ``manualChunks``. Vite/Rollup already
split dynamic imports and shared chunks; a manual vendor strategy needs bundle
evidence and is not a universal best practice.
"""
from __future__ import annotations

import re

from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.metrics import MethodMetrics


class ViteChunkConfigMissingRule(Rule):
    id = "vite-chunk-config-missing"
    name = "Vite Chunk Warning Threshold Review"
    description = "Detects unusually high chunk warning thresholds in dependency-heavy Vite projects"
    category = Category.PERFORMANCE
    default_severity = Severity.LOW
    default_classification = FindingClassification.ADVISORY
    type = "regex"
    regex_file_extensions = [".ts", ".js", ".mts", ".mjs"]
    severity_weight = 1
    confidence = "medium"
    fix_suggestion = "Inspect a production bundle before changing chunk strategy. Lower the warning threshold if it was raised only to silence actionable warnings."
    examples = {"bad": "build: { chunkSizeWarningLimit: 3000 }", "good": "build: { chunkSizeWarningLimit: 750 }"}
    priority = 3
    group = "Performance"
    applies_to = ["config"]
    references = ["Vite: Build Options"]
    related_rules = ["missing-route-code-splitting"]
    false_positive_notes = "A warning limit is not a measured bundle size; the finding is always advisory and requires a dependency-heavy project."
    detection_type = "regex"
    analysis_cost = "low"
    auto_fixable = False
    tags = {"domain": "react", "type": "performance", "concern": "bundle-chunks"}

    _VITE_CONFIG = re.compile(r"(?:^|/)vite\.config\.", re.IGNORECASE)
    _CHUNK_WARNING = re.compile(r"chunkSizeWarningLimit\s*[=:]\s*(\d+)")

    def analyze(self, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        return []

    def analyze_regex(self, file_path: str, content: str, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        norm = (file_path or "").replace("\\", "/").lower()
        if not self._VITE_CONFIG.search(norm):
            return []
        match = self._CHUNK_WARNING.search(content)
        if not match:
            return []
        limit = int(match.group(1))
        threshold = int(self.get_threshold("high_warning_limit_kb", 2000) or 2000)
        dependency_count = len(getattr(facts, "npm_packages", {}) or {})
        min_dependencies = int(self.get_threshold("min_dependencies", 20) or 20)
        if limit <= threshold or dependency_count < min_dependencies:
            return []
        line = content.count("\n", 0, match.start()) + 1
        return [self.create_finding(
            title="Vite chunk warning threshold may mask useful warnings",
            context=f"chunkSizeWarningLimit={limit}KB",
            file=file_path,
            line_start=line,
            description=f"The warning limit is {limit}KB in a project with {dependency_count} detected packages.",
            why_it_matters="This setting is not proof of a large bundle, but it can stop Vite from drawing attention to one.",
            suggested_fix=self.fix_suggestion,
            confidence=0.72,
            tags=["react", "vite", "performance", "bundle"],
            evidence_signals=[f"chunk_size_warning_limit={limit}", f"npm_package_count={dependency_count}", "measured_bundle_size=unknown"],
        )]
