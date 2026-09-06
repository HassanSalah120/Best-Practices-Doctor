"""Review repeated low-level inserts in bulk-processing code."""
from __future__ import annotations

import re

from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.metrics import MethodMetrics


class BulkInsertMissingRule(Rule):
    id = "bulk-insert-missing"
    name = "Repeated Low-Level Insert"
    description = "Detects direct query-builder inserts inside simple loops in import/sync/seed contexts"
    category = Category.PERFORMANCE
    default_severity = Severity.MEDIUM
    default_classification = FindingClassification.ADVISORY
    type = "regex"
    regex_file_extensions = [".php"]
    severity_weight = 3
    confidence = "medium"
    fix_suggestion = "Measure the workload. If per-row behavior is unnecessary, collect validated rows and insert them in bounded batches inside a transaction. Do not bypass required Eloquent events or mutators."
    examples = {}
    priority = 3
    group = "PHP Quality"
    applies_to = ["job", "command", "seeder", "service"]
    references = []
    related_rules = []
    false_positive_notes = "Eloquent create/save calls are not flagged because replacing them with insert can change behavior. Branching, exception handling, and unknown request handlers are excluded."
    detection_type = "regex"
    analysis_cost = "medium"
    auto_fixable = False
    tags = {"domain": "php", "type": "performance", "concern": "database"}

    _LOOP = re.compile(r"\b(?:foreach|for|while)\s*\([^)]*\)\s*\{")
    _LOW_LEVEL_INSERT = re.compile(r"\b(?:DB::insert\s*\(|DB::table\s*\([^)]*\)\s*->\s*insert\s*\()", re.IGNORECASE)
    _BULK_CONTEXT = re.compile(r"(?:import|sync|migrat|seed|backfill|batch|bulk|ingest)", re.IGNORECASE)

    def analyze(self, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        return []

    def analyze_regex(self, file_path: str, content: str, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        normalized = file_path.replace("\\", "/").lower()
        known_bulk_file = any(token in normalized for token in ("/jobs/", "/commands/", "/seeders/", "/migrations/")) or bool(self._BULK_CONTEXT.search(normalized))
        if not known_bulk_file and not self._BULK_CONTEXT.search(content):
            return []
        findings: list[Finding] = []
        for match in self._LOOP.finditer(content):
            body, _end = self._balanced_body(content, match.end() - 1)
            if not body or re.search(r"\b(?:if|switch|try|catch)\b", body) or not self._LOW_LEVEL_INSERT.search(body):
                continue
            line = content.count("\n", 0, match.start()) + 1
            findings.append(self.create_finding(
                title="Bulk-processing loop performs repeated low-level inserts",
                context=f"{file_path}:{line}",
                file=file_path,
                line_start=line,
                description="A simple import/sync-style loop performs a direct query-builder insert for each iteration.",
                why_it_matters="For large inputs this creates avoidable database round trips, but batching is only safe if per-row behavior is not required.",
                suggested_fix=self.fix_suggestion,
                confidence=0.84,
                tags=["php", "performance", "database", "bulk-processing"],
                evidence_signals=["bulk_context=true", "low_level_insert_in_loop=true", "eloquent_events_bypass_recommended=false"],
            ))
        return findings[:1]

    @staticmethod
    def _balanced_body(text: str, opening: int) -> tuple[str, int]:
        depth = 0
        for index in range(opening, len(text)):
            if text[index] == "{": depth += 1
            elif text[index] == "}":
                depth -= 1
                if depth == 0: return text[opening + 1:index], index
        return "", opening
