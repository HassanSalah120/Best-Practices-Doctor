"""Strict-mode advisory for raw SQL boundaries.

Raw SQL is not inherently unsafe. Injection defects belong to the separate
``sql-injection-risk`` rule, which requires evidence that dynamic values affect
SQL structure. This rule exists only to make deliberate raw-query boundaries
visible during a strict maintainability review.
"""

from collections import defaultdict

from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.metrics import MethodMetrics


class RawSqlRule(Rule):
    id = "raw-sql"
    name = "Raw SQL Boundary"
    description = "Identifies raw query boundaries for portability and maintainability review"
    category = Category.MAINTAINABILITY
    default_severity = Severity.LOW
    default_classification = FindingClassification.ADVISORY
    applicable_project_types: list[str] = []  # all
    severity_weight = 0
    confidence = "medium"
    fix_suggestion = (
        "Keep justified raw SQL parameterized, isolated behind a query/repository boundary, "
        "and covered by integration tests. Use the query builder when it improves clarity or portability."
    )
    examples = {}
    priority = 4
    group = "Data Access"
    applies_to = ["php-class", "php-function"]
    references = []
    related_rules = ["sql-injection-risk"]
    false_positive_notes = (
        "Parameterized raw SQL is not a vulnerability. This low-priority advisory is intended for strict "
        "architecture reviews; the security rule separately reports proven dynamic SQL construction."
    )
    detection_type = "ast"
    analysis_cost = "low"
    auto_fixable = False
    tags = {"domain": "php", "type": "quality", "concern": "raw-sql-boundary"}

    def analyze(
        self,
        facts: Facts,
        metrics: dict[str, MethodMetrics] | None = None,
    ) -> list[Finding]:
        findings: list[Finding] = []
        findings_per_file: dict[str, int] = defaultdict(int)
        seen: set[tuple[str, int, str]] = set()
        max_per_file = max(1, int(self.get_threshold("max_findings_per_file", 3) or 3))

        for q in facts.queries:
            chain = (q.method_chain or "").lower()
            is_db = q.model is None and chain.split("->", 1)[0] in {"table", "select", "statement", "raw"}
            if not is_db and not q.is_raw:
                continue

            # Only flag truly raw-ish DB calls; query builder `DB::table()` alone isn't raw SQL.
            if chain.startswith("table") and not q.is_raw:
                continue
            key = (q.file_path, q.line_number, chain)
            if key in seen or findings_per_file[q.file_path] >= max_per_file:
                continue
            seen.add(key)
            findings_per_file[q.file_path] += 1

            ctx = f"{q.method_name}:{q.model or 'DB'}:{q.method_chain or ''}"
            findings.append(
                self.create_finding(
                    title="Review raw SQL boundary",
                    context=ctx,
                    file=q.file_path,
                    line_start=q.line_number,
                    description=(
                        f"Detected raw SQL usage: `{q.model or 'DB'}::{q.method_chain}`. "
                        "This is an architecture review signal, not evidence of SQL injection."
                    ),
                    why_it_matters=(
                        "Raw queries can be harder to compose, port, and test than query-builder code. "
                        "They can still be the clearest or fastest implementation when deliberately isolated."
                    ),
                    suggested_fix=(
                        "1. Keep all dynamic values parameterized\n"
                        "2. Retain the raw query when it is clearer or required for database-specific behavior\n"
                        "3. Otherwise prefer Eloquent/query builder for composability\n"
                        "4. Isolate intentional raw SQL in a repository/query object and add integration tests"
                    ),
                    tags=["maintainability", "sql", "database", "portability"],
                    confidence=0.72,
                    evidence_signals=[
                        f"query_kind={q.method_chain or 'raw'}",
                        "dynamic_input_proven=false",
                        "security_classification=false",
                    ],
                ),
            )

        return findings

