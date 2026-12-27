"""
Long Method Rule
Flags methods that perform excessive active procedural work,
distinguishing executable statements from declarative data structures.
"""
from __future__ import annotations

from analysis.method_semantics import (
    analyze_method_structure,
    is_declarative_data_assembly,
    read_method_source,
    semantic_line_count,
)
from rules.base import Rule
from schemas.facts import Facts, MethodInfo
from schemas.finding import Category, Finding, Severity
from schemas.metrics import MethodMetrics


class LongMethodRule(Rule):
    severity_weight = 0
    confidence = "medium"
    fix_suggestion = (
        "Break down large methods into focused, cohesive private methods or dedicated Action classes. "
        "Keep orchestration high-level and extract distinct business sub-tasks."
    )
    examples = {}
    priority = 4
    group = "Architecture Integrity"
    applies_to = ["php-class", "php-function"]
    references = []
    related_rules = []
    false_positive_notes = "Declarative array builders, DTO mappings, and linear orchestration with low active density are exempted."
    detection_type = "ast"
    analysis_cost = "medium"
    auto_fixable = False
    tags = {"domain": "php", "type": "architecture", "concern": "long-method"}

    id = "long-method"
    name = "Long Method Detection"
    description = "Flags methods exceeding recommended executable length and responsibility"
    category = Category.COMPLEXITY
    default_severity = Severity.LOW

    def analyze(
        self,
        facts: Facts,
        metrics: dict[str, MethodMetrics] | None = None,
    ) -> list[Finding]:
        findings: list[Finding] = []
        max_lines = self.get_threshold("max_lines", self.get_threshold("max_loc", 50))
        metrics_map = metrics or {}

        for method in facts.methods:
            if method.loc <= max_lines:
                continue

            source = read_method_source(facts, method)
            if not source:
                mm = metrics_map.get(method.method_fqn)
                if mm and int(method.loc) <= int(max_lines) + 20:
                    cyclomatic = int(getattr(mm, "cyclomatic_complexity", 0) or 0)
                    cognitive = int(getattr(mm, "cognitive_complexity", 0) or 0)
                    if cyclomatic <= 4 and cognitive <= 5:
                        continue
                findings.append(self._create_finding(method, max_lines, Severity.LOW, {}))
                continue

            method_metrics = metrics_map.get(method.method_fqn)
            structure = analyze_method_structure(source, method, method_metrics)

            # 1. Declarative Assembly Suppression:
            # DTO/Inertia props/array definitions with low active control flow
            if structure.is_declarative_assembly:
                continue
            if structure.declarative_ratio >= 0.70 and structure.active_expression_count <= 5 and structure.loop_count == 0:
                continue
            if is_declarative_data_assembly(source, method_metrics):
                continue

            # 2. Role-Calibrated Thresholds
            normalized_path = str(method.file_path or "").replace("\\", "/").lower()
            is_command = "/commands/" in normalized_path and method.name == "handle"
            is_form_request = "/requests/" in normalized_path and method.name in ("rules", "withValidator")

            decision_tier: Severity | None = None

            if is_command:
                # Artisan console commands naturally coordinate sequential CLI tasks
                if structure.executable_statement_count <= 25 and structure.cognitive <= 8 and structure.loop_count <= 1:
                    continue
                elif structure.executable_statement_count <= 45 and structure.cognitive <= 12:
                    decision_tier = Severity.LOW
                else:
                    decision_tier = Severity.HIGH

            elif is_form_request:
                # FormRequest validation rules/hook
                if structure.active_expression_count <= 12 and structure.cognitive <= 6:
                    continue
                elif structure.active_expression_count <= 22 and structure.cognitive <= 8:
                    decision_tier = Severity.LOW
                else:
                    decision_tier = Severity.HIGH

            else:
                # 3. General Methods Exhaustive Decision Ladder
                # a. Borderline simple methods (up to max_lines + 25) with low active density
                if (
                    structure.physical_loc <= int(max_lines) + 25
                    and structure.executable_statement_count <= 20
                    and structure.collaborator_count <= 3
                    and structure.cognitive <= 5
                    and structure.loop_count <= 1
                ):
                    continue

                # b. Dense procedural workflows (many active statements, collaborators, or mutations)
                if (
                    structure.executable_statement_count > 45
                    or structure.collaborator_count >= 7
                    or structure.side_effect_count >= 5
                    or structure.cognitive >= 14
                ):
                    decision_tier = Severity.HIGH

                # c. Moderate procedural methods
                elif structure.executable_statement_count > 25 or structure.physical_loc > int(max_lines) + 35:
                    decision_tier = Severity.MEDIUM

                # d. Borderline methods exceeding threshold
                elif structure.physical_loc > int(max_lines):
                    decision_tier = Severity.LOW

            if decision_tier is not None:
                findings.append(self._create_finding(method, max_lines, decision_tier, structure.evidence))

        return findings

    def _create_finding(
        self,
        method: MethodInfo,
        threshold: int,
        severity: Severity,
        evidence: dict,
    ) -> Finding:
        """Create finding for long method with structural evidence."""
        exceed = int(method.loc) - int(threshold)
        impact = max(1, min(10, (exceed + 9) // 10))

        exec_statements = evidence.get("executable_statement_count", "N/A")
        collaborators = evidence.get("collaborator_count", 0)

        finding = self.create_finding(
            title="Methods should be short and focused",
            context=method.method_fqn,
            file=method.file_path,
            line_start=method.line_start,
            line_end=method.line_end,
            description=(
                f"Method `{method.name}` has {method.loc} lines ({exec_statements} executable statements, "
                f"{collaborators} collaborators; recommended max: {threshold}). Consider breaking it down."
            ),
            why_it_matters=(
                "Long methods are harder to read, test, and maintain. "
                "They typically perform too many distinct operations, violating the Single Responsibility Principle. "
                "Extracting cohesive sections into focused private methods or actions improves testability."
            ),
            suggested_fix=(
                "1. Identify logical phases within the method\n"
                "2. Extract distinct sub-tasks into dedicated private methods or Action classes\n"
                "3. Keep the main method reading as a concise, high-level orchestration\n"
                "4. Add unit tests covering the extracted units"
            ),
            tags=["srp", "refactor", "readability", "maintainability"],
            severity=severity,
        )

        finding.score_impact = impact
        finding.metadata["evidence"] = evidence
        return finding
