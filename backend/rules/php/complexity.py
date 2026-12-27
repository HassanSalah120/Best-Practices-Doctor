"""
High Complexity Rule
Flags methods with high structural complexity, distinguishing deep cognitive/nested
difficulty from flat decision-path density.
"""
from __future__ import annotations

from analysis.method_semantics import (
    analyze_method_structure,
    is_declarative_data_assembly,
    read_method_source,
)
from rules.base import Rule
from schemas.facts import Facts, MethodInfo
from schemas.finding import Category, Finding, Severity
from schemas.metrics import MethodMetrics


class HighComplexityRule(Rule):
    severity_weight = 0
    confidence = "medium"
    fix_suggestion = (
        "1. Extract nested conditional blocks into well-named private methods\n"
        "2. Use early returns and guard clauses to minimize indentation\n"
        "3. Replace multi-branch conditionals with polymorphic strategies or lookup tables\n"
        "4. Write dedicated unit tests covering the extracted decision paths"
    )
    examples = {}
    priority = 3
    group = "PHP Quality"
    applies_to = ["php-class"]
    references = []
    related_rules = []
    false_positive_notes = "Flat decision paths with low cognitive nesting are downgraded to advisory."
    detection_type = "ast"
    analysis_cost = "medium"
    auto_fixable = False
    tags = {"domain": "php", "type": "quality", "concern": "high-complexity"}

    id = "high-complexity"
    name = "High Complexity Detection"
    description = "Flags methods with high cyclomatic or cognitive complexity"
    category = Category.COMPLEXITY
    default_severity = Severity.MEDIUM

    def analyze(
        self,
        facts: Facts,
        metrics: dict[str, MethodMetrics] | None = None,
    ) -> list[Finding]:
        findings: list[Finding] = []
        max_cyclomatic = self.get_threshold("max_cyclomatic", 10)

        if not metrics:
            return findings

        for method_fqn, method_metrics in metrics.items():
            if method_metrics.cyclomatic_complexity <= max_cyclomatic:
                continue

            method = next(
                (m for m in facts.methods if m.method_fqn == method_fqn),
                None,
            )
            if not method:
                continue

            # Skip middleware classes - they often have legitimate pipeline complexity
            if self._is_middleware(method, facts):
                continue

            source = read_method_source(facts, method)
            structure = analyze_method_structure(source, method, method_metrics) if source else None

            # 1. Pure Declarative Assembly Suppression
            if structure and structure.is_declarative_assembly:
                continue
            if source and is_declarative_data_assembly(source, method_metrics):
                continue

            # 2. FormRequest Validation Wiring: rules() or withValidator()
            normalized_path = str(method.file_path or "").replace("\\", "/").lower()
            if "/requests/" in normalized_path and method.name in ("rules", "withValidator"):
                if method_metrics.cognitive_complexity <= 8 and getattr(method_metrics, "loop_count", 0) <= 1:
                    continue

            cc = int(method_metrics.cyclomatic_complexity)
            cog = int(method_metrics.cognitive_complexity)
            nesting = int(getattr(method_metrics, "nesting_depth", 0) or 0)
            loops = int(getattr(method_metrics, "loop_count", 0) or 0)
            conds = int(getattr(method_metrics, "conditional_count", 0) or 0)
            active_expr = structure.active_expression_count if structure else 15

            # 3. Exhaustive Multi-Dimensional Decision Ladder
            severity: Severity | None = None
            classification: str = ""

            # Tier 1: Genuine Structural / Mental Complexity (HIGH)
            if cog >= 15:
                severity = Severity.HIGH
                classification = "high_cognitive_difficulty"
            elif nesting >= 4 and conds >= 4:
                severity = Severity.HIGH
                classification = "deep_nesting_complexity"
            elif cc >= 16 and cog >= 12:
                severity = Severity.HIGH
                classification = "high_cyclomatic_and_cognitive"
            elif cc >= 16 and nesting >= 3:
                severity = Severity.HIGH
                classification = "high_cyclomatic_and_nesting"
            elif cc >= 20 and active_expr >= 25:
                severity = Severity.HIGH
                classification = "high_executable_complexity"

            # Tier 2: Moderate Path Density (MEDIUM)
            elif cc >= 21:
                severity = Severity.MEDIUM
                classification = "elevated_decision_paths"

            # Tier 3: Low Path Density Advisory (LOW) vs Moderate (MEDIUM)
            elif cc >= 11:
                if cog <= 10 and nesting <= 2 and loops <= 1:
                    severity = Severity.LOW
                    classification = "flat_path_density_advisory"
                else:
                    severity = Severity.MEDIUM
                    classification = "moderate_decision_paths"

            if severity is not None:
                findings.append(
                    self._create_finding(
                        method,
                        method_metrics,
                        max_cyclomatic,
                        severity,
                        classification,
                        structure.evidence if structure else {},
                    )
                )

        return findings

    def _create_finding(
        self,
        method: MethodInfo,
        metrics: MethodMetrics,
        threshold: int,
        severity: Severity,
        classification: str,
        evidence: dict,
    ) -> Finding:
        """Create finding for complexity with detailed diagnostic evidence."""
        cc = int(metrics.cyclomatic_complexity)
        cog = int(metrics.cognitive_complexity)
        nesting = int(getattr(metrics, "nesting_depth", 0) or 0)

        exceed = cc - int(threshold)
        impact = max(1, min(10, exceed if severity == Severity.HIGH else max(1, exceed // 3)))

        if severity == Severity.LOW:
            desc = (
                f"Method `{method.name}` has {cc} decision paths (threshold: {threshold}), but low nesting "
                f"(cognitive: {cog}, nesting: {nesting}). This indicates flat sequential branches rather than convoluted logic."
            )
            why = (
                f"A path count of {cc} requires {cc} test cases for full path coverage. "
                "Because structural nesting is low, refactoring is advisory unless further branches are added."
            )
        else:
            desc = (
                f"Method `{method.name}` has high structural complexity (cyclomatic: {cc}, cognitive: {cog}, "
                f"nesting: {nesting}; threshold: {threshold})."
            )
            why = (
                f"High complexity ({cc} paths, {cog} cognitive points) strongly correlates with defect density "
                "and makes code significantly harder to understand and verify."
            )

        finding = self.create_finding(
            title="High method complexity" if severity == Severity.HIGH else "Method complexity advisory",
            context=method.method_fqn,
            file=method.file_path,
            line_start=method.line_start,
            line_end=method.line_end,
            description=desc,
            why_it_matters=why,
            suggested_fix=self.fix_suggestion,
            code_example=self._generate_example(method.name),
            tags=["complexity", "refactor", "testability"],
            severity=severity,
        )

        finding.score_impact = impact
        finding.metadata["evidence"] = {
            "cyclomatic": cc,
            "cognitive": cog,
            "nesting": nesting,
            "classification": classification,
            "structural_evidence": evidence,
        }
        return finding

    def _generate_example(self, method_name: str) -> str:
        """Generate refactoring example."""
        return f"""// Before (deep nesting)
public function {method_name}($input)
{{
    if ($condition1) {{
        if ($condition2) {{
            // deep nesting
        }}
    }}
}}

// After (early return guard clauses)
public function {method_name}($input)
{{
    if (! $this->isValid($input)) {{
        return false;
    }}
    return $this->process($input);
}}"""

    def _is_middleware(self, method: MethodInfo, facts: Facts) -> bool:
        """Check if the method belongs to a middleware class."""
        if method.file_path:
            path_lower = method.file_path.lower()
            if "/middleware/" in path_lower or "\\middleware\\" in path_lower:
                return True

        if method.class_name and "middleware" in method.class_name.lower():
            return True

        for cls in facts.middleware:
            if cls.name == method.class_name or cls.fqcn == method.class_fqcn:
                return True

        return False
