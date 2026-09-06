"""
Long Method Rule
Flags methods that exceed reasonable length.
"""
from analysis.method_semantics import (
    executable_control_count,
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
    confidence = 'low'
    fix_suggestion = 'Move the long method detection responsibility into the appropriate service, action, repository, or boundary object. Keep controllers and UI components focused on orchestration only.'
    examples = {}
    priority = 4
    group = 'Architecture Integrity'
    applies_to = ['php-class', 'php-function']
    references = []
    related_rules = []
    false_positive_notes = 'This is a heuristic/style signal and may be acceptable when the team has an explicit convention for this pattern.'
    detection_type = 'ast'
    analysis_cost = 'medium'
    auto_fixable = False
    tags = {'domain': 'php', 'type': 'architecture', 'concern': 'long-method'}
    """
    Detects methods that are too long.

    Long methods typically:
    - Do too many things (SRP violation)
    - Are hard to understand
    - Are hard to test
    """

    id = "long-method"
    name = "Long Method Detection"
    description = "Flags methods exceeding recommended length"
    category = Category.COMPLEXITY
    default_severity = Severity.LOW

    def analyze(
        self,
        facts: Facts,
        metrics: dict[str, MethodMetrics] | None = None,
    ) -> list[Finding]:
        findings = []

        # Backwards/forwards compatible threshold keys.
        max_lines = self.get_threshold("max_lines", self.get_threshold("max_loc", 30))

        for method in facts.methods:
            if method.loc > max_lines:
                source = read_method_source(facts, method)
                if source:
                    if is_declarative_data_assembly(source, (metrics or {}).get(method.method_fqn)):
                        continue
                    if semantic_line_count(source) <= int(max_lines) and executable_control_count(source) <= 4:
                        continue
                if self._is_mildly_over_threshold_but_still_simple(method, max_lines, metrics or {}):
                    continue
                findings.append(self._create_finding(method, max_lines))

        return findings

    @staticmethod
    def _is_mildly_over_threshold_but_still_simple(
        method: MethodInfo,
        threshold: int,
        metrics: dict[str, MethodMetrics],
    ) -> bool:
        if int(method.loc) >= int(threshold) + 20:
            return False

        mm = metrics.get(method.method_fqn)
        if not mm:
            return False

        cyclomatic = int(getattr(mm, "cyclomatic_complexity", 0) or 0)
        cognitive = int(getattr(mm, "cognitive_complexity", 0) or 0)
        conditionals = int(getattr(mm, "conditional_count", 0) or 0)
        loops = int(getattr(mm, "loop_count", 0) or 0)
        queries = int(getattr(mm, "query_count", 0) or 0)
        validations = int(getattr(mm, "validation_count", 0) or 0)
        business_signal = bool(getattr(mm, "has_business_logic", False))

        return (
            cyclomatic <= 4
            and cognitive <= 5
            and conditionals <= 2
            and loops == 0
            and queries <= 1
            and validations <= 1
            and not business_signal
        )

    def _create_finding(self, method: MethodInfo, threshold: int) -> Finding:
        """Create finding for long method."""
        # Score impact is proportional to how far over the threshold the method is (bounded 1..10).
        exceed = int(method.loc) - int(threshold)
        impact = max(1, min(10, (exceed + 9) // 10))

        finding = self.create_finding(
            title="Methods should be short and focused",
            context=method.method_fqn,
            file=method.file_path,
            line_start=method.line_start,
            line_end=method.line_end,
            description=(
                f"Method `{method.name}` has {method.loc} lines "
                f"(recommended max: {threshold}). Consider breaking it down."
            ),
            why_it_matters=(
                "Long methods are harder to read, test, and maintain. "
                "They typically do too many things, violating the Single Responsibility Principle. "
                "Shorter methods are more reusable and easier to name descriptively."
            ),
            suggested_fix=(
                "1. Identify logical sections within the method\n"
                "2. Extract each section into a well-named private method\n"
                "3. The main method should read like a high-level summary\n"
                "4. Each extracted method should do one thing"
            ),
            code_example=self._generate_example(method.name),
            tags=["srp", "refactor", "readability"],
        )

        finding.score_impact = int(impact)
        return finding

    def _generate_example(self, method_name: str) -> str:
        """Generate refactoring example."""
        return f"""// Before (50+ lines)
public function {method_name}()
{{
    // validate input (10 lines)
    // fetch data (15 lines)
    // process data (20 lines)
    // save results (10 lines)
}}

// After (clear structure)
public function {method_name}()
{{
    $input = $this->validateInput();
    $data = $this->fetchData($input);
    $result = $this->processData($data);
    return $this->saveResults($result);
}}"""
