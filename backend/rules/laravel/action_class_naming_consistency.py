"""
Action Class Naming Consistency Rule.

Mixed-style mode: emits only when both `*Action` and non-suffixed action class
names coexist in the same semantically identified action namespace.
"""

from __future__ import annotations

from collections import defaultdict

from core.project_recommendations import recommendation_context_tags
from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.metrics import MethodMetrics


class ActionClassNamingConsistencyRule(Rule):
    id = "action-class-naming-consistency"
    name = "Action Class Naming Consistency"
    description = "Detects mixed action class naming within an established action namespace"
    category = Category.ARCHITECTURE
    default_severity = Severity.LOW
    default_classification = FindingClassification.ADVISORY
    applicable_project_types = [
        "laravel_blade",
        "laravel_inertia_react",
        "laravel_inertia_vue",
        "laravel_api",
        "laravel_livewire",
    ]
    severity_weight = 0
    confidence = 'low'
    fix_suggestion = 'Move the action class naming consistency responsibility into the appropriate service, action, repository, or boundary object. Keep controllers and UI components focused on orchestration only.'
    examples = {}
    priority = 4
    group = 'Architecture Integrity'
    applies_to = ['service']
    references = []
    related_rules = []
    false_positive_notes = 'This is a heuristic/style signal and may be acceptable when the team has an explicit convention for this pattern.'
    detection_type = 'ast'
    analysis_cost = 'medium'
    auto_fixable = False
    tags = {'domain': 'laravel', 'type': 'architecture', 'concern': 'action-class-naming'}

    def analyze(
        self,
        facts: Facts,
        metrics: dict[str, MethodMetrics] | None = None,
    ) -> list[Finding]:
        findings: list[Finding] = []
        max_findings_per_file = max(1, int(self.get_threshold("max_findings_per_file", 20) or 20))
        emitted = 0
        by_scope: dict[str, list] = defaultdict(list)
        suffixed_namespaces = {
            self._class_namespace(cls).lower()
            for cls in facts.classes
            if str(cls.name or "").endswith("Action") and self._class_namespace(cls)
        }
        for cls in facts.classes:
            scope = self._action_scope(cls)
            namespace = self._class_namespace(cls).lower()
            if not scope and namespace in suffixed_namespaces:
                scope = namespace
            if scope:
                by_scope[scope].append(cls)

        for scope, action_classes in sorted(by_scope.items()):
            suffix_classes = [cls for cls in action_classes if str(cls.name or "").endswith("Action")]
            non_suffix_classes = [cls for cls in action_classes if not str(cls.name or "").endswith("Action")]
            if not suffix_classes or not non_suffix_classes:
                continue
            suffix_count = len(suffix_classes)
            non_suffix_count = len(non_suffix_classes)
            for cls in non_suffix_classes:
                if emitted >= max_findings_per_file:
                    return findings

                decision_profile = {
                    "decision": "emit",
                    "decision_summary": (
                        f"Mixed action naming detected in {scope}: {suffix_count} suffixed and "
                        f"{non_suffix_count} non-suffixed action classes."
                    ),
                    "decision_reasons": [
                        f"action_scope={scope}",
                        f"suffix_count={suffix_count}",
                        f"non_suffix_count={non_suffix_count}",
                        "mixed_style_mode=true",
                    ],
                    "action_naming_mixed_style": True,
                }

                findings.append(
                    self.create_finding(
                    title="Action class naming is inconsistent",
                    context=cls.fqcn or cls.name,
                    file=cls.file_path,
                    line_start=int(cls.line_start or 1),
                    line_end=int(cls.line_end or 0) or None,
                    description=(
                        f"Action class `{cls.name}` does not use the `Action` suffix while this project "
                        "also contains suffixed action class names."
                    ),
                    why_it_matters=(
                        "Mixed naming conventions make action discovery and onboarding harder. "
                        "Consistent naming improves searchability and architectural clarity."
                    ),
                    suggested_fix=(
                        "Rename this class (and file) to use a consistent action suffix, for example:\n"
                        f"- `{cls.name}` -> `{cls.name}Action`\n"
                        "Then update references/imports accordingly."
                    ),
                    tags=["architecture", "actions", "naming", *recommendation_context_tags(facts)],
                    confidence=0.9,
                    evidence_signals=[
                        "action_naming_mixed_style=true",
                        f"action_scope={scope}",
                        f"suffix_count={suffix_count}",
                        f"non_suffix_count={non_suffix_count}",
                    ],
                    metadata={
                        "action_naming_mixed_style": True,
                        "action_scope": scope,
                        "suffix_count": suffix_count,
                        "non_suffix_count": non_suffix_count,
                        "decision_profile": decision_profile,
                    },
                    ),
                )
                emitted += 1

        return findings

    @staticmethod
    def _action_scope(cls) -> str:
        """Return a stable convention scope without requiring a default path."""

        namespace = ActionClassNamingConsistencyRule._class_namespace(cls)
        namespace_parts = [part for part in namespace.split("\\") if part]
        for index, part in enumerate(namespace_parts):
            if part.lower() in {"action", "actions", "usecase", "usecases"}:
                return "\\".join(namespace_parts[: index + 1]).lower()

        path_parts = [
            part
            for part in str(getattr(cls, "file_path", "") or "").replace("\\", "/").split("/")
            if part
        ]
        for index, part in enumerate(path_parts[:-1]):
            if part.lower() in {"action", "actions", "usecase", "usecases"}:
                return "/".join(path_parts[: index + 1]).lower()

        # A suffixed class establishes an action convention for custom roots
        # such as Domain\Billing\Workflows.
        if str(getattr(cls, "name", "") or "").endswith("Action") and namespace:
            return namespace.lower()
        return ""

    @staticmethod
    def _class_namespace(cls) -> str:
        namespace = str(getattr(cls, "namespace", "") or "").strip("\\")
        fqcn = str(getattr(cls, "fqcn", "") or "").strip("\\")
        if not namespace and "\\" in fqcn:
            namespace = fqcn.rsplit("\\", 1)[0]
        return namespace
