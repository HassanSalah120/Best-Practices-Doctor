"""
High Coupling Class Rule

Flags classes with too many outgoing dependencies in the App\\* namespace.
"""

from __future__ import annotations

from analysis.dependency_graph import get_dependency_graph
from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, Severity
from schemas.metrics import MethodMetrics


class HighCouplingClassRule(Rule):
    id = "high-coupling-class"
    name = "High Coupling Class"
    description = "Detects classes that depend on too many other application classes"
    category = Category.ARCHITECTURE
    default_severity = Severity.MEDIUM
    applicable_project_types = [
        "laravel_blade",
        "laravel_inertia_react",
        "laravel_inertia_vue",
        "laravel_api",
        "laravel_livewire",
    ]
    severity_weight = 0
    confidence = 'medium'
    fix_suggestion = 'Move the high coupling class responsibility into the appropriate service, action, repository, or boundary object. Keep controllers and UI components focused on orchestration only.'
    examples = {}
    priority = 3
    group = 'Architecture Integrity'
    applies_to = ['php-class']
    references = []
    related_rules = []
    false_positive_notes = ''
    detection_type = 'ast'
    analysis_cost = 'medium'
    auto_fixable = False
    tags = {'domain': 'php', 'type': 'architecture', 'concern': 'high-coupling-class'}
    _PASSIVE_NAMESPACE_SEGMENTS = {"datatransfer", "dto", "dtos", "enums", "exceptions", "valueobjects"}
    _PASSIVE_CLASS_SUFFIXES = ("Data", "Dto", "Payload", "ValueObject")

    def analyze(
        self,
        facts: Facts,
        metrics: dict[str, MethodMetrics] | None = None,
    ) -> list[Finding]:
        g = get_dependency_graph(facts)
        max_outgoing = int(self.get_threshold("max_outgoing", 12))

        classes_by_fqcn = {c.fqcn.lstrip("\\"): c for c in facts.classes if c.fqcn}
        app_nodes = {fqcn for fqcn in g.nodes if fqcn.startswith("App\\")}
        if not app_nodes:
            return []

        findings: list[Finding] = []
        for n in sorted(app_nodes):
            # Skip service providers - they are intentionally high-coupling by design
            if "ServiceProvider" in n or n.startswith("App\\Providers"):
                continue

            raw_deps = sorted(d for d in g.outgoing.get(n, set()) if d in app_nodes)
            deps = [d for d in raw_deps if not self._is_passive_dependency(d)]
            if len(deps) <= max_outgoing:
                continue

            c = classes_by_fqcn.get(n)
            if c and self._is_bounded_persistence_coordinator(c, deps, facts, metrics or {}):
                continue
            file_path = c.file_path if c else ""
            line_start = c.line_start if c else 1
            dep_preview = "\n".join(f"- {d}" for d in deps[:20]) + ("\n- ..." if len(deps) > 20 else "")

            findings.append(
                self.create_finding(
                    title="Class has high coupling",
                    context=n,
                    file=file_path,
                    line_start=line_start,
                    line_end=c.line_end if c else None,
                    description=(
                        f"Class `{n}` has {len(deps)} behavioral outgoing dependencies to other App\\* classes "
                        f"(threshold: {max_outgoing}).\n\nDependencies:\n{dep_preview}"
                    ),
                    why_it_matters=(
                        "Highly coupled classes are harder to test and refactor because changes ripple across many "
                        "collaborators. High coupling often indicates missing abstractions or mixed responsibilities."
                    ),
                    suggested_fix=(
                        "1. Split responsibilities into smaller classes (Services for workflows, Actions for steps)\n"
                        "2. Introduce interfaces to depend on contracts, not concretes\n"
                        "3. Extract data access into repositories/query objects\n"
                        "4. Consider events to decouple side effects"
                    ),
                    related_files=[],
                    related_methods=deps,  # evidence: dependencies
                    tags=["architecture", "coupling"],
                    confidence=0.6,
                    evidence_signals=[
                        f"behavioral_dependencies={len(deps)}",
                        f"raw_dependencies={len(raw_deps)}",
                        f"passive_data_dependencies={len(raw_deps) - len(deps)}",
                    ],
                ),
            )

        return findings

    @staticmethod
    def _is_bounded_persistence_coordinator(cls, deps: list[str], facts: Facts, metrics: dict[str, MethodMetrics]) -> bool:
        """Recognize an intentional aggregate persistence/lifecycle boundary.

        Such a boundary references many records because it must reset or move
        an aggregate atomically. The safe shape is an implemented contract,
        dependencies dominated by persistence models, few injected behavioral
        collaborators, and a small set of bounded methods. This is based on the
        collaboration graph, not on class or directory naming.
        """
        if not (cls.implements or []):
            return False
        persistence_deps = [dep for dep in deps if "\\Models\\" in f"\\{dep}\\"]
        if not persistence_deps or len(persistence_deps) / len(deps) < 0.75:
            return False

        class_methods = [
            method
            for method in facts.methods
            if (
                (method.class_fqcn and method.class_fqcn == cls.fqcn)
                or (method.file_path == cls.file_path and method.class_name == cls.name)
            )
        ]
        constructor = next((method for method in class_methods if method.name == "__construct"), None)
        injected = len(constructor.parameters or []) if constructor else 0
        if injected > 2:
            return False

        public_methods = [
            method
            for method in class_methods
            if str(method.visibility or "public").lower() == "public" and not method.name.startswith("__")
        ]
        if not public_methods or len(public_methods) > 12:
            return False
        locs = [
            int(method.loc or max(0, int(method.line_end or 0) - int(method.line_start or 0) + 1))
            for method in public_methods
        ]
        if max(locs, default=0) > 60 or sum(locs) / len(locs) > 28:
            return False

        complex_methods = 0
        for method in public_methods:
            mm = metrics.get(method.method_fqn)
            if mm and (
                int(getattr(mm, "cyclomatic_complexity", 0) or 0) > 10
                or int(getattr(mm, "cognitive_complexity", 0) or 0) > 15
            ):
                complex_methods += 1
        return complex_methods <= 1

    @classmethod
    def _is_passive_dependency(cls, fqcn: str) -> bool:
        """Data contracts and exception types do not represent collaboration.

        They still appear in the dependency graph, but counting them exactly
        like services, models, or gateways systematically penalizes builders
        and mapping boundaries.
        """
        parts = [part for part in str(fqcn or "").strip("\\").split("\\") if part]
        if not parts:
            return False
        if any(part.lower() in cls._PASSIVE_NAMESPACE_SEGMENTS for part in parts[:-1]):
            return True
        return parts[-1].endswith(cls._PASSIVE_CLASS_SUFFIXES)
