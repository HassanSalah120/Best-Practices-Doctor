"""
Contract Suggestion Rule

Suggests injecting interfaces (contracts) instead of concrete classes.
"""
from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.metrics import MethodMetrics


class ContractSuggestionRule(Rule):
    severity_weight = 0
    confidence = 'low'
    fix_suggestion = 'Move the contract-based development responsibility into the appropriate service, action, repository, or boundary object. Keep controllers and UI components focused on orchestration only.'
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
    tags = {'domain': 'laravel', 'type': 'architecture', 'concern': 'contract-suggestion'}
    """
    Suggests using interfaces for dependency injection.

    Triggers when:
    - Concrete classes are type-hinted in constructors
    - Especially for Service or Repository classes
    """

    id = "contract-suggestion"
    name = "Contract-Based Development"
    description = "Suggests using Interfaces (Contracts) for dependency injection"
    category = Category.ARCHITECTURE
    default_severity = Severity.LOW
    default_classification = FindingClassification.ADVISORY
    applicable_project_types = ["laravel_api", "laravel_blade", "laravel_inertia_react", "laravel_inertia_vue"]

    def analyze(
        self,
        facts: Facts,
        metrics: dict[str, MethodMetrics] | None = None,
    ) -> list[Finding]:
        findings = []
        min_contracts = int(self.get_threshold("min_existing_contracts", 3) or 3)
        existing_contracts = [
            c for c in [*facts.contracts, *facts.classes]
            if str(c.fqcn or "").split("\\")[-1].endswith(("Interface", "Contract"))
        ]
        # Interfaces are a project convention, not a universal improvement for
        # every one-implementation service. Require established local adoption.
        if len(existing_contracts) < min_contracts:
            return []
        classes_by_fqcn = {str(c.fqcn or "").lstrip("\\"): c for c in facts.classes if c.fqcn}
        fqcn_by_basename = self._build_fqcn_by_basename(classes_by_fqcn)
        known_contracts = {
            str(c.fqcn or "").split("\\")[-1]
            for c in existing_contracts
            if str(c.fqcn or "").split("\\")[-1].endswith(("Interface", "Contract"))
        }

        # Analyze constructors
        for method in facts.methods:
            if method.name != "__construct":
                continue

            # Check constructor parameters for concrete type hints
            for param in method.parameters:
                parsed = self._parse_typed_param(param)
                if not parsed:
                    continue

                type_hint, var_name = parsed
                base = type_hint.split("\\")[-1]

                if not (base.endswith("Service") or base.endswith("Repository")):
                    continue
                if base.endswith("Interface") or base.endswith("Contract"):
                    continue
                if self._has_existing_contract(type_hint, classes_by_fqcn, fqcn_by_basename, known_contracts):
                    continue

                findings.append(self.create_finding(
                    title=f"Concrete dependency is inconsistent with the project's contract convention: {base}",
                    file=method.file_path,
                    line_start=method.line_start,
                    line_end=method.line_end,
                    description=(
                        f"Constructor parameter `{var_name}` is type-hinted with concrete class `{type_hint}`. "
                        f"This project already contains {len(existing_contracts)} contract types, so this dependency is inconsistent with that established convention."
                    ),
                    why_it_matters=(
                        "A contract is useful here only when the abstraction is part of the project's deliberate boundary design or supports multiple implementations."
                    ),
                    suggested_fix=f"Create `{base}Interface` and type-hint that instead.",
                    code_example=self._generate_example(base, var_name),
                    confidence=0.74,
                    tags=["architecture", "solid", "dependency-injection"],
                    evidence_signals=[f"existing_contracts={len(existing_contracts)}", f"concrete_dependency={base}"],
                ))

        return findings

    @staticmethod
    def _build_fqcn_by_basename(classes_by_fqcn: dict[str, object]) -> dict[str, str]:
        out: dict[str, str] = {}
        ambiguous: set[str] = set()
        for fqcn in classes_by_fqcn:
            base = fqcn.split("\\")[-1]
            if base in ambiguous:
                continue
            if base in out:
                out.pop(base, None)
                ambiguous.add(base)
                continue
            out[base] = fqcn
        return out

    def _has_existing_contract(
        self,
        type_hint: str,
        classes_by_fqcn: dict[str, object],
        fqcn_by_basename: dict[str, str],
        known_contracts: set[str],
    ) -> bool:
        normalized = str(type_hint or "").lstrip("\\")
        base = normalized.split("\\")[-1]
        resolved = classes_by_fqcn.get(normalized) or classes_by_fqcn.get(fqcn_by_basename.get(base, ""))
        if resolved and getattr(resolved, "implements", None):
            return True

        candidate_names = {
            f"{base}Interface",
            f"{base}Contract",
        }
        if base.endswith("Service"):
            root = base[: -len("Service")]
            candidate_names.update({f"{root}ServiceInterface", f"{root}ServiceContract"})
        if base.endswith("Repository"):
            root = base[: -len("Repository")]
            candidate_names.update({f"{root}RepositoryInterface", f"{root}RepositoryContract"})

        return any(name in known_contracts for name in candidate_names)

    def _parse_typed_param(self, raw: str) -> tuple[str, str] | None:
        """Parse `Type $var` from a constructor param string."""
        import re

        # Handles:
        # - "UserService $userService"
        # - "App\\Services\\UserService $svc"
        # - "private UserService $svc" (property promotion)
        # - "private readonly App\\Services\\UserService $svc"
        # - "?UserService $svc"
        # - "UserService|Foo $svc" (picks first non-null type)
        m = re.match(
            r"^\s*(?:(?:public|protected|private)\s+)?(?:readonly\s+)?(?P<type>[^\s]+)\s+(?P<var>\$\w+)\s*$",
            raw,
        )
        if not m:
            return None

        t = m.group("type").strip()
        v = m.group("var").strip()

        # Normalize union/nullable
        t = t.lstrip("?")
        if "|" in t:
            parts = [p for p in t.split("|") if p and p.lower() != "null"]
            if parts:
                t = parts[0].lstrip("?")

        return (t, v)

    def _generate_example(self, class_name: str, var_name: str) -> str:
        interface_name = f"{class_name}Interface"
        return f"""// Before: High Coupling
 public function __construct({class_name} {var_name})
{{
     $this->service = {var_name};
}}

// After: Low Coupling (Dependency Inversion)
public function __construct({interface_name} {var_name})
{{
    $this->service = {var_name};
}}
"""
