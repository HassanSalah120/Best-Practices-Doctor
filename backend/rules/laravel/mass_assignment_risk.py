"""
Mass Assignment Risk Rule

Detects common mass-assignment anti-patterns like:
  Model::create($request->all())
  $model->update($request->all())

This is heuristic-based and uses AST-extracted call_sites (Tree-sitter primary).
"""
from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, Severity
from schemas.metrics import MethodMetrics


class MassAssignmentRiskRule(Rule):
    id = "mass-assignment-risk"
    name = "Mass Assignment Risk"
    description = "Detects Model::create/update/fill with $request->all() (mass assignment risk)"
    category = Category.DATA_INTEGRITY
    default_severity = Severity.HIGH
    applicable_project_types = [
        "laravel_blade",
        "laravel_inertia_react",
        "laravel_inertia_vue",
        "laravel_api",
        "laravel_livewire",
    ]
    severity_weight = 0
    confidence = 'medium'
    fix_suggestion = 'Remove the mass assignment risk risk and enforce the relevant Laravel/React security control at the boundary. Add a regression test that proves unsafe input or configuration is rejected.'
    examples = {}
    priority = 1
    group = 'Security Hardening'
    applies_to = ['model']
    references = ['OWASP A05:2021 - Security Misconfiguration']
    related_rules = []
    false_positive_notes = ''
    detection_type = 'ast'
    analysis_cost = 'medium'
    auto_fixable = False
    tags = {'domain': 'laravel', 'type': 'security', 'concern': 'mass-assignment'}

    def analyze(
        self,
        facts: Facts,
        metrics: dict[str, MethodMetrics] | None = None,
    ) -> list[Finding]:
        findings: list[Finding] = []

        import re

        for m in facts.methods:
            hits: list[str] = []
            for c in m.call_sites or []:
                lc = c.lower()
                if "->all(" not in lc:
                    continue
                if not re.search(r"\$request\b|request\s*\(", lc):
                    continue

                # Service delegation on $this->service->create(...) is layered architecture, not model mass-assignment
                if re.search(r"\$this->[a-zA-Z_]\w*->\s*(?:create|update|fill|insert)\s*\(", c):
                    continue

                # Must actually pass $request->all() to Eloquent create/update/fill/insert
                if not re.search(
                    r"(?:[A-Z][A-Za-z0-9_]*::|\$(?!this\b)[a-zA-Z_]\w*->)\s*(?:create|update|fill|insert)\s*\([^)]*(?:\$request|request\s*\()\s*->\s*(?:(?:json\s*\(\s*\)\s*->\s*)?all|input|post)\s*\(",
                    c,
                    re.IGNORECASE,
                ):
                    continue

                hits.append(c.strip())

            if not hits:
                continue

            sample = hits[0]
            if len(sample) > 140:
                sample = sample[:137] + "..."

            ctx = m.method_fqn
            findings.append(
                self.create_finding(
                    title="Potential mass assignment risk",
                    context=ctx,
                    file=m.file_path,
                    line_start=m.line_start,
                    line_end=m.line_end,
                    description=(
                        "Detected create/update/fill using `$request->all()` which can enable mass assignment of "
                        "unexpected attributes. "
                        f"Example: `{sample}`."
                    ),
                    why_it_matters=(
                        "Mass assignment vulnerabilities can allow attackers to set sensitive fields (e.g., `is_admin`) "
                        "if models are not properly guarded. Explicit whitelisting is safer and easier to review."
                    ),
                    suggested_fix=(
                        "1. Validate input and use `$request->validated()` (FormRequest)\n"
                        "2. Whitelist fields: `$request->only(['field1', 'field2'])`\n"
                        "3. Ensure models define `$fillable` (or use `$guarded = []` only with care)\n"
                        "4. Consider DTOs to make allowed fields explicit"
                    ),
                    tags=["security", "mass-assignment", "laravel", "validation"],
                    confidence=0.7,
                ),
            )

        return findings

