"""Evidence-based route component code-splitting review."""
from __future__ import annotations

import re

from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.metrics import MethodMetrics


class MissingRouteCodeSplittingRule(Rule):
    id = "missing-route-code-splitting"
    name = "Many Static Route Components"
    description = "Detects actual router definitions that synchronously reference many imported route components"
    category = Category.PERFORMANCE
    default_severity = Severity.MEDIUM
    default_classification = FindingClassification.ADVISORY
    type = "regex"
    regex_file_extensions = [".js", ".jsx", ".ts", ".tsx"]
    severity_weight = 3
    confidence = "medium"
    fix_suggestion = "Measure the initial bundle. If route modules dominate it, convert selected heavy routes to the router/framework's supported lazy-loading API."
    examples = {"bad": "<Route path='/reports' element={<Reports/>}/>", "good": "const Reports = lazy(() => import('./Reports'))"}
    priority = 3
    group = "React Performance"
    applies_to = ["page", "route"]
    references = []
    related_rules = ["vite-chunk-config-missing"]
    false_positive_notes = "File paths and page-folder names are not used. A router API plus actual imported component references are required."
    detection_type = "regex"
    analysis_cost = "medium"
    auto_fixable = False
    tags = {"domain": "react", "type": "performance", "concern": "bundles"}

    _IMPORT = re.compile(r"^\s*import\s+(?P<name>[A-Z][\w$]*)\s+from\s+['\"](?P<source>[^'\"]+)['\"]", re.MULTILINE)
    _ROUTER_API = re.compile(r"<Route\b|createBrowserRouter\s*\(|useRoutes\s*\(|RouterProvider\b", re.IGNORECASE)
    _LAZY = re.compile(r"\b(?:React\.)?lazy\s*\(|\blazy\s*:\s*\(.*?import\s*\(", re.DOTALL)

    def analyze(self, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        return []

    def analyze_regex(self, file_path: str, content: str, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        if "@inertiajs" in content or "resolvePageComponent" in content or not self._ROUTER_API.search(content):
            return []
        imports = [(m.group("name"), m) for m in self._IMPORT.finditer(content)]
        route_components: list[tuple[str, re.Match[str]]] = []
        for name, match in imports:
            usage = re.compile(rf"(?:element\s*[:=]\s*\{{?\s*<{re.escape(name)}\b|Component\s*:\s*{re.escape(name)}\b|component\s*=\s*\{{\s*{re.escape(name)}\s*\}})")
            if usage.search(content):
                route_components.append((name, match))
        threshold = int(self.get_threshold("min_static_route_components", 8) or 8)
        if len(route_components) < threshold:
            return []
        first = route_components[0][1]
        line = content.count("\n", 0, first.start()) + 1
        names = [name for name, _match in route_components]
        return [self.create_finding(
            title="Router synchronously references many imported components",
            file=file_path,
            line_start=line,
            context=file_path,
            description=f"The router synchronously references {len(names)} imported route components. Other routes may already be lazy-loaded.",
            why_it_matters="This is a bundle-review signal, not proof of a performance defect; build output should determine which routes are worth splitting.",
            suggested_fix=self.fix_suggestion,
            confidence=0.82,
            tags=["react", "performance", "bundle", "routes"],
            evidence_signals=[f"static_route_components={len(names)}", "router_api=true", f"other_lazy_route_signal={int(bool(self._LAZY.search(content)))}"],
            metadata={"route_components": names},
        )]
