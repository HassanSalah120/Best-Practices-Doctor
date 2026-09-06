"""
IDOR Risk Missing Ownership Check Rule

Detects authenticated route handlers that fetch mutable resources by ID
without visible ownership/policy checks.
"""

from __future__ import annotations

from core.path_utils import normalize_rel_path
from rules.base import Rule
from rules.laravel._inertia_helpers import index_routes_by_controller_method
from schemas.facts import Facts, MethodInfo, QueryUsage, RouteInfo
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.metrics import MethodMetrics


class IdorRiskMissingOwnershipCheckRule(Rule):
    id = "idor-risk-missing-ownership-check"
    name = "IDOR Risk Missing Ownership Check"
    description = "Detects authenticated resource fetch/update handlers missing ownership or policy checks"
    category = Category.SECURITY
    default_severity = Severity.HIGH
    default_classification = FindingClassification.RISK
    type = "ast"

    _RESOURCE_FETCH_MARKERS = ("find(", "findorfail", "first(", "firstorfail", "where(")
    _OWNERSHIP_MARKERS = (
        "authorize(",
        "authorizeresource(",
        "gate::",
        "policy(",
        "->can(",
        "->cannot(",
        "where('user_id'",
        "where(\"user_id\"",
        "where('owner_id'",
        "where(\"owner_id\"",
        "where('tenant_id'",
        "where(\"tenant_id\"",
        "where('clinic_id'",
        "where(\"clinic_id\"",
        "wherebelongsto(",
        "scopebindings(",
        "enforcescopedbindings(",
    )
    _PARAM_EXCLUSIONS = ("token", "signature", "hash", "slug")
    _MUTATING_METHODS = {"post", "put", "patch", "delete"}
    severity_weight = 0
    confidence = 'high'
    fix_suggestion = 'Remove the idor risk missing ownership check risk and enforce the relevant Laravel/React security control at the boundary. Add a regression test that proves unsafe input or configuration is rejected.'
    examples = {}
    priority = 1
    group = 'Access Control'
    applies_to = ['global']
    references = ['OWASP A01:2021 - Broken Access Control', 'CWE-639']
    related_rules = []
    false_positive_notes = 'May be a false positive when protection is enforced by upstream middleware, shared policy, or infrastructure not visible to the scanner.'
    detection_type = 'cross-file'
    analysis_cost = 'high'
    auto_fixable = False
    tags = {'domain': 'laravel', 'type': 'security', 'concern': 'idor-ownership-check'}

    def analyze(
        self,
        facts: Facts,
        metrics: dict[str, MethodMetrics] | None = None,
    ) -> list[Finding]:
        require_multi_role_portal = bool(self.get_threshold("require_multi_role_portal_capability", False))
        if require_multi_role_portal and not self._capability_enabled(facts, "multi_role_portal"):
            return []

        min_confidence = float(self.get_threshold("min_confidence", 0.0) or 0.0)
        findings: list[Finding] = []
        routes_by_target = index_routes_by_controller_method(facts)
        queries_by_method: dict[tuple[str, str], list[QueryUsage]] = {}
        for query in facts.queries or []:
            key = (
                normalize_rel_path(str(query.file_path or "")).lower(),
                str(query.method_name or "").lower(),
            )
            queries_by_method.setdefault(key, []).append(query)

        authorized_classes = self._classes_with_authorization(facts.methods or [])
        for method in facts.methods or []:
            method_key = (
                normalize_rel_path(str(method.file_path or "")).lower(),
                str(method.name or "").lower(),
            )
            routes = routes_by_target.get(method_key, [])
            if not routes:
                continue
            if self._method_has_ownership_guard(method):
                continue
            if str(method.class_fqcn or "").lower() in authorized_classes:
                continue

            method_queries = queries_by_method.get(method_key, [])
            if not any(self._looks_like_resource_fetch(query) for query in method_queries):
                continue
            if self._queries_have_ownership_scope(method_queries):
                continue

            risky_routes = [route for route in routes if self._route_is_idor_candidate(route)]
            if not risky_routes:
                continue

            confidence = 0.82
            if any(str(route.method or "").strip().lower() in self._MUTATING_METHODS for route in risky_routes):
                confidence += 0.05
            confidence = min(0.92, confidence)
            if confidence + 1e-9 < min_confidence:
                continue

            route = risky_routes[0]
            findings.append(
                self.create_finding(
                    title="Authenticated resource handler may miss ownership check",
                    context=method.method_fqn,
                    file=method.file_path,
                    line_start=method.line_start,
                    line_end=method.line_end,
                    description=(
                        f"Method `{method.method_fqn}` appears to fetch resource records by route identifier for "
                        f"`{route.method.upper()} {route.uri}` without visible policy/ownership constraints."
                    ),
                    why_it_matters=(
                        "Missing ownership checks can lead to insecure direct object references (IDOR), allowing users to access other users' records."
                    ),
                    suggested_fix=(
                        "Apply policy checks (`authorize`, `can`, `authorizeResource`) and/or ownership query constraints "
                        "(for example `where('user_id', auth()->id())`) before returning or mutating the resource."
                    ),
                    related_methods=[method.method_fqn],
                    tags=["laravel", "security", "idor", "authorization", "ownership"],
                    confidence=confidence,
                    evidence_signals=[
                        f"method={method.method_fqn}",
                        f"route={route.method.upper()} {route.uri}",
                        "auth_route=true",
                        "ownership_guard_missing=true",
                    ],
                ),
            )

        return findings

    def _route_is_idor_candidate(self, route: RouteInfo) -> bool:
        middleware = [str(item or "").strip().lower() for item in (route.middleware or [])]
        middleware_bases = {item.split(":", 1)[0] for item in middleware}
        if not (middleware_bases & {"auth", "sanctum", "passport", "jwt"}):
            return False

        uri = str(route.uri or "").lower()
        if "{" not in uri:
            return False
        if (
            middleware_bases & {"can", "role", "permission", "admin", "superadmin", "super-admin"}
            or any(item in {"scopebindings", "scoped"} for item in middleware)
        ):
            return False
        return not any(f"{{{marker}" in uri for marker in self._PARAM_EXCLUSIONS)

    def _looks_like_resource_fetch(self, query: QueryUsage) -> bool:
        chain = str(query.method_chain or "").lower()
        if not chain:
            return False
        return any(marker in chain for marker in self._RESOURCE_FETCH_MARKERS)

    def _method_has_ownership_guard(self, method: MethodInfo) -> bool:
        calls = [str(call or "").lower() for call in (method.call_sites or [])]
        if not calls:
            return False
        return any(any(marker in call for marker in self._OWNERSHIP_MARKERS) for call in calls)

    def _queries_have_ownership_scope(self, queries: list[QueryUsage]) -> bool:
        ownership_tokens = ("where('user_id'", 'where("user_id"', "where('owner_id'", 'where("owner_id"', "where('tenant_id'", 'where("tenant_id"', "where('clinic_id'", 'where("clinic_id"', "wherebelongsto(", "auth()->id", "auth::id", "request()->user")
        for query in queries:
            chain = str(query.method_chain or "").lower()
            if any(token in chain for token in ownership_tokens):
                return True
        return False

    def _classes_with_authorization(self, methods: list[MethodInfo]) -> set[str]:
        authorized: set[str] = set()
        for candidate in methods:
            calls = " ".join(str(call or "").lower() for call in (candidate.call_sites or []))
            if "authorizeresource(" in calls or "middleware('can:" in calls or 'middleware("can:' in calls:
                class_fqcn = str(candidate.class_fqcn or "").lower()
                if class_fqcn:
                    authorized.add(class_fqcn)
        return authorized

    def _capability_enabled(self, facts: Facts, key: str) -> bool:
        project_context = getattr(facts, "project_context", None)
        payload = None
        if project_context is not None:
            payload = (getattr(project_context, "capabilities", {}) or {}).get(key)
            if payload is None:
                payload = (getattr(project_context, "backend_capabilities", {}) or {}).get(key)
        return bool(isinstance(payload, dict) and payload.get("enabled"))
