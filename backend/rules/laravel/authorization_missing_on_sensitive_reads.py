"""
Authorization Missing On Sensitive Reads Rule

Detects controller read actions that look tenant/account sensitive but do not
show policy or ability checks.
"""

from __future__ import annotations

import re

from core.path_utils import normalize_rel_path
from core.project_recommendations import (
    enabled_capabilities,
    enabled_team_standards,
    project_aware_guidance,
    recommendation_context_tags,
)
from core.semantic_tokens import contains_concept
from rules.base import Rule
from rules.laravel._inertia_helpers import index_routes_by_controller_method
from rules.laravel._route_helpers import middleware_bases
from schemas.facts import Facts, MethodInfo
from schemas.finding import Category, Finding, Severity
from schemas.metrics import MethodMetrics


from schemas.facts import Facts, MethodInfo
from schemas.finding import Category, Finding, Severity
from schemas.metrics import MethodMetrics


class AuthorizationMissingOnSensitiveReadsRule(Rule):
    id = "authorization-missing-on-sensitive-reads"
    name = "Authorization Missing On Sensitive Reads"
    description = "Detects sensitive read flows without visible policy or ability checks"
    category = Category.SECURITY
    default_severity = Severity.MEDIUM
    applicable_project_types = [
        "laravel_blade",
        "laravel_inertia_react",
        "laravel_inertia_vue",
        "laravel_api",
        "laravel_livewire",
    ]

    _SENSITIVE_METHOD_NAMES = {
        "show",
        "view",
        "edit",
        "download",
        "export",
        "preview",
        "receipt",
        "statement",
        "invoice",
        "attachment",
    }
    _READ_TOKENS = {
        "find",
        "findorfail",
        "first",
        "firstorfail",
        "get",
        "paginate",
        "simplepaginate",
        "cursorpaginate",
        "all",
        "pluck",
        "count",
        "exists",
        "sole",
        "value",
    }
    _WRITE_TOKENS = {
        "create",
        "update",
        "delete",
        "insert",
        "upsert",
        "save",
        "sync",
        "attach",
        "detach",
    }
    _AUTHZ_MIDDLEWARE_TOKENS = ("can:", "permission:", "role:", "admin", "superadmin", "super-admin")
    _AUTH_MIDDLEWARE_TOKENS = ("auth", "sanctum", "passport", "verified")
    _PUBLIC_ACTION_NAMES = {"login", "register", "verify", "callback", "health", "status", "ping", "webhook"}
    _ALLOWLIST_PATH_MARKERS = ("/tests/", "/test/", "/vendor/", "/database/migrations/", "/database/factories/")
    _SENSITIVE_MARKERS = (
        "account",
        "billing",
        "clinic",
        "tenant",
        "workspace",
        "practice",
        "patient",
        "claim",
        "lab",
        "inventory",
        "message",
        "survey",
        "order",
        "invoice",
        "receipt",
        "statement",
        "report",
        "admin",
        "staff",
        "user",
        "profile",
    )
    _GLOBAL_MODEL_ALLOWLIST = {
        "setting",
        "settings",
        "country",
        "countries",
        "currency",
        "currencies",
        "language",
        "languages",
        "timezone",
        "timezones",
        "locale",
        "locales",
        "countrycallingcode",
        "countrycallingcodes",
        "callingcode",
        "callingcodes",
        "featureflag",
        "featureflags",
        "legalpage",
        "legalpages",
        "faq",
        "faqs",
        # Medical reference standards & clinical taxonomies (global datasets, no tenant/clinic column)
        "allergysubstance",
        "allergysubstances",
        "icd10code",
        "icd10codes",
        "icd10",
        "icd10chapter",
        "icd10category",
        "snomed",
        "snomedcode",
        "snomedconcept",
        "loinc",
        "loinccode",
        "cpt",
        "cptcode",
        "rxnorm",
        "rxnormcode",
        "ndc",
        # Global SaaS metadata & subscription catalog
        "plan",
        "plans",
        "subscriptionplan",
        "subscriptionplans",
        "pricingtier",
        "pricingtiers",
    }
    _AUTH_PATTERNS = [
        re.compile(r"\bauthorize\s*\(", re.IGNORECASE),
        re.compile(r"\bauthorizeResource\s*\(", re.IGNORECASE),
        re.compile(r"\bGate::\s*(authorize|allows|denies|check|any|inspect)\s*\(", re.IGNORECASE),
        re.compile(r"->\s*(can|cannot)\s*\(", re.IGNORECASE),
        re.compile(r"\babort\s*\(\s*(401|403)\b", re.IGNORECASE),
        re.compile(r"\babort_(if|unless)\s*\(", re.IGNORECASE),
        re.compile(r"(?:->|::)\s*whereBelongsTo\s*\(", re.IGNORECASE),
        re.compile(r"->\s*(?:ownedBy|forUser|visibleTo|accessibleBy|authorizedFor|forClinic|forTenant)\s*\(", re.IGNORECASE),
        re.compile(
            r"(?:->|::)\s*where\s*\(\s*['\"](?:user|owner|account|tenant|clinic)_id['\"]\s*,[^;\n]*(?:auth\s*\(|user\s*\(|Auth::id|\$(?:user|currentUser|authUser|userId|tenant|clinic|tenantId|account)\b|\$request->user)",
            re.IGNORECASE,
        ),
        re.compile(r"(?:\$request->user\(\)|auth\(\)->user\(\)|Auth::user\(\))\s*->", re.IGNORECASE),
    ]
    severity_weight = 0
    confidence = 'high'
    fix_suggestion = 'Remove the authorization missing on sensitive reads risk and enforce the relevant Laravel/React security control at the boundary. Add a regression test that proves unsafe input or configuration is rejected.'
    examples = {}
    priority = 1
    group = 'Sensitive Data'
    applies_to = ['global']
    references = ['OWASP A07:2021 - Identification and Authentication Failures', 'CWE-287']
    related_rules = []
    false_positive_notes = 'May be a false positive when protection is enforced by upstream middleware, shared policy, or infrastructure not visible to the scanner.'
    detection_type = 'cross-file'
    analysis_cost = 'high'
    auto_fixable = False
    tags = {'domain': 'laravel', 'type': 'security', 'concern': 'authorization-on-sensitive'}

    def analyze(
        self,
        facts: Facts,
        metrics: dict[str, MethodMetrics] | None = None,
    ) -> list[Finding]:
        findings: list[Finding] = []
        min_read_queries = int(self.get_threshold("min_read_queries", 1) or 1)
        min_sensitive_score = int(self.get_threshold("min_sensitive_score", 3) or 3)
        capabilities = enabled_capabilities(facts)
        team_standards = enabled_team_standards(facts)
        controller_files = {
            normalize_rel_path(str(c.file_path or "")).lower()
            for c in facts.controllers
            if str(c.file_path or "")
        }
        if not controller_files:
            return findings

        queries_by_method: dict[tuple[str, str], list] = {}
        for q in facts.queries:
            key = (
                normalize_rel_path(str(q.file_path or "")).lower(),
                str(q.method_name or "").lower(),
            )
            queries_by_method.setdefault(key, []).append(q)

        routes_by_target = index_routes_by_controller_method(facts)
        ctor_ability_map = self._controller_ctor_ability_map(facts)

        for method in facts.methods:
            method_path = normalize_rel_path(str(method.file_path or "")).lower()
            if method_path not in controller_files:
                continue
            if method.name.startswith("__"):
                continue
            if self._is_allowlisted_path(method.file_path):
                continue
            if method.name.lower() in self._PUBLIC_ACTION_NAMES:
                continue

            qs = queries_by_method.get((method_path, method.name.lower()), [])
            if not qs:
                continue
            if any(self._is_write_query(q.method_chain or "") for q in qs):
                continue

            read_qs = [q for q in qs if self._is_read_query(q.method_chain or "")]
            if not read_qs:
                continue

            sensitive_read_qs = [
                q for q in read_qs
                if str(getattr(q, "model", "") or "").lower() not in self._GLOBAL_MODEL_ALLOWLIST
            ]
            if not sensitive_read_qs:
                continue
            if len(sensitive_read_qs) < min_read_queries:
                continue

            route_ctx = routes_by_target.get((method_path, method.name.lower()), [])
            if not route_ctx or not self._routes_are_read_only(route_ctx):
                continue
            explicit_sensitive = self._has_explicit_sensitive_context(method, route_ctx, sensitive_read_qs)
            contextual_capability = bool(
                capabilities
                & {
                    "multi_tenant",
                    "multi_role_portal",
                    "billing",
                    "clinic_healthcare",
                    "sensitive_records",
                }
            )
            if not explicit_sensitive and not contextual_capability:
                continue
            sensitivity_score = self._sensitivity_score(method, route_ctx, sensitive_read_qs)
            if sensitivity_score < min_sensitive_score:
                continue

            if self._method_has_authz_guard(method):
                continue
            if ctor_ability_map.get(method_path, False):
                continue
            if self._routes_have_ability_guard(route_ctx):
                continue

            models = sorted({q.model for q in sensitive_read_qs if q.model})[:4]
            model_text = ", ".join(models) if models else "sensitive models"
            confidence = 0.67
            if any(self._route_has_auth_middleware(r) for r in route_ctx):
                confidence += 0.1
            if any("{" in str(getattr(r, "uri", "") or "") for r in route_ctx):
                confidence += 0.08
            if method.name.lower() in self._SENSITIVE_METHOD_NAMES:
                confidence += 0.05
            confidence = min(0.91, confidence)
            guidance = project_aware_guidance(facts, focus="orchestration_boundaries")

            evidence = [
                f"method={method.method_fqn}",
                f"read_queries={len(sensitive_read_qs)}",
                f"sensitivity_score={sensitivity_score}",
                f"min_sensitive_score={min_sensitive_score}",
                f"explicit_sensitive_context={'true' if explicit_sensitive else 'false'}",
                f"contextual_capability={'true' if contextual_capability else 'false'}",
                "authorization_guard_missing=true",
            ]
            if models:
                evidence.append(f"models={','.join(models)}")
            if route_ctx:
                evidence.append(f"route_bindings={len(route_ctx)}")
                if any(self._route_has_auth_middleware(r) for r in route_ctx):
                    evidence.append("route_auth_context=true")

            findings.append(
                self.create_finding(
                    title="Sensitive read action appears to be missing authorization checks",
                    context=method.method_fqn,
                    file=method.file_path,
                    line_start=method.line_start,
                    line_end=method.line_end,
                    description=(
                        f"Controller method `{method.method_fqn}` reads {model_text} in a sensitive route or "
                        "domain context but no policy, gate, or ability middleware was detected."
                    ),
                    why_it_matters=(
                        "Read endpoints can still produce IDOR or cross-tenant disclosure bugs when object-level "
                        "authorization is skipped."
                    ),
                    suggested_fix=(
                        "Add explicit read authorization checks such as `$this->authorize('view', $model)` or "
                        "route ability middleware (`can:view,model`). Add forbidden-path tests for other accounts "
                        "or tenants."
                    ) + (f"\n\nProject-aware guidance:\n{guidance}" if guidance else ""),
                    tags=["laravel", "security", "authorization", "idor", "read-access", *recommendation_context_tags(facts)],
                    confidence=confidence,
                    evidence_signals=evidence,
                    metadata={
                        "decision_profile": {
                            "decision": "emit",
                            "project_business_context": str(getattr(getattr(facts, "project_context", None), "project_business_context", "unknown") or "unknown"),
                            "capabilities": sorted(capabilities),
                            "team_standards": sorted(team_standards),
                            "decision_summary": "Sensitive read route matched authorization-risk signals without policy/ability guard.",
                            "decision_reasons": [
                                f"route_bindings={len(route_ctx)}",
                                f"read_queries={len(sensitive_read_qs)}",
                                f"sensitivity_score={sensitivity_score}",
                            ],
                        },
                        "overlap_group": "authorization-boundary",
                        "overlap_scope": method.method_fqn,
                        "overlap_rank": 180,
                        "overlap_role": "child",
                    },
                ),
            )

        return findings

    def _sensitivity_score(self, method: MethodInfo, route_ctx: list, queries: list) -> int:
        low_file = (method.file_path or "").lower().replace("\\", "/")
        low_name = (method.name or "").lower()
        score = 0

        if low_name in self._SENSITIVE_METHOD_NAMES:
            score += 2
        if contains_concept(low_file, self._SENSITIVE_MARKERS):
            score += 1

        for route in route_ctx:
            uri = str(getattr(route, "uri", "") or "").lower()
            if "{" in uri:
                score += 1
            if contains_concept(uri, self._SENSITIVE_MARKERS):
                score += 2

        if any(self._route_has_auth_middleware(r) for r in route_ctx):
            score += 1

        if any(contains_concept(str(q.model or ""), self._SENSITIVE_MARKERS) for q in queries):
            score += 2

        return score

    def _method_has_authz_guard(self, method: MethodInfo) -> bool:
        joined = "\n".join(method.call_sites or [])
        return any(pat.search(joined) for pat in self._AUTH_PATTERNS)

    def _routes_have_ability_guard(self, routes: list) -> bool:
        if not routes:
            return False
        for route in routes:
            bases = middleware_bases(getattr(route, "middleware", []) or [])
            if bases & {"can", "permission", "role", "admin"}:
                return True
        return False

    @staticmethod
    def _routes_are_read_only(routes: list) -> bool:
        methods = {
            str(getattr(route, "method", "") or "").strip().upper()
            for route in routes
        }
        return bool(methods) and methods.issubset({"GET", "HEAD"})

    def _route_has_auth_middleware(self, route) -> bool:
        return bool(middleware_bases(getattr(route, "middleware", []) or []) & {"auth", "sanctum", "passport", "verified"})

    def _controller_ctor_ability_map(self, facts: Facts) -> dict[str, bool]:
        out: dict[str, bool] = {}
        controller_files = {
            normalize_rel_path(str(c.file_path or "")).lower()
            for c in facts.controllers
            if str(c.file_path or "")
        }
        for method in facts.methods:
            method_path = normalize_rel_path(str(method.file_path or "")).lower()
            if method_path not in controller_files:
                continue
            if method.name != "__construct":
                continue
            lc_calls = " ".join(method.call_sites or []).lower()
            if "authorizeresource(" in lc_calls:
                out[method_path] = True
                continue
            if "middleware(" not in lc_calls:
                continue
            if any(tok in lc_calls for tok in self._AUTHZ_MIDDLEWARE_TOKENS):
                out[method_path] = True
        return out

    def _is_read_query(self, chain: str) -> bool:
        tokens = [t.strip().lower() for t in (chain or "").split("->") if t.strip()]
        return any(t in self._READ_TOKENS for t in tokens)

    def _is_write_query(self, chain: str) -> bool:
        tokens = [t.strip().lower() for t in (chain or "").split("->") if t.strip()]
        return any(t in self._WRITE_TOKENS for t in tokens)

    def _has_explicit_sensitive_context(self, method: MethodInfo, routes: list, queries: list) -> bool:
        values = [method.file_path, method.name]
        values.extend(str(getattr(route, "uri", "") or "") for route in routes)
        values.extend(str(getattr(query, "model", "") or "") for query in queries)
        return contains_concept(values, self._SENSITIVE_MARKERS)

    def _is_allowlisted_path(self, file_path: str) -> bool:
        low = (file_path or "").lower().replace("\\", "/")
        return any(marker in low for marker in self._ALLOWLIST_PATH_MARKERS)
