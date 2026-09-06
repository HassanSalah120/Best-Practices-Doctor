"""
User Model Missing MustVerifyEmail Rule

Detects Laravel user models that extend Authenticatable but do not implement MustVerifyEmail.
"""

from __future__ import annotations

import re

from core.semantic_tokens import contains_concept
from core.source_store import read_text_cached
from rules.base import Rule
from rules.laravel._route_helpers import is_api_route_file, middleware_bases
from schemas.facts import Facts
from schemas.finding import Category, Finding, Severity
from schemas.metrics import MethodMetrics


class UserModelMissingMustVerifyEmailRule(Rule):
    id = "user-model-missing-must-verify-email"
    name = "User Model Missing MustVerifyEmail"
    description = "Detects User models that do not implement Laravel email verification"
    category = Category.SECURITY
    default_severity = Severity.MEDIUM
    type = "regex"
    applicable_project_types = [
        "laravel_blade",
        "laravel_inertia_react",
        "laravel_inertia_vue",
        "laravel_api",
        "laravel_livewire",
    ]
    regex_file_extensions = [".php"]

    _AUTHENTICATABLE_CLASS = re.compile(
        r"class\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\b[^{\n]*extends\s+(?:\\?[A-Za-z_][A-Za-z0-9_\\]*\\)?Authenticatable\b",
        re.IGNORECASE,
    )
    _IMPLEMENTS_MUST_VERIFY = re.compile(r"implements[^{\n]*\bMustVerifyEmail\b", re.IGNORECASE)
    # Detect when MustVerifyEmail is intentionally disabled via comment
    _INTENTIONALLY_DISABLED = re.compile(
        r"//\s*use\s+Illuminate\\Contracts\\Auth\\MustVerifyEmail|//\s*implements.*MustVerifyEmail",
        re.IGNORECASE,
    )
    severity_weight = 0
    confidence = 'high'
    fix_suggestion = 'Remove the user model missing mustverifyemail risk and enforce the relevant Laravel/React security control at the boundary. Add a regression test that proves unsafe input or configuration is rejected.'
    examples = {}
    priority = 1
    group = 'Security Hardening'
    applies_to = ['model']
    references = ['OWASP A05:2021 - Security Misconfiguration']
    related_rules = []
    false_positive_notes = 'May be a false positive when protection is enforced by upstream middleware, shared policy, or infrastructure not visible to the scanner.'
    detection_type = 'regex'
    analysis_cost = 'low'
    auto_fixable = False
    tags = {'domain': 'laravel', 'type': 'security', 'concern': 'user-model-must'}

    def analyze(
        self,
        facts: Facts,
        metrics: dict[str, MethodMetrics] | None = None,
    ) -> list[Finding]:
        return []

    def analyze_regex(
        self,
        file_path: str,
        content: str,
        facts: Facts,
        metrics: dict[str, MethodMetrics] | None = None,
    ) -> list[Finding]:
        class_match = self._AUTHENTICATABLE_CLASS.search(content or "")
        if not class_match:
            return []
        class_name = str(class_match.group("name") or "")
        configured_models = self._configured_auth_models(facts)
        if configured_models:
            if class_name.lower() not in configured_models:
                return []
        elif class_name.lower() != "user":
            return []
        if self._IMPLEMENTS_MUST_VERIFY.search(content or ""):
            return []
        # Skip if MustVerifyEmail is intentionally disabled (commented out)
        if self._INTENTIONALLY_DISABLED.search(content or ""):
            return []

        skip_for_token_api_only = bool(self.get_threshold("skip_for_token_api_only", True))
        min_confidence = float(self.get_threshold("min_confidence", 0.0) or 0.0)
        token_api_only = self._is_token_api_only_context(facts)
        if skip_for_token_api_only and token_api_only:
            return []
        require_verification_signal = bool(self.get_threshold("require_verification_signal", True))
        if require_verification_signal and not self._has_email_verification_signal(list(facts.routes or [])):
            return []

        confidence = 0.92
        if str(getattr(facts.project_context, "backend_architecture_profile", "") or "").lower() == "api-first":
            confidence -= 0.08
        if str(getattr(facts.project_context, "project_business_context", "") or "").lower() == "api_backend":
            confidence -= 0.05
        confidence = max(0.0, min(0.96, confidence))
        if confidence + 1e-9 < min_confidence:
            return []

        evidence = [
            f"file={file_path}",
            "extends_authenticatable=true",
            "implements_mustverifyemail=false",
            f"token_api_only_context={'true' if token_api_only else 'false'}",
        ]

        return [
            self.create_finding(
                title="User model does not implement MustVerifyEmail",
                context=class_name,
                file=file_path,
                line_start=1,
                description=(
                    f"Detected the configured Laravel authenticatable model `{class_name}` without `MustVerifyEmail`."
                ),
                why_it_matters=(
                    "Without email verification on the user model, `verified` middleware and Laravel's"
                    " built-in verification flow cannot reliably protect sensitive areas."
                ),
                suggested_fix=(
                    "Implement `Illuminate\\Contracts\\Auth\\MustVerifyEmail` on the User model and"
                    " ensure verification notifications/events are enabled in onboarding flows."
                ),
                tags=["laravel", "security", "email-verification", "auth"],
                confidence=confidence,
                evidence_signals=evidence,
            ),
        ]

    def _configured_auth_models(self, facts: Facts) -> set[str]:
        """Return configured auth provider model basenames, independent of location."""
        from pathlib import Path

        root = Path(str(getattr(facts, "project_path", "") or "."))
        candidates = [
            str(path or "")
            for path in (getattr(facts, "files", []) or [])
            if str(path or "").replace("\\", "/").lower().endswith("config/auth.php")
        ]
        if not candidates:
            try:
                candidates = [
                    str(path.relative_to(root))
                    for path in root.rglob("auth.php")
                    if path.parent.name.lower() == "config"
                ]
            except OSError:
                candidates = []

        models: set[str] = set()
        for rel_path in candidates:
            path = Path(rel_path)
            if not path.is_absolute():
                path = root / path
            text = read_text_cached(path)
            if not text:
                continue
            for match in re.finditer(
                r"['\"]model['\"]\s*=>\s*([A-Za-z_\\][A-Za-z0-9_\\]*)::class",
                text,
            ):
                models.add(str(match.group(1) or "").split("\\")[-1].lower())
        return models

    def _is_token_api_only_context(self, facts: Facts) -> bool:
        routes = list(facts.routes or [])
        profile = str(getattr(facts.project_context, "backend_architecture_profile", "") or "").lower()
        project_type = str(getattr(facts.project_context, "project_business_context", "") or "").lower()
        is_api_context = profile == "api-first" or project_type == "api_backend"
        if not is_api_context:
            return False
        if self._has_email_verification_signal(routes):
            return False
        if not routes:
            return True

        token_auth_routes = 0
        non_api_routes = 0
        for route in routes:
            if not is_api_route_file(route):
                non_api_routes += 1

            uri = str(route.uri or "").lower()
            middleware_txt = " ".join(str(x).lower() for x in (route.middleware or []))
            if any(tok in middleware_txt for tok in ("sanctum", "passport", "jwt", "token")) or any(tok in uri for tok in ("token", "login", "auth")):
                token_auth_routes += 1

        return non_api_routes == 0 and token_auth_routes > 0

    def _has_email_verification_signal(self, routes: list) -> bool:
        for route in routes:
            if "verified" in middleware_bases(route.middleware or []):
                return True
            payload = " ".join(
                [
                    str(route.uri or ""),
                    str(route.name or ""),
                    str(route.action or ""),
                    str(route.controller or ""),
                ],
            )
            if contains_concept(payload, ("verification", "verify email", "email verification")):
                return True
        return False
