"""
Forced login without authorization rule.
"""

from __future__ import annotations

import re

from core.source_scopes import iter_function_scopes
from rules.base import Rule
from rules.laravel._authorization_evidence import route_has_explicit_authorization
from schemas.facts import Facts
from schemas.finding import Category, Finding, Severity
from schemas.metrics import MethodMetrics


class ForcedLoginWithoutAuthorizationRule(Rule):
    id = "forced-login-without-authorization"
    name = "Forced Login Without Authorization"
    description = "Detects Auth::login calls that are not preceded by an authorization check"
    category = Category.SECURITY
    default_severity = Severity.CRITICAL
    type = "regex"
    regex_file_extensions = [".php"]
    severity_weight = 10
    confidence = "medium"
    fix_suggestion = (
        "Add an authorization check before forcing login. Use $this->authorize(), Gate::allows(), "
        "or abort_if() with a policy check before calling Auth::login()."
    )
    examples = {
        "bad": "abort_if(! $clinic->isDemo(), 404);\nAuth::guard('web')->login($demoUser);",
        "good": "$this->authorize('access', $clinic);\nAuth::guard('web')->login($demoUser);",
    }
    priority = 1
    group = "Access Control"
    applies_to = ["controller", "service"]
    references = ["OWASP A01:2021 - Broken Access Control", "CWE-285 Improper Authorization"]
    related_rules = ["missing-auth-on-mutating-api-routes", "authorization-bypass-risk"]
    false_positive_notes = (
        "May false-positive on legitimate social login or SSO flows where authorization happens in middleware. "
        "Review the surrounding middleware stack before flagging."
    )
    detection_type = "regex"
    analysis_cost = "low"
    auto_fixable = False
    tags = {"domain": "laravel", "type": "security", "concern": "forced-login"}

    _LOGIN_RE = re.compile(r"(?:Auth::login\s*\(|auth\(\)->login\s*\(|Auth::guard\s*\([^)]*\)\s*->\s*login\s*\()")
    _AUTHZ_RE = re.compile(
        r"(\$this->authorize(?:ForUser|Resource)?\s*\(|"
        r"Gate::(?:allows|denies|authorize|check|inspect)\s*\(|"
        r"abort_(?:if|unless)\s*\([^;\n]*(?:->can|hasRole|hasPermission|isSystemAdmin|isImpersonating|canImpersonate|isAdmin|isSuperAdmin|hasAccess)\s*\(|"
        r"abort_(?:if|unless)\s*\([^;\n]*,\s*403\b|"
        r"abort\s*\(\s*403\b|"
        r"policy\s*\(|->can\s*\(|->cannot\s*\()",
        re.IGNORECASE,
    )

    def analyze(self, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        return []

    def analyze_regex(
        self,
        file_path: str,
        content: str,
        facts: Facts,
        metrics: dict[str, MethodMetrics] | None = None,
    ) -> list[Finding]:
        if self._is_test_file(file_path) or not self._LOGIN_RE.search(content or ""):
            return []

        findings: list[Finding] = []
        for scope in iter_function_scopes(content or "", language="php"):
            method_name = scope.name
            body = (content or "")[scope.body_start : scope.end]
            if self._is_expected_account_entry_flow(method_name, content, body, file_path):
                continue
            lines = body.splitlines()
            for idx, line_text in enumerate(lines):
                login_match = self._LOGIN_RE.search(line_text)
                if not login_match:
                    continue
                # Gate must precede the primitive: previous lines plus the
                # current line up to the login call (same-line `if` guards).
                preceding = "\n".join(lines[max(0, idx - 10):idx])
                preceding += "\n" + line_text[:login_match.start()]
                if self._AUTHZ_RE.search(preceding):
                    continue
                # No post-hoc carve-out: an authorization check after the login
                # line does not protect the already-executed login.
                if route_has_explicit_authorization(facts, file_path, method_name):
                    continue
                line = (content or "").count("\n", 0, scope.body_start) + idx + 1
                findings.append(
                    self.create_finding(
                        title="Forced login is missing an authorization check",
                        file=file_path,
                        line_start=line,
                        line_end=line,
                        context=method_name,
                        description=(
                            f"`{method_name}` calls a Laravel login API without an authorization signal in the preceding lines."
                        ),
                        why_it_matters=(
                            "Forced login APIs can become authentication bypasses when reachable by users that should not "
                            "be able to assume the target identity."
                        ),
                        suggested_fix=self.fix_suggestion,
                        tags=["laravel", "security", "access-control", "authentication"],
                        confidence=0.74,
                        evidence_signals=[
                            "forced_login_sink=true",
                            "method_authorization_signal=false",
                            "route_authorization_middleware=false",
                            "account_entry_flow=false",
                        ],
                    ),
                )
        return findings

    @staticmethod
    def _is_test_file(file_path: str) -> bool:
        low = file_path.lower().replace("\\", "/")
        return "/tests/" in low or low.endswith("test.php")

    @staticmethod
    def _is_expected_account_entry_flow(
        method_name: str,
        content: str,
        body: str,
        file_path: str = "",
    ) -> bool:
        normalized_method = method_name.lower()
        target_identity_input = bool(
            re.search(
                r"(?:input|get|integer|string)\s*\(\s*['\"](?:user|account|identity)_?id['\"]|"
                r"(?:findOrFail|find)\s*\(\s*\$request",
                body,
                re.IGNORECASE,
            ),
        )
        if target_identity_input:
            return False

        # 1. Standard authentication & OAuth entry points
        if normalized_method in {
            "login",
            "authenticate",
            "callback",
            "handlecallback",
            "handleprovidercallback",
        }:
            return True
        if "Socialite::" in body or re.search(r"\b(?:oauth|openid|saml)\b", body, re.IGNORECASE):
            return True
        if "EnsuresGuestOnly" in content or "ensureGuest(" in body:
            return True
        if "event(new Registered" in body:
            return True
        if "Auth::check()" in body and "isDemo()" in body:
            return True

        # 2. Account onboarding, invitation acceptance, and registration flows
        if normalized_method in {
            "accept",
            "acceptinvitation",
            "acceptinvite",
            "onboard",
            "register",
            "join",
            "verifyandlogin",
        }:
            return True

        # Invitation acceptance / onboarding controllers (e.g. InvitationAcceptanceController@store)
        is_onboarding_controller = bool(
            re.search(r"class\s+[A-Za-z0-9_]*(?:Invitation|Register|Onboard|Acceptance)", content, re.IGNORECASE)
            or any(k in file_path.lower().replace("\\", "/") for k in ("/invitation", "/register", "/onboard", "invitationacceptance"))
        )
        has_invitation_logic = bool(
            re.search(r"\b(?:acceptInvitation|invitations->|TeamInvitationService|verifyToken|findValidToken|hasValidSignature)\b", body, re.IGNORECASE)
        )
        if is_onboarding_controller and (has_invitation_logic or normalized_method in {"store", "create", "handle"}):
            return True

        return has_invitation_logic
