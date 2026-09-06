"""
Cookie SameSite policy rule.
"""

from __future__ import annotations

import re

from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.metrics import MethodMetrics


class CookieSameSiteMissingRule(Rule):
    id = "cookie-samesite-missing"
    name = "Cookie SameSite Missing"
    description = "Detects weak or missing SameSite configuration in session cookies"
    category = Category.SECURITY
    default_severity = Severity.MEDIUM
    default_classification = FindingClassification.ADVISORY
    type = "regex"
    regex_file_extensions = [".php"]

    _SAMESITE_ASSIGNMENT = re.compile(r"['\"]same_site['\"]\s*=>\s*(?P<value>[^\n]+)", re.IGNORECASE)
    _SAFE_VALUE = re.compile(r"['\"](lax|strict)['\"]", re.IGNORECASE)
    _NULL_VALUE = re.compile(r"\b(null|none)\b|['\"]none['\"]", re.IGNORECASE)
    _SECURE_ASSIGNMENT = re.compile(r"['\"]secure['\"]\s*=>\s*(?P<value>[^,\n]+)", re.IGNORECASE)
    severity_weight = 0
    confidence = 'high'
    fix_suggestion = 'Remove the cookie samesite missing risk and enforce the relevant Laravel/React security control at the boundary. Add a regression test that proves unsafe input or configuration is rejected.'
    examples = {}
    priority = 1
    group = 'Authentication & Session'
    applies_to = ['config']
    references = ['OWASP A05:2021 - Security Misconfiguration']
    related_rules = []
    false_positive_notes = 'May be a false positive when protection is enforced by upstream middleware, shared policy, or infrastructure not visible to the scanner.'
    detection_type = 'regex'
    analysis_cost = 'low'
    auto_fixable = False
    tags = {'domain': 'laravel', 'type': 'security', 'concern': 'cookie-samesite'}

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
        if not self._is_session_config(file_path, content or ""):
            return []

        match = self._SAMESITE_ASSIGNMENT.search(content or "")
        if match:
            value = str(match.groupdict().get("value") or "").strip()
            if self._SAFE_VALUE.search(value):
                return []
            secure_match = self._SECURE_ASSIGNMENT.search(content or "")
            secure_value = str(secure_match.group("value") or "") if secure_match else ""
            secure_true = bool(re.search(r"\btrue\b|env\s*\([^,]+,\s*true\s*\)", secure_value, re.IGNORECASE))
            if re.search(r"['\"]none['\"]", value, re.IGNORECASE) and secure_true:
                return []
            if not self._NULL_VALUE.search(value):
                return []
            line = (content or "").count("\n", 0, match.start()) + 1
            reason = "SameSite disabled without a provably secure cookie" if not secure_true else "null policy"
            return [
                self.create_finding(
                    title="Session cookie SameSite policy is weak or missing",
                    context=f"same_site => {value}",
                    file=file_path,
                    line_start=line,
                    description=f"Detected session `same_site` configuration with {reason}.",
                    why_it_matters="Cross-site cookies require deliberate CSRF controls and, for SameSite=None, the Secure attribute.",
                    suggested_fix="Use `lax`/`strict` unless cross-site cookies are required. For `none`, ensure the session cookie is always Secure and document the cross-site flow.",
                    confidence=0.88 if not secure_true else 0.68,
                    tags=["laravel", "security", "cookies", "samesite"],
                    evidence_signals=["session_same_site_weak=true"],
                ),
            ]

        # Laravel has a framework default. Missing an override is not evidence
        # that the effective runtime policy is unsafe.
        return []

    @staticmethod
    def _is_session_config(file_path: str, content: str) -> bool:
        norm = (file_path or "").replace("\\", "/").lower()
        if norm.endswith("config/session.php"):
            return True
        lowered = content.lower()
        if not re.search(r"['\"]same_site['\"]\s*=>", lowered):
            return False
        session_signals = (
            "session_driver",
            "session_lifetime",
            "session_cookie",
            "session_secure_cookie",
            "'http_only'",
            '"http_only"',
            "'partitioned'",
            '"partitioned"',
        )
        return sum(signal in lowered for signal in session_signals) >= 2
