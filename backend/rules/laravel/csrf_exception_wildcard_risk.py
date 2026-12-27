"""
CSRF Exception Wildcard Risk Rule

Detects broad CSRF exception patterns like `*` or `webhooks/*`.
"""

from __future__ import annotations

import re

from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.metrics import MethodMetrics


class CsrfExceptionWildcardRiskRule(Rule):
    id = "csrf-exception-wildcard-risk"
    name = "Broad CSRF Exception Wildcard"
    description = "Detects wildcard CSRF exception entries that can disable CSRF protection too broadly"
    category = Category.SECURITY
    default_severity = Severity.HIGH
    default_classification = FindingClassification.RISK
    type = "regex"
    regex_file_extensions = [".php"]

    _TARGET_CALL = re.compile(r"validateCsrfTokens\s*\(|\$except\s*=", re.IGNORECASE)
    _EXCEPT_BLOCK = re.compile(
        r"(?:except\s*:\s*\[|\$except\s*=\s*\[)(?P<body>[^\]]*)\]",
        re.IGNORECASE | re.DOTALL,
    )
    _STRING_LITERAL = re.compile(r"['\"](?P<val>[^'\"]+)['\"]")
    _SAFE_HINTS = ("exact webhook", "exact path", "intentional narrow")
    severity_weight = 0
    confidence = 'high'
    fix_suggestion = 'Remove the broad csrf exception wildcard risk and enforce the relevant Laravel/React security control at the boundary. Add a regression test that proves unsafe input or configuration is rejected.'
    examples = {}
    priority = 1
    group = 'Access Control'
    applies_to = ['middleware']
    references = ['OWASP A01:2021 - Broken Access Control', 'CWE-352']
    related_rules = []
    false_positive_notes = ''
    detection_type = 'regex'
    analysis_cost = 'low'
    auto_fixable = False
    tags = {'domain': 'laravel', 'type': 'security', 'concern': 'csrf-exception-wildcard'}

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
        text = content or ""
        low_path = str(file_path or "").replace("\\", "/").lower()
        if not low_path.endswith(".php"):
            return []
        if "csrf" not in low_path and "validatecsrftokens" not in text.lower():
            return []
        if not self._TARGET_CALL.search(text):
            return []
        if any(hint in text.lower() for hint in self._SAFE_HINTS):
            return []

        min_confidence = float(self.get_threshold("min_confidence", 0.0) or 0.0)
        confidence = 0.9
        if confidence + 1e-9 < min_confidence:
            return []

        findings: list[Finding] = []
        for block_match in self._EXCEPT_BLOCK.finditer(text):
            body = block_match.group("body") or ""
            body_offset = block_match.start("body")
            for lit_match in self._STRING_LITERAL.finditer(body):
                val = lit_match.group("val") or ""
                if not self._is_broad_wildcard(val):
                    continue

                abs_pos = body_offset + lit_match.start()
                line = text.count("\n", 0, abs_pos) + 1
                findings.append(
                    self.create_finding(
                        title="CSRF exception uses wildcard path",
                        context=f"{file_path}:{line}:csrf-except",
                        file=file_path,
                        line_start=line,
                        description=(
                            f"Detected broad wildcard CSRF exception pattern `{val}` that can "
                            "disable CSRF checks for unintended routes."
                        ),
                        why_it_matters=(
                            "Over-broad CSRF exceptions can expose authenticated browser flows to "
                            "cross-site request forgery."
                        ),
                        suggested_fix=(
                            "Replace wildcard CSRF exceptions with explicit, narrow endpoints only "
                            "(for example exact webhook callback paths or deeply-scoped parameterized routes)."
                        ),
                        confidence=confidence,
                        tags=["laravel", "security", "csrf"],
                        evidence_signals=[f"csrf_except_wildcard={val}"],
                    )
                )

        return findings

    def _is_broad_wildcard(self, pattern: str) -> bool:
        if "*" not in pattern:
            return False
        clean = pattern.strip("/ ")
        if clean in {"*", "/*"}:
            return True
        segments = [s for s in clean.split("/") if s]
        if not segments:
            return True
        if len(segments) <= 2:
            # e.g., ['*'] or ['webhooks', '*'] or ['api', '*'] or ['admin', '*']
            return True
        # For paths with 3 or more segments, only webhook or callback endpoints are allowed to have wildcard parameter tails
        if segments[0] not in {"webhook", "webhooks", "callback", "callbacks"}:
            return True
        # If the wildcard is NOT at the leaf (e.g. `webhooks/*/status`), that is broad
        if segments[-1] != "*":
            return True
        return False

