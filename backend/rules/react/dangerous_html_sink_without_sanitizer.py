"""
Dangerous HTML Sink Without Sanitizer Rule

Detects `dangerouslySetInnerHTML` usage without obvious sanitizer signals.
"""

from __future__ import annotations

import re

from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.metrics import MethodMetrics


class DangerousHtmlSinkWithoutSanitizerRule(Rule):
    id = "dangerous-html-sink-without-sanitizer"
    name = "Dangerous HTML Sink Without Sanitizer"
    description = "Detects dangerouslySetInnerHTML usage without sanitizer guard"
    category = Category.SECURITY
    default_severity = Severity.HIGH
    default_classification = FindingClassification.RISK
    type = "ast"

    regex_file_extensions = [".tsx", ".ts", ".jsx", ".js"]

    _SINK_PATTERN = re.compile(
        r"dangerouslySetInnerHTML\s*=\s*\{\{?\s*__html\s*:",
        re.IGNORECASE | re.DOTALL,
    )
    _STYLE_SINK_PATTERN = re.compile(
        r"<style\b[^>]*dangerouslySetInnerHTML\s*=",
        re.IGNORECASE | re.DOTALL,
    )
    _SANITIZER_SIGNALS = ("dompurify.sanitize", "sanitizehtml(", "xss(", "sanitizer.sanitize(", "sanitize(")
    severity_weight = 0
    confidence = 'medium'
    fix_suggestion = 'Remove the dangerous html sink without sanitizer risk and enforce the relevant Laravel/React security control at the boundary. Add a regression test that proves unsafe input or configuration is rejected.'
    examples = {}
    priority = 1
    group = 'Injection Risks'
    applies_to = ['react-component']
    references = ['OWASP A05:2021 - Security Misconfiguration']
    related_rules = ['no-dangerously-set-inner-html']
    false_positive_notes = ''
    detection_type = 'ast'
    analysis_cost = 'medium'
    auto_fixable = False
    tags = {'domain': 'react', 'type': 'security', 'concern': 'dangerous-html-sink'}

    def analyze(
        self,
        facts: Facts,
        metrics: dict[str, MethodMetrics] | None = None,
    ) -> list[Finding]:
        return []

    def analyze_ast(
        self,
        file_path: str,
        content: str,
        facts: Facts,
        metrics: dict[str, MethodMetrics] | None = None,
    ) -> list[Finding]:
        text = content or ""
        if "dangerouslySetInnerHTML" not in text:
            return []

        text_lower = text.lower()
        sink_matches = list(self._SINK_PATTERN.finditer(text))
        style_spans = [
            (m.start(), m.end()) for m in self._STYLE_SINK_PATTERN.finditer(text)
        ]
        if not sink_matches:
            return []

        sink_match: re.Match[str] | None = None
        sink_line = 1
        is_style_sink = False

        for index, match in enumerate(sink_matches):
            start = match.start()
            end = match.end()
            value_expr = self._html_value_expression(text, end)
            value_lower = value_expr.lower()
            if any(sig in value_lower for sig in self._SANITIZER_SIGNALS):
                # Sanitizer call wraps this sink's own value expression.
                continue
            if self._identifier_assignment_sanitized(text_lower, value_lower, start, end):
                continue

            sink_match = match
            sink_line = self._find_line(text, start)
            is_style_sink = any(s_start < start < s_end + 8 for s_start, s_end in style_spans)
            break

        if sink_match is None:
            return []

        confidence = 0.94 if is_style_sink else 0.9
        min_confidence = float(self.get_threshold("min_confidence", 0.0) or 0.0)
        if confidence + 1e-9 < min_confidence:
            return []
        return [
            self.create_finding(
                title="dangerouslySetInnerHTML used without sanitizer",
                context=f"{file_path}:{sink_line}:dangerous-html-sink",
                file=file_path,
                line_start=sink_line,
                description="Detected HTML sink usage without visible sanitization step.",
                why_it_matters="Unsanitized HTML rendering can introduce DOM XSS and account/session compromise.",
                suggested_fix="Sanitize untrusted HTML with a trusted sanitizer (for example DOMPurify) before rendering.",
                confidence=confidence,
                tags=["react", "security", "xss", "html-sink"],
                evidence_signals=[
                    "dangerous_html_sink=true",
                    "sanitizer_missing=true",
                    f"style_tag_sink={str(is_style_sink).lower()}",
                ],
                metadata={
                    "overlap_group": "react-dangerous-html",
                    "overlap_scope": f"{file_path}:{sink_line}:dangerouslySetInnerHTML",
                    "overlap_rank": 80,
                },
            ),
        ]

    def _html_value_expression(self, text: str, pos: int) -> str:
        """Extract the `__html:` value expression (balanced scan, capped)."""
        snippet = (text or "")[pos:pos + 300]
        depth_brace = 0
        depth_paren = 0
        out: list[str] = []
        for char in snippet:
            if char == "{":
                depth_brace += 1
            elif char == "}":
                if depth_brace == 0:
                    break
                depth_brace -= 1
            elif char == "(":
                depth_paren += 1
            elif char == ")":
                if depth_paren > 0:
                    depth_paren -= 1
            out.append(char)
        return "".join(out).strip().rstrip(",").strip()

    def _identifier_assignment_sanitized(
        self, text_lower: str, value_lower: str, start: int, end: int
    ) -> bool:
        """True when a bare-identifier value was assigned a sanitizer nearby."""
        identifier = value_lower.strip()
        if not re.fullmatch(r"[a-z_$][\w$]*", identifier):
            return False
        window = text_lower[max(0, start - 280):end + 280]
        assignment = re.search(re.escape(identifier) + r"\s*=\s*([^;]{1,200})", window)
        if not assignment:
            return False
        return any(sig in assignment.group(1) for sig in self._SANITIZER_SIGNALS)

    def _find_line(self, text: str, idx_hint: int | None = None) -> int:
        idx = idx_hint if idx_hint is not None else text.find("dangerouslySetInnerHTML")
        if idx == -1:
            idx = text.find("__html")
        if idx == -1:
            return 1
        return text.count("\n", 0, idx) + 1
