"""
Unsafe Async Handler Without Guard Rule

Detects async mutation handlers lacking double-submit/race guards.
"""

from __future__ import annotations

import re

from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.metrics import MethodMetrics


class UnsafeAsyncHandlerWithoutGuardRule(Rule):
    id = "unsafe-async-handler-without-guard"
    name = "Unsafe Async Handler Without Guard"
    description = "Detects async event handlers that can be re-triggered without pending/processing guard"
    category = Category.REACT_BEST_PRACTICE
    default_severity = Severity.MEDIUM
    default_classification = FindingClassification.RISK
    type = "regex"
    regex_file_extensions = [".js", ".jsx", ".ts", ".tsx"]

    _ALLOWLIST_PATH_MARKERS = (".test.", ".spec.", "__tests__", ".stories.")
    _NAMED_HANDLER = re.compile(
        r"(?:const|let|var)\s+(?P<name>(?:handle|on)[A-Z][A-Za-z0-9_]*)\s*=\s*async\s*\([^)]*\)\s*=>\s*\{",
        re.IGNORECASE,
    )
    _JSX_HANDLER_USE_TEMPLATE = r"on[A-Z][A-Za-z0-9_]*\s*=\s*\{{\s*{name}\s*\}}"
    _MUTATION_SIGNAL = re.compile(
        r"\b(?:(?:[A-Za-z_$][\w$]*\.)?(?:post|put|patch|delete)|(?:router|Inertia)\.(?:post|put|patch|delete)|mutate(?:Async)?|submit|save|create|update|destroy)\s*\(",
        re.IGNORECASE,
    )
    _DESTRUCTIVE_HANDLER = re.compile(r"(?:submit|save|create|update|delete|destroy|remove|pay|checkout|confirm)", re.IGNORECASE)
    _NON_GET_FETCH = re.compile(r"\bfetch\s*\([^;]*?\bmethod\s*:\s*['\"](?:POST|PUT|PATCH|DELETE)['\"]", re.IGNORECASE | re.DOTALL)
    _AWAIT_SIGNAL = re.compile(r"\bawait\b", re.IGNORECASE)
    _GUARD_VAR = re.compile(
        r"\b(processing|loading|pending|isSubmitting|submitting|isSaving|saving|busy|isPending)\b",
        re.IGNORECASE,
    )
    severity_weight = 0
    confidence = 'medium'
    fix_suggestion = 'Refactor the component code to remove the unsafe async handler without guard pattern while preserving the public UI behavior. Prefer explicit state, props, and lifecycle boundaries over implicit side effects.'
    examples = {}
    priority = 3
    group = 'Code Quality'
    applies_to = ['react-component']
    references = []
    related_rules = []
    false_positive_notes = 'Refresh/read handlers are not mutations. The rule requires a destructive action signal and checks the bound JSX control for disabled or pending state.'
    detection_type = 'regex'
    analysis_cost = 'low'
    auto_fixable = False
    tags = {'domain': 'react', 'type': 'quality', 'concern': 'unsafe-async-handler'}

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
        normalized_path = (file_path or "").replace("\\", "/").lower()
        if any(marker in normalized_path for marker in self._ALLOWLIST_PATH_MARKERS):
            return []
        if "async" not in text:
            return []

        max_findings_per_file = max(1, int(self.get_threshold("max_findings_per_file", 2)))
        findings: list[Finding] = []

        for match in self._NAMED_HANDLER.finditer(text):
            if len(findings) >= max_findings_per_file:
                break

            handler_name = str(match.group("name") or "").strip()
            handler_body, _body_end = self._balanced_body(text, match.end() - 1)
            if not handler_name or not handler_body:
                continue
            if not self._AWAIT_SIGNAL.search(handler_body):
                continue
            if not self._is_mutation(handler_name, handler_body):
                continue
            if self._is_guarded(handler_body):
                continue

            usage_re = re.compile(self._JSX_HANDLER_USE_TEMPLATE.format(name=re.escape(handler_name)))
            usage = usage_re.search(text)
            if not usage:
                continue
            trigger = self._containing_jsx_tag(text, usage.start())
            if self._trigger_is_guarded(trigger):
                continue

            line_number = text.count("\n", 0, match.start()) + 1
            findings.append(
                self.create_finding(
                    title="Async handler lacks pending/processing guard",
                    context=handler_name,
                    file=file_path,
                    line_start=line_number,
                    description=(
                        f"Async handler `{handler_name}` performs mutation/network work but no guard was detected "
                        "to prevent rapid re-entry."
                    ),
                    why_it_matters=(
                        "Unguarded async handlers can trigger duplicate submissions, race conditions, and inconsistent state."
                    ),
                    suggested_fix=(
                        "Add a pending/processing guard (or disable trigger controls) while the async action is in flight."
                    ),
                    confidence=0.88,
                    tags=["react", "async", "handlers", "race-condition"],
                    evidence_signals=[
                        f"handler={handler_name}",
                        "await=1",
                        "destructive_mutation_signal=1",
                        "handler_guard=0",
                        "trigger_guard=0",
                    ],
                    metadata={
                        "decision_profile": {"handler": handler_name, "guarded": False},
                        "overlap_group": "async-react-handler",
                        "overlap_scope": f"{file_path}:{line_number}:async-handler",
                        "overlap_rank": 70,
                    },
                ),
            )

        return findings

    def _is_guarded(self, handler_body: str) -> bool:
        body = handler_body or ""
        if re.search(r"\bif\s*\([^)]*(processing|loading|pending|isSubmitting|submitting|isSaving|saving|busy|isPending)[^)]*\)\s*return", body, re.IGNORECASE):
            return True
        if re.search(r"\bset[A-Z][A-Za-z0-9_]*\s*\(\s*true\s*\)", body) and re.search(r"\bfinally\s*\{[^{}]*set[A-Z][A-Za-z0-9_]*\s*\(\s*false\s*\)", body, re.IGNORECASE | re.DOTALL):
            return True
        if re.search(r"\b(?:mutex|lock|inFlight|requestRef|abortController)\b", body, re.IGNORECASE):
            return True
        return False

    def _is_mutation(self, handler_name: str, body: str) -> bool:
        if self._MUTATION_SIGNAL.search(body):
            return True
        return bool(self._DESTRUCTIVE_HANDLER.search(handler_name) and self._NON_GET_FETCH.search(body))

    @staticmethod
    def _balanced_body(text: str, opening_brace: int) -> tuple[str, int]:
        depth = 0
        quote = ""
        escaped = False
        for index in range(opening_brace, len(text)):
            char = text[index]
            if quote:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == quote:
                    quote = ""
                continue
            if char in {"'", '"', "`"}:
                quote = char
            elif char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    return text[opening_brace + 1:index], index
        return "", opening_brace

    @staticmethod
    def _containing_jsx_tag(text: str, position: int) -> str:
        start = text.rfind("<", 0, position)
        end = text.find(">", position)
        if start < 0 or end < 0 or end - start > 1200:
            return ""
        return text[start:end + 1]

    @classmethod
    def _trigger_is_guarded(cls, tag: str) -> bool:
        if not tag:
            return False
        if re.search(r"\b(?:disabled|aria-disabled)\s*=", tag, re.IGNORECASE) and cls._GUARD_VAR.search(tag):
            return True
        return bool(re.search(r"\b(?:loading|isLoading|isPending|processing)\s*=", tag, re.IGNORECASE))
