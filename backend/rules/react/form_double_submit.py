"""Form double-submit rule."""
from __future__ import annotations

import re

from core.test_detection import is_test_like_path
from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.metrics import MethodMetrics


class FormDoubleSubmitRule(Rule):
    id = "form-double-submit"
    name = "Form Double Submit"
    description = "Detects submit buttons without disabled state during submission"
    category = Category.REACT_BEST_PRACTICE
    default_severity = Severity.HIGH
    type = "regex"
    regex_file_extensions = [".jsx", ".tsx"]
    severity_weight = 8
    confidence = "medium"
    fix_suggestion = "Add disabled={isSubmitting} or disabled={loading} to submit buttons. Double-clicks cause duplicate API requests."
    examples = {"bad": "<button type=\"submit\">Save</button>", "good": "<button type=\"submit\" disabled={isSubmitting}>Save</button>"}
    priority = 2
    group = "React Stability"
    applies_to = ["form", "react-component"]
    references = []
    related_rules = []
    false_positive_notes = "Inertia useForm components using processing are skipped because the framework state usually controls submit disabling."
    detection_type = "regex"
    analysis_cost = "low"
    auto_fixable = False
    tags = {"domain": "react", "type": "quality", "concern": "forms"}
    _BUTTON = re.compile(r"<(?:button|Button)\b(?P<attrs>[^>]*type=['\"]submit['\"][^>]*)>", re.IGNORECASE)
    _BUTTON_GUARD_ATTRS = re.compile(
        r"\b(?:disabled|loading|isLoading|busy|isSubmitting|pending|isPending|saving|isSaving|aria-disabled|aria-busy)\b",
        re.IGNORECASE,
    )
    _ASYNC_HANDLER = re.compile(
        r"async\b|await\b|axios\.(post|put|patch|delete)\b|api\.(post|put|patch|delete)\b|"
        r"fetch\s*\(|router\.(post|put|patch|delete)\b",
        re.IGNORECASE,
    )
    _RATE_LIMITED = re.compile(r"debounce\s*\(|throttle\s*\(", re.IGNORECASE)
    _BUSY_GUARD = re.compile(
        r"\bif\s*\(\s*(?:busy|isSubmitting|loading|processing|saving|pending|isPending)\b|"
        r"\b(?:setLoading|setSaving|setIsSubmitting|setPending|setSubmitting)\s*\(",
        re.IGNORECASE,
    )
    _FORM_OPEN = re.compile(r"<form\b(?P<attrs>[^>]*)>", re.IGNORECASE)
    _FORM_METHOD = re.compile(r"\bmethod\s*=\s*['\"](?P<method>[a-z]+)['\"]", re.IGNORECASE)
    _ON_SUBMIT = re.compile(r"\bonSubmit\s*=", re.IGNORECASE)
    def analyze(self, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]: return []
    def _enclosing_form(self, content: str, pos: int) -> tuple[str, int]:
        """Return the (<form> block containing pos, block start), or a line window fallback."""
        opens = list(self._FORM_OPEN.finditer(content))
        start = 0
        for match in opens:
            if match.start() <= pos:
                start = match.start()
            else:
                break
        end = content.find("</form>", pos)
        end = len(content) if end == -1 else end + len("</form>")
        if start == 0 and not opens:
            lines = content.splitlines()
            line_no = content.count("\n", 0, pos) + 1
            window = lines[max(0, line_no - 13):min(len(lines), line_no + 12)]
            return "\n".join(window), 0
        return content[start:end], start

    _HANDLER_NAME = re.compile(r"\bonSubmit\s*=\s*\{\s*(?:this\.)?([A-Za-z_$][\w$]*)", re.IGNORECASE)

    def _evidence_window(self, content: str, form: str, form_start: int) -> str:
        """Form block plus the referenced submit handler body when resolvable."""
        name_match = self._HANDLER_NAME.search(form)
        if not name_match:
            return form
        name = name_match.group(1)
        definition = re.compile(
            r"(?:const|let|var)\s+" + re.escape(name) + r"\s*=|"
            r"\b" + re.escape(name) + r"\s*\(|"
            r"\bfunction\s+" + re.escape(name) + r"\s*\(|"
            r"\n\s*" + re.escape(name) + r"\s*=",
        )
        best = None
        for match in definition.finditer(content):
            if match.start() < form_start and (best is None or match.start() > best.start()):
                best = match
        if best is None:
            return form
        return content[best.start():form_start] + form
    def analyze_regex(self, file_path: str, content: str, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        if is_test_like_path(file_path):
            return []
        if 'useForm' in content and 'processing' in content:
            return []
        if re.search(r"\b\w+\.processing\b", content):
            return []
        findings = []
        for m in self._BUTTON.finditer(content):
            attrs = m.group("attrs")
            if self._BUTTON_GUARD_ATTRS.search(attrs):
                continue
            line = content.count("\n", 0, m.start()) + 1
            form, form_start = self._enclosing_form(content, m.start())
            evidence = self._evidence_window(content, form, form_start)
            if self._RATE_LIMITED.search(evidence) or self._BUSY_GUARD.search(evidence):
                # Rate-limited or busy-guarded submission cannot double-fire.
                continue
            if 'processing' in evidence or 'isSubmitting' in evidence or 'isPending' in evidence:
                continue
            form_open = self._FORM_OPEN.search(form)
            form_attrs = form_open.group("attrs") if form_open else ""
            method_match = self._FORM_METHOD.search(form_attrs)
            method = (method_match.group("method") if method_match else "").lower()
            has_onsubmit = bool(self._ON_SUBMIT.search(form_attrs))
            if method == "get":
                continue
            if not has_onsubmit:
                findings.append(self._finding(
                    file_path,
                    line,
                    0.50,
                    [
                        "button_disabled=false",
                        "submit_handler=none-native-action",
                        "form_method=" + (method or "unspecified"),
                    ],
                    classification=FindingClassification.ADVISORY,
                    why_flagged="Form uses native submit action without disabled state on submit button",
                ))
                continue
            if self._ASYNC_HANDLER.search(evidence):
                findings.append(self._finding(
                    file_path,
                    line,
                    0.85,
                    [
                        "button_disabled=false",
                        "async_handler=true",
                        "submit_guard=false",
                    ],
                    classification=FindingClassification.RISK,
                    why_flagged="Submit button is not disabled during asynchronous form submission",
                ))
                continue
            findings.append(self._finding(
                file_path,
                line,
                0.50,
                [
                    "button_disabled=false",
                    "async_handler=unknown",
                    "submit_guard=false",
                ],
                classification=FindingClassification.ADVISORY,
                why_flagged="Submit button has no disabled attribute and asynchronous state was not detected",
            ))
        return findings

    def _finding(
        self,
        file_path: str,
        line: int,
        confidence: float,
        evidence: list[str],
        classification: FindingClassification = FindingClassification.RISK,
        why_flagged: str | None = None,
    ) -> Finding:
        return self.create_finding(
            "Submit button is not disabled while submitting",
            file_path,
            line,
            "A submit button has no disabled state.",
            "Users can double-click and send duplicate requests unless submission state disables the control.",
            self.fix_suggestion,
            context=f"{file_path}:{line}",
            confidence=confidence,
            classification=classification,
            why_flagged=why_flagged,
            tags=["react", "stability", "forms"],
            evidence_signals=evidence,
        )
