"""
Accessibility-focused CSS/Tailwind rules.
"""

from __future__ import annotations

import re

from core.tailwind_analysis import (
    has_tailwind_evidence,
    iter_opening_tags,
    iter_static_class_values,
    split_tailwind_tokens,
    tailwind_base_utility,
    tailwind_variants,
)
from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, Severity
from schemas.metrics import MethodMetrics

def _line_of_offset(content: str, offset: int) -> int:
    return content.count("\n", 0, offset) + 1


def _iter_static_class_attrs(content: str):
    for item in iter_static_class_values(content):
        yield item.line, item.value


class TailwindMotionReduceMissingRule(Rule):
    id = "tailwind-motion-reduce-missing"
    name = "Tailwind Motion Reduce Missing"
    description = "Detects animation-heavy class strings without motion-safe/motion-reduce variants"
    category = Category.ACCESSIBILITY
    default_severity = Severity.MEDIUM
    type = "regex"
    regex_file_extensions = [".js", ".jsx", ".ts", ".tsx"]
    severity_weight = 0
    confidence = 'high'
    fix_suggestion = 'Update the component markup and interaction contract so the tailwind motion reduce missing is accessible by keyboard and assistive technology. Verify the expected ARIA/semantic state in a component test when practical.'
    examples = {}
    priority = 3
    group = 'React Accessibility'
    applies_to = ['react-component']
    references = []
    related_rules = []
    false_positive_notes = ''
    detection_type = 'regex'
    analysis_cost = 'low'
    auto_fixable = False
    tags = {'domain': 'react', 'type': 'accessibility', 'concern': 'tailwind-motion-reduce'}

    def analyze(self, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        return []

    def analyze_regex(self, file_path: str, content: str, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        if not has_tailwind_evidence(facts, content):
            return []
        findings: list[Finding] = []
        max_findings = max(1, int(self.get_threshold("max_findings_per_file", 2)))
        for line, class_value in _iter_static_class_attrs(content or ""):
            if len(findings) >= max_findings:
                break
            tokens = split_tailwind_tokens(class_value)
            risky_tokens: list[str] = []
            long_duration = any(
                (base := tailwind_base_utility(token)).startswith("duration-")
                and base.rsplit("-", 1)[-1].isdigit()
                and int(base.rsplit("-", 1)[-1]) >= 300
                for token in tokens
            )
            visible_transform_change = any(
                tailwind_base_utility(token).startswith(("translate-", "scale-", "rotate-", "skew-"))
                and tailwind_base_utility(token) not in {"scale-100", "rotate-0", "translate-x-0", "translate-y-0"}
                for token in tokens
            )
            for token in tokens:
                base = tailwind_base_utility(token)
                variants = tailwind_variants(token)
                guarded = "motion-safe" in variants or "motion-reduce" in variants
                if guarded:
                    continue
                if base.startswith("animate-") and base not in {"animate-none", "animate-spin", "animate-pulse", "animate-in", "animate-out"}:
                    risky_tokens.append(token)
                elif (
                    long_duration
                    and visible_transform_change
                    and (base == "transition" or base.startswith("transition-"))
                ):
                    risky_tokens.append(token)

            has_reduced_motion_fallback = any(
                "motion-reduce" in tailwind_variants(token)
                and tailwind_base_utility(token) in {
                    "animate-none",
                    "transition-none",
                    "transform-none",
                    "duration-0",
                }
                for token in tokens
            )
            if not risky_tokens or has_reduced_motion_fallback:
                continue
            findings.append(
                self.create_finding(
                    title="Animation classes found without motion-reduce/motion-safe variant",
                    file=file_path,
                    line_start=line,
                    context=f"{file_path}:{line}",
                    description=f"Found animation utility tokens without a matching reduced-motion guard: {', '.join(risky_tokens[:3])}.",
                    why_it_matters="Users with reduced-motion preferences should be able to avoid non-essential animation.",
                    suggested_fix="Add `motion-reduce:` fallback or `motion-safe:` guard to animation classes.",
                    tags=["tailwind", "a11y", "motion", "wcag"],
                    confidence=0.9,
                    evidence_signals=[
                        "animation_tokens_present=true",
                        "motion_reduce_variant_missing=true",
                        f"unguarded_motion_tokens={len(risky_tokens)}",
                    ],
                    metadata={"overlap_group": "accessibility-motion", "overlap_scope": f"{file_path}:{line}", "overlap_rank": 90},
                ),
            )
        return findings


class TailwindAppearanceNoneRiskRule(Rule):
    id = "tailwind-appearance-none-risk"
    name = "Tailwind Appearance None Risk"
    description = "Flags appearance-none on form controls without compensating focus/usability cues"
    category = Category.ACCESSIBILITY
    default_severity = Severity.MEDIUM
    type = "regex"
    regex_file_extensions = [".js", ".jsx", ".ts", ".tsx"]

    severity_weight = 0
    confidence = 'medium'
    fix_suggestion = 'Update the component markup and interaction contract so the tailwind appearance none risk is accessible by keyboard and assistive technology. Verify the expected ARIA/semantic state in a component test when practical.'
    examples = {}
    priority = 3
    group = 'React Accessibility'
    applies_to = ['react-component']
    references = []
    related_rules = []
    false_positive_notes = ''
    detection_type = 'regex'
    analysis_cost = 'low'
    auto_fixable = False
    tags = {'domain': 'react', 'type': 'accessibility', 'concern': 'tailwind-appearance-none'}

    def analyze(self, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        return []

    def analyze_regex(self, file_path: str, content: str, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        if not has_tailwind_evidence(facts, content):
            return []
        findings: list[Finding] = []
        max_findings = max(1, int(self.get_threshold("max_findings_per_file", 3)))
        text = content or ""
        for tag in iter_opening_tags(text, {"input", "select", "textarea"}):
            if len(findings) >= max_findings:
                break
            class_values = list(iter_static_class_values(tag.attributes))
            tokens = [
                token
                for class_value in class_values
                for token in split_tailwind_tokens(class_value.value)
            ]
            if not any(tailwind_base_utility(token) == "appearance-none" for token in tokens):
                continue
            has_focus = any(
                any(variant in {"focus", "focus-visible"} for variant in tailwind_variants(token))
                and tailwind_base_utility(token).startswith(("ring", "outline", "border", "bg-"))
                for token in tokens
            )
            has_visual = any(
                tailwind_base_utility(token).startswith(("border", "bg-", "shadow", "outline", "rounded", "h-", "w-"))
                for token in tokens
            )
            has_checked_state = any(
                "checked" in tailwind_variants(token) or "accent" in tailwind_base_utility(token)
                for token in tokens
            )
            if (has_focus and has_visual) or (has_visual and has_checked_state):
                continue
            line = tag.line
            findings.append(
                self.create_finding(
                    title="appearance-none used without strong accessibility affordances",
                    file=file_path,
                    line_start=line,
                    context=f"{file_path}:{line}",
                    description="Form control uses `appearance-none` but lacks clear focus/visual affordance signals.",
                    why_it_matters="Removing native control appearance can reduce usability in forced-colors/high-contrast and keyboard modes.",
                    suggested_fix="Add explicit focus-visible, border/background, and control affordances, or keep native appearance.",
                    tags=["tailwind", "a11y", "forms", "wcag"],
                    confidence=0.88,
                    evidence_signals=[f"focus_affordance_present={int(has_focus)}", f"visual_affordance_present={int(has_visual)}"],
                ),
            )
        return findings


class CssFocusOutlineWithoutReplacementRule(Rule):
    id = "css-focus-outline-without-replacement"
    name = "CSS Focus Outline Without Replacement"
    description = "Detects focus styles that remove outline without visible replacement"
    category = Category.ACCESSIBILITY
    default_severity = Severity.HIGH
    type = "regex"
    regex_file_extensions = [".css", ".scss", ".sass", ".less"]

    _BLOCK_RE = re.compile(r"(?P<selector>[^{]+)\{(?P<body>[^}]*)\}", re.IGNORECASE | re.DOTALL)
    severity_weight = 0
    confidence = 'high'
    fix_suggestion = 'Update the component markup and interaction contract so the css focus outline without replacement is accessible by keyboard and assistive technology. Verify the expected ARIA/semantic state in a component test when practical.'
    examples = {}
    priority = 3
    group = 'React Accessibility'
    applies_to = ['react-component']
    references = []
    related_rules = []
    false_positive_notes = ''
    detection_type = 'regex'
    analysis_cost = 'low'
    auto_fixable = False
    tags = {'domain': 'react', 'type': 'accessibility', 'concern': 'css-focus-outline'}

    def analyze(self, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        return []

    def analyze_regex(self, file_path: str, content: str, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        findings: list[Finding] = []
        max_findings = max(1, int(self.get_threshold("max_findings_per_file", 3)))
        for m in self._BLOCK_RE.finditer(content or ""):
            if len(findings) >= max_findings:
                break
            selector = (m.group("selector") or "").strip()
            body = (m.group("body") or "").strip()
            if ":focus" not in selector and ":focus-visible" not in selector:
                continue
            if not re.search(r"outline\s*:\s*(none|0)\b", body, re.IGNORECASE):
                continue
            has_replacement = bool(re.search(r"box-shadow\s*:|border\s*:|outline\s*:\s*\d+|outline-color\s*:", body, re.IGNORECASE))
            if has_replacement:
                continue
            line = _line_of_offset(content or "", m.start())
            findings.append(
                self.create_finding(
                    title="Focus outline removed without replacement in CSS",
                    file=file_path,
                    line_start=line,
                    context=f"{file_path}:{line}",
                    description=f"Selector `{selector}` removes focus outline without visible replacement.",
                    why_it_matters="Keyboard users rely on visible focus indication to navigate interfaces.",
                    suggested_fix="Keep native outline or add a strong custom focus-visible style.",
                    tags=["css", "a11y", "focus", "wcag"],
                    confidence=0.95,
                    evidence_signals=["focus_outline_removed=true", "focus_replacement_missing=true"],
                ),
            )
        return findings


class CssHoverOnlyInteractionRule(Rule):
    id = "css-hover-only-interaction"
    name = "CSS Hover-Only Interaction"
    description = "Detects hover interaction selectors without corresponding focus styles"
    category = Category.ACCESSIBILITY
    default_severity = Severity.MEDIUM
    type = "regex"
    regex_file_extensions = [".css", ".scss", ".sass", ".less"]

    _BLOCK_RE = re.compile(r"(?P<selector>[^{]+)\{(?P<body>[^}]*)\}", re.IGNORECASE | re.DOTALL)
    _INTERACTIVE_SELECTOR = re.compile(r"(?:^|[\s>+~,])(?:a|button|input|select|textarea)\b|\[(?:role\s*=\s*['\"]?button|tabindex)", re.IGNORECASE)
    _INTERACTION_CHANGE = re.compile(r"\b(?:display|visibility|opacity|pointer-events|transform|content)\s*:", re.IGNORECASE)
    severity_weight = 0
    confidence = 'medium'
    fix_suggestion = 'Update the component markup and interaction contract so the css hover-only interaction is accessible by keyboard and assistive technology. Verify the expected ARIA/semantic state in a component test when practical.'
    examples = {}
    priority = 3
    group = 'React Accessibility'
    applies_to = ['react-component']
    references = []
    related_rules = []
    false_positive_notes = ''
    detection_type = 'regex'
    analysis_cost = 'low'
    auto_fixable = False
    tags = {'domain': 'react', 'type': 'accessibility', 'concern': 'css-hover-only'}

    def analyze(self, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        return []

    def analyze_regex(self, file_path: str, content: str, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        text = content or ""
        hover_bases: set[str] = set()
        focus_bases: set[str] = set()
        for m in self._BLOCK_RE.finditer(text):
            selector = (m.group("selector") or "").strip()
            body = (m.group("body") or "").strip()
            if not self._INTERACTIVE_SELECTOR.search(selector) or not self._INTERACTION_CHANGE.search(body):
                continue
            base = selector.replace(":hover", "").replace(":focus-visible", "").replace(":focus", "").strip()
            if ":hover" in selector:
                hover_bases.add(base)
            if ":focus" in selector or ":focus-visible" in selector:
                focus_bases.add(base)

        offenders = sorted(base for base in hover_bases if base and base not in focus_bases)
        if not offenders:
            return []
        line = 1
        return [
            self.create_finding(
                title="Interactive element changes behavior on hover without a focus equivalent",
                file=file_path,
                line_start=line,
                context=f"{file_path}:{line}",
                description=f"Selectors have `:hover` interaction styles without matching focus selectors: {', '.join(offenders[:3])}.",
                why_it_matters="Keyboard users need equivalent interaction feedback when an element receives focus.",
                suggested_fix="Add `:focus`/`:focus-visible` styles mirroring hover interaction affordances.",
                tags=["css", "a11y", "keyboard", "wcag"],
                confidence=0.80,
                evidence_signals=["interactive_selector=true", "behavioral_hover_change=true", "focus_equivalent_missing=true"],
            ),
        ]


class CssColorOnlyStateIndicatorRule(Rule):
    id = "css-color-only-state-indicator"
    name = "CSS Color-Only State Indicator"
    description = "Detects likely state/error indicators conveyed only by color"
    category = Category.ACCESSIBILITY
    default_severity = Severity.MEDIUM
    type = "regex"
    regex_file_extensions = [".css", ".scss", ".sass", ".less"]

    _BLOCK_RE = re.compile(r"(?P<selector>[^{]+)\{(?P<body>[^}]*)\}", re.IGNORECASE | re.DOTALL)
    _STATE_SELECTOR_RE = re.compile(r"(error|invalid|required|active|selected|warning|success)", re.IGNORECASE)
    severity_weight = 0
    confidence = 'medium'
    fix_suggestion = 'Update the component markup and interaction contract so the css color-only state indicator is accessible by keyboard and assistive technology. Verify the expected ARIA/semantic state in a component test when practical.'
    examples = {}
    priority = 3
    group = 'React Accessibility'
    applies_to = ['react-component']
    references = []
    related_rules = []
    false_positive_notes = ''
    detection_type = 'regex'
    analysis_cost = 'low'
    auto_fixable = False
    tags = {'domain': 'react', 'type': 'accessibility', 'concern': 'css-color-only'}

    def analyze(self, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        return []

    def analyze_regex(self, file_path: str, content: str, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        findings: list[Finding] = []
        if not bool(self.get_threshold("review_color_only_css_states", False)):
            return findings
        max_findings = max(1, int(self.get_threshold("max_findings_per_file", 2)))
        for m in self._BLOCK_RE.finditer(content or ""):
            if len(findings) >= max_findings:
                break
            selector = (m.group("selector") or "").strip()
            if not self._STATE_SELECTOR_RE.search(selector):
                continue
            body = (m.group("body") or "").strip()
            lines = [x.strip().lower() for x in body.split(";") if x.strip()]
            if not lines:
                continue
            color_only = all(
                line.startswith("color:")
                or line.startswith("background")
                or line.startswith("border-color")
                for line in lines
            )
            has_non_color_signal = any(
                line.startswith("content:")
                or line.startswith("font-weight")
                or line.startswith("text-decoration")
                or line.startswith("outline")
                for line in lines
            )
            if not color_only or has_non_color_signal:
                continue
            line = _line_of_offset(content or "", m.start())
            findings.append(
                self.create_finding(
                    title="State indicator may rely on color alone",
                    file=file_path,
                    line_start=line,
                    context=f"{file_path}:{line}",
                    description=f"Selector `{selector}` appears to indicate state using color-only styling.",
                    why_it_matters="State and error information should not rely on color alone.",
                    suggested_fix="Add non-color cues such as iconography, text, weight, or pattern changes for state communication.",
                    tags=["css", "a11y", "wcag", "contrast"],
                    confidence=0.84,
                    evidence_signals=["state_selector_detected=true", "color_only_signal=true"],
                ),
            )
        return findings
