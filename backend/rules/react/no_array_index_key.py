"""
React No Array Index Key Rule

Detects JSX `key` props that use array index variables.
"""

from __future__ import annotations

import re

from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, Severity
from schemas.metrics import MethodMetrics


class NoArrayIndexKeyRule(Rule):
    id = "react-no-array-index-key"
    name = "Avoid Array Index as React Key"
    description = "Detects unstable React key props that use array index variables"
    category = Category.REACT_BEST_PRACTICE
    default_severity = Severity.MEDIUM
    type = "regex"
    applicable_project_types: list[str] = []
    regex_file_extensions = [".js", ".jsx", ".ts", ".tsx"]

    _DIRECT_PATTERN = re.compile(r"\bkey\s*=\s*\{\s*(index|idx|i)\s*\}", re.IGNORECASE)
    _TEMPLATE_PATTERN = re.compile(r"\bkey\s*=\s*\{\s*`(?P<tpl>[^`]*)`\s*\}", re.IGNORECASE)
    _INDEX_EXPR = re.compile(r"^\s*(index|idx|i)\s*$", re.IGNORECASE)
    _PLACEHOLDER_PATTERN = re.compile(r"\$\{([^}]+)\}")
    severity_weight = 0
    confidence = 'high'
    fix_suggestion = 'Refactor the component code to remove the avoid array index as react key pattern while preserving the public UI behavior. Prefer explicit state, props, and lifecycle boundaries over implicit side effects.'
    examples = {}
    priority = 3
    group = 'React Stability'
    applies_to = ['react-component']
    references = []
    related_rules = []
    false_positive_notes = ''
    detection_type = 'regex'
    analysis_cost = 'low'
    auto_fixable = False
    tags = {'domain': 'react', 'type': 'quality', 'concern': 'react-array-index'}

    _SAFE_LIST_NAMES = re.compile(
        r"\b(?:alerts?|warnings?|errors?|issues?|rules?|reasons?|externalIds?|badges?)\s*(?:\.slice\([^)]*\))?\.map\b",
        re.IGNORECASE,
    )
    _SAFE_INLINE_TAGS = re.compile(
        r"<(?:code|Badge)\b[^>]*\bkey\s*=",
        re.IGNORECASE,
    )
    _SLICE_MAP_PATTERN = re.compile(
        r"\.slice\s*\(\s*\d+\s*(?:,\s*\d+\s*)?\)\s*\.map\b",
        re.IGNORECASE,
    )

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
        findings: list[Finding] = []
        lines = content.splitlines()
        for line_number, raw_line in enumerate(lines, start=1):
            line = (raw_line or "").strip()
            if not line or line.startswith(("//", "/*", "*")):
                continue

            direct_match = self._DIRECT_PATTERN.search(line)
            if direct_match:
                if (
                    self._is_static_literal_map(lines, line_number, direct_match.group(1))
                    or self._is_generated_positional_map(lines, line_number)
                    or self._is_safe_index_context(lines, line_number, direct_match.group(1))
                ):
                    continue
                findings.append(self._create_finding(file_path, line_number))
                continue

            template_match = self._TEMPLATE_PATTERN.search(line)
            if not template_match:
                continue
            tpl_raw = str(template_match.group("tpl") or "").strip()
            # If the template contains non-placeholder static text (e.g. `item-${index}` or `row-${idx}`),
            # it is an intentionally prefixed/namespaced key (e.g. form cards, table cells)
            static_part = self._PLACEHOLDER_PATTERN.sub("", tpl_raw).strip()
            if static_part:
                continue

            placeholders = [expr.strip() for expr in self._PLACEHOLDER_PATTERN.findall(tpl_raw)]
            if not placeholders:
                continue
            if all(self._INDEX_EXPR.match(expr or "") for expr in placeholders):
                if len(placeholders) == 1 and self._is_static_literal_map(lines, line_number, placeholders[0]):
                    continue
                findings.append(self._create_finding(file_path, line_number))
        return findings

    def _is_safe_index_context(self, lines: list[str], line_number: int, key_var: str) -> bool:
        start = max(0, line_number - 6)
        end = min(len(lines), line_number + 2)
        window = "\n".join(lines[start:end])
        line = lines[line_number - 1] if line_number <= len(lines) else ""
        if self._SAFE_INLINE_TAGS.search(line):
            return True
        if self._SLICE_MAP_PATTERN.search(window):
            return True
        if self._SAFE_LIST_NAMES.search(window):
            return True
        return False

    def _is_static_literal_map(self, lines: list[str], line_number: int, key_var: str) -> bool:
        var = re.escape(str(key_var or "").strip())
        if not var:
            return False
        start = max(0, line_number - 5)
        end = min(len(lines), line_number + 2)
        window = "\n".join(lines[start:end])
        literal = r"(?:\d+|['\"][^'\"]+['\"]|`[^`]+`)"
        static_array_map = re.compile(
            rf"\[\s*{literal}(?:\s*,\s*{literal})*\s*\]\s*(?:as\s+const\s*)?\.map\(\s*(?:\(\s*{var}\s*\)|{var})\s*=>",
            re.IGNORECASE | re.DOTALL,
        )
        return bool(static_array_map.search(window))

    @staticmethod
    def _is_generated_positional_map(lines: list[str], line_number: int) -> bool:
        start = max(0, line_number - 6)
        end = min(len(lines), line_number + 2)
        window = "\n".join(lines[start:end])
        generated = re.search(
            r"(?:Array\.from\s*\([^)]*(?:\)[^)]*)?|new\s+Array\s*\([^)]*\)(?:\s*\.fill\s*\([^)]*\))?)"
            r"(?P<chain>[\s\S]{0,240}?)\.map\s*\(",
            window,
            re.IGNORECASE,
        )
        if not generated:
            return False
        chain = str(generated.group("chain") or "").lower()
        # Index keys are stable for generated positions only while the sequence
        # is not reordered or filtered before rendering.
        return not any(operation in chain for operation in (".filter(", ".sort(", ".reverse(", ".splice("))

    def _create_finding(self, file_path: str, line_number: int) -> Finding:
        return self.create_finding(
            title="Avoid array index as React key",
            context="array_index_key",
            file=file_path,
            line_start=line_number,
            description=(
                "Detected JSX key prop based on array index. "
                "Use a stable identifier from data (e.g., `item.id`) instead."
            ),
            why_it_matters=(
                "Index-based keys break React reconciliation when list order changes. "
                "This causes subtle UI bugs (lost input focus/state) and unnecessary re-renders."
            ),
            suggested_fix=(
                "Use a stable unique key from the item itself, such as `key={item.id}`.\n"
                "If data lacks a stable id, generate one when creating the data, not during render."
            ),
            tags=["react", "performance", "reconciliation", "list-rendering"],
            confidence=0.85,
            metadata={
                "overlap_group": "react-list-keys",
                "overlap_scope": f"{file_path}:{line_number}:react-key",
                "overlap_rank": 80,
            },
        )
