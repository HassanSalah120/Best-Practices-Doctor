"""Mutable global state rule."""

from __future__ import annotations

import re

from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, Severity
from schemas.metrics import MethodMetrics


class MutableGlobalStateRule(Rule):
    id = "mutable-global-state"
    name = "Mutable Global State"
    description = "Detects use of PHP global variables and mutable static properties"
    category = Category.MAINTAINABILITY
    default_severity = Severity.HIGH
    type = "regex"
    regex_file_extensions = [".php"]
    severity_weight = 8
    confidence = "high"
    fix_suggestion = "Replace global variables with dependency injection or service container bindings. Global state makes testing impossible."
    examples = {"bad": "function process() { global $config; $config['key'] = 'val'; }", "good": "function process(Config $config): void { $config->set('key','val'); }"}
    priority = 2
    group = "PHP Quality"
    applies_to = ["php-class", "php-function"]
    references = []
    related_rules = ["static-helper-abuse"]
    false_positive_notes = "Laravel bootstrap files and global $app in bootstrap context are skipped as framework wiring."
    detection_type = "regex"
    analysis_cost = "low"
    auto_fixable = False
    tags = {"domain": "php", "type": "quality", "concern": "global-state"}

    _GLOBAL = re.compile(r"\bglobal\s+\$([A-Za-z_]\w*)\s*;", re.IGNORECASE)
    _GLOBALS_WRITE = re.compile(
        r"\$GLOBALS\s*\[(?P<key>[^\]]+)\]\s*(?P<tail>\[[^\]]*\]\s*)*(?P<op>=|\+=|\.=|\+\+|--)(?!=)",
        re.IGNORECASE,
    )
    _STATIC_PROP = re.compile(r"\b(?:public|protected|private)\s+static\s+(?!function\b)(?:[^;=]+\s+)?\$[A-Za-z_]\w*", re.IGNORECASE)
    # A bare `global $x;` is only a read import until a write proves mutation.
    def _writes_var(self, content: str, var: str, start: int) -> str | None:
        """Return the write form proven for $var after start, else None."""
        tail = content[start:start + 2000]
        name = re.escape(var)
        for pattern, label in (
            (rf"\${name}\s*\[[^\]]*\]\s*=(?!=)", "index-assign"),
            (rf"\${name}\s*=(?!=)(?![=>])", "assign"),
            (rf"\${name}\s*(?:\+=|\.=|\+\+|--)", "compound-assign"),
            (rf"unset\s*\(\s*\${name}\b", "unset"),
        ):
            if re.search(pattern, tail):
                return label
        return None

    def analyze(self, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        return []

    def analyze_regex(self, file_path: str, content: str, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        norm = file_path.replace("\\", "/").lower()
        if norm.endswith(("bootstrap.php", "helpers.php")):
            return []
        findings: list[Finding] = []
        for match in self._GLOBAL.finditer(content):
            if match.group(1) == "app" and "bootstrap" in norm:
                continue
            var = match.group(1)
            write_form = self._writes_var(content, var, match.end())
            if write_form is None:
                # Read-only import: no mutation evidence, nothing to report.
                continue
            line = content.count("\n", 0, match.start()) + 1
            findings.append(self._finding(
                file_path, line, "global variable",
                [f"global_var=${var}", f"mutation={write_form}"],
            ))
        for match in self._STATIC_PROP.finditer(content):
            line = content.count("\n", 0, match.start()) + 1
            findings.append(self._finding(
                file_path, line, "mutable static property",
                ["shared_declaration=true", "mutation=unproven-shared-write"],
                confidence=0.75,
            ))
        for match in self._GLOBALS_WRITE.finditer(content):
            line = content.count("\n", 0, match.start()) + 1
            findings.append(self._finding(
                file_path, line, "superglobal write",
                ["global_var=$GLOBALS", f"mutation={match.group('op').strip() or 'assign'}"],
            ))
        return findings

    def _finding(self, file_path: str, line: int, kind: str, evidence: list[str], confidence: float = 0.90) -> Finding:
        return self.create_finding(
            title="Mutable global state detected",
            context=f"{file_path}:{line}:{kind}",
            file=file_path,
            line_start=line,
            description=f"This file uses a {kind}, which creates hidden shared state.",
            why_it_matters="Hidden shared state makes requests and tests influence each other and makes behavior order-dependent.",
            suggested_fix=self.fix_suggestion,
            confidence=confidence,
            tags=["php", "quality", "state"],
            evidence_signals=evidence,
        )
