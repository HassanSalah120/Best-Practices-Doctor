"""Synchronous mail in request rule."""
from __future__ import annotations

import re

from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, Severity
from schemas.metrics import MethodMetrics


class SynchronousMailInRequestRule(Rule):
    id = "synchronous-mail-in-request"
    name = "Synchronous Mail In Request"
    description = "Detects synchronous Mail::send or Mail::to()->send calls in request path code"
    category = Category.RELIABILITY
    default_severity = Severity.MEDIUM
    type = "regex"
    severity_weight = 8
    confidence = "medium"
    fix_suggestion = "Use Mail::to()->queue() or implement ShouldQueue on the Mailable class to avoid blocking the HTTP response."
    examples = {"bad": "Mail::to($user)->send(new WelcomeMail($user));", "good": "Mail::to($user)->queue(new WelcomeMail($user));"}
    priority = 2
    group = "Performance"
    applies_to = ["controller", "service"]
    references = []
    related_rules = ["notification-shouldqueue-missing", "listener-shouldqueue-missing-for-io-bound-handler"]
    false_positive_notes = (
        "Only proven HTTP controller code is reported by default. Strict profiles may opt into "
        "unproven service classes; console, queued, and seeder contexts are skipped."
    )
    detection_type = "regex"
    analysis_cost = "low"
    auto_fixable = False
    tags = {"domain": "laravel", "type": "performance", "concern": "mail"}
    _MAIL_IMPORT = re.compile(
        r"\buse\s+Illuminate\\Support\\Facades\\Mail"
        r"(?:\s+as\s+(?P<alias>[A-Za-z_]\w*))?\s*;",
        re.IGNORECASE,
    )

    def analyze(self, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        return []

    def analyze_regex(self, file_path: str, content: str, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        norm = file_path.replace("\\", "/").lower()
        if "/console/" in norm or "/commands/" in norm or "seeder" in norm or "ShouldQueue" in content:
            return []
        normalized = file_path.replace("\\", "/").lower().lstrip("/")
        controller_files = {
            str(getattr(cls, "file_path", "") or "").replace("\\", "/").lower()
            .lstrip("/")
            for cls in (getattr(facts, "controllers", []) or [])
        }
        service_files = {
            str(getattr(cls, "file_path", "") or "").replace("\\", "/").lower()
            .lstrip("/")
            for cls in (getattr(facts, "services", []) or [])
        }
        class_match = re.search(
            r"\bclass\s+(?P<name>[A-Za-z_]\w*)"
            r"(?:\s+extends\s+(?P<extends>[\\A-Za-z_][\\A-Za-z0-9_]*))?",
            content or "",
            re.IGNORECASE,
        )
        class_name = str(class_match.group("name") or "") if class_match else ""
        extends_name = str(class_match.group("extends") or "") if class_match else ""
        is_controller = (
            normalized in controller_files
            or class_name.lower().endswith("controller")
            or extends_name.lower().split("\\")[-1] == "controller"
        )
        include_unproven_services = bool(
            self.get_threshold("include_unproven_services", False),
        )
        is_service = normalized in service_files or class_name.lower().endswith("service")
        if not is_controller and not (include_unproven_services and is_service):
            return []

        aliases = self._mail_aliases(file_path, content, facts)
        findings: list[Finding] = []
        seen_offsets: set[int] = set()
        for alias in sorted(aliases):
            escaped = re.escape(alias)
            send_pattern = re.compile(
                rf"\b{escaped}::\s*(?:"
                r"send\s*\("
                r"|to\s*\([^;]{0,400}?\)\s*"
                r"(?:->\s*[A-Za-z_]\w*\s*\([^;]{0,250}?\)\s*)*"
                r"->\s*send\s*\("
                r")",
                re.IGNORECASE | re.DOTALL,
            )
            for match in send_pattern.finditer(content):
                if match.start() in seen_offsets:
                    continue
                seen_offsets.add(match.start())
                line = content.count("\n", 0, match.start()) + 1
                role = "controller" if is_controller else "unproven_service"
                findings.append(
                    self.create_finding(
                        "Mail is sent synchronously in request code",
                        file_path,
                        line,
                        "This HTTP request boundary sends mail synchronously.",
                        "Synchronous mail delivery blocks the response and makes transient mail provider failures visible to users.",
                        self.fix_suggestion,
                        context=f"{file_path}:{line}",
                        confidence=0.88 if is_controller else 0.65,
                        tags=["laravel", "performance", "mail"],
                        evidence_signals=[
                            f"request_role={role}",
                            f"mail_facade_alias={alias}",
                            "synchronous_send=true",
                        ],
                    ),
                )
        return findings

    def _mail_aliases(self, file_path: str, content: str, facts: Facts) -> set[str]:
        normalized = str(file_path or "").replace("\\", "/").lower().lstrip("/")
        aliases = {"Mail"}
        for imported in getattr(facts, "use_imports", []) or []:
            imported_path = (
                str(getattr(imported, "file_path", "") or "")
                .replace("\\", "/")
                .lower()
                .lstrip("/")
            )
            fqcn = str(getattr(imported, "fqcn", "") or "").strip("\\")
            if imported_path != normalized or fqcn.lower() != "illuminate\\support\\facades\\mail":
                continue
            aliases.add(str(getattr(imported, "alias", "") or "Mail"))
        for match in self._MAIL_IMPORT.finditer(content or ""):
            aliases.add(str(match.group("alias") or "Mail"))
        return {alias for alias in aliases if re.fullmatch(r"[A-Za-z_]\w*", alias)}
