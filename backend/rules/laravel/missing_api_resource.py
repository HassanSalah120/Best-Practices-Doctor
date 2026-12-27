"""
Missing API Resource Rule

Detects API endpoints returning raw model data instead of using API Resources.
"""

from __future__ import annotations

import re

from core.source_scopes import FunctionScope, iter_function_scopes, shares_function_scope
from rules.base import Rule
from rules.laravel._inertia_helpers import route_targets_controller_file
from rules.laravel._route_helpers import is_api_route_file
from schemas.facts import Facts
from schemas.finding import Category, Finding, Severity
from schemas.metrics import MethodMetrics


class MissingApiResourceRule(Rule):
    id = "missing-api-resource"
    name = "Missing API Resource"
    description = "Detects API endpoints returning raw model data instead of using API Resources"
    category = Category.ARCHITECTURE
    default_severity = Severity.LOW
    type = "regex"
    applicable_project_types = [
        "laravel_api",
        "laravel_inertia_react",
        "laravel_inertia_vue",
    ]
    regex_file_extensions = [".php"]

    _CLASS_PATTERN = re.compile(r"class\s+([A-Z][a-zA-Z0-9_]*)", re.IGNORECASE)
    _API_NAMESPACE_PATTERN = re.compile(r"namespace\s+[^;]*\\api(?:\\|;)", re.IGNORECASE)
    _DIRECT_QUERY_RETURN_PATTERNS = [
        re.compile(
            r"return\s+[A-Z][A-Za-z0-9_\\]*\s*::\s*(?:query\s*\(\)\s*->\s*)?"
            r"(?:all|get|paginate|simplePaginate|first|find|pluck)\s*\(",
            re.IGNORECASE,
        ),
        re.compile(
            r"return\s+[A-Z][A-Za-z0-9_\\]*\s*::\s*(?:where|latest|oldest|orderBy|query)\b[^;]*->\s*"
            r"(?:get|paginate|simplePaginate|first|find|pluck)\s*\(",
            re.IGNORECASE,
        ),
        re.compile(
            r"return\s+\$[a-zA-Z_][a-zA-Z0-9_]*\s*->\s*"
            r"(?:get|paginate|simplePaginate|first|find|pluck)\s*\(",
            re.IGNORECASE,
        ),
    ]
    _RETURN_VARIABLE_PATTERN = re.compile(r"return\s+\$([a-zA-Z_][a-zA-Z0-9_]*)\s*;", re.IGNORECASE)
    _RAW_ASSIGNMENT_PATTERN = re.compile(
        r"\$([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*.*?(::\s*(?:all|get|paginate|simplePaginate|first|find|pluck)\s*\(|->\s*"
        r"(?:get|paginate|simplePaginate|first|find|pluck)\s*\()",
        re.IGNORECASE,
    )

    _RESOURCE_PATTERNS = [
        re.compile(r"Resource\s*::\s*collection\s*\(", re.IGNORECASE),
        re.compile(r"Resource\s*::\s*make\s*\(", re.IGNORECASE),
        re.compile(r"return\s+new\s+[A-Z][a-zA-Z]*Resource\s*\(", re.IGNORECASE),
        re.compile(r"JsonResource", re.IGNORECASE),
        re.compile(r"AnonymousResourceCollection", re.IGNORECASE),
    ]

    _SAFE_RESPONSE_PATTERNS = [
        re.compile(r"response\s*\(\s*\)\s*->\s*json\s*\(", re.IGNORECASE),
        re.compile(r"response\s*\(\)\s*->\s*json\s*\(", re.IGNORECASE),
        re.compile(r"response\s*\(\s*\)\s*->\s*(?:stream|download|file|streamDownload|noContent)\s*\(", re.IGNORECASE),
        re.compile(r"Response\s*::\s*(?:stream|download|file|noContent)\s*\(", re.IGNORECASE),
        re.compile(r"->\s*toResponse\s*\(", re.IGNORECASE),
        re.compile(r"JsonResponse", re.IGNORECASE),
        re.compile(r"StreamedResponse", re.IGNORECASE),
        re.compile(r"BinaryFileResponse", re.IGNORECASE),
    ]

    _ALLOWLIST_PATHS = (
        "tests/",
        "/tests/",
        "test/",
        "/test/",
        "vendor/",
        "/vendor/",
    )
    severity_weight = 0
    confidence = 'low'
    fix_suggestion = 'Move the missing api resource responsibility into the appropriate service, action, repository, or boundary object. Keep controllers and UI components focused on orchestration only.'
    examples = {}
    priority = 4
    group = 'API Design'
    applies_to = ['global']
    references = []
    related_rules = []
    false_positive_notes = 'This is a heuristic/style signal and may be acceptable when the team has an explicit convention for this pattern.'
    detection_type = 'regex'
    analysis_cost = 'low'
    auto_fixable = False
    tags = {'domain': 'laravel', 'type': 'architecture', 'concern': 'api-resource'}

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

        # Skip allowlisted paths.
        norm_path = (file_path or "").replace("\\", "/").lower()
        if any(allow in norm_path for allow in self._ALLOWLIST_PATHS):
            return findings

        text = content or ""
        require_api_context = bool(self.get_threshold("require_api_context", True))
        api_context, api_evidence = self._detect_api_context(file_path, text, facts)
        if require_api_context and not api_context:
            return findings

        lines = text.splitlines(keepends=True)
        min_confidence = float(self.get_threshold("min_confidence", 0.0) or 0.0)
        min_raw_return_signals = int(self.get_threshold("min_raw_return_signals", 1) or 1)

        raw_vars = self._collect_raw_query_variables(text)
        scopes = iter_function_scopes(text, language="php")
        candidates: list[tuple[int, str, str, float]] = []

        line_offset = 0
        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("#") or stripped.startswith("*"):
                line_offset += len(line)
                continue

            if any(pattern.search(line) for pattern in self._RESOURCE_PATTERNS):
                line_offset += len(line)
                continue
            if any(pattern.search(line) for pattern in self._SAFE_RESPONSE_PATTERNS):
                line_offset += len(line)
                continue

            direct_query_return = any(pattern.search(line) for pattern in self._DIRECT_QUERY_RETURN_PATTERNS)
            return_var_match = self._RETURN_VARIABLE_PATTERN.search(line)
            raw_var_return = False
            if return_var_match:
                var_name = return_var_match.group(1).lower()
                return_offset = line_offset + return_var_match.start()
                raw_var_return = any(
                    shares_function_scope(text, source_offset, return_offset, language="php")
                    for source_offset in raw_vars.get(var_name, [])
                )
            if not direct_query_return and not raw_var_return:
                line_offset += len(line)
                continue

            return_offset = line_offset + (return_var_match.start() if return_var_match else 0)
            if self._is_safe_function_scope(scopes, return_offset, text):
                line_offset += len(line)
                continue

            if re.search(r"return\s+\$[a-zA-Z_][a-zA-Z0-9_]*Resource", line, re.IGNORECASE):
                line_offset += len(line)
                continue

            return_kind = "direct_query_return" if direct_query_return else "raw_query_variable_return"
            confidence = 0.78 if direct_query_return else 0.67
            if confidence + 1e-9 < min_confidence:
                line_offset += len(line)
                continue
            candidates.append((i, stripped[:200], return_kind, confidence))
            line_offset += len(line)

        if len(candidates) < min_raw_return_signals:
            return findings

        for line_no, context_line, return_kind, confidence in candidates:
            evidence = list(api_evidence)
            evidence.append(f"return_kind={return_kind}")
            evidence.append("api_contract_boundary=resource_expected")
            findings.append(
                self.create_finding(
                    title="API endpoint returning raw model data",
                    context=context_line[:80],
                    file=file_path,
                    line_start=line_no,
                    description=(
                        "Detected direct model/array return in API controller. "
                        "Consider using API Resources for consistent response formatting."
                    ),
                    why_it_matters=(
                        "Using API Resources provides:\n"
                        "- Consistent response structure across endpoints\n"
                        "- Easy data transformation and formatting\n"
                        "- Ability to add metadata (pagination, links)\n"
                        "- Clear separation between model and API contract\n"
                        "- Easier API versioning and maintenance\n"
                        "- Automatic handling of relationships"
                    ),
                    suggested_fix=(
                        "1. Create an API Resource:\n"
                        "   php artisan make:resource UserResource\n\n"
                        "2. Define the resource structure:\n"
                        "   public function toArray($request) {\n"
                        "       return ['id' => $this->id, 'name' => $this->name];\n"
                        "   }\n\n"
                        "3. Use in controller:\n"
                        "   return UserResource::collection(User::all());\n"
                        "   return new UserResource($user);"
                    ),
                    code_example=(
                        "// Before (raw model data)\n"
                        "public function index()\n"
                        "{\n"
                        "    return User::all(); // Exposes all columns\n"
                        "}\n\n"
                        "// After (API Resource)\n"
                        "class UserResource extends JsonResource\n"
                        "{\n"
                        "    public function toArray($request)\n"
                        "    {\n"
                        "        return [\n"
                        "            'id' => $this->id,\n"
                        "            'name' => $this->name,\n"
                        "            'email' => $this->email,\n"
                        "            'created_at' => $this->created_at->toISOString(),\n"
                        "        ];\n"
                        "    }\n"
                        "}\n\n"
                        "// Controller\n"
                        "public function index()\n"
                        "{\n"
                        "    return UserResource::collection(User::paginate(15));\n"
                        "}"
                    ),
                    confidence=confidence,
                    tags=["architecture", "api", "resource", "laravel", "rest"],
                    evidence_signals=evidence,
                    metadata={
                        "overlap_group": "api-resource-contract",
                        "overlap_scope": f"{file_path}:{line_no}",
                        "overlap_rank": 95,
                    },
                ),
            )

        return findings

    def _detect_api_context(self, file_path: str, text: str, facts: Facts) -> tuple[bool, list[str]]:
        evidence: list[str] = []
        norm_path = (file_path or "").replace("\\", "/").lower()

        class_match = self._CLASS_PATTERN.search(text or "")
        if not class_match:
            return False, evidence

        if facts.routes:
            for route in facts.routes:
                if not is_api_route_file(route):
                    continue
                if route_targets_controller_file(route, file_path, facts):
                    evidence.append("api_context=api_route_controller_match")
                    return True, evidence
            return False, evidence

        if "/http/controllers/api/" in norm_path:
            evidence.append("api_context=controller_path_fallback")
            return True, evidence
        if norm_path.endswith("apicontroller.php"):
            evidence.append("api_context=controller_name_fallback")
            return True, evidence
        if self._API_NAMESPACE_PATTERN.search(text or ""):
            evidence.append("api_context=namespace_fallback")
            return True, evidence
        return False, evidence

    def _collect_raw_query_variables(self, text: str) -> dict[str, list[int]]:
        raw_vars: dict[str, list[int]] = {}
        for match in self._RAW_ASSIGNMENT_PATTERN.finditer(text or ""):
            full = match.group(0)
            if re.search(r"\$(?:request|attributes|session|config|cache)->\s*get\s*\(", full, re.IGNORECASE):
                continue
            raw_vars.setdefault(match.group(1).lower(), []).append(match.start())
        return raw_vars

    def _is_safe_function_scope(self, scopes: list[FunctionScope], offset: int, text: str) -> bool:
        for scope in scopes:
            if scope.contains(offset):
                header = text[scope.start : scope.body_start]
                if re.search(r":\s*[^;{]*\b(StreamedResponse|BinaryFileResponse)\b", header, re.IGNORECASE):
                    return True
        return False
