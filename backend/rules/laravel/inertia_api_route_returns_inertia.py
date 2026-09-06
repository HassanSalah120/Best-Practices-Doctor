"""
Inertia API Route Returns Inertia Rule

Detects API route controllers that return Inertia::render() instead of JSON
responses. API endpoints should return structured JSON, not Inertia pages.

This is a cross-file rule: it correlates routes (facts.routes) with controller
method file content to find mismatches.
"""

from __future__ import annotations

import re

from core.source_scopes import iter_function_scopes
from rules.laravel._inertia_helpers import (
    is_api_route,
    is_inertia_project,
    route_action_name,
    route_targets_controller_file,
)
from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, Severity
from schemas.metrics import MethodMetrics


class InertiaApiRouteReturnsInertiaRule(Rule):
    id = "inertia-api-route-returns-inertia"
    name = "Inertia API Route Returns Inertia"
    description = "Detects API route controllers returning Inertia::render() instead of JSON"
    category = Category.ARCHITECTURE
    default_severity = Severity.HIGH
    type = "regex"
    applicable_project_types = ["laravel_inertia_react", "laravel_inertia_vue"]
    regex_file_extensions = [".php"]

    _INERTIA_RENDER = re.compile(
        r"(?:return\s+)?Inertia::render\s*\(",
        re.IGNORECASE,
    )
    _WANTS_JSON = re.compile(
        r"\$request\s*(?:\(\))?\s*->\s*(?:wantsJson|expectsJson)\s*\(",
        re.IGNORECASE,
    )

    _ALLOWLIST_PATHS = (
        "tests/",
        "/tests/",
        "test/",
        "/test/",
        "vendor/",
        "/vendor/",
        "routes/",
    )

    severity_weight = 0
    confidence = "high"
    fix_suggestion = (
        "Replace Inertia::render() with a JSON response (response()->json() or an API Resource). "
        "API routes should return structured JSON data, not rendered Inertia pages. "
        "If the page needs to be accessible from both web and API, split into "
        "separate controllers for each responsibility."
    )
    examples = {
        "bad": (
            "// routes/api.php\n"
            "Route::get('/api/users', [UserController::class, 'index']);\n\n"
            "// UserController.php\n"
            "public function index()\n"
            "{\n"
            "    $users = User::all();\n"
            "    return Inertia::render('Users/Index', ['users' => $users]);\n"
            "}"
        ),
        "good": (
            "// UserController.php\n"
            "public function index()\n"
            "{\n"
            "    $users = User::all();\n"
            "    return response()->json(['data' => $users]);\n"
            "}"
        ),
    }
    priority = 1
    group = "Architecture Integrity"
    applies_to = ["controller"]
    references = []
    related_rules = [
        "inertia-conditional-wants-json",
        "inertia-route-returns-json-response",
        "controller-returning-view-in-api",
    ]
    false_positive_notes = (
        "This rule fires for API routes that return Inertia::render(). If your API "
        "endpoint intentionally returns an Inertia page (e.g., for server-side rendering), "
        "move it to routes/web.php or prefix the method name with 'api' to suppress."
    )
    detection_type = "cross-file"
    analysis_cost = "low"
    auto_fixable = False
    tags = {"domain": "laravel", "type": "architecture", "concern": "inertia-in-api-route"}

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

        if not is_inertia_project(facts, file_path):
            return findings

        norm_path = (file_path or "").replace("\\", "/").lower()
        if any(allow in norm_path for allow in self._ALLOWLIST_PATHS):
            return findings

        text = content or ""
        if not text.strip():
            return findings

        api_routes = [
            route
            for route in facts.routes
            if is_api_route(route) and route_targets_controller_file(route, file_path, facts)
        ]
        if not api_routes:
            return findings

        scopes = iter_function_scopes(text, language="php")
        matched_route = None
        inertia_match = None
        for candidate in self._INERTIA_RENDER.finditer(text):
            enclosing = [scope for scope in scopes if scope.contains(candidate.start())]
            if not enclosing:
                continue
            scope = min(enclosing, key=lambda item: item.end - item.start)
            if self._WANTS_JSON.search(text[scope.start:scope.end + 1]):
                continue
            matched_route = next(
                (route for route in api_routes if route_action_name(route).lower() == scope.name.lower()),
                None,
            )
            if matched_route is not None:
                inertia_match = candidate
                break

        if inertia_match is None or matched_route is None:
            return findings

        line = text.count("\n", 0, inertia_match.start()) + 1

        return [
            self.create_finding(
                title="API route controller returning Inertia::render() instead of JSON",
                context=f"{str(matched_route.method or '').upper()} {matched_route.uri}",
                file=file_path,
                line_start=line,
                description=(
                    "This controller is registered on an API route but returns "
                    "Inertia::render() instead of a JSON response. API endpoints "
                    "should return structured JSON data."
                ),
                why_it_matters=(
                    "Returning Inertia::render() from an API route:\n"
                    "- Sends HTML/JS page content instead of structured JSON data\n"
                    "- Breaks API contracts for mobile or third-party consumers\n"
                    "- Makes the endpoint unusable for non-browser clients\n"
                    "- Violates REST API conventions\n"
                    "- Prevents API versioning and documentation"
                ),
                suggested_fix=self.fix_suggestion,
                confidence=0.85,
                tags=["laravel", "inertia", "architecture"],
                evidence_signals=[
                    f"route={str(matched_route.method or '').upper()} {matched_route.uri}",
                    f"action={route_action_name(matched_route)}",
                    "method_scoped_inertia_render=true",
                ],
            ),
        ]
