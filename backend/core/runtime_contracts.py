"""Laravel Runtime Contract Guard analysis.

This module keeps the guard intentionally read-only. Static contract checks run
for every app route, and runtime probes are limited to safe local GET/HEAD
requests unless a future testing-environment flow explicitly enables mutations.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from core.source_store import read_text_cached
from schemas.facts import ClassInfo, Facts, MethodInfo, RouteInfo, ValidationUsage
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.report import GeneratedContractTest, RouteContractIssue, RuntimeContractSummary

MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
MUTATING_METHODS_LOWER = {method.lower() for method in MUTATING_METHODS}
SAFE_RUNTIME_METHODS = {"GET", "HEAD"}
APP_ROUTE_SKIP_PREFIXES = (
    "_debugbar",
    "_ignition",
    "horizon",
    "livewire",
    "nova",
    "sanctum/csrf-cookie",
    "storage",
    "telescope",
    "up",
    "vendor",
)
FRAMEWORK_CONTROLLER_PREFIXES = (
    "Illuminate\\",
    "Laravel\\",
    "Symfony\\",
    "Spatie\\",
    "Barryvdh\\",
)
INERTIA_HTTP_OPTIONS: set[str] = {
    "onsuccess", "onerror", "onfinish", "onbefore", "onstart",
    "onprogress", "oncancel", "preservescroll", "preservestate",
    "replace", "only", "except", "headers", "errorbag",
    "forceformdata", "querystringarrayformat", "async",
    "showprogress", "defaultvalue", "value", "disabled",
    "children", "classname", "key", "ref", "open", "onclick",
    "onchange", "onsubmit", "transform",
}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Keep local runtime probes from following redirects to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@dataclass(frozen=True)
class RouteContract:
    route: RouteInfo
    controller_class: ClassInfo | None = None
    controller_method: MethodInfo | None = None
    accepted_fields: set[str] = field(default_factory=set)
    required_fields: set[str] = field(default_factory=set)
    request_used_fields: set[str] = field(default_factory=set)
    inertia_page: str | None = None
    inertia_props: set[str] = field(default_factory=set)
    page_required_props: set[str] = field(default_factory=set)


class RuntimeContractAnalyzer:
    """Analyze Laravel routes, request DTOs, Inertia payloads, and safe pages."""

    def __init__(self, *, runtime_timeout_seconds: float = 3.0):
        self.runtime_timeout_seconds = runtime_timeout_seconds
        self._file_cache: dict[str, str] = {}
        self._inertia_shared_props: set[str] = set()

    def analyze(
        self,
        *,
        facts: Facts,
        project_path: str,
        mode: str = "static",
        scope: str = "all",
        base_url: str | None = None,
        allow_mutating_probes: bool = False,
        manual_routes: list[str] | None = None,
        changed_files: list[str] | None = None,
    ) -> tuple[RuntimeContractSummary, list[Finding]]:
        mode = self._normalize_mode(mode)
        scope = self._normalize_scope(scope)
        summary = RuntimeContractSummary(mode=mode, scope=scope)
        findings: list[Finding] = []

        if mode == "off":
            return summary, findings

        root = Path(project_path).resolve()
        # Analyzer instances are reusable; never let relative-path source or
        # framework context leak from one project into the next.
        self._file_cache.clear()
        self._inertia_shared_props = self._collect_inertia_shared_props(root, facts)
        routes, route_warning = self.load_routes(
            root,
            facts,
            allow_project_execution=mode == "hybrid",
        )
        if route_warning:
            summary.warnings.append(route_warning)

        routes = [route for route in routes if self._is_app_route(route)]
        routes = self._apply_scope(routes, scope, manual_routes or [], changed_files or [])
        summary.routes_total = len(routes)

        frontend_forms = self._collect_frontend_form_payloads(root, facts)
        route_contracts: list[RouteContract] = []
        for route in routes:
            contract, static_findings, static_issues = self._analyze_static_route(
                root,
                facts,
                route,
                frontend_forms=frontend_forms,
            )
            route_contracts.append(contract)
            summary.static_checked += 1
            findings.extend(static_findings)
            summary.issues.extend(static_issues)

        for contract in route_contracts:
            tests = self._tests_for_contract(contract, summary.issues)
            summary.generated_test_items.extend(tests)

        if mode == "hybrid":
            if allow_mutating_probes:
                summary.warnings.append(
                    "Mutating runtime probes are never executed; write routes are represented by generated contract tests only.",
                )
            runtime_base_url = self._resolve_local_base_url(root, base_url)
            if runtime_base_url:
                self._run_safe_runtime_probes(
                    runtime_base_url,
                    route_contracts,
                    summary,
                    findings,
                    allow_mutating_probes=allow_mutating_probes,
                )
            else:
                summary.runtime_eligible = self._runtime_eligible_count(route_contracts)
                summary.runtime_status = "unavailable" if summary.runtime_eligible else "no_eligible_routes"
                summary.warnings.append(
                    "Runtime probes skipped because no confirmed local APP_URL/runtime_base_url was available.",
                )
                if summary.runtime_eligible:
                    summary.skipped["no_local_base_url"] = summary.runtime_eligible

        summary.generated_tests = len(summary.generated_test_items)
        return summary, findings

    def load_routes(
        self,
        root: Path,
        facts: Facts,
        *,
        allow_project_execution: bool = False,
    ) -> tuple[list[RouteInfo], str | None]:
        """Prefer `php artisan route:list --json`, with static facts as fallback."""

        static_routes = list(getattr(facts, "routes", []) or [])
        artisan = root / "artisan"
        if not artisan.exists() or not allow_project_execution:
            return static_routes, None

        php_binary, discovery_warning = self._resolve_php_binary()
        if not php_binary:
            return static_routes, discovery_warning

        try:
            result = subprocess.run(
                [php_binary, "artisan", "route:list", "--json"],
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
        except Exception as exc:
            return static_routes, f"php artisan route:list --json could not run; static routes were used. {exc}"

        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip().splitlines()
            suffix = f" {detail[0]}" if detail else ""
            return static_routes, f"php artisan route:list --json failed; static routes were used.{suffix}"

        try:
            raw = json.loads(result.stdout or "[]")
        except json.JSONDecodeError as exc:
            return static_routes, f"php artisan route:list --json returned invalid JSON; static routes were used. {exc}"

        if not isinstance(raw, list):
            return static_routes, "php artisan route:list --json returned an unexpected shape; static routes were used."

        static_by_signature = self._static_route_signature_map(static_routes)
        imported: list[RouteInfo] = []
        for item in raw:
            if not isinstance(item, dict):
                continue
            methods = self._split_methods(str(item.get("method") or item.get("verb") or "GET"))
            uri = self._normalize_uri(str(item.get("uri") or ""))
            name = self._empty_to_none(item.get("name"))
            action_raw = str(item.get("action") or "").strip()
            controller, action = self._parse_artisan_action(action_raw)
            middleware = self._parse_middleware_payload(item.get("middleware"))
            for method in methods:
                static_match = static_by_signature.get((method, uri, name or "")) or static_by_signature.get(
                    (method, uri, ""),
                )
                imported.append(
                    RouteInfo(
                        method=method,
                        uri=uri,
                        name=name,
                        controller=controller or getattr(static_match, "controller", None),
                        action=action or getattr(static_match, "action", None),
                        middleware=middleware or list(getattr(static_match, "middleware", []) or []),
                        file_path=str(getattr(static_match, "file_path", "") or ""),
                        line_number=int(getattr(static_match, "line_number", 0) or 0),
                        source="artisan",
                    ),
                )

        return imported or static_routes, None

    def _resolve_php_binary(self) -> tuple[str | None, str | None]:
        """Find PHP even when a desktop process has a smaller PATH than its shell."""

        configured = os.environ.get("BPD_PHP_BINARY", "").strip()
        if configured:
            expanded = Path(os.path.expandvars(configured)).expanduser()
            if expanded.is_file():
                return str(expanded), None
            located = shutil.which(configured)
            if located:
                return located, None
            return (
                None,
                f"BPD_PHP_BINARY does not point to an executable PHP CLI ({configured}); static routes were used.",
            )

        located = shutil.which("php")
        if located:
            return located, None

        candidates = [
            Path("C:/php/php.exe"),
            Path("C:/xampp/php/php.exe"),
            Path.home() / ".config/herd/bin/php.exe",
            Path("/opt/homebrew/bin/php"),
            Path("/usr/local/bin/php"),
            Path("/usr/bin/php"),
        ]
        laragon_root = Path("C:/laragon/bin/php")
        if laragon_root.is_dir():
            candidates.extend(sorted(laragon_root.glob("*/php.exe"), reverse=True))
        for candidate in candidates:
            if candidate.is_file():
                return str(candidate), None

        return (
            None,
            "PHP CLI was not found, so dynamic Laravel route discovery could not run; "
            "static routes were used. Add PHP to PATH or set BPD_PHP_BINARY to the PHP executable.",
        )

    def _analyze_static_route(
        self,
        root: Path,
        facts: Facts,
        route: RouteInfo,
        *,
        frontend_forms: dict[str, list[tuple[str, set[str]]]],
    ) -> tuple[RouteContract, list[Finding], list[RouteContractIssue]]:
        findings: list[Finding] = []
        issues: list[RouteContractIssue] = []

        controller_class = self._find_controller_class(facts, route.controller)
        controller_method = self._find_controller_method(facts, route, controller_class)
        contract = RouteContract(route=route, controller_class=controller_class, controller_method=controller_method)

        if route.controller and not self._is_closure_or_view_route(route):
            if controller_class is None:
                finding, issue = self._make_issue_and_finding(
                    kind="route_target",
                    route=route,
                    category=Category.ARCHITECTURE,
                    severity=Severity.HIGH,
                    title="Laravel route controller target cannot be resolved",
                    detail=f"{self._route_label(route)} references {route.controller}, but that controller was not found in the scanned app classes.",
                    suggested_fix="Update the route target or add the missing controller class before this route can be trusted at runtime.",
                    file=self._route_file(route),
                    line=self._route_line(route),
                    confidence=0.92,
                    metadata={"controller": route.controller, "action": route.action},
                )
                return contract, [finding], [issue]

            if controller_method is None:
                action = route.action or "__invoke"
                finding, issue = self._make_issue_and_finding(
                    kind="route_target",
                    route=route,
                    category=Category.ARCHITECTURE,
                    severity=Severity.HIGH,
                    title="Laravel route action method cannot be resolved",
                    detail=f"{self._route_label(route)} points at {route.controller}::{action}, but that method was not found.",
                    suggested_fix="Rename the route action, add the controller method, or convert the route to a valid invokable controller.",
                    file=getattr(controller_class, "file_path", "") or self._route_file(route),
                    line=self._route_line(route),
                    confidence=0.94,
                    metadata={"controller": route.controller, "action": action},
                )
                return contract, [finding], [issue]

        if controller_method is None:
            return contract, findings, issues

        source = self._method_source(root, controller_method)
        accepted, required = self._validation_contract_for_method(root, facts, controller_method, source)
        request_used = self._extract_request_used_fields(source)
        route_params = set(self._extract_route_params(route.uri))
        missing_validation = sorted(
            field
            for field in request_used
            if not self._field_is_satisfied(field, accepted)
            and not self._field_is_satisfied(field, route_params)
            and not self._is_low_signal_get_query(route, source, field)
        )

        contract = RouteContract(
            route=route,
            controller_class=controller_class,
            controller_method=controller_method,
            accepted_fields=accepted,
            required_fields=required,
            request_used_fields=request_used,
        )

        if missing_validation:
            finding, issue = self._make_issue_and_finding(
                kind="request_validation",
                route=route,
                category=Category.VALIDATION,
                severity=Severity.HIGH if self._is_mutating(route) else Severity.MEDIUM,
                title="Route reads request fields that are not in its validation contract",
                detail=(
                    f"{self._route_label(route)} uses request field(s) {', '.join(missing_validation)} "
                    "but they were not found in inline validation or a FormRequest rules() contract."
                ),
                suggested_fix="Add the missing fields to a FormRequest/inline validation contract, or stop reading unvalidated request data.",
                file=controller_method.file_path,
                line=int(controller_method.line_start or 1),
                confidence=0.82,
                metadata={
                    "missing_fields": missing_validation,
                    "accepted_fields": sorted(accepted),
                    "request_used_fields": sorted(request_used),
                },
            )
            findings.append(finding)
            issues.append(issue)

        dto_findings, dto_issues = self._analyze_dto_contracts(root, facts, route, controller_method, source, accepted)
        findings.extend(dto_findings)
        issues.extend(dto_issues)

        inertia_contract, inertia_findings, inertia_issues = self._analyze_inertia_contract(
            root,
            facts,
            route,
            controller_method,
            source,
            contract,
        )
        contract = inertia_contract
        findings.extend(inertia_findings)
        issues.extend(inertia_issues)

        frontend_findings, frontend_issues = self._analyze_frontend_form_contract(
            route,
            controller_method,
            accepted,
            required,
            frontend_forms,
        )
        findings.extend(frontend_findings)
        issues.extend(frontend_issues)

        binding_findings, binding_issues = self._analyze_route_model_binding(route, controller_method, source)
        findings.extend(binding_findings)
        issues.extend(binding_issues)

        return contract, findings, issues

    def _analyze_dto_contracts(
        self,
        root: Path,
        facts: Facts,
        route: RouteInfo,
        method: MethodInfo,
        source: str,
        accepted_fields: set[str],
    ) -> tuple[list[Finding], list[RouteContractIssue]]:
        findings: list[Finding] = []
        issues: list[RouteContractIssue] = []
        dto_classes = self._dto_class_index(facts)
        if not dto_classes:
            return findings, issues

        patterns = [
            r"new\s+([A-Z][A-Za-z0-9_\\]*(?:Dto|DTO|Data|Payload))\s*\((?P<args>.*?)\)",
            r"([A-Z][A-Za-z0-9_\\]*(?:Dto|DTO|Data|Payload))::(?:fromArray|fromRequest|make)\s*\((?P<args>.*?)\)",
        ]
        for pattern in patterns:
            for match in re.finditer(pattern, source, flags=re.DOTALL):
                dto_name = match.group(1)
                dto_class = self._resolve_class_by_name(dto_classes, dto_name)
                if dto_class is None:
                    continue
                required = self._required_constructor_fields(root, dto_class)
                if not required:
                    continue

                args = match.group("args") or ""
                supplied = self._extract_named_arguments(args) or self._extract_php_array_keys(args)
                if not supplied:
                    if "fromrequest" in match.group(0).lower() or "validated" in args.lower() or "$request" in args:
                        supplied = set(accepted_fields)
                missing = sorted(field for field in required if not self._field_is_satisfied(field, supplied))
                if not missing:
                    continue

                finding, issue = self._make_issue_and_finding(
                    kind="dto_contract",
                    route=route,
                    category=Category.ARCHITECTURE,
                    severity=Severity.HIGH if self._is_mutating(route) else Severity.MEDIUM,
                    title="DTO required fields are not supplied by the route payload",
                    detail=(
                        f"{self._route_label(route)} builds {dto_class.name}, but required DTO field(s) "
                        f"{', '.join(missing)} are not present in the validated/supplied payload."
                    ),
                    suggested_fix="Pass the missing DTO fields from validated input, or make them nullable/defaulted in the DTO contract.",
                    file=method.file_path,
                    line=int(method.line_start or 1),
                    confidence=0.78,
                    metadata={
                        "dto": dto_class.fqcn,
                        "required_fields": sorted(required),
                        "supplied_fields": sorted(supplied),
                        "missing_fields": missing,
                    },
                )
                findings.append(finding)
                issues.append(issue)

        return findings, issues

    def _analyze_inertia_contract(
        self,
        root: Path,
        facts: Facts,
        route: RouteInfo,
        method: MethodInfo,
        source: str,
        contract: RouteContract,
    ) -> tuple[RouteContract, list[Finding], list[RouteContractIssue]]:
        findings: list[Finding] = []
        issues: list[RouteContractIssue] = []
        render_call = self._extract_inertia_render_call(source)
        if not render_call:
            return contract, findings, issues

        page, payload = render_call
        local_render_props = self._extract_php_array_keys(payload) | self._extract_compact_keys(payload)
        render_props = local_render_props | self._inertia_shared_props
        payload_is_unknown = bool(payload.strip()) and not local_render_props and not self._looks_like_empty_payload(payload)
        page_file = self._find_inertia_page_file(root, facts, page)
        if page_file is None:
            finding, issue = self._make_issue_and_finding(
                kind="inertia_page",
                route=route,
                category=Category.REACT_BEST_PRACTICE,
                severity=Severity.HIGH,
                title="Inertia page referenced by Laravel route was not found",
                detail=f"{self._route_label(route)} renders Inertia page '{page}', but no unique matching component was found in the project inventory.",
                suggested_fix="Create the page component or update Inertia::render() to the existing component path.",
                file=method.file_path,
                line=int(method.line_start or 1),
                confidence=0.9,
                metadata={"page": page},
            )
            findings.append(finding)
            issues.append(issue)
            return RouteContract(**{**contract.__dict__, "inertia_page": page, "inertia_props": render_props}), findings, issues

        page_source = self._read_file(root, page_file)
        required_props = self._extract_required_react_props(page_source)
        missing: list[str] = []
        if not payload_is_unknown:
            missing = sorted(prop for prop in required_props if prop not in render_props and prop not in {"children"})
        updated = RouteContract(
            route=contract.route,
            controller_class=contract.controller_class,
            controller_method=contract.controller_method,
            accepted_fields=contract.accepted_fields,
            required_fields=contract.required_fields,
            request_used_fields=contract.request_used_fields,
            inertia_page=page,
            inertia_props=render_props,
            page_required_props=required_props,
        )
        if missing:
            finding, issue = self._make_issue_and_finding(
                kind="inertia_props",
                route=route,
                category=Category.REACT_BEST_PRACTICE,
                severity=Severity.HIGH,
                title="Inertia page expects props that the route does not send",
                detail=(
                    f"{self._route_label(route)} renders '{page}' with prop(s) "
                    f"{', '.join(sorted(render_props) or ['<none>'])}, but the page requires {', '.join(missing)}."
                ),
                suggested_fix="Add the missing props to Inertia::render(), or make the React page props optional with a safe empty state.",
                file=method.file_path,
                line=int(method.line_start or 1),
                confidence=0.84,
                metadata={
                    "page": page,
                    "page_file": page_file,
                    "render_props": sorted(local_render_props),
                    "shared_props": sorted(self._inertia_shared_props),
                    "effective_props": sorted(render_props),
                    "required_props": sorted(required_props),
                    "missing_props": missing,
                },
            )
            findings.append(finding)
            issues.append(issue)

        return updated, findings, issues

    def _analyze_frontend_form_contract(
        self,
        route: RouteInfo,
        method: MethodInfo,
        accepted_fields: set[str],
        required_fields: set[str],
        frontend_forms: dict[str, list[tuple[str, set[str]]]],
    ) -> tuple[list[Finding], list[RouteContractIssue]]:
        if not route.name or not self._is_mutating(route):
            return [], []
        form_payloads = frontend_forms.get(route.name) or []
        if not form_payloads or not required_fields:
            return [], []

        route_params = set(self._extract_route_params(route.uri))
        route_params_normalized = (
            {p.lower() for p in route_params}
            | {f"{p.lower()}_id" for p in route_params}
            | {p.lower().replace("_id", "") for p in route_params}
        )

        findings: list[Finding] = []
        issues: list[RouteContractIssue] = []
        for file_path, raw_sent_fields in form_payloads:
            sent_fields = {
                f for f in raw_sent_fields
                if f.lower() not in INERTIA_HTTP_OPTIONS and f.lower() not in route_params_normalized
            }
            if not sent_fields:
                continue
            missing = sorted(field for field in required_fields if not self._field_is_satisfied(field, sent_fields))
            unexpected = sorted(
                field for field in sent_fields
                if accepted_fields
                and field.lower() not in route_params_normalized
                and not self._field_is_satisfied(field, accepted_fields)
            )
            if not missing and not unexpected:
                continue

            parts: list[str] = []
            if missing:
                parts.append(f"missing required field(s): {', '.join(missing)}")
            if unexpected:
                parts.append(f"sends unaccepted field(s): {', '.join(unexpected)}")
            finding, issue = self._make_issue_and_finding(
                kind="frontend_form_payload",
                route=route,
                category=Category.VALIDATION,
                severity=Severity.HIGH if missing else Severity.MEDIUM,
                title="Frontend form payload does not match the Laravel route contract",
                detail=f"{file_path} submits to route('{route.name}') but {', '.join(parts)}.",
                suggested_fix="Align the modal/form payload with the route validation contract, or update the FormRequest to accept the submitted fields.",
                file=file_path,
                line=1,
                confidence=0.76,
                metadata={
                    "route_name": route.name,
                    "required_fields": sorted(required_fields),
                    "accepted_fields": sorted(accepted_fields),
                    "sent_fields": sorted(sent_fields),
                    "missing_fields": missing,
                    "unexpected_fields": unexpected,
                },
            )
            findings.append(finding)
            issues.append(issue)
        return findings, issues

    def _analyze_route_model_binding(
        self,
        route: RouteInfo,
        method: MethodInfo,
        source: str = "",
    ) -> tuple[list[Finding], list[RouteContractIssue]]:
        params = set(self._extract_route_params(route.uri))
        if not params:
            return [], []
        method_param_vars = self._method_parameter_variables(method, source)
        missing = sorted(param for param in params if param not in method_param_vars and param.replace("-", "_") not in method_param_vars)
        if not missing:
            return [], []
        finding, issue = self._make_issue_and_finding(
            kind="route_model_binding",
            route=route,
            category=Category.ARCHITECTURE,
            severity=Severity.LOW,
            title="Route parameters are not visible in the controller action signature",
            detail=(
                f"{self._route_label(route)} declares route parameter(s) {', '.join(missing)}, "
                "but the controller action signature does not expose matching variables."
            ),
            suggested_fix="Confirm the parameter is intentionally unused, or add the scalar/model-bound parameter to the controller method signature.",
            file=method.file_path,
            line=int(method.line_start or 1),
            confidence=0.62,
            metadata={"route_params": sorted(params), "method_params": sorted(method_param_vars)},
        )
        return [finding], [issue]

    def _run_safe_runtime_probes(
        self,
        base_url: str,
        contracts: list[RouteContract],
        summary: RuntimeContractSummary,
        findings: list[Finding],
        *,
        allow_mutating_probes: bool,
    ) -> None:
        runtime_unavailable = False
        for contract in contracts:
            route = contract.route
            method = self._primary_method(route)
            # Runtime probes are deliberately read-only.  The flag is retained
            # for request compatibility, but must not turn a source-code audit
            # into an unbounded write-capable test runner.
            if method in MUTATING_METHODS:
                summary.skipped["mutating_generated_test_only"] = summary.skipped.get("mutating_generated_test_only", 0) + 1
                continue
            if method not in SAFE_RUNTIME_METHODS:
                summary.skipped["unsupported_method"] = summary.skipped.get("unsupported_method", 0) + 1
                continue
            if self._extract_route_params(route.uri):
                summary.skipped["dynamic_route_params"] = summary.skipped.get("dynamic_route_params", 0) + 1
                continue
            if self._route_needs_auth(route):
                summary.skipped["auth_required"] = summary.skipped.get("auth_required", 0) + 1
                continue
            summary.runtime_eligible += 1
            if runtime_unavailable:
                summary.skipped["runtime_unavailable"] = summary.skipped.get("runtime_unavailable", 0) + 1
                continue

            url = self._route_url(base_url, route.uri)
            try:
                status, body = self._safe_http_get(url)
                summary.runtime_probed += 1
            except urllib.error.URLError as exc:
                runtime_unavailable = True
                summary.warnings.append(f"Runtime probes stopped because the local app was unreachable: {exc}")
                summary.skipped["runtime_unavailable"] = summary.skipped.get("runtime_unavailable", 0) + 1
                continue
            except Exception as exc:
                summary.warnings.append(f"Runtime probe skipped for {self._route_label(route)}: {exc}")
                summary.skipped["probe_error"] = summary.skipped.get("probe_error", 0) + 1
                continue

            if status in {401, 403}:
                summary.skipped["auth_or_forbidden"] = summary.skipped.get("auth_or_forbidden", 0) + 1
                continue
            if status < 500 and status != 404:
                continue

            severity = Severity.HIGH if status >= 500 else Severity.MEDIUM
            snippet = self._summarize_runtime_body(body)
            finding, issue = self._make_issue_and_finding(
                kind="runtime_probe",
                route=route,
                category=Category.LARAVEL_BEST_PRACTICE,
                severity=severity,
                title="Safe runtime route probe returned a failing response",
                detail=f"GET {url} returned HTTP {status}.{(' ' + snippet) if snippet else ''}",
                suggested_fix="Open the route locally, inspect the Laravel exception, and add a feature test that covers the failing contract.",
                file=self._route_file(route),
                line=self._route_line(route),
                confidence=0.95,
                metadata={"status": status, "url": url, "body_snippet": snippet},
            )
            findings.append(finding)
            summary.issues.append(issue)
            summary.generated_test_items.extend(self._tests_for_route_issue(contract, issue))

        if summary.runtime_eligible == 0:
            summary.runtime_status = "no_eligible_routes"
        elif summary.runtime_probed == 0:
            summary.runtime_status = "unavailable"
        elif summary.runtime_probed < summary.runtime_eligible:
            summary.runtime_status = "partial"
        else:
            summary.runtime_status = "verified"

    def _validation_contract_for_method(
        self,
        root: Path,
        facts: Facts,
        method: MethodInfo,
        source: str,
    ) -> tuple[set[str], set[str]]:
        accepted: set[str] = set()
        required: set[str] = set()
        for validation in self._validations_for_method(facts, method):
            keys, req = self._fields_from_validation(validation)
            accepted.update(keys)
            required.update(req)

        for class_name in self._form_request_parameter_types(method, source):
            cls = self._find_class_by_short_or_fqcn(getattr(facts, "form_requests", []) or getattr(facts, "classes", []), class_name)
            if cls is None:
                continue
            keys, req = self._parse_form_request_rules(root, cls)
            accepted.update(keys)
            required.update(req)

        # When code explicitly uses validated() without extracted facts, infer keys
        # from nearby inline arrays as a safety net.
        inline_rules = self._extract_inline_validation_rules(source)
        for field_name, rules in inline_rules.items():
            accepted.add(field_name)
            if self._rules_include_confirmed(rules):
                accepted.add(f"{field_name}_confirmation")
            if self._rules_include_required(rules):
                required.add(field_name)

        return accepted, required

    def _validations_for_method(self, facts: Facts, method: MethodInfo) -> Iterable[ValidationUsage]:
        for validation in getattr(facts, "validations", []) or []:
            if self._normalize_rel_path(validation.file_path) != self._normalize_rel_path(method.file_path):
                continue
            if validation.method_name and validation.method_name != method.name:
                continue
            yield validation

    def _fields_from_validation(self, validation: ValidationUsage) -> tuple[set[str], set[str]]:
        accepted: set[str] = set()
        required: set[str] = set()
        for field_name, raw_rules in (validation.rules or {}).items():
            normalized = self._normalize_field(field_name)
            if not normalized:
                continue
            accepted.add(normalized)
            rules = [str(rule) for rule in (raw_rules or [])]
            if self._rules_include_required(rules):
                required.add(normalized)
            if self._rules_include_confirmed(rules):
                accepted.add(f"{normalized}_confirmation")
        return accepted, required

    def _parse_form_request_rules(self, root: Path, cls: ClassInfo) -> tuple[set[str], set[str]]:
        source = self._read_file(root, cls.file_path)
        rules_body = self._extract_method_body_by_name(source, "rules")
        rules = self._extract_validation_rule_map(rules_body or source)
        accepted = {self._normalize_field(field) for field in rules if self._normalize_field(field)}
        accepted.update(
            f"{self._normalize_field(field)}_confirmation"
            for field, raw_rules in rules.items()
            if self._normalize_field(field) and self._rules_include_confirmed(raw_rules)
        )
        required = {
            self._normalize_field(field)
            for field, raw_rules in rules.items()
            if self._normalize_field(field) and self._rules_include_required(raw_rules)
        }
        return accepted, required

    def _extract_inline_validation_rules(self, source: str) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for match in re.finditer(
            r"(?:->validate|Validator::make)\s*\((?P<body>[\s\S]*?\[[\s\S]*?\])\s*\)",
            source,
            flags=re.DOTALL,
        ):
            out.update(self._extract_validation_rule_map(match.group("body")))
        return out

    def _extract_validation_rule_map(self, source: str) -> dict[str, list[str]]:
        rules: dict[str, list[str]] = {}
        for match in re.finditer(
            r"['\"](?P<field>[A-Za-z0-9_.\-*]+)['\"]\s*=>\s*(?P<rules>\[[^\]]*\]|['\"][^'\"]*['\"]|[A-Za-z0-9_\\:|,\s]+)",
            source or "",
            flags=re.DOTALL,
        ):
            field = self._normalize_field(match.group("field"))
            if not field:
                continue
            raw = match.group("rules") or ""
            rule_names = re.findall(r"['\"]([^'\"]+)['\"]", raw)
            if not rule_names and "|" in raw:
                rule_names = [part.strip() for part in raw.strip("'\" ").split("|") if part.strip()]
            if not rule_names:
                rule_names = [raw.strip()]
            rules[field] = rule_names
        return rules

    def _extract_request_used_fields(self, source: str) -> set[str]:
        fields: set[str] = set()
        patterns = [
            r"\$request\s*->\s*(?:input|get|post|query|boolean|integer|string|date)\s*\(\s*['\"]([^'\"]+)['\"]",
            r"request\s*\(\s*['\"]([^'\"]+)['\"]",
            r"\$request\s*->\s*(?:validated|safe)\s*\(\s*['\"]([^'\"]+)['\"]",
        ]
        for pattern in patterns:
            for match in re.finditer(pattern, source or "", flags=re.IGNORECASE):
                field = self._normalize_field(match.group(1))
                if field:
                    fields.add(field)

        for match in re.finditer(r"\$request\s*->\s*(?:only|except)\s*\((?P<body>.*?)\)", source or "", flags=re.DOTALL):
            fields.update(self._extract_string_list(match.group("body")))
        for match in re.finditer(r"\$request\s*->\s*safe\s*\(\s*\)\s*->\s*only\s*\((?P<body>.*?)\)", source or "", flags=re.DOTALL):
            fields.update(self._extract_string_list(match.group("body")))
        return fields

    def _collect_frontend_form_payloads(self, root: Path, facts: Facts) -> dict[str, list[tuple[str, set[str]]]]:
        by_route: dict[str, list[tuple[str, set[str]]]] = {}
        candidates = [
            path
            for path in (getattr(facts, "files", []) or [])
            if path.replace("\\", "/").endswith((".tsx", ".jsx", ".ts", ".js", ".vue"))
        ]
        if not candidates:
            # Facts normally contain the complete pruned inventory.  Minimal
            # fixtures may only provide test files; do not rediscover just
            # Laravel's conventional resources/js tree, which misses renamed
            # frontend roots and performs an unbounded walk.
            candidates = [
                path
                for path in (getattr(facts, "test_files", []) or [])
                if path.replace("\\", "/").endswith((".tsx", ".jsx", ".ts", ".js", ".vue"))
            ]

        for rel_path in candidates:
            source = self._read_file(root, rel_path)
            if "route(" not in source:
                continue
            named_forms, default_form = self._collect_use_forms(source)
            for match in re.finditer(r"route\s*\(\s*['\"](?P<name>[^'\"]+)['\"]", source):
                route_name = match.group("name")
                payloads = self._extract_call_payload(source, match.start(), match.end(), named_forms, default_form)
                for payload in payloads:
                    clean_payload = {k for k in payload if k.lower() not in INERTIA_HTTP_OPTIONS}
                    if clean_payload:
                        by_route.setdefault(route_name, []).append((rel_path, clean_payload))
        return by_route

    def _collect_use_forms(self, source: str) -> tuple[dict[str, set[str]], set[str]]:
        named: dict[str, set[str]] = {}
        all_keys: set[str] = set()
        for match in re.finditer(
            r"(?:(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*)?useForm\s*(?:<[^>]+>)?\s*\(\s*\{",
            source or "",
        ):
            var_name = match.group(1)
            open_brace = match.end() - 1
            balanced = self._balanced_content(source, open_brace, "{", "}")
            if balanced:
                top_keys = self._extract_top_level_js_object_keys(balanced[0])
                clean_keys = {k for k in top_keys if k.lower() not in INERTIA_HTTP_OPTIONS}
                all_keys.update(clean_keys)
                if var_name:
                    named[var_name] = clean_keys
        return named, all_keys

    def _extract_top_level_js_object_keys(self, source: str) -> set[str]:
        keys: set[str] = set()
        depth = 0
        angle_depth = 0
        quote: str | None = None
        escape = False
        i = 0
        n = len(source or "")
        in_value = False

        while i < n:
            char = source[i]
            if quote:
                if escape:
                    escape = False
                elif char == "\\":
                    escape = True
                elif char == quote:
                    quote = None
                i += 1
                continue

            if char in {"'", '"', "`"}:
                quote = char
                i += 1
                continue

            if char in {"{", "[", "("}:
                depth += 1
                i += 1
                continue

            if char in {"}", "]", ")"}:
                depth = max(0, depth - 1)
                i += 1
                continue

            if char == "<":
                angle_depth += 1
                i += 1
                continue

            if char == ">" and angle_depth > 0:
                angle_depth -= 1
                i += 1
                continue

            if depth == 0 and angle_depth == 0:
                if char == ",":
                    in_value = False
                    i += 1
                    continue

                if not in_value:
                    m = re.match(r"\s*(?:([A-Za-z_$][A-Za-z0-9_$]*)|['\"]([A-Za-z0-9_.\-]+)['\"])\s*(:)?", source[i:])
                    if m:
                        key = m.group(1) or m.group(2)
                        has_colon = m.group(3) is not None
                        if key and key.lower() not in INERTIA_HTTP_OPTIONS:
                            keys.add(key)
                        in_value = has_colon
                        i += m.end()
                        continue

            i += 1

        return keys

    def _extract_call_payload(
        self,
        source: str,
        route_start: int,
        route_end: int,
        named_forms: dict[str, set[str]],
        default_form: set[str],
    ) -> list[set[str]]:
        route_paren_open = source.find("(", route_start)
        if route_paren_open == -1:
            return []
        balanced_route = self._balanced_content(source, route_paren_open, "(", ")")
        if not balanced_route:
            return []
        route_close = balanced_route[1]

        prefix = source[max(0, route_start - 250) : route_start]
        caller_match = list(re.finditer(
            r"\b([A-Za-z_$][\w$]*)\s*\.\s*(post|put|patch|delete|submit)\s*\(\s*$"
            r"|\b(post|put|patch|delete)\s*\(\s*$",
            prefix,
        ))

        after_route = source[route_close + 1 :]
        if caller_match:
            call = caller_match[-1]
            var_or_method = (call.group(1) or call.group(3) or "").strip()
            form_keys = named_forms.get(var_or_method) or default_form

            comma_match = re.match(r"\s*,\s*", after_route)
            if comma_match:
                arg_start = route_close + 1 + comma_match.end()
                if arg_start < len(source) and source[arg_start] == "{":
                    balanced_arg = self._balanced_content(source, arg_start, "{", "}")
                    if balanced_arg:
                        arg_body = balanced_arg[0]
                        arg_keys = self._extract_top_level_js_object_keys(arg_body)
                        is_options = not arg_keys or arg_keys.issubset(INERTIA_HTTP_OPTIONS)
                        arg_close = balanced_arg[1]
                        rest_after_arg = source[arg_close + 1 :]
                        second_comma = re.match(r"\s*,\s*", rest_after_arg)

                        if var_or_method in {"form", "editForm", "createForm"} or var_or_method in named_forms or (not second_comma and is_options):
                            if form_keys:
                                return [form_keys]
                            body_match = re.search(r"\bbody\s*:\s*\{", arg_body)
                            if body_match:
                                inner = self._balanced_content(arg_body, body_match.end() - 1, "{", "}")
                                if inner:
                                    return [self._extract_top_level_js_object_keys(inner[0])]
                            return []

                        data_keys = arg_keys - INERTIA_HTTP_OPTIONS
                        if data_keys:
                            return [data_keys]
                        if form_keys:
                            return [form_keys]
                        return []
            if form_keys:
                return [form_keys]

        body_match = re.search(r"^\s*,\s*\{[\s\S]*?\bbody\s*:\s*\{", after_route)
        if body_match:
            open_body = route_close + 1 + body_match.end() - 1
            balanced_body = self._balanced_content(source, open_body, "{", "}")
            if balanced_body:
                return [self._extract_top_level_js_object_keys(balanced_body[0])]

        return []

    def _tests_for_contract(
        self,
        contract: RouteContract,
        all_issues: list[RouteContractIssue],
    ) -> list[GeneratedContractTest]:
        tests: list[GeneratedContractTest] = []
        route = contract.route
        related = [
            issue
            for issue in all_issues
            if issue.route_method == self._primary_method(route)
            and issue.route_uri == self._normalize_uri(route.uri)
            and issue.route_name == route.name
        ]
        for issue in related:
            tests.extend(self._tests_for_route_issue(contract, issue))

        if self._is_mutating(route) and not any(test.route_uri == self._normalize_uri(route.uri) for test in tests):
            tests.append(
                self._build_feature_test(
                    route,
                    title=f"Generated smoke-test scaffold for {self._route_label(route)}",
                    reason="Mutating routes are not runtime-probed; review fixtures and authentication before committing this scaffold.",
                    issue_ids=[],
                    required_fields=contract.required_fields,
                    inertia_page=contract.inertia_page,
                    inertia_props=contract.page_required_props,
                    auth_required=self._route_needs_auth(route),
                ),
            )
        return tests

    def _tests_for_route_issue(self, contract: RouteContract, issue: RouteContractIssue) -> list[GeneratedContractTest]:
        return [
            self._build_feature_test(
                contract.route,
                title=f"Contract regression test for {issue.title}",
                reason=issue.detail,
                issue_ids=[issue.id],
                required_fields=contract.required_fields,
                inertia_page=contract.inertia_page,
                inertia_props=contract.page_required_props,
                auth_required=self._route_needs_auth(contract.route),
            ),
        ]

    def _build_feature_test(
        self,
        route: RouteInfo,
        *,
        title: str,
        reason: str,
        issue_ids: list[str],
        required_fields: set[str],
        inertia_page: str | None,
        inertia_props: set[str],
        auth_required: bool,
    ) -> GeneratedContractTest:
        method = self._primary_method(route).lower()
        uri = self._test_uri(route.uri)
        payload = self._sample_payload(required_fields)
        payload_php = self._php_array_literal(payload, indent="    ")
        test_name = self._pest_test_name(title, route)
        quoted_uri = self._php_quote(uri)
        assertions: list[str] = []
        if auth_required:
            assertions.append("    $this->markTestSkipped('Add an authenticated test user/factory for this route middleware.');")
        else:
            expects_json = self._route_expects_json(route)
            request_method = f"{method}Json" if expects_json else method
            if method in MUTATING_METHODS_LOWER and required_fields:
                validation_assertion = (
                    f"assertStatus(422)->assertJsonValidationErrors({self._php_string_list(sorted(required_fields))})"
                    if expects_json
                    else f"assertSessionHasErrors({self._php_string_list(sorted(required_fields))})"
                )
                assertions.append(f"    $this->{request_method}({quoted_uri}, [])->{validation_assertion};")
            call_payload = f", {payload_php}" if payload else ""
            if method in MUTATING_METHODS_LOWER:
                assertions.append(f"    $response = $this->{request_method}({quoted_uri}{call_payload});")
            else:
                assertions.append(f"    $response = $this->{request_method}({quoted_uri});")
            assertions.append("    $this->assertLessThan(500, $response->getStatusCode());")
            if inertia_page:
                inertia_chain = [
                    f"    $response->assertInertia(fn ($page) => $page->component({self._php_quote(inertia_page)})",
                ]
                for prop in sorted(inertia_props):
                    inertia_chain.append(f"        ->has({self._php_quote(prop)})")
                inertia_chain[-1] += ");"
                assertions.extend(inertia_chain)
        content = "\n".join(
            [
                "<?php",
                "",
                f"test('{test_name}', function () {{",
                *assertions,
                "});",
                "",
            ],
        )
        return GeneratedContractTest(
            id=f"contract_test_{self._short_hash(route.method + route.uri + title + reason)}",
            route_method=self._primary_method(route),
            route_uri=self._normalize_uri(route.uri),
            route_name=route.name,
            title=title,
            reason=reason,
            file_name=self._contract_test_file_name(route, title),
            content=content,
            issue_ids=issue_ids,
        )

    def _make_issue_and_finding(
        self,
        *,
        kind: str,
        route: RouteInfo,
        category: Category,
        severity: Severity,
        title: str,
        detail: str,
        suggested_fix: str,
        file: str,
        line: int,
        confidence: float,
        metadata: dict[str, Any] | None = None,
    ) -> tuple[Finding, RouteContractIssue]:
        method = self._primary_method(route)
        normalized_uri = self._normalize_uri(route.uri)
        context = f"{kind}:{method}:{normalized_uri}:{route.name or ''}:{route.controller or ''}:{route.action or ''}"
        finding = Finding(
            rule_id=f"runtime-{kind.replace('_', '-')}",
            context=context,
            title=title,
            category=category,
            severity=severity,
            classification=FindingClassification.DEFECT if severity in {Severity.CRITICAL, Severity.HIGH} else FindingClassification.RISK,
            file=self._normalize_rel_path(file) or self._route_file(route),
            line_start=max(1, int(line or 1)),
            line_end=max(1, int(line or 1)),
            description=detail,
            why_it_matters="This route can pass a static scan but still fail in Laravel when controller, request, DTO, or Inertia contracts drift.",
            suggested_fix=suggested_fix,
            score_impact=5 if severity in {Severity.CRITICAL, Severity.HIGH} else 2,
            tags=["runtime_contract", "laravel", kind],
            evidence_signals=[
                f"route={method} {normalized_uri}",
                f"controller={route.controller or 'none'}",
                f"action={route.action or 'none'}",
            ],
            metadata={
                "runtime_contract": True,
                "kind": kind,
                "route_method": method,
                "route_uri": normalized_uri,
                "route_name": route.name,
                "controller": route.controller,
                "action": route.action,
                **(metadata or {}),
            },
            confidence=confidence,
        )
        issue = RouteContractIssue(
            id=f"contract_issue_{finding.fingerprint}",
            kind=kind,
            severity=severity,
            category=category.value,
            route_method=method,
            route_uri=normalized_uri,
            route_name=route.name,
            controller=route.controller,
            action=route.action,
            file=finding.file,
            line=finding.line_start,
            title=title,
            detail=detail,
            finding_fingerprint=finding.fingerprint,
            metadata=dict(finding.metadata or {}),
        )
        return finding, issue

    def _find_controller_class(self, facts: Facts, controller: str | None) -> ClassInfo | None:
        if not controller:
            return None
        controller = self._normalize_fqcn(controller)
        classes = list(getattr(facts, "controllers", []) or []) + list(getattr(facts, "classes", []) or [])
        return self._find_class_by_short_or_fqcn(classes, controller)

    def _find_controller_method(self, facts: Facts, route: RouteInfo, cls: ClassInfo | None) -> MethodInfo | None:
        if cls is None:
            return None
        action = route.action or "__invoke"
        for method in getattr(facts, "methods", []) or []:
            if method.name != action:
                continue
            method_cls = self._normalize_fqcn(method.class_fqcn or method.class_name)
            if method_cls == self._normalize_fqcn(cls.fqcn) or method.class_name == cls.name:
                return method
        return None

    def _find_class_by_short_or_fqcn(self, classes: Iterable[ClassInfo], name: str | None) -> ClassInfo | None:
        if not name:
            return None
        target = self._normalize_fqcn(name)
        target_short = target.split("\\")[-1]
        for cls in classes:
            if self._normalize_fqcn(cls.fqcn) == target:
                return cls
        for cls in classes:
            if cls.name == target_short or self._normalize_fqcn(cls.fqcn).endswith("\\" + target_short):
                return cls
        return None

    def _resolve_class_by_name(self, class_index: dict[str, ClassInfo], name: str) -> ClassInfo | None:
        normalized = self._normalize_fqcn(name)
        if normalized in class_index:
            return class_index[normalized]
        return class_index.get(normalized.split("\\")[-1])

    def _dto_class_index(self, facts: Facts) -> dict[str, ClassInfo]:
        out: dict[str, ClassInfo] = {}
        for cls in getattr(facts, "classes", []) or []:
            if not re.search(r"(Dto|DTO|Data|Payload)$", cls.name):
                continue
            out[self._normalize_fqcn(cls.fqcn)] = cls
            out[cls.name] = cls
        return out

    def _required_constructor_fields(self, root: Path, cls: ClassInfo) -> set[str]:
        source = self._read_file(root, cls.file_path)
        match = re.search(r"function\s+__construct\s*\((?P<params>[\s\S]*?)\)\s*(?::[^{]+)?\{", source, flags=re.DOTALL)
        if not match:
            return set()
        fields: set[str] = set()
        for raw_param in self._split_args(match.group("params")):
            if "=" in raw_param:
                continue
            if "?" in raw_param.split("$")[0]:
                continue
            m = re.search(r"\$(?P<name>[A-Za-z_][A-Za-z0-9_]*)", raw_param)
            if m:
                fields.add(self._normalize_field(m.group("name")))
        return fields

    def _method_source(self, root: Path, method: MethodInfo) -> str:
        source = self._read_file(root, method.file_path)
        lines = source.splitlines()
        start = max(1, int(method.line_start or 1)) - 1
        end = int(method.line_end or method.line_start or len(lines))
        return "\n".join(lines[start:end]) if lines else source

    def _read_file(self, root: Path, rel_path: str) -> str:
        rel_path = str(rel_path or "")
        if rel_path in self._file_cache:
            return self._file_cache[rel_path]
        path = Path(rel_path)
        full_path = path if path.is_absolute() else root / rel_path
        content = read_text_cached(full_path)
        self._file_cache[rel_path] = content
        return content

    def _extract_method_body_by_name(self, source: str, method_name: str) -> str:
        pattern = rf"function\s+{re.escape(method_name)}\s*\([^)]*\)\s*(?::[^{{]+)?\{{"
        match = re.search(pattern, source, flags=re.DOTALL)
        if not match:
            return ""
        start = match.end()
        depth = 1
        idx = start
        while idx < len(source):
            char = source[idx]
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    return source[start:idx]
            idx += 1
        return source[start:]

    def _form_request_parameter_types(self, method: MethodInfo, source: str) -> set[str]:
        out: set[str] = set()
        raw_params = " ".join(str(param) for param in (method.parameters or []))
        signature = source.split("{", 1)[0] if source else raw_params
        for haystack in {raw_params, signature}:
            for match in re.finditer(r"(?P<type>[A-Za-z_\\][A-Za-z0-9_\\]*)\s+\$(?P<name>[A-Za-z_][A-Za-z0-9_]*)", haystack):
                type_name = match.group("type").split("|")[-1].strip("\\")
                short = type_name.split("\\")[-1]
                if short == "Request" or not short.endswith("Request"):
                    continue
                out.add(type_name)
        return out

    def _method_parameter_variables(self, method: MethodInfo, source: str = "") -> set[str]:
        out: set[str] = set()
        params = [str(param or "") for param in (method.parameters or [])]
        if source:
            signature_match = re.search(
                rf"function\s+{re.escape(str(method.name or ''))}\s*\((?P<params>[\s\S]*?)\)",
                source,
                flags=re.DOTALL,
            )
            if signature_match:
                params.extend(self._split_args(signature_match.group("params")))
            else:
                signature = source.split("{", 1)[0]
                params.extend(
                    self._split_args(signature[signature.find("(") + 1 : signature.rfind(")")])
                    if "(" in signature and ")" in signature
                    else [],
                )
        for param in params:
            match = re.search(r"\$(?P<name>[A-Za-z_][A-Za-z0-9_]*)", str(param))
            if match:
                out.add(match.group("name"))
            elif re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", str(param)):
                out.add(str(param))
        return out

    def _extract_inertia_render_call(self, source: str) -> tuple[str, str] | None:
        match = re.search(r"Inertia::render\s*\(", source or "")
        if not match:
            return None

        open_index = match.end() - 1
        args_body = self._balanced_body(source, open_index)
        if args_body is None:
            return None
        args = self._split_args(args_body)
        if not args:
            return None

        page_match = re.match(r"\s*['\"]([^'\"]+)['\"]", args[0])
        if not page_match:
            return None
        return page_match.group(1), args[1] if len(args) > 1 else ""

    def _balanced_body(self, source: str, open_index: int) -> str | None:
        if open_index < 0 or open_index >= len(source) or source[open_index] != "(":
            return None
        depth = 1
        quote: str | None = None
        escape = False
        idx = open_index + 1
        while idx < len(source):
            char = source[idx]
            if quote:
                if escape:
                    escape = False
                elif char == "\\":
                    escape = True
                elif char == quote:
                    quote = None
                idx += 1
                continue
            if char in {"'", '"'}:
                quote = char
                idx += 1
                continue
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    return source[open_index + 1 : idx]
            idx += 1
        return None

    def _looks_like_empty_payload(self, payload: str) -> bool:
        return payload.strip().replace(" ", "") in {"[]", "array()"}

    def _find_inertia_page_file(self, root: Path, facts: Facts, page: str) -> str | None:
        normalized = page.strip("/").replace("\\", "/").lower()
        if not normalized:
            return None

        supported = {".tsx", ".jsx", ".ts", ".js", ".vue"}
        inventory = {
            self._normalize_rel_path(path)
            for path in (getattr(facts, "files", []) or [])
            if Path(str(path)).suffix.lower() in supported
        }
        scored: list[tuple[int, str]] = []
        page_leaf = normalized.rsplit("/", 1)[-1]
        for relative_path in inventory:
            module_path = str(Path(relative_path).with_suffix("")).replace("\\", "/").lower()
            leaf = module_path.rsplit("/", 1)[-1]
            score = 0
            if module_path == normalized or module_path.endswith(f"/{normalized}"):
                score = 100
            elif module_path.endswith(f"/{normalized}/index"):
                score = 95
            elif leaf == page_leaf:
                score = 60
            if score:
                scored.append((score, relative_path))

        if not scored:
            return None
        best_score = max(score for score, _ in scored)
        best = sorted({path for score, path in scored if score == best_score})
        # Ambiguity is safer than silently binding a controller to the wrong
        # same-named page in a monorepo or multi-frontend application.
        return best[0] if len(best) == 1 else None

    def _collect_inertia_shared_props(self, root: Path, facts: Facts) -> set[str]:
        candidate_files: set[str] = set()
        for method in list(getattr(facts, "methods", []) or []):
            calls = " ".join(str(call) for call in list(getattr(method, "call_sites", []) or [])).lower()
            if str(getattr(method, "name", "") or "").lower() == "share" or (
                "inertia" in calls and "share" in calls
            ):
                candidate_files.add(str(getattr(method, "file_path", "") or ""))
        for class_info in list(getattr(facts, "classes", []) or []):
            parent = str(getattr(class_info, "extends", "") or "").replace("/", "\\").lower()
            if parent == "middleware" or parent.endswith("\\middleware"):
                candidate_files.add(str(getattr(class_info, "file_path", "") or ""))

        shared: set[str] = set()
        for relative_path in sorted(path for path in candidate_files if path):
            source = self._read_file(root, relative_path)
            if not source:
                continue
            for method_match in re.finditer(r"\bfunction\s+share\s*\(", source, flags=re.IGNORECASE):
                method_open = source.find("{", method_match.end())
                if method_open < 0:
                    continue
                method_body = self._balanced_content(source, method_open, "{", "}")
                if method_body:
                    shared.update(self._extract_top_level_php_array_keys(method_body[0]))
            for call_match in re.finditer(r"\bInertia\s*::\s*share\s*\(", source, flags=re.IGNORECASE):
                call_body = self._balanced_body(source, call_match.end() - 1)
                if call_body is None:
                    continue
                arguments = self._split_args(call_body)
                if not arguments:
                    continue
                literal_key = re.match(r"\s*['\"]([^'\"]+)['\"]", arguments[0])
                if literal_key:
                    shared.add(literal_key.group(1).split(".", 1)[0])
                else:
                    shared.update(self._extract_top_level_php_array_keys(arguments[0]))
        return {prop.split(".", 1)[0] for prop in shared if prop}

    def _extract_top_level_php_array_keys(self, expression: str) -> set[str]:
        open_index = expression.find("[")
        if open_index < 0:
            return set()
        balanced = self._balanced_content(expression, open_index, "[", "]")
        if not balanced:
            return set()
        keys: set[str] = set()
        for item in self._split_args(balanced[0]):
            match = re.match(r"\s*['\"]([^'\"]+)['\"]\s*=>", item)
            if match:
                keys.add(match.group(1))
        return keys

    def _extract_required_react_props(self, source: str) -> set[str]:
        """Return required props for the default-exported page component only.

        A page file can contain nested dialogs and helpers with callback props. Those
        are client-only implementation details and can never be supplied by Laravel's
        serializable Inertia payload. Scanning every function in the file caused those
        helper props to be attributed to the page boundary.
        """

        source = source or ""
        parameters = self._default_export_component_parameters(source)
        if parameters is None:
            return set()
        arguments = self._split_args(parameters)
        if not arguments:
            return set()
        first = arguments[0].strip()
        if not first:
            return set()

        if first.startswith("{"):
            destructured = self._balanced_content(first, first.find("{"), "{", "}")
            if destructured is None:
                return set()
            body, close_index = destructured
            destructured_props: set[str] = set()
            defaulted_props: set[str] = set()
            for part in self._split_args(body):
                name = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:[:=,]|$)", part)
                if not name:
                    continue
                prop_name = name.group(1)
                if prop_name in {"className", "children"}:
                    continue
                destructured_props.add(prop_name)
                if "=" in part:
                    defaulted_props.add(prop_name)

            annotation = first[close_index + 1 :].strip()
            typed_required = self._required_props_from_annotation(source, annotation)
            required = typed_required if typed_required is not None else destructured_props
            return required - defaulted_props - {"className", "children"}

        parameter = re.match(
            r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?P<optional>\?)?\s*:\s*(?P<type>[A-Za-z_][A-Za-z0-9_]*)",
            first,
        )
        if not parameter or parameter.group("optional") == "?":
            return set()
        return self._required_props_from_named_type(source, parameter.group("type"))

    def _default_export_component_parameters(self, source: str) -> str | None:
        direct = re.search(r"\bexport\s+default\s+function(?:\s+[A-Za-z_][A-Za-z0-9_]*)?\s*\(", source)
        if direct:
            open_index = direct.end() - 1
            balanced = self._balanced_content(source, open_index, "(", ")")
            return balanced[0] if balanced else None

        anonymous_arrow = re.search(r"\bexport\s+default\s*\(", source)
        if anonymous_arrow:
            open_index = anonymous_arrow.end() - 1
            balanced = self._balanced_content(source, open_index, "(", ")")
            return balanced[0] if balanced else None

        export = re.search(r"\bexport\s+default\s+(?P<expression>[^;\r\n]+)\s*;", source)
        if not export:
            return None
        expression = export.group("expression").strip()
        identifier = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)", expression)
        if identifier:
            component = identifier.group(1)
        else:
            wrapped = re.match(
                r"(?:[A-Za-z_][A-Za-z0-9_]*\.)*[A-Za-z_][A-Za-z0-9_]*\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)",
                expression,
            )
            if not wrapped:
                return None
            component = wrapped.group(1)
        component_name = re.escape(component)
        declarations = (
            rf"\bfunction\s+{component_name}\s*\(",
            rf"\b(?:const|let)\s+{component_name}(?:\s*:\s*[^=]+)?\s*=\s*\(",
        )
        for pattern in declarations:
            declaration = re.search(pattern, source)
            if not declaration:
                continue
            open_index = declaration.end() - 1
            balanced = self._balanced_content(source, open_index, "(", ")")
            if balanced:
                return balanced[0]
        return None

    def _required_props_from_annotation(self, source: str, annotation: str) -> set[str] | None:
        annotation = annotation.strip()
        if not annotation.startswith(":"):
            return None
        annotation = annotation[1:].strip()
        if annotation.startswith("{"):
            balanced = self._balanced_content(annotation, 0, "{", "}")
            return self._required_props_from_type_body(balanced[0]) if balanced else set()
        named = re.match(r"([A-Za-z_][A-Za-z0-9_]*)", annotation)
        return self._required_props_from_named_type(source, named.group(1)) if named else set()

    def _required_props_from_named_type(
        self,
        source: str,
        type_name: str,
        visited: set[str] | None = None,
    ) -> set[str]:
        visited = set(visited or ())
        if type_name in visited:
            return set()
        visited.add(type_name)
        escaped = re.escape(type_name)
        interface = re.search(
            rf"\binterface\s+{escaped}(?:\s+extends\s+(?P<bases>[^{{]+))?\s*\{{",
            source,
        )
        if interface:
            balanced = self._balanced_content(source, interface.end() - 1, "{", "}")
            required = self._required_props_from_type_body(balanced[0]) if balanced else set()
            for base in str(interface.group("bases") or "").split(","):
                base_name = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)", base)
                if base_name:
                    required.update(
                        self._required_props_from_named_type(
                            source,
                            base_name.group(1),
                            visited,
                        ),
                    )
            return required

        alias = re.search(rf"\btype\s+{escaped}\s*=", source)
        if not alias:
            return set()
        search_end = min(len(source), alias.end() + 4_000)
        object_open = source.find("{", alias.end(), search_end)
        prefix_end = object_open if object_open >= 0 else search_end
        semicolon = source.find(";", alias.end(), prefix_end)
        if object_open < 0 or semicolon >= 0:
            return set()
        balanced = self._balanced_content(source, object_open, "{", "}")
        required = self._required_props_from_type_body(balanced[0]) if balanced else set()
        prefix = source[alias.end() : object_open].strip()
        for base in re.findall(r"(?:^|&)\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?=&|$)", prefix):
            required.update(self._required_props_from_named_type(source, base, visited))
        return required

    @staticmethod
    def _required_props_from_type_body(body: str) -> set[str]:
        return {
            match.group(1)
            for match in re.finditer(
                r"(?:^|[;,]\s*)\s*([A-Za-z_][A-Za-z0-9_]*)\s*(\?)?\s*:",
                body,
                flags=re.MULTILINE,
            )
            if match.group(2) != "?"
        }

    @staticmethod
    def _balanced_content(source: str, open_index: int, opener: str, closer: str) -> tuple[str, int] | None:
        if open_index < 0 or open_index >= len(source) or source[open_index] != opener:
            return None
        depth = 0
        quote: str | None = None
        escaped = False
        index = open_index
        while index < len(source):
            char = source[index]
            if quote:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == quote:
                    quote = None
                index += 1
                continue
            if char in {"'", '"', "`"}:
                quote = char
            elif char == opener:
                depth += 1
            elif char == closer:
                depth -= 1
                if depth == 0:
                    return source[open_index + 1 : index], index
            index += 1
        return None

    def _extract_php_array_keys(self, source: str) -> set[str]:
        return {
            self._normalize_field(match.group(1))
            for match in re.finditer(r"['\"]([A-Za-z0-9_.\-*]+)['\"]\s*=>", source or "")
            if self._normalize_field(match.group(1))
        }

    def _extract_compact_keys(self, source: str) -> set[str]:
        keys: set[str] = set()
        for match in re.finditer(r"compact\s*\((?P<body>.*?)\)", source or "", flags=re.DOTALL):
            keys.update(self._extract_string_list(match.group("body")))
        return keys

    def _extract_named_arguments(self, source: str) -> set[str]:
        return {
            self._normalize_field(match.group(1))
            for match in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*:", source or "")
            if self._normalize_field(match.group(1))
        }

    def _extract_string_list(self, source: str) -> set[str]:
        return {
            self._normalize_field(match.group(1))
            for match in re.finditer(r"['\"]([A-Za-z0-9_.\-*]+)['\"]", source or "")
            if self._normalize_field(match.group(1))
        }

    def _extract_js_object_keys(self, source: str) -> set[str]:
        keys: set[str] = set()
        for match in re.finditer(r"(?:^|[,{\s])([A-Za-z_][A-Za-z0-9_]*)\s*:", source or ""):
            key = self._normalize_field(match.group(1))
            if key:
                keys.add(key)
        for match in re.finditer(r"['\"]([A-Za-z0-9_.\-]+)['\"]\s*:", source or ""):
            key = self._normalize_field(match.group(1))
            if key:
                keys.add(key)
        return keys

    def _split_args(self, source: str) -> list[str]:
        args: list[str] = []
        current: list[str] = []
        depth = 0
        quote: str | None = None
        escape = False
        for char in source or "":
            if quote:
                current.append(char)
                if escape:
                    escape = False
                elif char == "\\":
                    escape = True
                elif char == quote:
                    quote = None
                continue
            if char in {"'", '"'}:
                quote = char
                current.append(char)
                continue
            if char in "([{":
                depth += 1
            elif char in ")]}":
                depth = max(0, depth - 1)
            if char == "," and depth == 0:
                args.append("".join(current).strip())
                current = []
            else:
                current.append(char)
        if current:
            args.append("".join(current).strip())
        return args

    def _rules_include_required(self, rules: Iterable[str]) -> bool:
        text = "|".join(str(rule).lower() for rule in rules)
        return "required" in text and "nullable" not in text and "sometimes" not in text

    def _rules_include_confirmed(self, rules: Iterable[str]) -> bool:
        parts: list[str] = []
        for rule in rules:
            parts.extend(part.strip().lower() for part in str(rule).split("|"))
        return "confirmed" in parts

    def _field_is_satisfied(self, field: str, candidates: set[str]) -> bool:
        normalized = self._normalize_field(field)
        if not normalized:
            return True
        normalized_candidates = {self._normalize_field(candidate) for candidate in candidates}
        if normalized in normalized_candidates:
            return True
        base = normalized.split(".", 1)[0]
        if base in normalized_candidates:
            return True
        for cand in candidates:
            cand_clean = str(cand).replace(".*", ".").replace("..", ".").strip(".")
            if cand_clean.endswith("." + normalized) or cand_clean.endswith("." + str(field or "").strip()):
                return True
        return False

    def _normalize_field(self, field: str | None) -> str:
        field = str(field or "").strip().strip("'\"")
        field = field.replace(".*", "")
        return field.split(".", 1)[0].strip()

    def _normalize_fqcn(self, value: str | None) -> str:
        return str(value or "").strip().strip("\\").replace("/", "\\")

    def _normalize_rel_path(self, path: str | None) -> str:
        return str(path or "").replace("\\", "/").lstrip("./")

    def _normalize_uri(self, uri: str) -> str:
        return str(uri or "").strip().strip("/")

    def _primary_method(self, route: RouteInfo) -> str:
        methods = self._split_methods(route.method)
        return next((method for method in methods if method != "HEAD"), methods[0] if methods else "GET")

    def _split_methods(self, raw: str) -> list[str]:
        methods = [part.strip().upper() for part in re.split(r"[|,]", str(raw or "GET")) if part.strip()]
        if "GET" in methods and "HEAD" in methods:
            methods = [method for method in methods if method != "HEAD"]
        return methods or ["GET"]

    def _parse_artisan_action(self, action: str) -> tuple[str | None, str | None]:
        if not action or action.lower() in {"closure", "view"}:
            return None, None
        action = action.replace("@", "::")
        if "::" in action:
            controller, method = action.rsplit("::", 1)
            return self._normalize_fqcn(controller), method or None
        if "\\" in action:
            return self._normalize_fqcn(action), "__invoke"
        return None, None

    def _parse_middleware_payload(self, value: Any) -> list[str]:
        if value is None:
            return []
        if isinstance(value, list):
            return [str(item).strip() for item in value if str(item).strip()]
        return [part.strip() for part in re.split(r"[,|]", str(value)) if part.strip()]

    def _static_route_signature_map(self, routes: list[RouteInfo]) -> dict[tuple[str, str, str], RouteInfo]:
        out: dict[tuple[str, str, str], RouteInfo] = {}
        for route in routes:
            for method in self._split_methods(route.method):
                out[(method, self._normalize_uri(route.uri), route.name or "")] = route
        return out

    def _empty_to_none(self, value: Any) -> str | None:
        text = str(value or "").strip()
        return text or None

    def _is_app_route(self, route: RouteInfo) -> bool:
        uri = self._normalize_uri(route.uri).lower()
        if any(uri == prefix or uri.startswith(prefix + "/") for prefix in APP_ROUTE_SKIP_PREFIXES):
            return False
        file_path = self._normalize_rel_path(route.file_path).lower()
        if "/vendor/" in f"/{file_path}" or file_path.startswith("vendor/"):
            return False
        controller = self._normalize_fqcn(route.controller)
        return not (controller and controller.startswith(FRAMEWORK_CONTROLLER_PREFIXES))

    def _apply_scope(
        self,
        routes: list[RouteInfo],
        scope: str,
        manual_routes: list[str],
        changed_files: list[str],
    ) -> list[RouteInfo]:
        if scope == "manual":
            needles = {item.strip().strip("/") for item in manual_routes if item.strip()}
            if not needles:
                return []
            return [
                route
                for route in routes
                if self._normalize_uri(route.uri) in needles
                or (route.name or "") in needles
                or self._route_label(route) in needles
            ]
        if scope == "changed_critical" and changed_files:
            changed = {self._normalize_rel_path(path) for path in changed_files}
            return [
                route
                for route in routes
                if self._normalize_rel_path(route.file_path) in changed
                or self._is_mutating(route)
                or "auth" in " ".join(route.middleware).lower()
            ]
        return routes

    def _normalize_mode(self, mode: str | None) -> str:
        mode = str(mode or "static").strip().lower()
        return mode if mode in {"off", "static", "hybrid"} else "static"

    def _normalize_scope(self, scope: str | None) -> str:
        scope = str(scope or "all").strip().lower()
        return scope if scope in {"all", "changed_critical", "manual"} else "all"

    def _is_closure_or_view_route(self, route: RouteInfo) -> bool:
        controller = str(route.controller or "").lower()
        action = str(route.action or "").lower()
        return controller in {"closure", "view"} or action in {"closure", "view"}

    def _route_label(self, route: RouteInfo) -> str:
        return f"{self._primary_method(route)} /{self._normalize_uri(route.uri)}"

    def _route_file(self, route: RouteInfo) -> str | None:
        return self._normalize_rel_path(route.file_path)

    def _route_line(self, route: RouteInfo) -> int:
        return max(1, int(getattr(route, "line_number", 0) or 1))

    def _is_mutating(self, route: RouteInfo) -> bool:
        return self._primary_method(route) in MUTATING_METHODS

    def _route_needs_auth(self, route: RouteInfo) -> bool:
        middleware = " ".join(route.middleware or []).lower()
        uri = self._normalize_uri(route.uri).lower()
        return "auth" in middleware or uri.startswith("admin") or "/admin/" in f"/{uri}/"

    def _route_expects_json(self, route: RouteInfo) -> bool:
        middleware = {
            str(item).strip().lower().split(":", 1)[0]
            for item in (route.middleware or [])
            if str(item).strip()
        }
        if "api" in middleware:
            return True
        if "web" in middleware:
            return False
        uri = self._normalize_uri(route.uri).lower()
        return uri == "api" or uri.startswith("api/")

    def _runtime_eligible_count(self, contracts: Iterable[RouteContract]) -> int:
        return sum(
            1
            for contract in contracts
            if self._primary_method(contract.route) in SAFE_RUNTIME_METHODS
            and not self._extract_route_params(contract.route.uri)
            and not self._route_needs_auth(contract.route)
        )

    def _extract_route_params(self, uri: str) -> list[str]:
        return [
            match.group(1).rstrip("?")
            for match in re.finditer(r"\{([A-Za-z_][A-Za-z0-9_\-]*\??)\}", uri or "")
        ]

    def _is_low_signal_get_query(self, route: RouteInfo, source: str, field: str) -> bool:
        if self._primary_method(route) != "GET":
            return False
        needle = f"query('{field}'"
        return needle in source or f'query("{field}"' in source

    def _resolve_local_base_url(self, root: Path, explicit: str | None) -> str | None:
        candidates = [explicit] if explicit else []
        env_path = root / ".env"
        if env_path.exists():
            for line in read_text_cached(env_path).splitlines():
                if line.strip().startswith("APP_URL="):
                    candidates.append(line.split("=", 1)[1].strip().strip('"\''))
                    break
        for candidate in candidates:
            candidate = str(candidate or "").strip().rstrip("/")
            if not candidate:
                continue
            parsed = urllib.parse.urlparse(candidate)
            if parsed.scheme not in {"http", "https"}:
                continue
            host = (parsed.hostname or "").lower()
            if host in {"localhost", "127.0.0.1", "::1"}:
                return candidate
        return None

    def _route_url(self, base_url: str, uri: str) -> str:
        return base_url.rstrip("/") + "/" + self._normalize_uri(uri)

    def _safe_http_get(self, url: str) -> tuple[int, str]:
        request = urllib.request.Request(url, method="GET", headers={"Accept": "text/html,application/json"})
        try:
            opener = urllib.request.build_opener(_NoRedirectHandler())
            with opener.open(request, timeout=self.runtime_timeout_seconds) as response:
                body = response.read(4096).decode("utf-8", errors="replace")
                return int(response.status), body
        except urllib.error.HTTPError as exc:
            body = exc.read(4096).decode("utf-8", errors="replace")
            return int(exc.code), body

    def _summarize_runtime_body(self, body: str) -> str:
        text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", body or "")).strip()
        return text[:220]

    def _sample_payload(self, required_fields: set[str]) -> dict[str, Any]:
        payload: dict[str, Any] = {}
        for field_name in sorted(required_fields):
            lower = field_name.lower()
            if "email" in lower:
                payload[field_name] = "runtime-contract@example.test"
            elif lower.startswith("is_") or lower.startswith("has_") or lower in {"active", "enabled"}:
                payload[field_name] = True
            elif lower.endswith("_id") or "count" in lower or "amount" in lower or "number" in lower:
                payload[field_name] = 1
            elif "date" in lower:
                payload[field_name] = "2026-01-01"
            elif lower.endswith("s"):
                payload[field_name] = []
            else:
                payload[field_name] = "sample"
        return payload

    def _php_array_literal(self, payload: dict[str, Any], *, indent: str = "") -> str:
        if not payload:
            return "[]"
        inner: list[str] = ["["]
        for key, value in payload.items():
            inner.append(f"{indent}    '{key}' => {self._php_value(value)},")
        inner.append(f"{indent}]")
        return "\n".join(inner)

    def _php_value(self, value: Any) -> str:
        if value is True:
            return "true"
        if value is False:
            return "false"
        if isinstance(value, (int, float)):
            return str(value)
        if isinstance(value, list):
            return "[]"
        escaped = str(value).replace("\\", "\\\\").replace("'", "\\'")
        return f"'{escaped}'"

    def _php_quote(self, value: str) -> str:
        return self._php_value(str(value))

    def _php_string_list(self, values: list[str]) -> str:
        return "[" + ", ".join("'" + value.replace("'", "\\'") + "'" for value in values) + "]"

    def _test_uri(self, uri: str) -> str:
        normalized = "/" + self._normalize_uri(uri)
        normalized = re.sub(r"\{[A-Za-z_][A-Za-z0-9_\-]*\?\}", "", normalized)
        normalized = re.sub(r"\{[A-Za-z_][A-Za-z0-9_\-]*\}", "1", normalized)
        return normalized or "/"

    def _pest_test_name(self, title: str, route: RouteInfo) -> str:
        route_label = self._route_label(route).lower()
        title_text = str(title or "runtime contract test").lower()
        text = title_text if route_label in title_text else f"{title_text} {route_label}"
        text = re.sub(r"[^a-z0-9 /:_-]+", "", text)
        return text[:140].replace("'", "")

    def _contract_test_file_name(self, route: RouteInfo, title: str) -> str:
        route_key = route.name or f"{self._primary_method(route)} {self._normalize_uri(route.uri) or 'root'}"
        words = re.findall(r"[A-Za-z0-9]+", route_key)
        stem = "".join(word[:1].upper() + word[1:] for word in words)[:72] or "Route"
        suffix = self._short_hash(f"{self._primary_method(route)}:{route.uri}:{title}")
        return f"tests/Feature/RuntimeContractGuard/{stem}_{suffix}Test.php"

    def _short_hash(self, text: str) -> str:
        return hashlib.sha1(text.encode("utf-8", errors="ignore")).hexdigest()[:12]
