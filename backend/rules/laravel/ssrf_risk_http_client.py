"""
SSRF Risk In HTTP Client Rule

Detects outbound HTTP calls using request-derived URLs without obvious allowlisting.
"""

from __future__ import annotations

import re

from core.source_masking import mask_comments
from core.source_scopes import shares_function_scope
from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.metrics import MethodMetrics


class SsrfRiskHttpClientRule(Rule):
    id = "ssrf-risk-http-client"
    name = "Potential SSRF in HTTP Client Call"
    description = "Detects request-derived URLs used in outbound HTTP calls without allowlist validation"
    category = Category.SECURITY
    default_severity = Severity.HIGH
    default_classification = FindingClassification.RISK
    type = "regex"
    regex_file_extensions = [".php"]

    _ALLOWLIST_PATH_MARKERS = ("/tests/", "/test/", "/vendor/")
    _URL_VAR_FROM_REQUEST = re.compile(
        r"\$(?P<var>[a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*(?:\$request->(?:input|query|get|post|route)\s*\(|request\(\)\s*->(?:input|query|get|post|route)\s*\(|\$_(?:GET|POST|REQUEST)\s*\[)",
        re.IGNORECASE,
    )
    _HTTP_CLIENT_CALL = re.compile(
        r"(?:Http::(?:withToken|withHeaders|timeout|retry|acceptJson|baseUrl)\s*\([^;]*?\)\s*->\s*)?"
        r"(?:(?:Http::|->)(?:get|post|put|patch|delete|send|request)|file_get_contents)\s*\(\s*\$(?P<var>[a-zA-Z_][a-zA-Z0-9_]*)",
        re.IGNORECASE,
    )
    _DIRECT_REQUEST_URL_CALL = re.compile(
        r"(?:(?:Http::|->)(?:get|post|put|patch|delete|send|request)|file_get_contents)\s*\(\s*(?:\$request->(?:input|query|get|post|route)\s*\(|request\(\)\s*->(?:input|query|get|post|route)\s*\()",
        re.IGNORECASE,
    )
    _STRONG_HOST_VALIDATION_SIGNALS = (
        "isallowedhost(",
        "isallowedurl(",
        "trustedredirector",
        "filter_flag_no_priv_range",
        "filter_flag_no_res_range",
        "dns_get_record(",
        "gethostbyname(",
        "blocked_ip_ranges",
        "private_ip_ranges",
    )
    severity_weight = 0
    confidence = 'medium'
    fix_suggestion = 'Remove the potential ssrf in http client call risk and enforce the relevant Laravel/React security control at the boundary. Add a regression test that proves unsafe input or configuration is rejected.'
    examples = {}
    priority = 1
    group = 'Security Hardening'
    applies_to = ['global']
    references = ['OWASP A05:2021 - Security Misconfiguration']
    related_rules = []
    false_positive_notes = ''
    detection_type = 'regex'
    analysis_cost = 'low'
    auto_fixable = False
    tags = {'domain': 'laravel', 'type': 'security', 'concern': 'ssrf-http-client'}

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
        text = mask_comments(content or "", hash_comments=True)
        low_path = str(file_path or "").lower().replace("\\", "/")
        if any(marker in low_path for marker in self._ALLOWLIST_PATH_MARKERS):
            return []
        if (
            "http::" not in text.lower()
            and "->request(" not in text.lower()
            and "file_get_contents(" not in text.lower()
        ):
            return []

        has_request_url = bool(self._DIRECT_REQUEST_URL_CALL.search(text) or self._URL_VAR_FROM_REQUEST.search(text))
        require_external_integrations = bool(self.get_threshold("require_external_integrations_capability", False))
        if (
            require_external_integrations
            and not has_request_url
            and not self._capability_enabled(facts, "external_integrations_heavy")
        ):
            return []

        min_confidence = float(self.get_threshold("min_confidence", 0.0) or 0.0)
        findings: list[Finding] = []

        direct_match = self._DIRECT_REQUEST_URL_CALL.search(text)
        if direct_match:
            line = text.count("\n", 0, direct_match.start()) + 1
            confidence = 0.9
            if confidence + 1e-9 >= min_confidence:
                findings.append(
                    self.create_finding(
                        title="Outbound HTTP call uses request input as URL",
                        context="direct-request-url-http-call",
                        file=file_path,
                        line_start=line,
                        description="Detected an outbound HTTP call where URL is read directly from request input.",
                        why_it_matters=(
                            "User-controlled outbound URLs can lead to SSRF, including access to internal services and cloud metadata endpoints."
                        ),
                        suggested_fix=(
                            "Build outbound targets from trusted config/route maps, or enforce strict host allowlisting before making the request."
                        ),
                        confidence=confidence,
                        tags=["laravel", "security", "ssrf", "http-client"],
                        evidence_signals=["url_source=request_input", "http_client_call=detected"],
                        metadata={
                            "decision_profile": {
                                "decision": "emit",
                                "decision_summary": "request-derived URL used directly in outbound HTTP client call.",
                                "require_external_integrations_capability": require_external_integrations,
                            },
                        },
                    ),
                )
            return findings

        request_vars: dict[str, int] = {}
        for match in self._URL_VAR_FROM_REQUEST.finditer(text):
            request_vars[str(match.group("var") or "").strip()] = match.start()
        if not request_vars:
            return []

        text.lower()
        for call in self._HTTP_CLIENT_CALL.finditer(text):
            var_name = str(call.group("var") or "").strip()
            if not var_name or var_name not in request_vars:
                continue
            if not shares_function_scope(
                text,
                request_vars[var_name],
                call.start(),
                language="php",
            ):
                continue
            line = text.count("\n", 0, call.start()) + 1
            window_start = max(0, request_vars[var_name] - 500)
            window_end = min(len(text), call.end() + 600)
            window_low = text[window_start:window_end].lower()
            if self._has_host_boundary(window_low, var_name):
                continue
            confidence = 0.86
            if confidence + 1e-9 < min_confidence:
                continue
            findings.append(
                self.create_finding(
                    title="Potential SSRF via request-derived URL variable",
                    context=f"url_var={var_name}",
                    file=file_path,
                    line_start=line,
                    description=(
                        f"Detected outbound HTTP call using `${var_name}` assigned from request input without obvious allowlist validation."
                    ),
                    why_it_matters=(
                        "Request-driven outbound URLs can be abused to probe internal endpoints or cloud metadata services."
                    ),
                    suggested_fix=(
                        "Validate scheme/host against explicit allowlists and reject private/internal IP ranges before sending requests."
                    ),
                    confidence=confidence,
                    tags=["laravel", "security", "ssrf", "http-client"],
                    evidence_signals=[f"url_var={var_name}", "url_source=request_input", "allowlist_signal=false"],
                    metadata={
                        "decision_profile": {
                            "decision": "emit",
                            "decision_summary": "request-derived URL variable reaches outbound HTTP client call.",
                            "url_var": var_name,
                            "require_external_integrations_capability": require_external_integrations,
                        },
                    },
                ),
            )
            if findings:
                break

        if not findings:
            helper_flow = self._request_url_helper_flow(text, request_vars)
            if helper_flow is not None:
                helper_name, var_name, sink_offset = helper_flow
                if not self._has_host_boundary(text.lower(), var_name):
                    findings.append(
                        self.create_finding(
                            title="Potential SSRF through request-derived URL helper",
                            context=f"url_var={var_name};helper={helper_name}",
                            file=file_path,
                            line_start=text.count("\n", 0, sink_offset) + 1,
                            description=(
                                f"Request-derived `${var_name}` reaches `{helper_name}()` and an outbound URL sink "
                                "without host/IP boundary validation."
                            ),
                            why_it_matters=(
                                "Allowing only HTTP/HTTPS schemes does not prevent requests to loopback, private networks, "
                                "cloud metadata endpoints, or redirects into those ranges."
                            ),
                            suggested_fix=(
                                "Resolve and validate every destination and redirect against an explicit host allowlist, "
                                "reject loopback/private/reserved IP ranges, and prefer an HTTP client with redirect hooks and byte limits."
                            ),
                            confidence=0.9,
                            tags=["laravel", "security", "ssrf", "http-client", "remote-upload"],
                            evidence_signals=[
                                f"url_var={var_name}",
                                f"helper={helper_name}",
                                "url_source=request_input",
                                "host_or_ip_boundary=false",
                            ],
                        ),
                    )

        return findings

    def _has_host_boundary(self, text: str, url_var: str) -> bool:
        low = str(text or "").lower()
        if any(signal in low for signal in self._STRONG_HOST_VALIDATION_SIGNALS):
            return True

        # Accept an actual host allowlist, but not a scheme allowlist such as
        # `in_array($scheme, ['http', 'https'])`.
        host_assignment = re.search(
            rf"\$(?P<host>[a-z_][a-z0-9_]*)\s*=\s*parse_url\s*\(\s*\${re.escape(url_var.lower())}\s*,\s*php_url_host\s*\)",
            low,
            re.IGNORECASE,
        )
        if not host_assignment:
            return False
        host_var = re.escape(str(host_assignment.group("host") or ""))
        return bool(
            re.search(
                rf"in_array\s*\(\s*\${host_var}\s*,\s*\[[^\]]*['\"][a-z0-9.-]+\.[a-z]{{2,}}['\"]",
                low,
                re.IGNORECASE,
            )
        )

    def _request_url_helper_flow(
        self,
        text: str,
        request_vars: dict[str, int],
    ) -> tuple[str, str, int] | None:
        for var_name, source_offset in request_vars.items():
            call = re.search(
                rf"(?:\$this->|self::|static::)(?P<method>[A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\${re.escape(var_name)}\b",
                text[source_offset:],
                re.IGNORECASE,
            )
            if not call:
                continue
            method_name = str(call.group("method") or "")
            declaration = re.search(
                rf"function\s+{re.escape(method_name)}\s*\([^)]*\$(?P<param>[A-Za-z_][A-Za-z0-9_]*)[^)]*\)\s*[^{{;]*\{{",
                text,
                re.IGNORECASE | re.DOTALL,
            )
            if not declaration:
                continue
            param = str(declaration.group("param") or "")
            sink = re.search(
                rf"(?:(?:Http::|->)(?:get|post|put|patch|delete|send|request)|file_get_contents)\s*\(\s*\${re.escape(param)}\b",
                text[declaration.end():],
                re.IGNORECASE,
            )
            if sink:
                return method_name, var_name, declaration.end() + sink.start()
        return None

    def _capability_enabled(self, facts: Facts, key: str) -> bool:
        project_context = getattr(facts, "project_context", None)
        capabilities = getattr(project_context, "capabilities", {}) if project_context else {}
        payload = capabilities.get(key) if isinstance(capabilities, dict) else None
        return bool(isinstance(payload, dict) and payload.get("enabled"))
