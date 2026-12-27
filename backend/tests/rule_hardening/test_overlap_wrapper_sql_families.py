"""Phase 02 — overlap proof: canonical wrapper families D/E/F + sql family B.

Verifies the existing wrapper pattern (one public finding per root cause with
`source_rule_id` provenance) and classifies the related-but-separate members.
No detector changes here.
"""

from __future__ import annotations

from core.rule_engine import resolve_rule_alias
from core.rule_registry import REGISTERED_RULES, RUNTIME_RULES, WRAPPED_INTERNAL_RULES
from core.ruleset import RuleConfig
from rules.laravel.debug_exposure_risk import DebugExposureRiskRule
from rules.laravel.eloquent_raw_where_string import EloquentRawWhereStringRule
from rules.laravel.missing_rate_limiting import MissingRateLimitingRule
from rules.laravel.unsafe_redirect import UnsafeRedirectRule
from rules.php.raw_sql import RawSqlRule
from rules.php.sql_injection_risk import SqlInjectionRiskRule
from schemas.facts import Facts, MethodInfo, QueryUsage, RouteInfo

CFG = RuleConfig()


def _facts(**kwargs) -> Facts:
    return Facts(project_path=".", **kwargs)


# --- D: debug exposure -------------------------------------------------------


def test_debug_true_env_yields_single_canonical_finding():
    rule = DebugExposureRiskRule(CFG)
    out = rule.analyze_regex(
        ".env", "APP_ENV=production\nAPP_DEBUG=true\n", _facts(), None
    )
    assert len(out) == 1
    assert out[0].rule_id == "debug-exposure-risk"
    assert out[0].metadata["source_rule_id"] in {
        "debug-mode-exposure",
        "api-debug-trace-leak",
    }


def test_debug_false_env_is_silent():
    rule = DebugExposureRiskRule(CFG)
    assert (
        rule.analyze_regex(
            ".env", "APP_ENV=production\nAPP_DEBUG=false\n", _facts(), None
        )
        == []
    )


def test_debug_wrapper_members_are_internal_but_resolvable():
    for internal in ("debug-mode-exposure", "api-debug-trace-leak"):
        assert internal not in RUNTIME_RULES
        assert resolve_rule_alias(internal) == "debug-exposure-risk"


# --- E: rate limiting --------------------------------------------------------


def _routes(*specs):
    return [
        RouteInfo(
            method=m,
            uri=u,
            middleware=list(md),
            file_path="routes/api.php",
            line_number=i + 1,
        )
        for i, (m, u, md) in enumerate(specs)
    ]


def test_unthrottled_login_collapses_to_one_canonical_finding():
    out = MissingRateLimitingRule(CFG).analyze(
        _facts(routes=_routes(("POST", "api/login", []))), None
    )
    assert len(out) == 1
    assert out[0].rule_id == "missing-rate-limiting"
    assert out[0].severity.value == "high"
    assert out[0].metadata["source_rule_id"] == "missing-throttle-on-auth-api-routes"


def test_throttled_login_is_silent():
    out = MissingRateLimitingRule(CFG).analyze(
        _facts(routes=_routes(("POST", "api/login", ["throttle:6,1"]))), None
    )
    assert out == []


def test_unthrottled_password_reset_is_canonical_high():
    out = MissingRateLimitingRule(CFG).analyze(
        _facts(routes=_routes(("POST", "api/password/reset", []))), None
    )
    assert len(out) == 1 and out[0].severity.value == "high"


def test_get_only_public_form_is_silent():
    out = MissingRateLimitingRule(CFG).analyze(
        _facts(routes=_routes(("GET", "contact", []))), None
    )
    assert out == []


def test_rate_limit_wrapper_members_are_internal_but_resolvable():
    for internal in (
        "missing-throttle-on-auth-api-routes",
        "sensitive-route-rate-limit-missing",
    ):
        assert internal not in RUNTIME_RULES
        assert resolve_rule_alias(internal) == "missing-rate-limiting"


def test_rate_limit_headers_rule_is_complementary_low():
    # Observability/API-contract concern, not protection: different remediation.
    cls = REGISTERED_RULES["missing-api-rate-limit-headers"]
    assert cls not in (
        REGISTERED_RULES["missing-rate-limiting"],
    )
    assert str(cls().default_severity.value) == "low"


# --- F: redirect safety ------------------------------------------------------


def test_tainted_redirect_has_single_public_id_with_two_sources():
    out = UnsafeRedirectRule(CFG).analyze_regex(
        "app/Http/Controllers/AuthController.php",
        "<?php\nreturn redirect()->to($request->input('next'));\n",
        _facts(),
        None,
    )
    assert len(out) == 1
    assert out[0].rule_id == "unsafe-redirect"
    assert set(out[0].metadata.get("source_rule_ids") or []) == {
        "unsafe-external-redirect",
        "unvalidated-login-redirect",
    }


def test_named_route_redirect_is_silent():
    out = UnsafeRedirectRule(CFG).analyze_regex(
        "app/Http/Controllers/AuthController.php",
        "<?php\nreturn redirect()->route('home');\n",
        _facts(),
        None,
    )
    assert out == []


def test_redirect_wrapper_members_are_internal_but_resolvable():
    for internal in ("unsafe-external-redirect", "unvalidated-login-redirect"):
        assert internal not in RUNTIME_RULES
        assert resolve_rule_alias(internal) == "unsafe-redirect"


# --- B: sql / raw query safety -----------------------------------------------


def _method_with(*calls):
    method = MethodInfo(
        name="show",
        class_name="UserController",
        class_fqcn="App\\Http\\Controllers\\UserController",
        file_path="app/Http/Controllers/UserController.php",
        file_hash="x",
        line_start=10,
        line_end=20,
        call_sites=list(calls),
    )
    return _facts(methods=[method])


def test_interpolated_sql_is_injection_risk():
    out = SqlInjectionRiskRule(CFG).analyze(
        _method_with('DB::select("SELECT * FROM users WHERE id = $id")')
    )
    assert len(out) == 1 and out[0].severity.value == "medium"


def test_parameterized_sql_is_silent_for_injection_risk():
    out = SqlInjectionRiskRule(CFG).analyze(
        _method_with("DB::select('SELECT * FROM users WHERE id = ?', [$id])")
    )
    assert out == []


def test_sql_injection_risk_skips_proven_static_subquery_method(tmp_path):
    php_code = """<?php
namespace App\\Services;

class PaymentLedgerService {
    public function paginate() {
        $unallocatedExpression = $this->unallocatedExpression();
        Payment::query()->whereRaw("{$unallocatedExpression} > 0.009");
    }

    private function unallocatedExpression(): string {
        return '(payments.amount - refunds.amount)';
    }
}
"""
    file_rel = "app/Services/PaymentLedgerService.php"
    target = tmp_path / file_rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(php_code, encoding="utf-8")

    method = MethodInfo(
        name="paginate",
        class_name="PaymentLedgerService",
        class_fqcn="App\\Services\\PaymentLedgerService",
        file_path=file_rel,
        file_hash="x",
        line_start=5,
        line_end=8,
        call_sites=['->whereRaw("{$unallocatedExpression} > 0.009")'],
    )
    facts = Facts(project_path=str(tmp_path), methods=[method])
    out = SqlInjectionRiskRule(CFG).analyze(facts)
    assert out == []


def test_sql_injection_risk_flags_unproven_dynamic_variable_in_where_raw(tmp_path):
    php_code = """<?php
namespace App\\Services;

class PaymentLedgerService {
    public function paginate($dynamicColumn) {
        Payment::query()->whereRaw("{$dynamicColumn} > 0");
    }
}
"""
    file_rel = "app/Services/PaymentLedgerService.php"
    target = tmp_path / file_rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(php_code, encoding="utf-8")

    method = MethodInfo(
        name="paginate",
        class_name="PaymentLedgerService",
        class_fqcn="App\\Services\\PaymentLedgerService",
        file_path=file_rel,
        file_hash="x",
        line_start=5,
        line_end=7,
        call_sites=['->whereRaw("{$dynamicColumn} > 0")'],
    )
    facts = Facts(project_path=str(tmp_path), methods=[method])
    out = SqlInjectionRiskRule(CFG).analyze(facts)
    assert len(out) == 1


def test_raw_sql_advisory_fires_on_raw_query_usage():
    query = QueryUsage(
        file_path="app/Repo.php", line_number=5, method_chain="select", is_raw=True
    )
    out = RawSqlRule(CFG).analyze(_facts(queries=[query]))
    assert len(out) == 1
    assert out[0].severity.value == "low"
    assert out[0].classification.value == "advisory"


def test_raw_sql_advisory_silent_on_builder_chain():
    query = QueryUsage(
        file_path="app/Repo.php",
        line_number=5,
        method_chain="table->where->get",
        is_raw=False,
    )
    assert RawSqlRule(CFG).analyze(_facts(queries=[query])) == []


def test_eloquent_dynamic_raw_in_where_fires_but_static_does_not():
    rule = EloquentRawWhereStringRule(CFG)
    dynamic = (
        "<?php User::query()->where(DB::raw($request->input('predicate')))->get();"
    )
    static = "<?php User::query()->where(DB::raw('LOWER(email)'))->get();"
    assert len(rule.analyze_regex("app/Repo.php", dynamic, _facts())) == 1
    assert rule.analyze_regex("app/Repo.php", static, _facts()) == []


def test_sql_wrapper_member_is_internal_but_resolvable():
    assert "laravel-sql-injection-risk" not in RUNTIME_RULES
    assert resolve_rule_alias("laravel-sql-injection-risk") == "sql-injection-risk"


def test_all_wrapped_ids_resolve_to_runtime_canonicals():
    for internal, canonical in WRAPPED_INTERNAL_RULES.items():
        assert resolve_rule_alias(internal) == canonical
        assert canonical in RUNTIME_RULES
        assert internal not in RUNTIME_RULES
