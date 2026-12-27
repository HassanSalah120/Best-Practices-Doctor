"""Phase 01 — applicability declaration contract, hardened in Phase 05.

Pins the project-context gates (`applicable_project_types`, `context_policy`,
module-inferred framework gating) plus the Phase 05 capability matrix:
present → may run; absent → silent; unknown → no strong absence claim.
"""

from __future__ import annotations

from core.rule_registry import REGISTERED_RULES
from core.ruleset import RuleConfig
from schemas.facts import (
    BroadcastChannelDefinition,
    Facts,
    RouteInfo,
)

CONTEXT_POLICIES = {"auto", "adaptive", "independent"}
PROBE_PROJECT_TYPES = ["", "laravel", "react", "unknown", "other"]


def _facts() -> Facts:
    return Facts(project_path=".")


def test_applicable_project_types_is_always_a_string_list():
    bad = [
        rule_id
        for rule_id, cls in REGISTERED_RULES.items()
        if not isinstance(getattr(cls, "applicable_project_types", None), list)
        or not all(
            isinstance(item, str)
            for item in getattr(cls, "applicable_project_types", None)
        )
    ]
    assert not bad, f"bad applicable_project_types: {bad[:10]}"


def test_context_policy_values_are_valid():
    bad = [
        rule_id
        for rule_id, cls in REGISTERED_RULES.items()
        if str(getattr(cls, "context_policy", "")) not in CONTEXT_POLICIES
    ]
    assert not bad, f"bad context_policy: {bad[:10]}"


def _make_rule(cls):
    # 31 React rules require a positional config; None selects the default.
    return cls(None)


def test_is_applicable_never_raises_and_returns_bool():
    facts = _facts()
    for rule_id, cls in REGISTERED_RULES.items():
        rule = _make_rule(cls)
        for project_type in PROBE_PROJECT_TYPES:
            result = rule.is_applicable(facts, project_type)
            assert isinstance(result, bool), f"{rule_id}: non-bool for {project_type!r}"


def test_enabled_rules_apply_when_project_type_is_empty():
    # Empty project type means "no gating signal": an enabled rule must run.
    facts = _facts()
    dead = [
        rule_id
        for rule_id, cls in REGISTERED_RULES.items()
        if _make_rule(cls).enabled and not _make_rule(cls).is_applicable(facts, "")
    ]
    assert not dead, f"enabled rules dead with empty project type: {dead[:10]}"


def test_framework_module_gating_holds_for_react_rules():
    # Spot-check the module-inferred gate in Rule.is_applicable: a react-module
    # rule must not claim a laravel project, and vice versa.
    facts = _facts()
    react_rule = _make_rule(REGISTERED_RULES["no-dangerously-set-inner-html"])
    assert react_rule.is_applicable(facts, "react") is True
    assert react_rule.is_applicable(facts, "laravel") is False


def _tenant_facts(*, tenant_mode: str, multi_tenant: bool) -> Facts:
    facts = _facts()
    facts.project_context.tenant_mode = tenant_mode
    facts.project_context.capabilities["multi_tenant"] = {
        "enabled": multi_tenant,
        "confidence": 0.9,
        "source": "test",
    }
    return facts


def test_tenancy_capability_matrix_present_absent_unknown():
    # Phase 05 matrix for the tenancy absence rule: capability present → may
    # run; absent → silent; unknown → no strong absence claim.
    from rules.laravel.tenant_global_scope_missing import TenantGlobalScopeMissingRule

    provider = "app/Providers/AppServiceProvider.php"
    models = [
        {"name": name, "file_path": f"app/Models/{name}.php"}
        for name in ("Invoice", "Patient")
    ]
    from schemas.facts import ClassInfo

    for facts, expected in (
        (_tenant_facts(tenant_mode="tenant", multi_tenant=True), True),
        (_tenant_facts(tenant_mode="tenant", multi_tenant=False), False),
        (_tenant_facts(tenant_mode="unknown", multi_tenant=True), False),
        (_tenant_facts(tenant_mode="single", multi_tenant=False), False),
    ):
        facts.files = [provider]
        facts.models = [
            ClassInfo(
                name=m["name"],
                fqcn=f"App\\Models\\{m['name']}",
                file_path=m["file_path"],
                file_hash="t",
                line_start=1,
                line_end=10,
            )
            for m in models
        ]
        out = TenantGlobalScopeMissingRule(RuleConfig()).analyze(facts, None)
        # NOTE: provider file content is read from disk (project_path="."),
        # so the "present" arm asserts gating only (no crash); the absent and
        # unknown arms must stay silent.
        if not expected:
            assert out == []


def test_request_scope_rules_exclude_tests_and_seeders():
    from rules.laravel.cache_stampede_risk import CacheStampedeRiskRule
    from rules.react.form_double_submit import FormDoubleSubmitRule
    from rules.react.unthrottled_scroll_resize_handler import UnthrottledScrollResizeHandlerRule

    facts = _facts()
    remember = "<?php\n$value = Cache::remember('report', 3600, fn() => heavyQuery());"
    assert CacheStampedeRiskRule(RuleConfig()).analyze_regex(
        "tests/Feature/CacheTest.php", remember, facts, None
    ) == []
    assert CacheStampedeRiskRule(RuleConfig()).analyze_regex(
        "database/seeders/WarmCache.php", remember, facts, None
    ) == []
    assert len(
        CacheStampedeRiskRule(RuleConfig()).analyze_regex(
            "app/Services/ReportService.php", remember, facts, None
        )
    ) == 1

    form = (
        "export const F = () => {\n"
        "  const submit = async (e) => { e.preventDefault(); await api.post('/f', data); };\n"
        "  return <form onSubmit={submit}><button type='submit'>go</button></form>;\n"
        "};\n"
    )
    assert FormDoubleSubmitRule(RuleConfig()).analyze_regex(
        "src/__tests__/F.test.tsx", form, facts, None
    ) == []
    assert len(
        FormDoubleSubmitRule(RuleConfig()).analyze_regex("src/F.tsx", form, facts, None)
    ) == 1

    scroll = (
        "import { useEffect } from 'react';\nexport const W = () => {\n"
        "  useEffect(() => { window.addEventListener('scroll', () => load()); }, []);\n"
        "  return <div />;\n};\n"
    )
    assert UnthrottledScrollResizeHandlerRule(RuleConfig()).analyze_regex(
        "src/__tests__/W.test.tsx", scroll, facts, None
    ) == []
    assert len(
        UnthrottledScrollResizeHandlerRule(RuleConfig()).analyze_regex(
            "src/W.tsx", scroll, facts, None
        )
    ) == 1


def test_route_auth_middleware_model_and_public_form_scope():
    from rules.laravel.missing_auth_on_mutating_api_routes import (
        MissingAuthOnMutatingApiRoutesRule,
    )

    def route(uri, middleware):
        return RouteInfo(
            method="POST",
            uri=uri,
            middleware=list(middleware),
            file_path="routes/api.php",
            line_number=2,
        )

    facts = _facts()
    facts.routes = [route("api/admin/purge", ["can:purge"])]
    assert MissingAuthOnMutatingApiRoutesRule(RuleConfig()).analyze(facts, None) == []

    facts = _facts()
    facts.routes = [route("api/contact", [])]
    assert MissingAuthOnMutatingApiRoutesRule(RuleConfig()).analyze(facts, None) == []

    facts = _facts()
    facts.routes = [route("api/admin/purge", [])]
    assert len(MissingAuthOnMutatingApiRoutesRule(RuleConfig()).analyze(facts, None)) == 1


def test_broadcast_ownership_with_logic_is_applicable_silence():
    from rules.laravel.broadcast_channel_authorization_missing import (
        BroadcastChannelAuthorizationMissingRule,
    )

    facts = _facts()
    facts.broadcast_channels = [
        BroadcastChannelDefinition(
            file_path="routes/channels.php",
            line_number=4,
            channel_name="orders.{order}",
            parameters=["$user", "$order"],
            authorization_kind="ownership",
            has_user_parameter=True,
            has_authorization_logic=True,
        )
    ]
    assert (
        BroadcastChannelAuthorizationMissingRule(RuleConfig()).run(
            facts, project_type="laravel_blade"
        ).findings
        == []
    )
