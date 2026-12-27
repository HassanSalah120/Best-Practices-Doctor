"""Phase 02 — overlap proof: authorization/ownership (A), React keys (G),
error boundaries (H).

Initial evidence-backed classification. Family A splits into subfamilies by
enforcement layer; G separates missing vs unstable keys; H separates hierarchy
levels. No detector changes here.
"""

from __future__ import annotations

from core.rule_registry import REGISTERED_RULES
from core.ruleset import RuleConfig
from rules.laravel.broadcast_channel_authorization_missing import (
    BroadcastChannelAuthorizationMissingRule,
)
from rules.laravel.forced_login_without_authorization import (
    ForcedLoginWithoutAuthorizationRule,
)
from rules.laravel.high_privilege_action_missing_authorization import (
    HighPrivilegeActionMissingAuthorizationRule,
)
from rules.laravel.malformed_authorization_call import MalformedAuthorizationCallRule
from rules.laravel.missing_auth_on_mutating_api_routes import (
    MissingAuthOnMutatingApiRoutesRule,
)
from rules.laravel.policy_coverage_on_mutations import PolicyCoverageOnMutationsRule
from schemas.facts import (
    BroadcastChannelDefinition,
    ClassInfo,
    Facts,
    MethodInfo,
    QueryUsage,
    RouteInfo,
)

CFG = RuleConfig()


def _facts(**kwargs) -> Facts:
    return Facts(project_path=".", **kwargs)


def _controller(name: str, path: str) -> ClassInfo:
    return ClassInfo(
        name=name,
        fqcn=f"App\\Http\\Controllers\\{name}",
        file_path=path,
        file_hash="fixture",
        line_start=1,
        line_end=220,
    )


def _method(class_name: str, name: str, path: str, call_sites=None) -> MethodInfo:
    return MethodInfo(
        name=name,
        class_name=class_name,
        class_fqcn=f"App\\Http\\Controllers\\{class_name}",
        file_path=path,
        file_hash="fixture",
        line_start=10,
        line_end=70,
        loc=60,
        call_sites=call_sites or [],
        parameters=[],
    )


# --- A1: route authentication -------------------------------------------------


def test_unprotected_mutating_route_fires_only_route_auth_rule():
    facts = _facts(
        routes=[
            RouteInfo(
                method="POST",
                uri="api/admin/purge",
                middleware=[],
                file_path="routes/api.php",
                line_number=5,
            )
        ]
    )
    out = MissingAuthOnMutatingApiRoutesRule(CFG).analyze(facts, None)
    assert len(out) == 1 and out[0].severity.value == "high"


def test_protected_mutating_route_is_silent():
    facts = _facts(
        routes=[
            RouteInfo(
                method="POST",
                uri="api/admin/purge",
                middleware=["auth:sanctum"],
                file_path="routes/api.php",
                line_number=5,
            )
        ]
    )
    assert MissingAuthOnMutatingApiRoutesRule(CFG).analyze(facts, None) == []


# --- A2: forced login / privilege / malformed calls ---------------------------


def test_forced_login_without_check_fires_but_guarded_does_not():
    rule = ForcedLoginWithoutAuthorizationRule(CFG)
    bad = "<?php\nclass Impersonate {\n public function go($u) {\n  Auth::login($u);\n  return redirect('/');\n }\n}\n"
    good = "<?php\nclass Impersonate {\n public function go($u) {\n  Gate::allows('impersonate', $u);\n  Auth::login($u);\n  return redirect('/');\n }\n}\n"
    assert len(rule.analyze_regex("app/Http/Controllers/Session.php", bad, _facts(), None)) == 1
    assert rule.analyze_regex("app/Http/Controllers/Session.php", good, _facts(), None) == []


def test_malformed_authorize_property_access_fires():
    rule = MalformedAuthorizationCallRule(CFG)
    bad = "<?php\nclass C {\n public function u($x) {\n  $this->authorize->update($x);\n }\n}\n"
    good = "<?php\nclass C {\n public function u($x) {\n  $this->authorize('update', $x);\n }\n}\n"
    assert len(rule.analyze_regex("app/Http/Controllers/C.php", bad, _facts(), None)) == 1
    assert rule.analyze_regex("app/Http/Controllers/C.php", good, _facts(), None) == []


def test_impersonation_without_gate_fires():
    rule = HighPrivilegeActionMissingAuthorizationRule(CFG)
    bad = "<?php\nclass C {\n public function go($u) {\n  Auth::loginUsingId($u->id);\n }\n}\n"
    out = rule.analyze_regex("app/Http/Controllers/C.php", bad, _facts(), None)
    assert len(out) == 1 and out[0].severity.value == "critical"


# --- A3: policy coverage / broadcast layers -----------------------------------


def test_policy_gap_fires_but_authorized_mutation_is_silent():
    rule = PolicyCoverageOnMutationsRule(
        RuleConfig(thresholds={"min_write_queries": 1, "min_mutation_signals": 2})
    )
    controller = _controller("InvoicesController", "app/Http/Controllers/InvoicesController.php")
    gap = _facts(
        controllers=[controller],
        methods=[
            _method(
                "InvoicesController",
                "update",
                controller.file_path,
                call_sites=["$invoice->update($request->all())"],
            )
        ],
        queries=[
            QueryUsage(
                file_path=controller.file_path,
                line_number=24,
                method_name="update",
                model="Invoice",
                method_chain="query->update",
                query_type="update",
            )
        ],
    )
    assert len(rule.analyze(gap, None)) == 1

    covered = _facts(
        controllers=[controller],
        methods=[
            _method(
                "InvoicesController",
                "update",
                controller.file_path,
                call_sites=[
                    "$this->authorize('update', $invoice)",
                    "$invoice->update($request->validated())",
                ],
            )
        ],
        queries=[
            QueryUsage(
                file_path=controller.file_path,
                line_number=24,
                method_name="update",
                model="Invoice",
                method_chain="query->update",
                query_type="update",
            )
        ],
    )
    assert rule.analyze(covered, None) == []


def test_open_broadcast_channel_fires_but_authorized_does_not():
    rule = BroadcastChannelAuthorizationMissingRule(CFG)
    open_facts = _facts(
        broadcast_channels=[
            BroadcastChannelDefinition(
                file_path="routes/channels.php",
                line_number=4,
                channel_name="orders.{order}",
                parameters=["$user", "$order"],
                authorization_kind="allow_all",
                has_user_parameter=True,
                has_authorization_logic=False,
            )
        ]
    )
    out = rule.run(open_facts, project_type="laravel_blade").findings
    assert len(out) == 1 and out[0].context == "broadcast:orders.{order}"

    closed_facts = _facts(
        broadcast_channels=[
            BroadcastChannelDefinition(
                file_path="routes/channels.php",
                line_number=4,
                channel_name="orders.{order}",
                parameters=["$user", "$order"],
                authorization_kind="guarded",
                has_user_parameter=True,
                has_authorization_logic=True,
            )
        ]
    )
    assert rule.run(closed_facts, project_type="laravel_blade").findings == []


# --- G: React list keys -------------------------------------------------------


def _run_key_rule(rule_id: str, content: str):
    rule = REGISTERED_RULES[rule_id](None)
    for hook in ("analyze_regex", "analyze_ast", "analyze"):
        fn = getattr(rule, hook, None)
        if fn is None:
            continue
        try:
            found = fn("src/L.tsx", content, _facts(), None) if hook != "analyze" else fn(_facts(), None)
        except TypeError:
            continue
        if found:
            return found
    return []


NO_KEY = "export const L = ({items}) => <ul>{items.map(i => <li>{i.name}</li>)}</ul>;"
INDEX_KEY = "export const L = ({items}) => <ul>{items.map((i, idx) => <li key={idx}>{i.name}</li>)}</ul>;"
RANDOM_KEY = "export const L = ({items}) => <ul>{items.map(i => <li key={Math.random()}>{i.name}</li>)}</ul>;"
STABLE_KEY = "export const L = ({items}) => <ul>{items.map(i => <li key={i.id}>{i.name}</li>)}</ul>;"


def test_missing_key_fires_only_on_absent_key():
    assert len(_run_key_rule("missing-key-on-list-render", NO_KEY)) == 1
    assert _run_key_rule("missing-key-on-list-render", INDEX_KEY) == []
    assert _run_key_rule("missing-key-on-list-render", STABLE_KEY) == []


def test_array_index_key_is_specific_to_index_usage():
    assert len(_run_key_rule("react-no-array-index-key", INDEX_KEY)) == 1
    assert _run_key_rule("react-no-array-index-key", NO_KEY) == []
    assert _run_key_rule("react-no-array-index-key", STABLE_KEY) == []


def test_random_key_is_specific_to_random_usage():
    assert len(_run_key_rule("react-no-random-key", RANDOM_KEY)) == 1
    assert _run_key_rule("react-no-random-key", INDEX_KEY) == []
    assert _run_key_rule("react-no-random-key", STABLE_KEY) == []


def test_unstable_key_covers_both_index_and_random_but_not_stable():
    assert len(_run_key_rule("unstable-react-key", INDEX_KEY)) == 1
    assert len(_run_key_rule("unstable-react-key", RANDOM_KEY)) == 1
    assert _run_key_rule("unstable-react-key", STABLE_KEY) == []
    assert _run_key_rule("unstable-react-key", NO_KEY) == []


# --- H: error boundaries ------------------------------------------------------


def _run_boundary_rule(rule_id: str, filename: str, content: str, files: list[str]):
    rule = REGISTERED_RULES[rule_id](None)
    facts = _facts(files=files)
    for hook in ("analyze_regex", "analyze_ast"):
        fn = getattr(rule, hook, None)
        if fn is None:
            continue
        found = fn(filename, content, facts, None)
        if found:
            return found
    return []


PAGE_NO_BOUNDARY = (
    "import { usePage } from '@inertiajs/react';\n"
    "export default function Orders() {\n"
    "  const { orders } = usePage().props;\n"
    "  return (<main><table><tbody>{String(orders)}</tbody></table></main>);\n"
    "}\n"
)
SHELL_NO_BOUNDARY = (
    "export default function Dashboard() {\n"
    "  const users = useQuery(['users'], fetchUsers);\n"
    "  const invoices = axios.get('/api/invoices');\n"
    "  return <UsersPanel data={users.data} />;\n"
    "}\n"
)
PAGE_WITH_BOUNDARY = (
    "import { usePage } from '@inertiajs/react';\n"
    "import { ErrorBoundary } from '../components/ErrorBoundary';\n"
    "export default function Orders() {\n"
    "  const { orders } = usePage().props;\n"
    "  return (<ErrorBoundary><Widget /></ErrorBoundary>);\n"
    "}\n"
)
GENERAL_BIG_NO_BOUNDARY = (
    "import { useQuery } from '@tanstack/react-query';\n"
    + "import axios from 'axios';\n"
    + "export default function Dashboard() {\n"
    "  const users = useQuery(['users'], fetchUsers);\n"
    "  const invoices = axios.get('/api/invoices');\n"
    + "".join(f"  const filler{i} = {i};\n" for i in range(60))
    + "  return (<main><table><tbody><tr><td>x</td></tr></tbody></table></main>);\n"
    "}\n"
)


def test_unprotected_page_fires_page_and_general_rules():
    files = ["client/pages/Orders.tsx"]
    page = _run_boundary_rule(
        "inertia-page-missing-error-boundary", "client/pages/Orders.tsx", PAGE_NO_BOUNDARY, files
    )
    assert len(page) == 1, "page rule must fire on unprotected inertia page"
    assert page[0].metadata.get("overlap_group") == "react-error-boundary"

    big_files = ["client/pages/Dashboard.tsx"]
    general = _run_boundary_rule(
        "missing-error-boundary-general",
        "client/pages/Dashboard.tsx",
        GENERAL_BIG_NO_BOUNDARY,
        big_files,
    )
    assert len(general) == 1, "general rule must fire on big unprotected tree"
    assert general[0].metadata.get("overlap_group") == "react-error-boundary"


def test_page_with_own_boundary_silences_page_and_general_rules():
    files = ["client/pages/Orders.tsx"]
    assert (
        _run_boundary_rule(
            "inertia-page-missing-error-boundary",
            "client/pages/Orders.tsx",
            PAGE_WITH_BOUNDARY,
            files,
        )
        == []
    )
    assert (
        _run_boundary_rule(
            "missing-error-boundary-general",
            "client/pages/Orders.tsx",
            PAGE_WITH_BOUNDARY,
            files,
        )
        == []
    )


def test_shell_without_boundary_fires_shell_rule():
    files = ["resources/js/pages/Admin/Dashboard.tsx"]
    out = _run_boundary_rule(
        "route-shell-missing-error-boundary",
        "resources/js/pages/Admin/Dashboard.tsx",
        SHELL_NO_BOUNDARY,
        files,
    )
    assert len(out) == 1


def test_engine_collapses_same_file_boundary_findings():
    import tempfile
    from pathlib import Path

    from analysis.facts_builder import FactsBuilder
    from analysis.metrics_analyzer import MetricsAnalyzer
    from core.detector import ProjectDetector
    from core.rule_engine import create_engine
    from core.ruleset import Ruleset

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "resources" / "js" / "pages" / "Admin").mkdir(parents=True)
        (root / "resources" / "js" / "pages" / "Admin" / "Dashboard.tsx").write_text(
            GENERAL_BIG_NO_BOUNDARY, encoding="utf-8"
        )
        (root / "package.json").write_text(
            '{"dependencies":{"react":"19.0.0"}}', encoding="utf-8"
        )
        project_info = ProjectDetector(str(root)).detect()
        facts = FactsBuilder(project_info).build()
        metrics = MetricsAnalyzer().analyze(facts)
        engine = create_engine(
            ruleset=Ruleset(),
            selected_rules=[
                "missing-error-boundary-general",
                "route-shell-missing-error-boundary",
                "inertia-page-missing-error-boundary",
            ],
        )
        result = engine.run(facts, metrics, project_info.project_type.value)
        raw = sum(len(rr.findings) for rr in result.rule_results.values())
        assert raw >= 2, f"fixture must fire 2+ detectors pre-dedupe, got {raw}"
        by_file: dict[str, list] = {}
        for finding in result.findings:
            by_file.setdefault(finding.file, []).append(finding.rule_id)
        # Same-file boundary findings share overlap_group/scope, so the engine
        # must collapse them instead of emitting one per hierarchy level.
        for filename, rule_ids in by_file.items():
            assert len(rule_ids) == 1, f"{filename}: {rule_ids}"
