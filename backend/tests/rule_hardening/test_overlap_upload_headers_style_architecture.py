"""Phase 02 — overlap proof: file upload (L), security headers (M),
controller architecture (P), API shape (Q), Inertia boundary (R),
Tailwind/CSS values (U), suggestions (V). No detector changes here."""

from __future__ import annotations

from core.rule_registry import REGISTERED_RULES
from core.ruleset import RuleConfig
from schemas.facts import Facts, MethodInfo

CFG = RuleConfig()


def _facts(**kwargs) -> Facts:
    return Facts(project_path=".", **kwargs)


def _run(rule_id: str, filename: str, content: str, config=None, **fact_kwargs):
    rule = REGISTERED_RULES[rule_id](config or CFG)
    facts = _facts(**fact_kwargs)
    out = []
    try:
        out = rule.analyze(facts, None)
        hook = "analyze"
    except Exception:
        hook = "analyze-err"
    for h in ("analyze_regex", "analyze_ast"):
        fn = getattr(rule, h, None)
        if fn is None:
            continue
        try:
            found = fn(filename, content, facts, None)
        except TypeError:
            continue
        if found:
            out = list(out) + list(found)
            hook += f"+{h}"
    return out


def _method_facts(calls, path="app/Http/Controllers/AvatarController.php"):
    method = MethodInfo(
        name="store",
        class_name="AvatarController",
        class_fqcn="App\\Http\\Controllers\\AvatarController",
        file_path=path,
        file_hash="x",
        line_start=5,
        line_end=30,
        call_sites=list(calls),
    )
    return {"methods": [method]}


# --- L: upload / archive -----------------------------------------------

ZIP_EXTRACT = "<?php\n$zip = new ZipArchive;\n$zip->open($path);\n$zip->extractTo('/tmp/out');\n"
STORE_CALL = "<?php\n$file = $request->file('avatar');\n$path = $file->store('avatars');\n"


def test_zip_extract_fires_zip_slip_but_not_bomb():
    slip = _run("archive-upload-zip-slip-risk", "app/Services/Import.php", ZIP_EXTRACT)
    assert len(slip) == 1 and slip[0].severity.value == "high"
    assert _run("zip-bomb-risk", "app/Services/Import.php", ZIP_EXTRACT) == []


def test_store_call_fires_unsafe_upload_once():
    out = _run(
        "unsafe-file-upload",
        "app/Http/Controllers/AvatarController.php",
        STORE_CALL,
        **_method_facts(["$request->file('avatar')->store('avatars')"]),
    )
    assert len(out) == 1 and out[0].severity.value == "high"


def test_upload_validation_layers_are_distinct_rules():
    # Upload validation, archive extraction, path traversal, and download
    # authorization are separate scopes by construction.
    scopes = {
        rid: REGISTERED_RULES[rid].tags.get("concern", "")
        for rid in [
            "unsafe-file-upload",
            "upload-mime-extension-mismatch",
            "upload-size-limit-missing",
            "archive-upload-zip-slip-risk",
            "zip-bomb-risk",
            "path-traversal-file-access",
            "insecure-file-download-response",
        ]
    }
    assert len(set(scopes.values())) >= 4, scopes


# --- M: headers ----------------------------------------------------------

CSP_UNSAFE = """<?php
return response('x')->header('Content-Security-Policy', "default-src * 'unsafe-inline'");
"""


def test_unsafe_inline_csp_fires_specific_rule():
    out = _run("unsafe-csp-policy", "app/Http/Middleware/Secure.php", CSP_UNSAFE)
    assert len(out) == 1 and out[0].severity.value == "high"


def test_baseline_rule_is_complementary_medium_not_specific_high():
    baseline = REGISTERED_RULES["security-headers-baseline-missing"]
    specific = REGISTERED_RULES["missing-content-security-policy"]
    assert baseline().default_severity.value == "medium"
    assert specific().default_severity.value == "high"
    # A baseline missing-header rule must not duplicate a dedicated rule for
    # the same header: specific owns the detail (structural contract).
    assert baseline.detection_type == "cross-file"
    assert specific.detection_type == "regex"


# --- U: tailwind ----------------------------------------------------------

DENSE_ARBITRARY = '<div className="text-[12px] p-[16px] w-[384px] rounded-[12px] shadow-[0_1px_2px_rgba(0,0,0,0.06)]">X</div>'
CLEAN = '<div className="w-full p-4 text-sm">X</div>'


def test_dense_arbitrary_classes_fire_overuse_and_specifics():
    # Same class string yields overuse + text + spacing + layout + surface:
    # specific-suppresses-generic candidate for Phase 04.
    overuse = _run(
        "tailwind-arbitrary-value-overuse", "resources/js/pages/Example.tsx", DENSE_ARBITRARY
    )
    text = _run(
        "tailwind-arbitrary-text-size", "resources/js/pages/Example.tsx", DENSE_ARBITRARY
    )
    spacing = _run(
        "tailwind-arbitrary-spacing", "resources/js/pages/Example.tsx", DENSE_ARBITRARY
    )
    layout = _run(
        "tailwind-arbitrary-layout-size", "resources/js/pages/Example.tsx", DENSE_ARBITRARY
    )
    surface = _run(
        "tailwind-arbitrary-radius-shadow", "resources/js/pages/Example.tsx", DENSE_ARBITRARY
    )
    assert len(overuse) == 1
    assert len(text) == 1 and len(spacing) == 1
    assert len(layout) == 1 and len(surface) == 1


def test_clean_scale_classes_are_silent():
    for rid in [
        "tailwind-arbitrary-value-overuse",
        "tailwind-arbitrary-text-size",
        "tailwind-arbitrary-spacing",
        "tailwind-arbitrary-layout-size",
        "tailwind-arbitrary-radius-shadow",
    ]:
        assert _run(rid, "resources/js/pages/Example.tsx", CLEAN) == []


def test_css_px_rules_need_explicit_policy_thresholds():
    from rules.react.css_tailwind_best_practice_rules import (
        CssFixedLayoutPxRule,
        CssFontSizePxRule,
        CssSpacingPxRule,
    )

    assert (
        len(
            CssFontSizePxRule(
                RuleConfig(thresholds={"enforce_relative_typography_units": True})
            ).analyze_regex(
                "resources/css/app.css",
                ".title { font-size: 15px; line-height: 1.4; }",
                _facts(),
            )
        )
        == 1
    )
    assert (
        CssFontSizePxRule(RuleConfig()).analyze_regex(
            "resources/css/app.css", ".title { font-size: 1rem; line-height: 1.5; }", _facts()
        )
        == []
    )
    assert (
        len(
            CssSpacingPxRule(
                RuleConfig(thresholds={"enforce_spacing_scale": True})
            ).analyze_regex(
                "resources/css/app.css",
                ".card { padding: 16px; margin-top: 24px; }",
                _facts(),
            )
        )
        >= 1
    )
    assert (
        len(
            CssFixedLayoutPxRule(
                RuleConfig(thresholds={"review_fixed_pixel_layouts": True})
            ).analyze_regex(
                "resources/css/app.css", ".panel { width: 420px; }", _facts()
            )
        )
        == 1
    )


# --- P/Q/R/V: structural scope separation ----------------------------------

CONTROLLER_IDS = [
    "controller-business-logic",
    "fat-controller",
    "service-extraction",
    "controller-query-direct",
    "controller-index-filter-duplication",
]

API_SHAPE_IDS = [
    "api-resource-usage",
    "missing-api-resource",
    "api-response-inconsistent-shape",
    "no-json-encode-in-controllers",
]

INERTIA_IDS = [
    "controller-returning-view-in-api",
    "inertia-api-route-returns-inertia",
    "inertia-route-returns-json-response",
    "inertia-hybrid-controller",
    "inertia-conditional-wants-json",
    "inertia-post-returns-render",
    "inertia-session-flash-on-api",
]

SUGGESTION_IDS = [
    "action-class-suggestion",
    "contract-suggestion",
    "custom-exception-suggestion",
    "dto-suggestion",
    "enum-suggestion",
    "repository-suggestion",
    "null-filtering-suggestion",
    "column-selection-suggestion",
]


def test_controller_concerns_are_distinct_actionable_units():
    # One large method may trigger several architecture findings; each must
    # remain a distinct actionable concern (no blanket merge).
    concerns = {
        rid: REGISTERED_RULES[rid].tags.get("concern", "") for rid in CONTROLLER_IDS
    }
    assert len(set(concerns.values())) >= 3, concerns


def test_api_resource_rules_are_legacy_specific_variants():
    usage = REGISTERED_RULES["api-resource-usage"]()
    missing = REGISTERED_RULES["missing-api-resource"]()
    # General vs specific guidance with different severities: keep distinct
    # until fixtures prove legacy/general-specific duplication.
    assert usage.default_severity.value == "medium"
    assert missing.default_severity.value == "low"


def test_inertia_members_model_route_contract_first():
    # Route-contract violations are per-route; members span request/response
    # directions and must not collapse across routes.
    hooks = {rid: REGISTERED_RULES[rid].detection_type for rid in INERTIA_IDS}
    assert set(hooks.values()) >= {"regex", "cross-file"}


def test_suggestions_are_advisory_policy_not_defects():
    from schemas.finding import FindingClassification, Severity

    for rid in SUGGESTION_IDS:
        cls = REGISTERED_RULES[rid]
        # Phase 09: all suggestions are LOW advisory policy, including the
        # recalibrated custom-exception-suggestion (was HIGH).
        assert cls().default_severity == Severity.LOW, rid
        assert cls().default_classification == FindingClassification.ADVISORY, rid
