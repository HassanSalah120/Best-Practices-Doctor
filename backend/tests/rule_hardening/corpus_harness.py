"""Phase 03 — labeled corpus harness (test-only).

Loads backend/tests/rule_hardening/fixtures/corpus/*.yaml, builds a small
real project per case (files on disk + FactsBuilder), applies structured fact
overlays, and runs the rules under review independently and via the engine.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from analysis.facts_builder import FactsBuilder
from analysis.metrics_analyzer import MetricsAnalyzer
from core.detector import ProjectDetector
from core.rule_engine import create_engine
from core.rule_registry import REGISTERED_RULES
from core.ruleset import Ruleset
from schemas.facts import (
    BroadcastChannelDefinition,
    ClassInfo,
    ConfigUsage,
    Facts,
    MethodInfo,
    MigrationIndexDefinition,
    MigrationTableChange,
    ModelAttributeConfig,
    QueryUsage,
    RouteInfo,
)

CORPUS_DIR = Path(__file__).resolve().parent / "fixtures" / "corpus"

LABELS = {"TP", "TN", "NEAR_MISS", "FP_KNOWN", "APPLICABILITY"}


def iter_corpus_files() -> list[Path]:
    return sorted(CORPUS_DIR.glob("*.yaml"))


def load_cases(path: Path) -> list[dict[str, Any]]:
    records = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(records, list), f"{path.name}: corpus must be a list"
    return records


def iter_cases() -> Any:
    for path in iter_corpus_files():
        for case in load_cases(path):
            yield path.name, case


def validate_case(source: str, case: dict[str, Any]) -> None:
    assert str(case.get("case_id") or "").strip(), f"{source}: case without case_id"
    assert case.get("label") in LABELS, f"{source}:{case.get('case_id')}: bad label"
    assert case.get("rules"), f"{source}:{case.get('case_id')}: no rules under review"
    for rule_id in case["rules"]:
        assert rule_id in REGISTERED_RULES, f"{source}:{case.get('case_id')}: unknown {rule_id}"
    assert isinstance(case.get("files") or {}, dict), f"{source}:{case.get('case_id')}: files must map"
    expected = case.get("expected") or {}
    for rule_id in case["rules"]:
        assert rule_id in expected, f"{source}:{case.get('case_id')}: no expectation for {rule_id}"
    for rule_id, bounds in (case.get("confidence") or {}).items():
        assert rule_id in case["rules"], f"{source}:{case.get('case_id')}: bounds for unlisted {rule_id}"
        assert set(bounds or {}) <= {"min", "max"}, f"{source}:{case.get('case_id')}: bad bounds"
    for rule_id in (case.get("severity") or {}):
        assert rule_id in case["rules"], f"{source}:{case.get('case_id')}: severity for unlisted {rule_id}"
    for rule_id in (case.get("classification") or {}):
        assert rule_id in case["rules"], f"{source}:{case.get('case_id')}: classification for unlisted {rule_id}"


def _write_project(root: Path, files: dict[str, str]) -> None:
    for rel, content in (files or {}).items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content or "", encoding="utf-8")


def _route_key(method: str, uri: str) -> tuple[str, str]:
    return (str(method or "").upper(), str(uri or "").strip().strip("/").lower())


def _class_info(item: dict[str, Any], default_fqcn: str) -> ClassInfo:
    return ClassInfo(
        name=str(item.get("name", "")),
        fqcn=str(item.get("fqcn") or default_fqcn),
        file_path=str(item.get("file_path", "")),
        file_hash="corpus",
        line_start=1,
        line_end=int(item.get("line_end", 200)),
        extends=str(item.get("extends") or ""),
        implements=list(item.get("implements") or []),
    )


def _apply_overlay(facts: Facts, overlay: dict[str, Any]) -> Facts:
    """Apply overlay facts, replacing builder-extracted equivalents.

    The overlay is authoritative: on key collision the overlay item wins so
    each case has exactly one fact per root scope (otherwise builder + overlay
    duplicates double-report the same scope). Without overlay entries, plain
    builder facts are used as-is.
    """
    overlay = overlay or {}
    if overlay.get("routes"):
        keep = []
        overlay_keys = {
            _route_key(item.get("method", "GET"), item.get("uri", ""))
            for item in overlay["routes"]
        }
        for route in facts.routes or []:
            if _route_key(route.method, route.uri) not in overlay_keys:
                keep.append(route)
        facts.routes = keep
        for item in overlay["routes"]:
            facts.routes.append(
                RouteInfo(
                    method=str(item.get("method", "GET")),
                    uri=str(item.get("uri", "")),
                    name=item.get("name"),
                    controller=item.get("controller"),
                    action=item.get("action"),
                    middleware=list(item.get("middleware") or []),
                    file_path=str(item.get("file_path", "routes/api.php")),
                    line_number=int(item.get("line_number", 1)),
                )
            )
    if overlay.get("controllers"):
        names = {str(item.get("name", "")).lower() for item in overlay["controllers"]}
        facts.controllers = [
            c for c in (facts.controllers or []) if str(c.name).lower() not in names
        ]
        for item in overlay["controllers"]:
            facts.controllers.append(
                ClassInfo(
                    name=str(item.get("name", "")),
                    fqcn=str(item.get("fqcn") or f"App\\Http\\Controllers\\{item.get('name', '')}"),
                    file_path=str(item.get("file_path", "")),
                    file_hash="corpus",
                    line_start=1,
                    line_end=int(item.get("line_end", 200)),
                )
            )
    if overlay.get("methods"):
        names = {
            (str(item.get("class", "")).lower(), str(item.get("name", "")).lower())
            for item in overlay["methods"]
        }
        files = {
            (str(item.get("file", "")).replace("\\", "/").lower(), str(item.get("name", "")).lower())
            for item in overlay["methods"]
        }
        facts.methods = [
            m
            for m in (facts.methods or [])
            if (str(m.class_name).lower(), str(m.name).lower()) not in names
            and (str(m.file_path).replace("\\", "/").lower(), str(m.name).lower()) not in files
        ]
        for item in overlay["methods"]:
            cls_name = str(item.get("class", ""))
            facts.methods.append(
                MethodInfo(
                    name=str(item.get("name", "")),
                    class_name=cls_name,
                    class_fqcn=str(item.get("fqcn") or f"App\\Http\\Controllers\\{cls_name}"),
                    file_path=str(item.get("file", "")),
                    file_hash="corpus",
                    line_start=int(item.get("line_start", 10)),
                    line_end=int(item.get("line_end", 70)),
                    loc=int(item.get("loc", 60)),
                call_sites=list(item.get("calls") or []),
                parameters=list(item.get("params") or []),
                throws=list(item.get("throws") or []),
                )
            )
    if overlay.get("queries"):
        keys = {
            (str(item.get("file_path", "")), int(item.get("line_number", 1)),
             str(item.get("method_chain", "")))
            for item in overlay["queries"]
        }
        facts.queries = [
            q
            for q in (facts.queries or [])
            if (str(q.file_path), int(q.line_number or 0), str(q.method_chain)) not in keys
        ]
        for item in overlay["queries"]:
            facts.queries.append(
                QueryUsage(
                    file_path=str(item.get("file_path", "")),
                    line_number=int(item.get("line_number", 1)),
                    method_name=str(item.get("method_name", "")),
                    model=item.get("model"),
                    method_chain=str(item.get("method_chain", "")),
                    query_type=str(item.get("query_type", "select")),
                    is_raw=bool(item.get("is_raw", False)),
                )
            )
    if overlay.get("channels"):
        names = {str(item.get("channel_name", "")) for item in overlay["channels"]}
        facts.broadcast_channels = [
            c for c in (facts.broadcast_channels or []) if str(c.channel_name) not in names
        ]
        for item in overlay["channels"]:
            facts.broadcast_channels.append(
                BroadcastChannelDefinition(
                    file_path=str(item.get("file_path", "routes/channels.php")),
                    line_number=int(item.get("line_number", 1)),
                    channel_name=str(item.get("channel_name", "")),
                    parameters=list(item.get("parameters") or []),
                    authorization_kind=str(item.get("authorization_kind", "allow_all")),
                    has_user_parameter=bool(item.get("has_user_parameter", True)),
                    has_authorization_logic=bool(item.get("has_authorization_logic", False)),
                )
            )
    if overlay.get("models"):
        names = {str(item.get("name", "")).lower() for item in overlay["models"]}
        facts.models = [
            m for m in (facts.models or []) if str(m.name).lower() not in names
        ]
        for item in overlay["models"]:
            facts.models.append(
                ClassInfo(
                    name=str(item.get("name", "")),
                    fqcn=str(item.get("fqcn") or f"App\\Models\\{item.get('name', '')}"),
                    file_path=str(item.get("file_path", "")),
                    file_hash="corpus",
                    line_start=1,
                    line_end=int(item.get("line_end", 50)),
                )
            )
    for item in overlay.get("listeners") or []:
        facts.listeners = [x for x in (facts.listeners or []) if x.name != item.get("name")]
        facts.listeners.append(_class_info(item, f"App\\Listeners\\{item.get('name', '')}"))
    for item in overlay.get("notifications") or []:
        facts.notifications = [x for x in (facts.notifications or []) if x.name != item.get("name")]
        facts.notifications.append(_class_info(item, f"App\\Notifications\\{item.get('name', '')}"))
    for item in overlay.get("services") or []:
        facts.services = [x for x in (facts.services or []) if x.name != item.get("name")]
        facts.services.append(_class_info(item, f"App\\Services\\{item.get('name', '')}"))
    if overlay.get("files_list") is not None:
        facts.files = list(overlay["files_list"])
    for item in overlay.get("config_usages") or []:
        facts.config_usages.append(
            ConfigUsage(
                file_path=str(item.get("file_path", "")),
                line_number=int(item.get("line_number", 1)),
                method_name=str(item.get("method_name", "")),
                in_loop=bool(item.get("in_loop", False)),
                snippet=str(item.get("snippet", "")),
            )
        )
    for item in overlay.get("events") or []:
        facts.events.append(
            ClassInfo(
                name=str(item.get("name", "")),
                fqcn=str(item.get("fqcn") or f"App\\Events\\{item.get('name', '')}"),
                file_path=str(item.get("file_path", "")),
                file_hash="corpus",
                line_start=1,
                line_end=int(item.get("line_end", 30)),
            )
        )
    for item in overlay.get("model_attributes") or []:
        facts.model_attribute_configs.append(
            ModelAttributeConfig(
                file_path=str(item.get("file_path", "")),
                line_number=int(item.get("line_number", 1)),
                model_name=str(item.get("model_name", "")),
                property_name=str(item.get("property_name", "")),
                values=list(item.get("values") or []),
                mapping=dict(item.get("mapping") or {}),
            )
        )
    for name, version in (overlay.get("npm_packages") or {}).items():
        facts.npm_packages[str(name)] = str(version)
    for item in overlay.get("classes") or []:
        facts.classes = [c for c in (facts.classes or []) if c.name != item.get("name")]
        facts.classes.append(_class_info(item, f"App\\{item.get('name', '')}"))
    if overlay.get("migration_changes"):
        touched = {str(item.get("file_path", "")) for item in overlay["migration_changes"]}
        facts.migration_table_changes = [
            c for c in (facts.migration_table_changes or []) if str(c.file_path) not in touched
        ]
        for item in overlay["migration_changes"]:
            facts.migration_table_changes.append(
                MigrationTableChange(
                    file_path=str(item.get("file_path", "")),
                    line_number=int(item.get("line_number", 1)),
                    table_name=str(item.get("table_name", "")),
                    operation=str(item.get("operation", "add_column")),
                column_name=item.get("column_name"),
                column_type=item.get("column_type"),
                snippet=str(item.get("snippet", "")),
                guard_signals=list(item.get("guard_signals") or []),
                )
            )
    if overlay.get("migration_indexes"):
        touched_idx = {str(item.get("file_path", "")) for item in overlay["migration_indexes"]}
        facts.migration_indexes = [
            q for q in (facts.migration_indexes or []) if str(q.file_path) not in touched_idx
        ]
    for item in overlay.get("migration_indexes") or []:
        facts.migration_indexes.append(
            MigrationIndexDefinition(
                file_path=str(item.get("file_path", "")),
                line_number=int(item.get("line_number", 1)),
                table_name=str(item.get("table_name", "")),
                columns=list(item.get("columns") or []),
                kind=str(item.get("kind", "index")),
            )
        )
    context = overlay.get("context") or {}
    if context:
        project_context = facts.project_context
        if "tenant_mode" in context:
            project_context.tenant_mode = context["tenant_mode"]
        for cap, value in (context.get("capabilities") or {}).items():
            project_context.capabilities[cap] = value
            backend_caps = getattr(project_context, "backend_capabilities", None)
            if isinstance(backend_caps, dict):
                backend_caps[cap] = value
        for key, value in context.items():
            if key in ("tenant_mode", "capabilities"):
                continue
            if hasattr(project_context, key):
                setattr(project_context, key, value)
    return facts


def build_case(tmp_root: Path, case: dict[str, Any]) -> tuple[Facts, Any, str]:
    """Write files, build facts, apply overlay. Returns (facts, metrics, project_type)."""
    _write_project(tmp_root, case.get("files") or {})
    project_info = ProjectDetector(str(tmp_root)).detect()
    facts = FactsBuilder(project_info).build()
    facts = _apply_overlay(facts, case.get("overlay") or {})
    metrics = MetricsAnalyzer().analyze(facts)
    return facts, metrics, project_info.project_type.value


def _overrides(rule, method_name: str) -> bool:
    from rules.base import Rule

    method = getattr(rule.__class__, method_name, None)
    base_method = getattr(Rule, method_name, None)
    return method is not None and method is not base_method


def _allowed_extensions(rule) -> set[str]:
    exts = getattr(rule, "regex_file_extensions", None) or [".php"]
    return {str(e).lower() if str(e).startswith(".") else f".{e}" for e in exts}


def run_rule(
    rule_id: str,
    facts: Facts,
    files: dict[str, str],
    metrics: Any = None,
    thresholds: dict[str, Any] | None = None,
) -> list:
    """Run one rule exactly as the engine dispatches it (no applicability gate).

    - type == regex: analyze_regex per extension-matching file only.
    - ast + analyze_ast override: analyze_ast per file.
    - otherwise: analyze() once.
    - non-regex rules overriding analyze_regex also get supplemental file scans.
    Applicability gating is Phase 05's domain; the corpus measures detector truth.
    """
    from core.ruleset import RuleConfig

    rule = REGISTERED_RULES[rule_id](RuleConfig(thresholds=dict(thresholds or {})))
    abstained, _ = rule.should_abstain(facts)
    if abstained:
        return []

    rule_type = str(getattr(rule, "type", "ast") or "ast").strip().lower()
    allowed = _allowed_extensions(rule)
    findings: list = []

    def scan(hook: str) -> None:
        fn = getattr(rule, hook, None)
        for rel, content in (files or {}).items():
            # Extension gate mirrors the engine's SourceFileStore matching,
            # including config dotfiles such as `.env`.
            name = rel.replace("\\", "/").split("/")[-1].lower()
            suffix = Path(rel).suffix.lower()
            if not (
                suffix in allowed
                or name in allowed
                or any(name.endswith(a) for a in allowed if a.startswith("."))
            ):
                continue
            try:
                found = fn(rel, content or "", facts, metrics)
            except TypeError:
                continue
            except Exception:
                continue
            if found:
                findings.extend(found)

    if rule_type == "regex":
        scan("analyze_regex")
    else:
        if _overrides(rule, "analyze_ast"):
            scan("analyze_ast")
        else:
            try:
                findings.extend(rule.analyze(facts, metrics))
            except Exception:
                pass
        if not _overrides(rule, "analyze_ast") and _overrides(rule, "analyze_regex"):
            scan("analyze_regex")
    return findings


def run_engine(rule_ids: list[str], facts: Facts, metrics: Any, project_type: str):
    engine = create_engine(ruleset=Ruleset(), selected_rules=list(rule_ids))
    return engine.run(facts, metrics, project_type)
