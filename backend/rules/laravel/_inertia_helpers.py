"""Shared helpers for Inertia-related rules."""

import contextlib
import json
import os
import re
import threading
import weakref
from collections import OrderedDict
from pathlib import Path

from core.source_store import read_text_cached
from rules.laravel._route_helpers import is_api_route_file, is_web_route_file
from schemas.facts import Facts, MethodInfo, RouteInfo

_INERTIA_RENDER = re.compile(r"Inertia::render\s*\(", re.IGNORECASE)
_ROUTE_TARGET_CACHE_LOCK = threading.Lock()
_ROUTE_TARGET_CACHE: OrderedDict[
    int,
    tuple[
        weakref.ReferenceType[Facts],
        tuple[int, ...],
        dict[int, str | None],
    ],
] = OrderedDict()
_ROUTE_TARGET_CACHE_SIZE = 8


def is_inertia_project(facts: Facts, file_path: str | None = None) -> bool:
    """
    Returns True if the project appears to use Inertia.js.
    Checks:
    1. Facts project_type indicates Inertia
    2. composer.json contains inertiajs/inertia-laravel
    3. package.json contains @inertiajs/react or @inertiajs/vue
    4. Any scanned file contains Inertia::render(
    """
    if facts and facts.project_context:
        project_type = (facts.project_context.project_type or "").strip().lower()
        if project_type in ("laravel_inertia_react", "laravel_inertia_vue"):
            return True

    project_path = (facts.project_path if facts else "") or "."

    composer_path = os.path.join(project_path, "composer.json")
    if os.path.isfile(composer_path):
        try:
            with open(composer_path, encoding="utf-8", errors="ignore") as f:
                data = json.load(f)
            for section in ("require", "require-dev"):
                deps = data.get(section, {})
                if "inertiajs/inertia-laravel" in deps:
                    return True
        except Exception:
            pass

    for pkg_file in ("package.json", "frontend/package.json", "resources/js/package.json"):
        pkg_path = os.path.join(project_path, pkg_file)
        if os.path.isfile(pkg_path):
            try:
                with open(pkg_path, encoding="utf-8", errors="ignore") as f:
                    data = json.load(f)
                for section in ("dependencies", "devDependencies"):
                    deps = data.get(section, {})
                    if any(pkg in deps for pkg in ("@inertiajs/react", "@inertiajs/vue")):
                        return True
            except Exception:
                pass

    if file_path:
        candidate = Path(file_path)
        if not candidate.is_absolute():
            candidate = Path(project_path) / candidate
        if _INERTIA_RENDER.search(read_text_cached(candidate)):
            return True

    return False


def extract_method_source(content: str, line_start: int, line_end: int) -> str:
    """
    Extract method source from full file content using line boundaries.
    line_start and line_end are 1-indexed (matching MethodInfo).
    """
    lines = content.split("\n")
    start = max(0, line_start - 1)
    end = min(len(lines), line_end)
    return "\n".join(lines[start:end])


def read_method_source(facts: Facts, method: MethodInfo) -> str:
    """Read a method body from either a project-relative or absolute fact path."""
    raw_path = str(method.file_path or "").strip()
    if not raw_path:
        return ""

    path = Path(raw_path)
    if not path.is_absolute():
        path = Path(str(getattr(facts, "project_path", "") or ".")) / path
    content = read_text_cached(path)
    if not content:
        return ""
    return extract_method_source(content, method.line_start, method.line_end)


def route_targets_controller_file(route: RouteInfo, controller_file: str, facts: Facts) -> bool:
    """Return True when a route handler resolves to the current controller file.

    Route declarations often use imported short names like `InventoryController::class`.
    Matching only by basename makes `Api\\InventoryController` collide with
    `Clinic\\InventoryController`. Prefer import/class facts and fall back to
    basename matching only when that class name is unique in the project.
    """
    cached_targets = _cached_route_target_files(facts)
    route_identity = id(route)
    if route_identity in cached_targets:
        cached_target = cached_targets[route_identity]
        if cached_target:
            return _same_path(
                cached_target,
                _normalize_path(controller_file),
            )
        if (getattr(facts, "classes", []) or []) or (
            getattr(facts, "methods", []) or []
        ):
            return False
        # Partial unit fixtures may intentionally provide only route facts.
        # Preserve the original unique-basename fallback in that case.

    route_controller = str(route.controller or "").strip().strip("\\")
    if not route_controller and "@" in str(route.action or ""):
        route_controller = str(route.action or "").rsplit("@", 1)[0].strip().strip("\\")
    if not route_controller:
        return False

    normalized_file = _normalize_path(controller_file)
    class_infos = list(getattr(facts, "classes", []) or [])
    current_classes = [
        cls for cls in class_infos
        if _same_path(_normalize_path(str(getattr(cls, "file_path", "") or "")), normalized_file)
    ]
    if not current_classes:
        # No class facts available — fall back to basename matching
        # between the route's controller name and the file name.
        route_basename = route_controller.split("\\")[-1].lower()
        file_basename = normalized_file.rsplit("/", 1)[-1].rsplit(".", 1)[0].lower()
        route_stem = route_basename.removesuffix("controller")
        file_stem = file_basename.removesuffix("controller")
        return bool(route_stem and route_stem == file_stem)

    route_fqcn = _resolve_route_controller_fqcn(route, facts, route_controller)
    if route_fqcn:
        route_fqcn_low = route_fqcn.lower().strip("\\")
        return any(str(getattr(cls, "fqcn", "") or "").lower().strip("\\") == route_fqcn_low for cls in current_classes)

    route_basename = route_controller.split("\\")[-1].lower()
    matching_classes = [
        cls for cls in class_infos
        if str(getattr(cls, "name", "") or "").lower() == route_basename
    ]
    if len(matching_classes) == 1:
        return _same_path(_normalize_path(str(getattr(matching_classes[0], "file_path", "") or "")), normalized_file)

    return False


def _route_target_cache_signature(facts: Facts) -> tuple[int, ...]:
    collections = [
        getattr(facts, "routes", []) or [],
        getattr(facts, "classes", []) or [],
        getattr(facts, "controllers", []) or [],
        getattr(facts, "methods", []) or [],
        getattr(facts, "use_imports", []) or [],
    ]
    signature: list[int] = []
    for items in collections:
        signature.extend(
            [
                id(items),
                len(items),
                id(items[0]) if items else 0,
                id(items[-1]) if items else 0,
            ],
        )
    return tuple(signature)


def _cached_route_target_files(facts: Facts) -> dict[int, str | None]:
    """Return a bounded per-Facts route-to-controller lookup.

    Regex and AST rules call ``route_targets_controller_file`` once per source
    file.  Caching the shared route join avoids repeating class/import scans
    millions of times while keeping cache lifetime tied to the Facts object.
    """
    cache_key = id(facts)
    signature = _route_target_cache_signature(facts)
    with _ROUTE_TARGET_CACHE_LOCK:
        cached = _ROUTE_TARGET_CACHE.get(cache_key)
        if (
            cached is not None
            and cached[0]() is facts
            and cached[1] == signature
        ):
            _ROUTE_TARGET_CACHE.move_to_end(cache_key)
            return cached[2]

    routes = list(getattr(facts, "routes", []) or [])
    targets: dict[int, str | None] = {id(route): None for route in routes}
    for (controller_file, _action), matched_routes in index_routes_by_controller_method(
        facts,
    ).items():
        for matched_route in matched_routes:
            targets[id(matched_route)] = controller_file

    def expire(reference: weakref.ReferenceType[Facts]) -> None:
        with _ROUTE_TARGET_CACHE_LOCK:
            current = _ROUTE_TARGET_CACHE.get(cache_key)
            if current is not None and current[0] is reference:
                _ROUTE_TARGET_CACHE.pop(cache_key, None)

    reference = weakref.ref(facts, expire)
    with _ROUTE_TARGET_CACHE_LOCK:
        _ROUTE_TARGET_CACHE[cache_key] = (reference, signature, targets)
        _ROUTE_TARGET_CACHE.move_to_end(cache_key)
        while len(_ROUTE_TARGET_CACHE) > _ROUTE_TARGET_CACHE_SIZE:
            _ROUTE_TARGET_CACHE.popitem(last=False)
    return targets


def is_api_route(route: RouteInfo) -> bool:
    return is_api_route_file(route)


def is_web_route(route: RouteInfo) -> bool:
    return is_web_route_file(route)


def route_action_name(route: RouteInfo) -> str:
    action = str(route.action or "").strip()
    if "@" in action:
        action = action.rsplit("@", 1)[-1]
    if not action or action.lower().endswith("controller"):
        return "__invoke"
    return action


def route_targets_method(route: RouteInfo, method: MethodInfo, facts: Facts) -> bool:
    if str(method.name or "").lower() != route_action_name(route).lower():
        return False
    return route_targets_controller_file(route, str(method.file_path or ""), facts)


def index_routes_by_controller_method(
    facts: Facts,
) -> dict[tuple[str, str], list[RouteInfo]]:
    """Resolve every route target once and index it by controller file + method.

    Several cross-file security rules need the same route/controller join.  The
    old implementation repeated ``route_targets_controller_file`` for every
    route/controller or route/method pair.  On large applications that becomes
    cubic in practice because the resolver itself scans class and import facts.
    This index performs three linear setup passes and one constant-time lookup
    per route.
    """
    class_infos = list(getattr(facts, "classes", []) or [])
    if not class_infos:
        class_infos = list(getattr(facts, "controllers", []) or [])

    files_by_fqcn: dict[str, set[str]] = {}
    files_by_name: dict[str, set[str]] = {}
    files_by_stem: dict[str, set[str]] = {}

    def add_class_target(item: object) -> None:
        file_path = str(getattr(item, "file_path", "") or "").strip()
        if not file_path:
            return
        fqcn = str(
            getattr(item, "fqcn", "")
            or getattr(item, "class_fqcn", "")
            or "",
        ).strip().strip("\\").lower()
        name = str(
            getattr(item, "name", "")
            if not isinstance(item, MethodInfo)
            else getattr(item, "class_name", "")
        ).strip().lower()
        if fqcn:
            files_by_fqcn.setdefault(fqcn, set()).add(file_path)
        if name:
            files_by_name.setdefault(name, set()).add(file_path)
        stem = Path(file_path).stem.lower().removesuffix("controller")
        if stem:
            files_by_stem.setdefault(stem, set()).add(file_path)

    for cls in class_infos:
        add_class_target(cls)
    # Lightweight fixtures and parser fallbacks may contain method facts
    # without a parallel ClassInfo.  Method ownership is still sufficient to
    # resolve an unambiguous route controller.
    for method in getattr(facts, "methods", []) or []:
        add_class_target(method)

    imports_by_route_file: dict[tuple[str, str], str] = {}
    for item in getattr(facts, "use_imports", []) or []:
        route_file = _normalize_path(str(getattr(item, "file_path", "") or ""))
        fqcn = str(getattr(item, "fqcn", "") or "").strip().strip("\\")
        alias = (
            str(getattr(item, "alias", "") or "").strip()
            or fqcn.split("\\")[-1]
        )
        if route_file and fqcn and alias:
            imports_by_route_file[(route_file, alias.lower())] = fqcn.lower()

    indexed: dict[tuple[str, str], list[RouteInfo]] = {}
    for route in getattr(facts, "routes", []) or []:
        controller = str(getattr(route, "controller", "") or "").strip().strip("\\")
        action_text = str(getattr(route, "action", "") or "").strip()
        if not controller and "@" in action_text:
            controller = action_text.rsplit("@", 1)[0].strip().strip("\\")
        if controller.lower().endswith("::class"):
            controller = controller[:-7].strip().strip("\\")
        if not controller:
            continue

        candidate_files: set[str] = set()
        controller_low = controller.lower()
        if "\\" in controller:
            candidate_files.update(files_by_fqcn.get(controller_low, set()))
            if not candidate_files:
                suffix = f"\\{controller_low}"
                partial_matches = [
                    files
                    for fqcn, files in files_by_fqcn.items()
                    if fqcn.endswith(suffix)
                ]
                if len(partial_matches) == 1:
                    candidate_files.update(partial_matches[0])
        else:
            alias_low = controller.split("\\")[-1].lower()
            route_file = _normalize_path(str(getattr(route, "file_path", "") or ""))
            imported_fqcn = imports_by_route_file.get((route_file, alias_low), "")
            if imported_fqcn:
                candidate_files.update(files_by_fqcn.get(imported_fqcn, set()))
            if not candidate_files:
                candidate_files.update(files_by_name.get(alias_low, set()))
            if not candidate_files:
                candidate_files.update(
                    files_by_stem.get(alias_low.removesuffix("controller"), set()),
                )

        # Ambiguous short controller names must not be guessed.  This preserves
        # the resolver's existing false-positive protection for modular apps.
        if len(candidate_files) != 1:
            continue
        controller_file = next(iter(candidate_files))
        key = (
            _normalize_path(controller_file).strip("/"),
            route_action_name(route).lower(),
        )
        indexed.setdefault(key, []).append(route)

    return indexed


def resolve_route_method(route: RouteInfo, facts: Facts) -> MethodInfo | None:
    matches = [
        method
        for method in (facts.methods or [])
        if route_targets_method(route, method, facts)
    ]
    return matches[0] if len(matches) == 1 else None


def _resolve_route_controller_fqcn(
    route: RouteInfo,
    facts: Facts,
    controller_reference: str | None = None,
) -> str:
    controller = str(controller_reference or route.controller or "").strip().strip("\\")
    if not controller:
        return ""
    if "\\" in controller:
        return controller

    route_file = _normalize_path(str(route.file_path or ""))
    alias = controller.split("\\")[-1]
    alias_low = alias.lower()
    for item in getattr(facts, "use_imports", []) or []:
        if not _same_path(_normalize_path(str(getattr(item, "file_path", "") or "")), route_file):
            continue
        import_alias = str(getattr(item, "alias", "") or "").strip() or str(getattr(item, "fqcn", "") or "").split("\\")[-1]
        if import_alias.lower() == alias_low:
            return str(getattr(item, "fqcn", "") or "").strip("\\")

    return ""


def _normalize_path(path: str) -> str:
    normalized = (path or "").replace("\\", "/").lower()
    with contextlib.suppress(Exception):
        return os.path.normpath(path).replace("\\", "/").lower()
    return normalized


def _same_path(left: str, right: str) -> bool:
    left_norm = (left or "").strip("/")
    right_norm = (right or "").strip("/")
    return (
        left_norm == right_norm
        or left_norm.endswith(f"/{right_norm}")
        or right_norm.endswith(f"/{left_norm}")
    )
