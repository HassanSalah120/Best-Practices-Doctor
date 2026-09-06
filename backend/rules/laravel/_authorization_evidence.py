"""Shared structural authorization evidence for file-backed Laravel rules."""

from __future__ import annotations

from rules.laravel._inertia_helpers import route_targets_controller_file
from rules.laravel._route_helpers import middleware_bases
from schemas.facts import Facts


_AUTHORIZATION_MIDDLEWARE = {
    "admin",
    "role",
    "permission",
    "can",
    "signed",
    "signature",
    "internal-key",
    "api-key",
}


def route_has_explicit_authorization(
    facts: Facts,
    file_path: str,
    method_name: str,
) -> bool:
    """Return true when a matching route has explicit authorization middleware.

    Authentication alone is intentionally insufficient. The route must carry a
    policy/ability, role/permission, privileged boundary, signature, or
    equivalent internal-key signal.
    """
    normalized_method = str(method_name or "").lower()
    for route in getattr(facts, "routes", []) or []:
        action = str(getattr(route, "action", "") or "").lower()
        if action and action != normalized_method:
            continue
        if not route_targets_controller_file(route, file_path, facts):
            continue
        if middleware_bases(route.middleware or []) & _AUTHORIZATION_MIDDLEWARE:
            return True
    return False
