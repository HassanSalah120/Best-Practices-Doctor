"""Ruleset configuration and metadata routes."""

from __future__ import annotations

import os
from pathlib import Path

from fastapi import APIRouter, HTTPException, Response

from api.common import ActiveRulesetProfileRequest, handle_api_error
from core.ruleset import Ruleset

ruleset_router = APIRouter()


@ruleset_router.get("/ruleset")
async def get_ruleset():
    """Get the current ruleset configuration."""
    try:
        return Ruleset.load_default().model_dump()
    except Exception as e:
        handle_api_error(e, "Failed to load ruleset")


@ruleset_router.get("/rulesets")
async def list_rulesets():
    """List available ruleset profiles and the active one."""
    try:
        from core.app_settings import get_active_ruleset_profile
        from core.ruleset_profiles import list_profiles

        profiles = list_profiles()
        active = get_active_ruleset_profile(default="balanced")
        if active not in profiles and profiles:
            # If settings points to a missing profile, report a safe default.
            active = profiles[0]
        return {"profiles": profiles, "active_profile": active}
    except Exception as e:
        handle_api_error(e, "Failed to list rulesets")


@ruleset_router.get("/rulesets/{name}")
async def get_ruleset_profile_yaml(name: str):
    """Get raw YAML for a ruleset profile."""
    try:
        from core.ruleset_profiles import read_profile_yaml

        yml = read_profile_yaml(name)
        if yml is None:
            raise HTTPException(status_code=404, detail=f"Ruleset profile not found: {name}")
        return Response(content=yml, media_type="text/yaml; charset=utf-8")
    except Exception as e:
        handle_api_error(e, f"Failed to read ruleset profile '{name}'")


@ruleset_router.put("/rulesets/active")
async def set_active_ruleset_profile(req: ActiveRulesetProfileRequest):
    """Set the active ruleset profile (persisted in app data settings.json)."""
    try:
        from core.app_settings import set_active_ruleset_profile
        from core.ruleset_profiles import list_profiles

        name = (req.name or "").strip().lower()
        profiles = list_profiles()
        if name not in profiles:
            raise HTTPException(status_code=400, detail=f"Unknown ruleset profile: {name}")
        set_active_ruleset_profile(name)
        return {"active_profile": name, "profiles": profiles}
    except Exception as e:
        handle_api_error(e, f"Failed to set active ruleset profile to '{req.name}'")


@ruleset_router.put("/ruleset")
async def update_ruleset(ruleset_data: dict):
    """Update and save the default ruleset."""
    try:
        # Validate
        ruleset = Ruleset(**ruleset_data)

        # Save (user-scoped). In Tauri runtime the sidecar gets `BPD_APP_DATA_DIR`,
        # so persist edits there instead of the current working directory.
        app_data_dir = os.environ.get("BPD_APP_DATA_DIR")
        if app_data_dir:
            out_path = Path(app_data_dir) / "ruleset.yaml"
            out_path.parent.mkdir(parents=True, exist_ok=True)
            ruleset.save(out_path)
        else:
            ruleset.save_default()

        return {"status": "updated", "ruleset": ruleset.model_dump()}
    except Exception as e:
        handle_api_error(e, "Invalid ruleset", status_code=400)


@ruleset_router.get("/rules/metadata")
async def get_rule_metadata():
    """Get rule metadata grouped by layer and category for advanced profile configuration."""
    try:
        from core.rule_metadata import get_rules_grouped_for_ui
        return get_rules_grouped_for_ui()
    except Exception as e:
        handle_api_error(e, "Failed to load rule metadata")
