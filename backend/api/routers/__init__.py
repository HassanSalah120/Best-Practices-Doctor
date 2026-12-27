"""Sub-routers for API endpoints."""

from .agent_rules_router import agent_rules_router
from .ai_router import ai_router
from .baseline_router import baseline_router
from .fix_router import fix_router
from .history_router import history_router
from .incremental_router import incremental_router
from .ruleset_router import ruleset_router
from .scan_router import scan_router
from .suppression_router import suppression_router

__all__ = [
    "agent_rules_router",
    "ai_router",
    "baseline_router",
    "fix_router",
    "history_router",
    "incremental_router",
    "ruleset_router",
    "scan_router",
    "suppression_router",
]
