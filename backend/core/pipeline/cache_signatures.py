"""Stable signatures for configuration-dependent pipeline cache entries."""

from __future__ import annotations

import hashlib
import inspect
import json
from pathlib import Path
from typing import Any


def stable_signature(value: Any, length: int = 24) -> str:
    if hasattr(value, "model_dump"):
        value = value.model_dump(mode="json")
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:length]


def implementation_signature(objects: list[Any], length: int = 24) -> str:
    """Hash loaded implementations so result caches cannot outlive rule edits."""
    sources: list[tuple[str, str, str]] = []
    for value in objects:
        if inspect.ismodule(value):
            target = value
            module = str(getattr(value, "__name__", "") or "")
            qualname = module
        elif inspect.isclass(value) or inspect.isfunction(value) or inspect.ismethod(value):
            target = value
            module = str(getattr(value, "__module__", "") or "")
            qualname = str(getattr(value, "__qualname__", "") or "")
        else:
            target = type(value)
            module = str(getattr(target, "__module__", "") or "")
            qualname = str(getattr(target, "__qualname__", "") or "")
        try:
            source = inspect.getsource(target)
        except (OSError, TypeError):
            source = repr(target)
        sources.append((module, qualname, source))
    return stable_signature(sorted(sources), length=length)


def source_tree_signature(root: str | Path, length: int = 24) -> str:
    """Hash Python sources beneath a package so helper edits invalidate caches."""
    base = Path(root).resolve()
    digest = hashlib.sha256()
    if not base.is_dir():
        return digest.hexdigest()[:length]
    for path in sorted(base.rglob("*.py"), key=lambda item: item.as_posix().lower()):
        if "__pycache__" in path.parts:
            continue
        try:
            digest.update(path.relative_to(base).as_posix().encode("utf-8", errors="replace"))
            digest.update(path.read_bytes())
        except OSError:
            continue
    return digest.hexdigest()[:length]
