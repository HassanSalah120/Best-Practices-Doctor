"""Indexed, safe, scan-scoped source access for file-based rules."""

from __future__ import annotations

import threading
from collections import OrderedDict, defaultdict
from pathlib import Path

from core.path_utils import normalize_rel_path


_SHARED_CACHE_MAX_ENTRIES = 1024
_SHARED_CACHE_LOCK = threading.RLock()
_SHARED_TEXT_CACHE: OrderedDict[tuple[str, int, int], tuple[str, bool]] = OrderedDict()


def _read_versioned_text_with_status(
    resolved_path: str,
    mtime_ns: int,
    size: int,
) -> tuple[str, bool, bool]:
    """Read one immutable filesystem version.

    ``mtime_ns`` and ``size`` are cache-key evidence, so edits are visible
    without globally clearing the cache between scans.

    Returns ``(text, cache_hit, read_ok)`` so scan telemetry can distinguish
    physical reads from reuse across the facts, metrics, and rule phases.
    """
    key = (resolved_path, int(mtime_ns), int(size))
    with _SHARED_CACHE_LOCK:
        cached = _SHARED_TEXT_CACHE.get(key)
        if cached is not None:
            _SHARED_TEXT_CACHE.move_to_end(key)
            text, read_ok = cached
            return text, True, read_ok

    try:
        # utf-8-sig accepts ordinary UTF-8 and strips a leading BOM when
        # Windows-oriented editors emit one.
        value = (
            Path(resolved_path).read_text(encoding="utf-8-sig", errors="replace"),
            True,
        )
    except OSError:
        value = ("", False)

    with _SHARED_CACHE_LOCK:
        # Another worker may have completed the same read while this worker was
        # outside the lock. Reuse that authoritative cached value if so.
        cached = _SHARED_TEXT_CACHE.get(key)
        if cached is not None:
            _SHARED_TEXT_CACHE.move_to_end(key)
            text, read_ok = cached
            return text, True, read_ok
        _SHARED_TEXT_CACHE[key] = value
        _SHARED_TEXT_CACHE.move_to_end(key)
        while len(_SHARED_TEXT_CACHE) > _SHARED_CACHE_MAX_ENTRIES:
            _SHARED_TEXT_CACHE.popitem(last=False)
    text, read_ok = value
    return text, False, read_ok


def read_text_cached_with_status(
    path: str | Path,
    *,
    max_size_bytes: int = 8 * 1024 * 1024,
) -> tuple[str, bool, bool]:
    """Return cached text plus shared-cache and filesystem-read status."""
    candidate = Path(path)
    try:
        resolved = candidate.resolve()
        stat = resolved.stat()
    except OSError:
        return "", False, False
    if max_size_bytes and stat.st_size > max(0, int(max_size_bytes)):
        return "", False, False
    return _read_versioned_text_with_status(
        str(resolved),
        int(stat.st_mtime_ns),
        int(stat.st_size),
    )


def read_text_cached(path: str | Path, *, max_size_bytes: int = 8 * 1024 * 1024) -> str:
    """Share bounded text reads across cross-file rules and rule instances."""
    text, _cache_hit, _read_ok = read_text_cached_with_status(
        path,
        max_size_bytes=max_size_bytes,
    )
    return text


def normalize_extensions(raw_extensions: object, defaults: tuple[str, ...]) -> set[str]:
    values = raw_extensions or defaults
    if isinstance(values, str):
        values = (values,)
    normalized: set[str] = set()
    for raw in values:
        extension = str(raw or "").strip().lower()
        if not extension:
            continue
        normalized.add(extension if extension.startswith(".") else f".{extension}")
    return normalized or set(defaults)


class SourceFileStore:
    """Read inventoried text sources once and pre-index candidates by extension."""

    def __init__(
        self,
        project_path: str,
        files: list[str],
        test_files: list[str] | None = None,
        *,
        max_file_size_bytes: int = 8 * 1024 * 1024,
    ):
        self.root = Path(project_path or ".").resolve()
        self._files = self._dedupe(files)
        self._test_files = self._dedupe(test_files or [])
        self._allowed = frozenset(self._dedupe([*self._files, *self._test_files]))
        self._max_file_size_bytes = max(0, int(max_file_size_bytes or 0))
        self._cache: dict[str, str] = {}
        self._lock = threading.RLock()
        self._by_suffix: dict[str, list[str]] = defaultdict(list)
        for rel_path in self._dedupe([*self._files, *self._test_files]):
            lower = rel_path.lower()
            suffix = Path(lower).suffix
            if suffix:
                self._by_suffix[suffix].append(rel_path)
            # pathlib treats names such as `.env` as extensionless. Index the
            # semantic extension explicitly so rules requesting `.env` see it.
            if Path(lower).name == ".env" or Path(lower).name.startswith(".env."):
                self._by_suffix[".env"].append(rel_path)
        self._stats = {
            "candidate_files": len(self._files),
            "candidate_test_files": len(self._test_files),
            "disk_reads": 0,
            "shared_cache_hits": 0,
            "cache_hits": 0,
            "read_failures": 0,
            "rejected_paths": 0,
            "files_over_size_limit": 0,
            "bytes_read": 0,
            "bytes_served": 0,
        }

    @staticmethod
    def _dedupe(paths: list[str]) -> list[str]:
        return list(
            dict.fromkeys(
                rel
                for raw in paths
                if (rel := normalize_rel_path(str(raw or "")).strip("/"))
            ),
        )

    def paths_for_extensions(self, extensions: set[str], *, include_tests: bool = False) -> list[str]:
        allowed = {str(ext or "").lower() for ext in extensions if ext}
        if not allowed:
            return []
        pool = self._dedupe([*self._files, *self._test_files]) if include_tests else self._files
        # Use the index for both ordinary and semantic extensions (`.env`),
        # then add explicit suffix matches for compound extensions such as
        # `.blade.php` and `.env.example`.
        eligible = {path for ext in allowed for path in self._by_suffix.get(ext, [])}
        compound = {ext for ext in allowed if ext.count(".") > 1}
        if compound:
            eligible.update(
                path for path in pool if any(path.lower().endswith(ext) for ext in compound)
            )
        return [path for path in pool if path in eligible]

    def read(self, rel_path: str) -> str:
        normalized = normalize_rel_path(str(rel_path or "")).strip("/")
        if not normalized:
            return ""
        with self._lock:
            if normalized in self._cache:
                self._stats["cache_hits"] += 1
                return self._cache[normalized]
            if normalized not in self._allowed:
                self._stats["rejected_paths"] += 1
                return ""
        candidate = (self.root / Path(normalized)).resolve()
        try:
            candidate.relative_to(self.root)
            if self._max_file_size_bytes and candidate.stat().st_size > self._max_file_size_bytes:
                with self._lock:
                    self._stats["files_over_size_limit"] += 1
                    self._cache[normalized] = ""
                return ""
        except (OSError, ValueError):
            with self._lock:
                self._stats["read_failures"] += 1
            return ""

        text, shared_cache_hit, read_ok = read_text_cached_with_status(
            candidate,
            max_size_bytes=self._max_file_size_bytes,
        )
        encoded_size = len(text.encode("utf-8", errors="replace")) if read_ok else 0
        with self._lock:
            self._cache[normalized] = text
            if not read_ok:
                self._stats["read_failures"] += 1
            elif shared_cache_hit:
                self._stats["shared_cache_hits"] += 1
            else:
                self._stats["disk_reads"] += 1
                self._stats["bytes_read"] += encoded_size
            self._stats["bytes_served"] += encoded_size
        return text

    def stats(self) -> dict[str, int]:
        with self._lock:
            return dict(self._stats)
