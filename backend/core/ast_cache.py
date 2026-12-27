"""
AST Cache Manager

Caches parsed AST trees to avoid re-parsing unchanged files.
Uses Tree-sitter for parsing and stores results in a persistent cache.
"""

from __future__ import annotations

import contextlib
import logging
import os
import pickle
import threading
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from core.hashing import fast_hash_hex

logger = logging.getLogger(__name__)

try:
    from diskcache import Cache as DiskCache  # type: ignore

    DISKCACHE_AVAILABLE = True
except Exception:
    DiskCache = None
    DISKCACHE_AVAILABLE = False

# Tree-sitter imports
try:
    import tree_sitter_javascript as tsjs
    import tree_sitter_php as tsphp
    import tree_sitter_python as tspython
    import tree_sitter_typescript as tsts
    from tree_sitter import Language, Parser, Tree

    TREE_SITTER_AVAILABLE = True
except ImportError:
    TREE_SITTER_AVAILABLE = False
    Language = None
    Parser = None
    Tree = None


@dataclass
class CachedAST:
    """Persistent parse metadata and source bytes for a single file."""
    path: str  # Relative path
    language: str
    content_hash: str
    # Tree-sitter Trees are not safely portable/serializable. Persistent cache
    # entries retain source bytes and parse metadata; actual Tree reuse is
    # provided by the bounded in-process cache below.
    tree_bytes: bytes = b""
    parsed_at: datetime = field(default_factory=datetime.now)
    parse_time_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "language": self.language,
            "content_hash": self.content_hash,
            "tree_bytes_size": len(self.tree_bytes),
            "parsed_at": self.parsed_at.isoformat(),
            "parse_time_ms": self.parse_time_ms,
        }


class ASTCacheManager:
    """
    Manages AST parsing cache for improved performance.

    Features:
    - Reuse parsed AST trees by content hash within the current process
    - Persist parse metadata/source fingerprints across sessions
    - Support for Python, PHP, JavaScript, TypeScript
    - Never misreport source re-parsing as a Tree cache hit

    Usage:
        cache = ASTCacheManager(project_path)

        # Get or parse AST
        tree, cached = cache.get_or_parse(file_path, content, language)

        # Clear cache
        cache.clear_cache()
    """

    CACHE_DIR = "ast_cache"
    CACHE_FILE = "ast_cache.pkl"

    # Language mapping
    LANGUAGE_MAP = {
        ".py": "python",
        ".php": "php",
        ".js": "javascript",
        ".jsx": "javascript",
        ".mjs": "javascript",
        ".cjs": "javascript",
        ".ts": "typescript",
        ".tsx": "tsx",
        ".mts": "typescript",
        ".cts": "typescript",
    }

    def __init__(self, project_path: str | Path | None = None):
        self.project_path = Path(project_path).resolve() if project_path else None
        self.cache: dict[str, CachedAST] = {}
        self._parsers: dict[str, Parser] = {}
        self._languages: dict[str, Language] = {}
        self._tree_cache: dict[tuple[str, str, str], Any] = {}
        self._tree_cache_order: list[tuple[str, str, str]] = []
        self._tree_cache_limit = max(1, int(os.environ.get("BPD_AST_MEMORY_CACHE_SIZE", "256") or 256))
        self._parser_lock = threading.RLock()
        self._runtime_stats = {
            "memory_tree_hits": 0,
            "persistent_metadata_hits": 0,
            "parses": 0,
            "parse_failures": 0,
        }
        self._disk_cache = None
        self._initialized = False
        self._load_cache()

    def _get_cache_path(self) -> Path:
        """Get the cache file path."""
        app_data = os.environ.get("BPD_APP_DATA_DIR")
        if app_data:
            cache_dir = Path(app_data) / self.CACHE_DIR
        else:
            cache_dir = Path.home() / ".bpd" / self.CACHE_DIR

        cache_dir.mkdir(parents=True, exist_ok=True)

        # Use project hash if available
        if self.project_path:
            project_hash = fast_hash_hex(str(self.project_path), 16)
            return cache_dir / f"{project_hash}.pkl"

        return cache_dir / self.CACHE_FILE

    def _load_cache(self) -> None:
        """Load cache from disk."""
        if DISKCACHE_AVAILABLE and DiskCache is not None:
            try:
                cache_path = self._get_cache_path()
                cache_dir = cache_path.with_suffix("")
                self._disk_cache = DiskCache(str(cache_dir))
                self.cache = self._disk_cache
                self._strip_legacy_source_payloads()
                return
            except (OSError, KeyError, ValueError) as exc:
                logger.debug("Could not initialize DiskCache at %s: %s", cache_dir, exc)
                self._disk_cache = None
            except Exception as exc:
                logger.warning("Unexpected failure initializing DiskCache: %s", exc)
                self._disk_cache = None

        cache_path = self._get_cache_path()

        if cache_path.exists():
            try:
                with open(cache_path, "rb") as f:
                    self.cache = pickle.load(f)
                self._strip_legacy_source_payloads()
            except (pickle.PickleError, EOFError, OSError) as exc:
                logger.debug("Corrupted or unreadable AST cache at %s: %s", cache_path, exc)
                self.cache = {}
            except Exception as exc:
                logger.warning("Unexpected error loading AST cache at %s: %s", cache_path, exc)
                self.cache = {}

    def _strip_legacy_source_payloads(self) -> None:
        """Remove source bytes written by older metadata-cache versions."""
        try:
            for key in list(self.cache):
                cached = self.cache[key]
                if isinstance(cached, CachedAST) and cached.tree_bytes:
                    cached.tree_bytes = b""
                    self.cache[key] = cached
        except Exception as exc:
            # A cache implementation failure must never stop analysis.
            logger.debug("Error stripping legacy source payloads from AST cache: %s", exc)
            return

    def _save_cache(self) -> None:
        """Save cache to disk."""
        if self._disk_cache is not None:
            # DiskCache persists eagerly.
            return

        cache_path = self._get_cache_path()
        self._strip_legacy_source_payloads()

        tmp_path = cache_path.with_suffix(
            f".{os.getpid()}-{threading.get_ident()}.tmp",
        )
        try:
            with open(tmp_path, "wb") as f:
                pickle.dump(self.cache, f)
            tmp_path.replace(cache_path)
        except (pickle.PickleError, OSError) as exc:
            logger.debug("Failed writing AST cache to %s: %s", cache_path, exc)
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)
        except Exception as exc:
            logger.warning("Unexpected error saving AST cache to %s: %s", cache_path, exc)
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)

    def _init_parsers(self) -> None:
        """Initialize Tree-sitter parsers."""
        if self._initialized or not TREE_SITTER_AVAILABLE:
            return

        try:
            # Python
            self._languages["python"] = Language(tspython.language())
            self._parsers["python"] = Parser(self._languages["python"])

            # PHP
            self._languages["php"] = Language(tsphp.language())
            self._parsers["php"] = Parser(self._languages["php"])

            # JavaScript
            self._languages["javascript"] = Language(tsjs.language())
            self._parsers["javascript"] = Parser(self._languages["javascript"])

            # TypeScript
            self._languages["typescript"] = Language(tsts.language_typescript())
            self._parsers["typescript"] = Parser(self._languages["typescript"])

            # TSX
            self._languages["tsx"] = Language(tsts.language_tsx())
            self._parsers["tsx"] = Parser(self._languages["tsx"])

            self._initialized = True
        except Exception as e:
            import logging
            logging.warning(f"Failed to initialize Tree-sitter parsers: {e}")

    def _get_language(self, file_path: str) -> str | None:
        """Get language from file extension."""
        ext = Path(file_path).suffix.lower()
        return self.LANGUAGE_MAP.get(ext)

    def _compute_hash(self, content: str | bytes) -> str:
        """Compute a stable fast content hash."""
        return fast_hash_hex(content, 32)

    def get_or_parse(
        self,
        file_path: str,
        content: str | bytes,
        language: str | None = None,
    ) -> tuple[Any | None, bool]:
        """
        Get cached AST or parse the file.

        Args:
            file_path: Relative file path
            content: File content
            language: Language override (auto-detected if None)

        Returns:
            (tree, was_cached) - tree is None if parsing failed
        """
        if not TREE_SITTER_AVAILABLE:
            return (None, False)

        self._init_parsers()

        # Detect language
        if not language:
            language = self._get_language(file_path)

        if not language or language not in self._parsers:
            return (None, False)

        # Compute content hash
        content_hash = self._compute_hash(content)

        # Reuse a real Tree only inside this process. Persistent entries cannot
        # serialize Tree objects and therefore must never report a tree hit.
        cache_key = file_path
        tree_key = (cache_key, language, content_hash)
        with self._parser_lock:
            memory_tree = self._tree_cache.get(tree_key)
            if memory_tree is not None:
                self._runtime_stats["memory_tree_hits"] += 1
                return (memory_tree, True)

        if cache_key in self.cache:
            cached = self.cache[cache_key]
            if (
                isinstance(cached, CachedAST)
                and cached.content_hash == content_hash
                and cached.language == language
            ):
                self._runtime_stats["persistent_metadata_hits"] += 1

        # Parse the file
        import time
        start = time.perf_counter()

        try:
            parser = self._parsers.get(language)
            if not parser:
                return (None, False)

            if isinstance(content, str):
                content = content.encode("utf-8")

            # Parser instances are manager-scoped and protected because native
            # Tree-sitter parser objects are not guaranteed to be thread-safe.
            with self._parser_lock:
                tree = parser.parse(content)

            parse_time_ms = (time.perf_counter() - start) * 1000

            # Cache the result
            cached = CachedAST(
                path=file_path,
                language=language,
                content_hash=content_hash,
                # Persistent entries are fingerprints/telemetry only. Keeping
                # a second plaintext copy of every scanned source file provides
                # no tree reuse and can retain credentials unnecessarily.
                tree_bytes=b"",
                parse_time_ms=parse_time_ms,
            )
            self.cache[cache_key] = cached
            with self._parser_lock:
                self._tree_cache[tree_key] = tree
                self._tree_cache_order.append(tree_key)
                while len(self._tree_cache_order) > self._tree_cache_limit:
                    stale_key = self._tree_cache_order.pop(0)
                    self._tree_cache.pop(stale_key, None)
                self._runtime_stats["parses"] += 1

            # Periodically save cache
            if len(self.cache) % 100 == 0:
                self._save_cache()

            return (tree, False)
        except Exception as e:
            import logging
            logging.debug(f"Failed to parse {file_path}: {e}")
            self._runtime_stats["parse_failures"] += 1
            return (None, False)

    def get_cached(self, file_path: str) -> CachedAST | None:
        """Get cached AST info without parsing."""
        cached = self.cache.get(file_path)
        return cached if isinstance(cached, CachedAST) else None

    def invalidate(self, file_path: str) -> bool:
        """Invalidate cache for a file."""
        with self._parser_lock:
            stale_keys = [key for key in self._tree_cache if key[0] == file_path]
            for key in stale_keys:
                self._tree_cache.pop(key, None)
            if stale_keys:
                self._tree_cache_order = [key for key in self._tree_cache_order if key not in stale_keys]
        if file_path in self.cache:
            del self.cache[file_path]
            return True
        return False

    def clear_cache(self) -> int:
        """Clear the entire cache."""
        count = len(self.cache)
        if self._disk_cache is not None:
            try:
                self._disk_cache.clear()
            except Exception:
                pass
        else:
            self.cache = {}
        with self._parser_lock:
            self._tree_cache.clear()
            self._tree_cache_order.clear()

        # Remove cache file
        cache_path = self._get_cache_path()
        if cache_path.exists():
            cache_path.unlink()

        return count

    def get_stats(self) -> dict[str, Any]:
        """Get cache statistics."""
        if self._disk_cache is not None:
            values = (self._disk_cache.get(key) for key in self._disk_cache.iterkeys())
        else:
            values = self.cache.values()
        cached_entries = [cached for cached in values if isinstance(cached, CachedAST)]
        total_parse_time = sum(c.parse_time_ms for c in cached_entries)
        total_size = sum(len(c.tree_bytes) for c in cached_entries)

        by_language: dict[str, int] = {}
        for cached in cached_entries:
            by_language[cached.language] = by_language.get(cached.language, 0) + 1

        return {
            "total_files": len(cached_entries),
            "total_size_bytes": total_size,
            "total_size_mb": round(total_size / (1024 * 1024), 2),
            "total_parse_time_ms": round(total_parse_time, 2),
            "avg_parse_time_ms": round(total_parse_time / len(cached_entries), 2) if cached_entries else 0,
            "by_language": by_language,
            "tree_sitter_available": TREE_SITTER_AVAILABLE,
            "memory_tree_entries": len(self._tree_cache),
            **dict(self._runtime_stats),
        }

    def save(self) -> None:
        """Save cache to disk."""
        self._save_cache()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self._save_cache()
        if self._disk_cache is not None:
            with contextlib.suppress(Exception):
                self._disk_cache.close()
        return False


# Convenience function for parsing files
def parse_file(
    file_path: str | Path,
    content: str | bytes,
    cache: ASTCacheManager | None = None,
) -> tuple[Any | None, bool]:
    """
    Parse a file with optional caching.

    Args:
        file_path: Path to the file
        content: File content
        cache: Optional cache manager

    Returns:
        (tree, was_cached)
    """
    if cache:
        return cache.get_or_parse(str(file_path), content)

    # Parse without cache
    if not TREE_SITTER_AVAILABLE:
        return (None, False)

    manager = ASTCacheManager()
    return manager.get_or_parse(str(file_path), content)
